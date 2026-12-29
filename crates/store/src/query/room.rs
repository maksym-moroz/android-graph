//! Room schema diff input loader (`load_room_diff_inputs`).

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::parse_json_no_dup_keys;
use analysis::id::{RoomDatabaseId, RoomHistoryId};
use analysis::model::room::{
    AutoMigrationEvidence, DeferrableState, OrdersState, RoomColumn, RoomDiffReport,
    RoomExportIssue, RoomForeignKey, RoomIndex, RoomSchemaSnapshot, RoomSelection, RoomTable,
    RoomView, UnknownFieldSummary, VersionRange,
};
use analysis::source::RepoPath;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use super::{MAX_SELECTION_CANDIDATES, MAX_SKIPPED_PREVIEW, QueryEngine, QueryError};
use crate::PublicSnapshotMeta;
use crate::schema::map_sqlite_error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomDiffQueryRequest {
    pub history_id: Option<RoomHistoryId>,
    pub export_root: Option<RepoPath>,
    pub database_fqn: Option<String>,
    pub from_version: Option<i32>,
    pub to_version: Option<i32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomDiffInputs {
    pub meta: PublicSnapshotMeta,
    pub selection: RoomSelection,
    pub precomputed_report: Option<RoomDiffReport>,
}

// --- 4. manifest_entrypoints DTOs ---

impl QueryEngine {
    /// 3. `load_room_diff_inputs` — lossless reload of `RoomSchemaSnapshot` + `AutoMigrationEvidence`
    ///    and selection handling (`NoExports`, `Unavailable`, `Single`, `Comparison`, `SelectionRequired`).
    pub fn load_room_diff_inputs(
        &self,
        req: &RoomDiffQueryRequest,
    ) -> Result<RoomDiffInputs, QueryError> {
        if req.from_version.is_some() != req.to_version.is_some() {
            return Err(QueryError::InvalidInput(
                "specify both from_version and to_version, or neither".to_string(),
            ));
        }
        if req.from_version.is_some_and(|v| v < 1) || req.to_version.is_some_and(|v| v < 1) {
            return Err(QueryError::InvalidInput(
                "from_version and to_version must be integers >= 1".to_string(),
            ));
        }

        self.with_read_tx(|conn, meta| {
            // Find matching Room schema histories.
            let mut histories: Vec<HistoryRow> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT h.history_id, h.export_root, h.database_fqn, h.db_id,
                                h.latest_seen_version, n.semantic_json
                         FROM room_schema_histories h
                         JOIN nodes n ON n.id = h.node_id
                         ORDER BY h.history_id COLLATE BINARY ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let history_id_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let export_root_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let database_fqn: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let db_id_str: Option<String> = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let latest_seen_opt: Option<i64> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let semantic_json: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    if let Some(ref req_hid) = req.history_id
                        && req_hid.as_str() != history_id_str
                    {
                        continue;
                    }
                    if let Some(ref req_root) = req.export_root
                        && req_root.as_str() != export_root_str
                    {
                        continue;
                    }
                    if let Some(ref req_fqn) = req.database_fqn
                        && req_fqn != &database_fqn
                    {
                        continue;
                    }

                    let latest_seen_version = latest_seen_opt
                        .map(i32::try_from)
                        .transpose()
                        .map_err(|_| QueryError::CorruptIndex("latest_seen_version overflow".to_string()))?;

                    histories.push(HistoryRow {
                        history_id: RoomHistoryId::from_raw(history_id_str)
                            .map_err(|e| QueryError::CorruptIndex(e.to_string()))?,
                        export_root: RepoPath::new(export_root_str)
                            .map_err(|e| QueryError::CorruptIndex(e.to_string()))?,
                        database_fqn,
                        db_id: db_id_str
                            .map(RoomDatabaseId::from_raw)
                            .transpose()
                            .map_err(|e| QueryError::CorruptIndex(e.to_string()))?,
                        latest_seen_version,
                        semantic_json,
                    });
                }
            }

            if histories.is_empty() {
                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::NoExports,
                    precomputed_report: None,
                });
            }
            if histories.len() > 1 {
                let total_candidates = histories.len();
                let candidates = histories
                    .into_iter()
                    .take(MAX_SELECTION_CANDIDATES)
                    .map(|h| h.history_id)
                    .collect();
                return Err(QueryError::SelectionRequired {
                    candidates,
                    total_candidates,
                });
            }

            let hist = histories.remove(0);
            let (overlay, issues) = parse_history_extras(&hist.semantic_json)?;

            // Load all schema versions for this history ordered ASC.
            let mut versions: Vec<RoomSchemaSnapshot> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT v.node_id, v.schema_version, v.identity_hash, v.format_version,
                                v.setup_queries_json, v.unknown_fields_json, n.semantic_json
                         FROM room_schema_versions v
                         JOIN nodes n ON n.id = v.node_id
                         WHERE v.history_id = ?1
                         ORDER BY v.schema_version ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([hist.history_id.as_str()])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let ver_node_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let version_i64: i64 = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let identity_hash: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let format_version: i64 = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let setup_queries_json: String = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let unknown_fields_json: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let ver_semantic_json: String = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    let version = i32::try_from(version_i64)
                        .map_err(|_| QueryError::CorruptIndex("schema_version overflow".to_string()))?;
                    let setup_queries: Vec<String> = serde_json::from_str(&setup_queries_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid setup_queries_json: {e}")))?;
                    let unknown_fields: Vec<UnknownFieldSummary> =
                        serde_json::from_str(&unknown_fields_json).map_err(|e| {
                            QueryError::CorruptIndex(format!("invalid unknown_fields_json: {e}"))
                        })?;
                    let views = parse_views_from_semantic(&ver_semantic_json)?;
                    let tables = load_room_tables(conn, &ver_node_id)?;

                    let snap = RoomSchemaSnapshot {
                        history_id: hist.history_id.clone(),
                        export_root: hist.export_root.clone(),
                        database_fqn: hist.database_fqn.clone(),
                        version,
                        db_id: hist.db_id.clone(),
                        identity_hash,
                        format_version,
                        tables,
                        views,
                        setup_queries,
                        unknown_fields,
                    };
                    snap.validate()
                        .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
                    versions.push(snap);
                }
            }

            if versions.is_empty() {
                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::Unavailable {
                        history_id: hist.history_id,
                        issues,
                    },
                    precomputed_report: None,
                });
            }

            if let (Some(fv), Some(tv)) = (req.from_version, req.to_version) {
                let from = versions
                    .iter()
                    .find(|s| s.version == fv)
                    .cloned()
                    .ok_or_else(|| QueryError::NotFound(format!("Room schema version {fv}")))?;
                let to = versions
                    .iter()
                    .find(|s| s.version == tv)
                    .cloned()
                    .ok_or_else(|| QueryError::NotFound(format!("Room schema version {tv}")))?;

                let (lo, hi) = if fv <= tv { (fv, tv) } else { (tv, fv) };
                let skipped: Vec<i32> = versions
                    .iter()
                    .map(|s| s.version)
                    .filter(|&v| v > lo && v < hi)
                    .collect();
                let invalid_versions =
                    invalid_export_versions(&issues, &hist.export_root, &hist.database_fqn);
                let mut present: BTreeSet<i32> = versions.iter().map(|s| s.version).collect();
                present.extend(invalid_versions);
                let absent_version_ranges = compute_absent_ranges(lo, hi, &present);
                let report = analysis::room::diff::diff_snapshots(&from, &to, &overlay);
                let skipped_versions_total = skipped.len();
                let skipped_versions_preview = skipped.into_iter().take(MAX_SKIPPED_PREVIEW).collect();

                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::Comparison {
                        from: Box::new(from),
                        to: Box::new(to),
                        overlay,
                        skipped_versions_preview,
                        skipped_versions_total,
                        absent_version_ranges,
                        issues,
                    },
                    precomputed_report: Some(report),
                });
            }

            // Default selection: NEVER silently fall back past a malformed/unavailable latest export!
            if let Some(latest) = hist.latest_seen_version
                && !versions.iter().any(|s| s.version == latest)
            {
                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::Unavailable {
                        history_id: hist.history_id,
                        issues,
                    },
                    precomputed_report: None,
                });
            }

            if versions.len() == 1 {
                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::Single {
                        snapshot: Box::new(versions.remove(0)),
                        issues,
                    },
                    precomputed_report: None,
                });
            }

            let invalid_versions =
                invalid_export_versions(&issues, &hist.export_root, &hist.database_fqn);
            let mut present: BTreeSet<i32> = versions.iter().map(|s| s.version).collect();
            present.extend(invalid_versions);
            let to = versions.pop().expect("len >= 2");
            let from = versions.pop().expect("len >= 1");
            let absent_version_ranges =
                compute_absent_ranges(from.version, to.version, &present);
            let report = analysis::room::diff::diff_snapshots(&from, &to, &overlay);
            Ok(RoomDiffInputs {
                meta: meta.to_public(),
                selection: RoomSelection::Comparison {
                    from: Box::new(from),
                    to: Box::new(to),
                    overlay,
                    skipped_versions_preview: Vec::new(),
                    skipped_versions_total: 0,
                    absent_version_ranges,
                    issues,
                },
                precomputed_report: Some(report),
            })
        })
    }

}

struct HistoryRow {
    history_id: RoomHistoryId,
    export_root: RepoPath,
    database_fqn: String,
    db_id: Option<RoomDatabaseId>,
    latest_seen_version: Option<i32>,
    semantic_json: String,
}

fn parse_history_extras(
    semantic_json: &str,
) -> Result<(Vec<AutoMigrationEvidence>, Vec<RoomExportIssue>), QueryError> {
    let val = parse_json_no_dup_keys(semantic_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid room history semantic_json: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(QueryError::CorruptIndex(
            "room history semantic_json must be an object".to_string(),
        ));
    };
    let overlay = match obj.get("auto_migration_evidence") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            QueryError::CorruptIndex(format!("invalid auto_migration_evidence JSON: {e}"))
        })?,
        None => Vec::new(),
    };
    let issues = match obj.get("issues") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            QueryError::CorruptIndex(format!("invalid Room issues JSON: {e}"))
        })?,
        None => Vec::new(),
    };
    Ok((overlay, issues))
}

fn parse_views_from_semantic(semantic_json: &str) -> Result<Vec<RoomView>, QueryError> {
    let val = parse_json_no_dup_keys(semantic_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid room version semantic_json: {e}")))?;
    let Some(views_val) = val.get("views") else {
        return Ok(Vec::new());
    };
    serde_json::from_value(views_val.clone())
        .map_err(|e| QueryError::CorruptIndex(format!("invalid Room views JSON: {e}")))
}

fn parse_content_sync_triggers(semantic_json: &str) -> Result<Vec<String>, QueryError> {
    let val = parse_json_no_dup_keys(semantic_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid room table semantic_json: {e}")))?;
    match val.get("content_sync_triggers") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            QueryError::CorruptIndex(format!("invalid content_sync_triggers JSON: {e}"))
        }),
        None => Ok(Vec::new()),
    }
}

fn load_room_tables(conn: &Connection, ver_node_id: &str) -> Result<Vec<RoomTable>, QueryError> {
    let mut tables = Vec::new();
    let mut stmt = conn
        .prepare(
            "SELECT t.node_id, t.table_name, t.is_virtual, t.fts_version,
                    t.fts_options_json, t.raw_create_sql, n.semantic_json
             FROM room_tables t
             JOIN nodes n ON n.id = t.node_id
             WHERE t.schema_version_id = ?1
             ORDER BY t.rowid ASC",
        )
        .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
    let mut rows = stmt
        .query([ver_node_id])
        .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
    while let Some(r) = rows
        .next()
        .map_err(|e| QueryError::from(map_sqlite_error(e)))?
    {
        let table_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let table_name: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let is_virtual_i64: i64 = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let fts_version: Option<String> = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let fts_options_json: Option<String> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let raw_create_sql: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let tbl_semantic_json: String = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

        let fts_options = match fts_options_json {
            Some(j) => Some(serde_json::from_str::<BTreeMap<String, String>>(&j).map_err(|e| {
                QueryError::CorruptIndex(format!("invalid fts_options_json: {e}"))
            })?),
            None => None,
        };
        let content_sync_triggers = parse_content_sync_triggers(&tbl_semantic_json)?;

        // Load columns and reconstruct ordered primary_key_columns from pk_position.
        let mut columns = Vec::new();
        let mut pk_entries: Vec<(i64, String)> = Vec::new();
        {
            let mut cstmt = conn
                .prepare(
                    "SELECT column_name, field_path, affinity, not_null,
                            default_kind, default_expr, pk_position
                     FROM room_columns
                     WHERE table_id = ?1
                     ORDER BY rowid ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut crows = cstmt
                .query([&table_id])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(cr) = crows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let column_name: String = cr.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let field_path: String = cr.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let affinity: String = cr.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let not_null_i64: i64 = cr.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let default_kind_str: String = cr.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let default_expr: Option<String> = cr.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let pk_pos: Option<i64> = cr.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                let default_kind = match default_kind_str.as_str() {
                    "absent" => analysis::model::room::DefaultKind::Absent,
                    "null_literal" => analysis::model::room::DefaultKind::NullLiteral,
                    "expr" => analysis::model::room::DefaultKind::Expr {
                        value: default_expr.ok_or_else(|| {
                            QueryError::CorruptIndex("expr default missing default_expr".to_string())
                        })?,
                    },
                    other => {
                        return Err(QueryError::CorruptIndex(format!(
                            "unknown default_kind '{other}'"
                        )));
                    }
                };
                if let Some(pos) = pk_pos {
                    pk_entries.push((pos, column_name.clone()));
                }
                columns.push(RoomColumn {
                    column_name,
                    field_path,
                    affinity,
                    not_null: not_null_i64 != 0,
                    default_kind,
                });
            }
        }
        pk_entries.sort_by_key(|(pos, _)| *pos);
        for (idx, (pos, col_name)) in pk_entries.iter().enumerate() {
            let expected = (idx + 1) as i64;
            if *pos != expected {
                return Err(QueryError::CorruptIndex(format!(
                    "room table '{table_name}' primary key column '{col_name}' has non-contiguous pk_position {pos} (expected {expected})"
                )));
            }
        }
        let primary_key_columns = pk_entries.into_iter().map(|(_, name)| name).collect();

        // Load indices.
        let mut indices = Vec::new();
        {
            let mut istmt = conn
                .prepare(
                    "SELECT index_name, is_unique, columns_json, orders_state, orders_json, raw_create_sql
                     FROM room_indices
                     WHERE table_id = ?1
                     ORDER BY rowid ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut irows = istmt
                .query([&table_id])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(ir) = irows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let index_name: String = ir.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let is_unique_i64: i64 = ir.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let cols_json: String = ir.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let orders_state_str: String = ir.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let orders_json: String = ir.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let idx_sql: String = ir.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                let cols: Vec<String> = serde_json::from_str(&cols_json)
                    .map_err(|e| QueryError::CorruptIndex(format!("invalid index columns_json: {e}")))?;
                let orders_state = match orders_state_str.as_str() {
                    "omitted" => OrdersState::Omitted,
                    "empty" => OrdersState::Empty,
                    "explicit" => {
                        let orders: Vec<String> = serde_json::from_str(&orders_json).map_err(|e| {
                            QueryError::CorruptIndex(format!("invalid orders_json: {e}"))
                        })?;
                        OrdersState::Explicit { orders }
                    }
                    other => {
                        return Err(QueryError::CorruptIndex(format!(
                            "unknown orders_state '{other}'"
                        )));
                    }
                };
                indices.push(RoomIndex {
                    index_name,
                    is_unique: is_unique_i64 != 0,
                    columns: cols,
                    orders_state,
                    raw_create_sql: idx_sql,
                });
            }
        }

        // Load foreign keys.
        let mut foreign_keys = Vec::new();
        {
            let mut fstmt = conn
                .prepare(
                    "SELECT to_table_name, columns_json, ref_columns_json, on_delete, on_update, is_deferrable
                     FROM room_fks
                     WHERE from_table_id = ?1
                     ORDER BY rowid ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut frows = fstmt
                .query([&table_id])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(fr) = frows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let to_table_name: String = fr.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let cols_json: String = fr.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let ref_cols_json: String = fr.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let on_delete: String = fr.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let on_update: String = fr.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let def_str: String = fr.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                let cols: Vec<String> = serde_json::from_str(&cols_json)
                    .map_err(|e| QueryError::CorruptIndex(format!("invalid fk columns_json: {e}")))?;
                let ref_cols: Vec<String> = serde_json::from_str(&ref_cols_json).map_err(|e| {
                    QueryError::CorruptIndex(format!("invalid fk ref_columns_json: {e}"))
                })?;
                let is_deferrable = match def_str.as_str() {
                    "true" => DeferrableState::True,
                    "false" => DeferrableState::False,
                    "unknown" => DeferrableState::Unknown,
                    other => {
                        return Err(QueryError::CorruptIndex(format!(
                            "unknown is_deferrable '{other}'"
                        )));
                    }
                };
                foreign_keys.push(RoomForeignKey {
                    to_table_name,
                    columns: cols,
                    ref_columns: ref_cols,
                    on_delete,
                    on_update,
                    is_deferrable,
                });
            }
        }

        tables.push(RoomTable {
            table_name,
            is_virtual: is_virtual_i64 != 0,
            fts_version,
            fts_options,
            content_sync_triggers,
            primary_key_columns,
            columns,
            indices,
            foreign_keys,
            raw_create_sql,
        });
    }
    Ok(tables)
}

fn invalid_export_versions(
    issues: &[RoomExportIssue],
    export_root: &RepoPath,
    database_fqn: &str,
) -> BTreeSet<i32> {
    let mut out = BTreeSet::new();
    for iss in issues {
        if !crate::lower::issue_belongs_to_history(&iss.path, export_root, database_fqn) {
            continue;
        }
        let Some(fname) = iss.path.file_name() else {
            continue;
        };
        let Some(stem) = fname.strip_suffix(".json") else {
            continue;
        };
        if stem.is_empty()
            || !stem.bytes().all(|b| b.is_ascii_digit())
            || (stem.len() > 1 && stem.starts_with('0'))
        {
            continue;
        }
        if let Ok(v) = stem.parse::<i32>()
            && v >= 1
        {
            out.insert(v);
        }
    }
    out
}

/// Computes absent version ranges strictly in `O(present.len())` time (safe for sparse versions
/// up to `i32::MAX`!).
fn compute_absent_ranges(lo: i32, hi: i32, present: &BTreeSet<i32>) -> Vec<VersionRange> {
    let (start, end) = if lo <= hi { (lo, hi) } else { (hi, lo) };
    if end - start <= 1 {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut cursor = start + 1;
    for &v in present.range((start + 1)..end) {
        if v > cursor {
            ranges.push(VersionRange {
                start: cursor,
                end_inclusive: v - 1,
            });
        }
        cursor = v + 1;
    }
    if cursor < end {
        ranges.push(VersionRange {
            start: cursor,
            end_inclusive: end - 1,
        });
    }
    ranges
}

// --- Manifest helpers ---

