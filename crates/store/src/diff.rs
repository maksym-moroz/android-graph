//! Read-only cross-snapshot DB-to-DB diff (distinct from intra-snapshot `room_schema_diff`).
//!
//! Compares canonical `nodes`, `edges`, and `diagnostics` by `(id, semantic_hash)` across two
//! validated read-only snapshots, emitting `UNKNOWN_DUE_TO_COVERAGE_REGRESSION` instead of false
//! `REMOVED` whenever `head` loses domain or file parse coverage present in `base`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use analysis::contracts::{DomainKind, ParseStatus};
use serde::{Deserialize, Serialize};

use crate::index::open_readonly_conn;
use crate::schema::{
    DbState, blob_to_array32, check_analysis_versions, inspect_db_state, map_sqlite_error,
};
use crate::{PublicSnapshotMeta, SnapshotMeta, StoreError};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDiffOptions {
    pub allow_different_project: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SnapshotDiffKind {
    Added,
    Removed,
    Modified,
    UnknownDueToCoverageRegression,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDiffEntry {
    pub item_class: String,
    pub id: String,
    pub domain: Option<DomainKind>,
    pub kind: String,
    pub change: SnapshotDiffKind,
    pub base_hash: Option<[u8; 32]>,
    pub head_hash: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDiffReport {
    pub base: PublicSnapshotMeta,
    pub head: PublicSnapshotMeta,
    pub project_identity_unverified: bool,
    pub project_name_changed: bool,
    pub entries: Vec<SnapshotDiffEntry>,
}

struct CanonicalItem {
    domain: Option<DomainKind>,
    kind: String,
    semantic_hash: [u8; 32],
    evidence_paths: BTreeSet<String>,
}

struct CoverageDiag {
    id: String,
    scope: String,
    reason_code: String,
    file_path: Option<String>,
    related_node_id: Option<String>,
}

struct SnapshotData {
    meta: SnapshotMeta,
    domains: BTreeSet<DomainKind>,
    file_status: BTreeMap<String, ParseStatus>,
    room_histories: BTreeSet<String>,
    room_versions: BTreeSet<(String, i64)>,
    room_ver_to_history: BTreeMap<String, String>,
    room_db_to_histories: BTreeMap<String, Vec<String>>,
    room_owned_to_version: BTreeMap<String, (String, i64)>,
    coverage_diags: BTreeMap<String, CoverageDiag>,
    nodes: BTreeMap<String, CanonicalItem>,
    edges: BTreeMap<String, CanonicalItem>,
    diagnostics: BTreeMap<String, CanonicalItem>,
}

/// Compares two published SQLite graph snapshots read-only.
pub fn diff_snapshots(
    base: &Path,
    head: &Path,
    options: &SnapshotDiffOptions,
) -> Result<SnapshotDiffReport, StoreError> {
    let base_data = load_snapshot(base)?;
    let head_data = load_snapshot(head)?;

    // Validate compatibility across both snapshots.
    if base_data.meta.extractor_version != head_data.meta.extractor_version {
        return Err(StoreError::IncompatibleSchema(format!(
            "extractor_version mismatch: base {} != head {}",
            base_data.meta.extractor_version, head_data.meta.extractor_version
        )));
    }
    if base_data.meta.resolver_version != head_data.meta.resolver_version {
        return Err(StoreError::IncompatibleSchema(format!(
            "resolver_version mismatch: base {} != head {}",
            base_data.meta.resolver_version, head_data.meta.resolver_version
        )));
    }
    if base_data.meta.resolution_options_hash != head_data.meta.resolution_options_hash {
        return Err(StoreError::IncompatibleSchema(
            "resolution_options_hash mismatch between snapshots".to_string(),
        ));
    }

    // Project lineage check (allows differing checkout paths / directory basenames).
    let (project_identity_unverified, project_name_changed) = match (
        base_data.meta.root_project_name.as_deref(),
        head_data.meta.root_project_name.as_deref(),
    ) {
        (Some(b), Some(h)) if b != h => {
            if !options.allow_different_project {
                return Err(StoreError::RootMismatch);
            }
            (false, true)
        }
        (Some(_), Some(_)) => (false, false),
        _ => (true, false),
    };

    // Detect SCOPED coverage regressions in head relative to base:
    // 1. Domain-wide loss: domain present in base.domains and absent from head.domains.
    let mut regressed_domains: BTreeSet<DomainKind> = base_data
        .domains
        .difference(&head_data.domains)
        .copied()
        .collect();
    let mut regressed_files: BTreeSet<String> = BTreeSet::new();
    let mut regressed_room_histories: BTreeSet<String> = BTreeSet::new();

    // 2. Per-version & per-history Room export loss (by exact (history_id, schema_version) identity!).
    // Losing ANY exported version (partial or complete history loss) flags that version AND all
    // its owned tables, columns, indices, and FK edges as UnknownDueToCoverageRegression.
    let regressed_room_versions: BTreeSet<(String, i64)> = base_data
        .room_versions
        .difference(&head_data.room_versions)
        .cloned()
        .collect();
    let base_hist_with_versions: BTreeSet<&str> = base_data
        .room_versions
        .iter()
        .map(|(h, _)| h.as_str())
        .collect();
    let head_hist_with_versions: BTreeSet<&str> = head_data
        .room_versions
        .iter()
        .map(|(h, _)| h.as_str())
        .collect();
    for hid in base_hist_with_versions {
        if !head_hist_with_versions.contains(hid) {
            regressed_room_histories.insert(hid.to_string());
        }
    }

    // 3. Individual NEW coverage diagnostics (by diag.id, preserving 'file' and history scopes
    //    so an existing diagnostic in history A never masks a new failure in history B!).
    for (diag_id, d) in &head_data.coverage_diags {
        if base_data.coverage_diags.contains_key(diag_id) {
            continue;
        }
        if let Some(ref p) = d.file_path {
            regressed_files.insert(p.clone());
        }
        if let Some(ref rel) = d.related_node_id {
            if base_data.room_histories.contains(rel) {
                regressed_room_histories.insert(rel.clone());
            } else if let Some(hid) = base_data.room_ver_to_history.get(rel) {
                regressed_room_histories.insert(hid.clone());
            } else if let Some(hids) = base_data.room_db_to_histories.get(rel) {
                for hid in hids {
                    regressed_room_histories.insert(hid.clone());
                }
            }
        }
        // Truly global (no file_path, no related_node_id) domain coverage diagnostic marks its domain.
        if d.file_path.is_none() && d.related_node_id.is_none() {
            if let Some(dom) = DomainKind::from_db_str(&d.scope) {
                regressed_domains.insert(dom);
            }
            if d.reason_code == "MISSING_ROOM_SCHEMA" {
                regressed_domains.insert(DomainKind::Room);
            }
        }
    }

    // 4. File parse status regressions (ok -> partial/error, partial -> error).
    for (path, base_status) in &base_data.file_status {
        if let Some(head_status) = head_data.file_status.get(path)
            && parse_status_regressed(*base_status, *head_status)
        {
            regressed_files.insert(path.clone());
        }
    }

    let scope_ctx = RegressionScope {
        domains: &regressed_domains,
        files: &regressed_files,
        room_histories: &regressed_room_histories,
        room_versions: &regressed_room_versions,
        room_ver_to_history: &base_data.room_ver_to_history,
        room_owned_to_version: &base_data.room_owned_to_version,
    };

    let mut entries = Vec::new();
    compare_items(
        "node",
        &base_data.nodes,
        &head_data.nodes,
        &scope_ctx,
        &mut entries,
    );
    compare_items(
        "edge",
        &base_data.edges,
        &head_data.edges,
        &scope_ctx,
        &mut entries,
    );
    compare_items(
        "diagnostic",
        &base_data.diagnostics,
        &head_data.diagnostics,
        &scope_ctx,
        &mut entries,
    );

    entries.sort_by(|a, b| {
        (
            a.item_class.as_bytes(),
            a.id.as_bytes(),
            a.kind.as_bytes(),
        )
            .cmp(&(
                b.item_class.as_bytes(),
                b.id.as_bytes(),
                b.kind.as_bytes(),
            ))
    });

    Ok(SnapshotDiffReport {
        base: base_data.meta.to_public(),
        head: head_data.meta.to_public(),
        project_identity_unverified,
        project_name_changed,
        entries,
    })
}

struct RegressionScope<'a> {
    domains: &'a BTreeSet<DomainKind>,
    files: &'a BTreeSet<String>,
    room_histories: &'a BTreeSet<String>,
    room_versions: &'a BTreeSet<(String, i64)>,
    room_ver_to_history: &'a BTreeMap<String, String>,
    room_owned_to_version: &'a BTreeMap<String, (String, i64)>,
}

fn item_matches_room_regression(id: &str, scope: &RegressionScope<'_>) -> bool {
    if scope.room_histories.contains(id) {
        return true;
    }
    if let Some(hid) = scope.room_ver_to_history.get(id)
        && scope.room_histories.contains(hid)
    {
        return true;
    }
    if let Some(ver_key) = scope.room_owned_to_version.get(id)
        && (scope.room_versions.contains(ver_key) || scope.room_histories.contains(&ver_key.0))
    {
        return true;
    }
    false
}

fn compare_items(
    item_class: &str,
    base: &BTreeMap<String, CanonicalItem>,
    head: &BTreeMap<String, CanonicalItem>,
    scope: &RegressionScope<'_>,
    out: &mut Vec<SnapshotDiffEntry>,
) {
    for (id, b) in base {
        match head.get(id) {
            Some(h) => {
                if b.semantic_hash != h.semantic_hash {
                    out.push(SnapshotDiffEntry {
                        item_class: item_class.to_string(),
                        id: id.clone(),
                        domain: h.domain,
                        kind: h.kind.clone(),
                        change: SnapshotDiffKind::Modified,
                        base_hash: Some(b.semantic_hash),
                        head_hash: Some(h.semantic_hash),
                    });
                }
            }
            None => {
                let domain_regressed = b.domain.is_some_and(|d| scope.domains.contains(&d));
                let file_regressed = b.evidence_paths.iter().any(|p| scope.files.contains(p));
                let room_hist_regressed = item_matches_room_regression(id, scope);
                let change = if domain_regressed || file_regressed || room_hist_regressed {
                    SnapshotDiffKind::UnknownDueToCoverageRegression
                } else {
                    SnapshotDiffKind::Removed
                };
                out.push(SnapshotDiffEntry {
                    item_class: item_class.to_string(),
                    id: id.clone(),
                    domain: b.domain,
                    kind: b.kind.clone(),
                    change,
                    base_hash: Some(b.semantic_hash),
                    head_hash: None,
                });
            }
        }
    }

    for (id, h) in head {
        if !base.contains_key(id) {
            out.push(SnapshotDiffEntry {
                item_class: item_class.to_string(),
                id: id.clone(),
                domain: h.domain,
                kind: h.kind.clone(),
                change: SnapshotDiffKind::Added,
                base_hash: None,
                head_hash: Some(h.semantic_hash),
            });
        }
    }
}

fn parse_status_regressed(base: ParseStatus, head: ParseStatus) -> bool {
    matches!(
        (base, head),
        (ParseStatus::Ok, ParseStatus::Partial | ParseStatus::Error)
            | (ParseStatus::Partial, ParseStatus::Error)
    )
}

fn load_snapshot(path: &Path) -> Result<SnapshotData, StoreError> {
    match path.try_exists() {
        Ok(false) => return Err(StoreError::IndexMissing),
        Ok(true) => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(StoreError::IndexInaccessible);
        }
        Err(e) => return Err(StoreError::Io(e.to_string())),
    }
    let conn = open_readonly_conn(path)?;
    conn.execute_batch("BEGIN;").map_err(map_sqlite_error)?;
    let res = load_snapshot_in_tx(&conn);
    let _ = conn.execute_batch("END;");
    res
}

fn load_snapshot_in_tx(conn: &rusqlite::Connection) -> Result<SnapshotData, StoreError> {
    let meta = match inspect_db_state(conn)? {
        DbState::Published(m) => *m,
        DbState::Uninitialized | DbState::InitializedUnpublished { .. } => {
            return Err(StoreError::IndexMissing);
        }
        DbState::IncompatibleVersion(v) => {
            return Err(StoreError::IncompatibleSchema(format!(
                "unsupported schema user_version {v}"
            )));
        }
        DbState::Inconsistent(msg) => return Err(StoreError::CorruptIndex(msg)),
    };
    check_analysis_versions(&meta)?;

    let mut domains = BTreeSet::new();
    {
        let mut stmt = conn
            .prepare("SELECT domain FROM domain_state")
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(map_sqlite_error)?;
        for row in rows {
            let d_str = row.map_err(map_sqlite_error)?;
            let dom = DomainKind::from_db_str(&d_str)
                .ok_or_else(|| StoreError::CorruptIndex(format!("unknown domain '{d_str}'")))?;
            domains.insert(dom);
        }
    }

    let mut file_status = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT path, parse_status FROM files")
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(map_sqlite_error)?;
        for row in rows {
            let (p, s) = row.map_err(map_sqlite_error)?;
            let status = ParseStatus::from_db_str(&s).ok_or_else(|| {
                StoreError::CorruptIndex(format!("unknown parse_status '{s}' for file '{p}'"))
            })?;
            file_status.insert(p, status);
        }
    }

    let mut room_histories = BTreeSet::new();
    let mut room_db_to_histories: BTreeMap<String, Vec<String>> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT history_id, db_id FROM room_schema_histories")
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))
            .map_err(map_sqlite_error)?;
        for row in rows {
            let (hid, db_id) = row.map_err(map_sqlite_error)?;
            if let Some(db) = db_id {
                room_db_to_histories.entry(db).or_default().push(hid.clone());
            }
            room_histories.insert(hid);
        }
    }

    let mut room_versions = BTreeSet::new();
    let mut room_ver_to_history = BTreeMap::new();
    let mut room_owned_to_version = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT node_id, history_id, schema_version FROM room_schema_versions")
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(map_sqlite_error)?;
        for row in rows {
            let (nid, hid, ver) = row.map_err(map_sqlite_error)?;
            room_ver_to_history.insert(nid.clone(), hid.clone());
            room_owned_to_version.insert(nid, (hid.clone(), ver));
            room_versions.insert((hid, ver));
        }
    }
    // Map owned Room schema entities (tables, columns, indices, FKs) to their owning (history_id, schema_version).
    for sql in [
        "SELECT t.node_id, v.history_id, v.schema_version
         FROM room_tables t JOIN room_schema_versions v ON v.node_id = t.schema_version_id",
        "SELECT c.node_id, v.history_id, v.schema_version
         FROM room_columns c
         JOIN room_tables t ON t.node_id = c.table_id
         JOIN room_schema_versions v ON v.node_id = t.schema_version_id",
        "SELECT i.node_id, v.history_id, v.schema_version
         FROM room_indices i
         JOIN room_tables t ON t.node_id = i.table_id
         JOIN room_schema_versions v ON v.node_id = t.schema_version_id",
        "SELECT fk.edge_id, v.history_id, v.schema_version
         FROM room_fks fk
         JOIN room_tables t ON t.node_id = fk.from_table_id
         JOIN room_schema_versions v ON v.node_id = t.schema_version_id",
        "SELECT e.id, v.history_id, v.schema_version
         FROM edges e
         JOIN room_schema_versions v ON v.node_id = e.from_id
         WHERE e.domain = 'room' AND e.kind = 'contains'",
    ] {
        let mut stmt = conn.prepare(sql).map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(map_sqlite_error)?;
        for row in rows {
            let (id, hid, ver) = row.map_err(map_sqlite_error)?;
            room_owned_to_version.insert(id, (hid, ver));
        }
    }
    // Map `room_view` nodes to their owning `(history_id, schema_version)` via their typed ID prefix.
    {
        let mut stmt = conn
            .prepare("SELECT id FROM nodes WHERE domain = 'room' AND kind = 'room_view'")
            .map_err(map_sqlite_error)?;
        let view_ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(map_sqlite_error)?
            .collect::<Result<_, _>>()
            .map_err(map_sqlite_error)?;
        let mut ver_by_enc: Vec<(String, String, i64)> = Vec::new();
        let mut vstmt = conn
            .prepare("SELECT node_id, history_id, schema_version FROM room_schema_versions")
            .map_err(map_sqlite_error)?;
        let vrows = vstmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(map_sqlite_error)?;
        for r in vrows {
            let (vid, hid, ver) = r.map_err(map_sqlite_error)?;
            ver_by_enc.push((
                format!("room.view:{}/", analysis::id::pct_enc(&vid)),
                hid,
                ver,
            ));
        }
        for view_id in view_ids {
            if let Some((_, hid, ver)) = ver_by_enc.iter().find(|(pfx, _, _)| view_id.starts_with(pfx)) {
                room_owned_to_version.insert(view_id, (hid.clone(), *ver));
            }
        }
    }

    let mut coverage_diags = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT d.id, d.domain, d.reason_code, f.path, d.related_node_id
                 FROM diagnostics d
                 LEFT JOIN files f ON f.file_id = d.file_id
                 WHERE d.reason_code IN (
                     'MISSING_ROOM_SCHEMA','SOURCE_DECODE_ERROR','SYMLINK_ERROR',
                     'MALFORMED_INPUT','UNSUPPORTED_FORMAT_VERSION','CONFLICTING_ROOM_EXPORT'
                 )",
            )
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(CoverageDiag {
                    id: r.get(0)?,
                    scope: r.get(1)?,
                    reason_code: r.get(2)?,
                    file_path: r.get(3)?,
                    related_node_id: r.get(4)?,
                })
            })
            .map_err(map_sqlite_error)?;
        for row in rows {
            let d = row.map_err(map_sqlite_error)?;
            coverage_diags.insert(d.id.clone(), d);
        }
    }

    let mut nodes: BTreeMap<String, CanonicalItem> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT id, domain, kind, semantic_hash FROM nodes")
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let id: String = r.get(0).map_err(map_sqlite_error)?;
            let dom_str: String = r.get(1).map_err(map_sqlite_error)?;
            let kind: String = r.get(2).map_err(map_sqlite_error)?;
            let hash = blob_to_array32(r.get(3).map_err(map_sqlite_error)?, "nodes.semantic_hash")?;
            let dom = DomainKind::from_db_str(&dom_str).ok_or_else(|| {
                StoreError::CorruptIndex(format!("unknown node domain '{dom_str}'"))
            })?;
            nodes.insert(
                id,
                CanonicalItem {
                    domain: Some(dom),
                    kind,
                    semantic_hash: hash,
                    evidence_paths: BTreeSet::new(),
                },
            );
        }
        let mut ev_stmt = conn
            .prepare(
                "SELECT ne.node_id, f.path
                 FROM node_evidence ne
                 JOIN files f ON f.file_id = ne.file_id",
            )
            .map_err(map_sqlite_error)?;
        let mut ev_rows = ev_stmt.query([]).map_err(map_sqlite_error)?;
        while let Some(r) = ev_rows.next().map_err(map_sqlite_error)? {
            let nid: String = r.get(0).map_err(map_sqlite_error)?;
            let path: String = r.get(1).map_err(map_sqlite_error)?;
            if let Some(item) = nodes.get_mut(&nid) {
                item.evidence_paths.insert(path);
            }
        }
    }

    let mut edges: BTreeMap<String, CanonicalItem> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT id, domain, kind, semantic_hash FROM edges")
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let id: String = r.get(0).map_err(map_sqlite_error)?;
            let dom_str: String = r.get(1).map_err(map_sqlite_error)?;
            let kind: String = r.get(2).map_err(map_sqlite_error)?;
            let hash = blob_to_array32(r.get(3).map_err(map_sqlite_error)?, "edges.semantic_hash")?;
            let dom = DomainKind::from_db_str(&dom_str).ok_or_else(|| {
                StoreError::CorruptIndex(format!("unknown edge domain '{dom_str}'"))
            })?;
            edges.insert(
                id,
                CanonicalItem {
                    domain: Some(dom),
                    kind,
                    semantic_hash: hash,
                    evidence_paths: BTreeSet::new(),
                },
            );
        }
        let mut ev_stmt = conn
            .prepare(
                "SELECT ee.edge_id, f.path
                 FROM edge_evidence ee
                 JOIN files f ON f.file_id = ee.file_id",
            )
            .map_err(map_sqlite_error)?;
        let mut ev_rows = ev_stmt.query([]).map_err(map_sqlite_error)?;
        while let Some(r) = ev_rows.next().map_err(map_sqlite_error)? {
            let eid: String = r.get(0).map_err(map_sqlite_error)?;
            let path: String = r.get(1).map_err(map_sqlite_error)?;
            if let Some(item) = edges.get_mut(&eid) {
                item.evidence_paths.insert(path);
            }
        }
    }

    let mut diagnostics: BTreeMap<String, CanonicalItem> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT d.id, d.domain, d.reason_code, d.semantic_hash, f.path
                 FROM diagnostics d
                 LEFT JOIN files f ON f.file_id = d.file_id",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let id: String = r.get(0).map_err(map_sqlite_error)?;
            let dom_str: String = r.get(1).map_err(map_sqlite_error)?;
            let reason_code: String = r.get(2).map_err(map_sqlite_error)?;
            let hash = blob_to_array32(
                r.get(3).map_err(map_sqlite_error)?,
                "diagnostics.semantic_hash",
            )?;
            let path: Option<String> = r.get(4).map_err(map_sqlite_error)?;
            let mut evidence_paths = BTreeSet::new();
            if let Some(p) = path {
                evidence_paths.insert(p);
            }
            let domain = if dom_str == "file" {
                None
            } else {
                Some(DomainKind::from_db_str(&dom_str).ok_or_else(|| {
                    StoreError::CorruptIndex(format!("unknown diagnostic domain '{dom_str}'"))
                })?)
            };
            diagnostics.insert(
                id,
                CanonicalItem {
                    domain,
                    kind: reason_code,
                    semantic_hash: hash,
                    evidence_paths,
                },
            );
        }
    }

    Ok(SnapshotData {
        meta,
        domains,
        file_status,
        room_histories,
        room_versions,
        room_ver_to_history,
        room_db_to_histories,
        room_owned_to_version,
        coverage_diags,
        nodes,
        edges,
        diagnostics,
    })
}
