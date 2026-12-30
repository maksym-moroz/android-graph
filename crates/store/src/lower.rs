//! Single authoritative lowering from [`DomainOutput`] and file diagnostics into SQLite
//! canonical tables and rebuildable typed detail projection tables.

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::{
    DomainOutput, DomainProjections, EdgeRecord, NodeRecord, canonical_json_bytes,
    canonical_json_object_string, compute_diagnostic_semantic_hash,
};
use analysis::id::{ManifestIntentFilterId, RoomColumnId, RoomIndexId, RoomTableId};
use analysis::model::di::{DiProjections, KoinScope};
use analysis::model::gradle::GradleProjections;
use analysis::model::manifest::{ManifestProjections, StringAttribute};
use analysis::model::room::{OrdersState, RoomForeignKey, RoomProjections};
use analysis::provenance::{Diagnostic, DiagnosticLocation, DiagnosticScope};
use rusqlite::{Connection, params};

use crate::StoreError;
use crate::schema::map_sqlite_error;

/// Lowers `domain = 'file'` diagnostics owned by a specific `files` row.
pub fn lower_file_diagnostics(
    conn: &Connection,
    file_id: i64,
    file_path: &str,
    diagnostics: &[Diagnostic],
) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare(
            "INSERT INTO diagnostics (
                id, domain, severity, reason_code, message_key, params_json,
                semantic_hash, file_id, line, col, end_line, end_col, related_node_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )
        .map_err(map_sqlite_error)?;

    for diag in diagnostics {
        if diag.domain != DiagnosticScope::File {
            return Err(StoreError::CorruptIndex(
                "file diagnostic must have domain = 'file'".to_string(),
            ));
        }
        let (fid, line, col, end_line, end_col) = match &diag.location {
            DiagnosticLocation::Source { path, span } => {
                if path.as_str() != file_path {
                    return Err(StoreError::CorruptIndex(
                        "file diagnostic path does not match owning file".to_string(),
                    ));
                }
                (
                    Some(file_id),
                    Some(i64::from(span.line())),
                    Some(i64::from(span.col())),
                    span.end_line().map(i64::from),
                    span.end_col().map(i64::from),
                )
            }
            DiagnosticLocation::Global { .. } => {
                return Err(StoreError::CorruptIndex(
                    "file-scoped diagnostic cannot have Global location".to_string(),
                ));
            }
        };
        let params_json = canonical_json_object_string(&diag.params)
            .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
        let semantic_hash = compute_diagnostic_semantic_hash(diag)
            .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;

        stmt.execute(params![
            diag.id.as_str(),
            diag.domain.as_str(),
            diag.severity.as_str(),
            diag.reason_code.as_str(),
            diag.message_key,
            params_json,
            semantic_hash.as_slice(),
            fid,
            line,
            col,
            end_line,
            end_col,
            diag.related_node_id.as_ref().map(|n| n.as_str()),
        ])
        .map_err(map_sqlite_error)?;
    }
    Ok(())
}

/// Lowers one validated [`DomainOutput`] into `domain_state`, canonical tables, and typed projections.
pub fn lower_domain(
    conn: &Connection,
    output: &DomainOutput,
    file_ids: &BTreeMap<String, i64>,
) -> Result<(), StoreError> {
    output
        .validate()
        .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;

    // Update domain_state input digest.
    conn.execute(
        "INSERT INTO domain_state (domain, input_digest) VALUES (?1, ?2)
         ON CONFLICT(domain) DO UPDATE SET input_digest = excluded.input_digest",
        params![output.domain.as_str(), output.input_digest.as_slice()],
    )
    .map_err(map_sqlite_error)?;

    // Insert authoritative nodes & node_evidence.
    {
        let mut node_stmt = conn
            .prepare(
                "INSERT INTO nodes (
                    id, domain, kind, label, knowledge, reason_code, reason_detail, semantic_json, semantic_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .map_err(map_sqlite_error)?;
        let mut nev_stmt = conn
            .prepare(
                "INSERT INTO node_evidence (
                    node_id, file_id, line, col, end_line, end_col, snippet_role
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(map_sqlite_error)?;

        for node in &output.nodes {
            insert_node(&mut node_stmt, &mut nev_stmt, node, file_ids)?;
        }
    }

    // Insert authoritative edges & edge_evidence.
    {
        let mut edge_stmt = conn
            .prepare(
                "INSERT INTO edges (
                    id, domain, kind, from_id, to_id, knowledge, reason_code, reason_detail, semantic_json, semantic_hash
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .map_err(map_sqlite_error)?;
        let mut eev_stmt = conn
            .prepare(
                "INSERT INTO edge_evidence (
                    edge_id, file_id, line, col, end_line, end_col, snippet_role
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(map_sqlite_error)?;

        for edge in &output.edges {
            insert_edge(&mut edge_stmt, &mut eev_stmt, edge, file_ids)?;
        }
    }

    // Insert domain diagnostics.
    {
        let mut diag_stmt = conn
            .prepare(
                "INSERT INTO diagnostics (
                    id, domain, severity, reason_code, message_key, params_json,
                    semantic_hash, file_id, line, col, end_line, end_col, related_node_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )
            .map_err(map_sqlite_error)?;

        for diag in &output.diagnostics {
            let (fid, line, col, end_line, end_col) = match &diag.location {
                DiagnosticLocation::Source { path, span } => {
                    let id = file_ids.get(path.as_str()).copied().ok_or_else(|| {
                        StoreError::ForeignKeyViolation(format!(
                            "diagnostic references unknown file '{}'",
                            path.as_str()
                        ))
                    })?;
                    (
                        Some(id),
                        Some(i64::from(span.line())),
                        Some(i64::from(span.col())),
                        span.end_line().map(i64::from),
                        span.end_col().map(i64::from),
                    )
                }
                DiagnosticLocation::Global { .. } => (None, None, None, None, None),
            };
            let params_json = canonical_json_object_string(&diag.params)
                .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
            let semantic_hash = compute_diagnostic_semantic_hash(diag)
                .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
            diag_stmt
                .execute(params![
                    diag.id.as_str(),
                    diag.domain.as_str(),
                    diag.severity.as_str(),
                    diag.reason_code.as_str(),
                    diag.message_key,
                    params_json,
                    semantic_hash.as_slice(),
                    fid,
                    line,
                    col,
                    end_line,
                    end_col,
                    diag.related_node_id.as_ref().map(|n| n.as_str()),
                ])
                .map_err(map_sqlite_error)?;
        }
    }

    // Lower rebuildable typed detail projections.
    match &output.projections {
        DomainProjections::Gradle(gp) => lower_gradle_projections(conn, gp)?,
        DomainProjections::Room(rp) => {
            lower_room_projections(conn, rp, &output.nodes, &output.edges)?
        }
        DomainProjections::Manifest(mp) => lower_manifest_projections(conn, mp)?,
        DomainProjections::Di(dp) => lower_di_projections(conn, dp, &output.edges)?,
    }

    Ok(())
}

fn insert_node(
    node_stmt: &mut rusqlite::Statement<'_>,
    nev_stmt: &mut rusqlite::Statement<'_>,
    node: &NodeRecord,
    file_ids: &BTreeMap<String, i64>,
) -> Result<(), StoreError> {
    node_stmt
        .execute(params![
            node.id().as_str(),
            node.domain().as_str(),
            node.kind(),
            node.label(),
            node.knowledge().as_str(),
            node.reason_code().map(|r| r.as_str()),
            node.reason_detail(),
            node.semantic_json(),
            node.semantic_hash().as_slice(),
        ])
        .map_err(map_sqlite_error)?;

    for ev in node.evidence() {
        let fid = file_ids.get(ev.path.as_str()).copied().ok_or_else(|| {
            StoreError::ForeignKeyViolation(format!(
                "node_evidence references unknown file '{}'",
                ev.path.as_str()
            ))
        })?;
        nev_stmt
            .execute(params![
                node.id().as_str(),
                fid,
                i64::from(ev.span.line()),
                i64::from(ev.span.col()),
                ev.span.end_line().map(i64::from),
                ev.span.end_col().map(i64::from),
                ev.snippet_role,
            ])
            .map_err(map_sqlite_error)?;
    }
    Ok(())
}

fn insert_edge(
    edge_stmt: &mut rusqlite::Statement<'_>,
    eev_stmt: &mut rusqlite::Statement<'_>,
    edge: &EdgeRecord,
    file_ids: &BTreeMap<String, i64>,
) -> Result<(), StoreError> {
    edge_stmt
        .execute(params![
            edge.id().as_str(),
            edge.domain().as_str(),
            edge.kind(),
            edge.from_id().as_str(),
            edge.to_id().as_str(),
            edge.knowledge().as_str(),
            edge.reason_code().map(|r| r.as_str()),
            edge.reason_detail(),
            edge.semantic_json(),
            edge.semantic_hash().as_slice(),
        ])
        .map_err(map_sqlite_error)?;

    for ev in edge.evidence() {
        let fid = file_ids.get(ev.path.as_str()).copied().ok_or_else(|| {
            StoreError::ForeignKeyViolation(format!(
                "edge_evidence references unknown file '{}'",
                ev.path.as_str()
            ))
        })?;
        eev_stmt
            .execute(params![
                edge.id().as_str(),
                fid,
                i64::from(ev.span.line()),
                i64::from(ev.span.col()),
                ev.span.end_line().map(i64::from),
                ev.span.end_col().map(i64::from),
                ev.snippet_role,
            ])
            .map_err(map_sqlite_error)?;
    }
    Ok(())
}

fn lower_gradle_projections(conn: &Connection, gp: &GradleProjections) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare(
            "INSERT INTO gradle_deps (
                edge_id, config_name, component_kind, dep_role, target_request,
                applicability_kind, variant_hint, applicability_json, source_set,
                origin_kind, plugin_id, substitution_rule_id, modifiers_json,
                guards_json, version_source, requested_version, version_constraint_kind
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )
        .map_err(map_sqlite_error)?;

    for dep in &gp.deps {
        let modifiers_json = to_canonical_json_string(&dep.modifiers)?;
        let guards_json = to_canonical_json_string(&dep.guards)?;
        stmt.execute(params![
            dep.edge_id.as_str(),
            dep.config_name,
            dep.component_kind.as_str(),
            dep.dep_role.as_str(),
            dep.target_request.as_str(),
            dep.applicability_kind.as_str(),
            dep.variant_hint,
            dep.applicability_json,
            dep.source_set,
            dep.origin.kind_str(),
            dep.origin.plugin_id(),
            dep.substitution_rule_id.as_ref().map(|r| r.as_str()),
            modifiers_json,
            guards_json,
            dep.version_spec.source_str(),
            dep.version_spec.requested_version(),
            dep.version_constraint_kind.as_str(),
        ])
        .map_err(map_sqlite_error)?;
    }
    Ok(())
}

fn lower_room_projections(
    conn: &Connection,
    rp: &RoomProjections,
    nodes: &[NodeRecord],
    edges: &[EdgeRecord],
) -> Result<(), StoreError> {
    let nodes_by_id: BTreeMap<&str, &NodeRecord> =
        nodes.iter().map(|n| (n.id().as_str(), n)).collect();

    let mut hist_stmt = conn
        .prepare(
            "INSERT INTO room_schema_histories (
                node_id, history_id, export_root, database_fqn, db_id, latest_seen_version
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .map_err(map_sqlite_error)?;
    for h in &rp.histories {
        if let Some(hnode) = nodes_by_id.get(h.history_id.as_str()) {
            validate_history_semantic_consistency(hnode.semantic_json(), h, rp)?;
        }
        hist_stmt
            .execute(params![
                h.history_id.as_str(),
                h.history_id.as_str(),
                h.export_root.as_str(),
                h.database_fqn,
                h.db_id.as_ref().map(|d| d.as_str()),
                h.latest_seen_version.map(i64::from),
            ])
            .map_err(map_sqlite_error)?;
    }

    let mut ver_stmt = conn
        .prepare(
            "INSERT INTO room_schema_versions (
                node_id, history_id, schema_version, identity_hash, format_version,
                setup_queries_json, unknown_fields_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .map_err(map_sqlite_error)?;
    let mut tbl_stmt = conn
        .prepare(
            "INSERT INTO room_tables (
                node_id, schema_version_id, table_name, is_virtual, fts_version,
                fts_options_json, raw_create_sql
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .map_err(map_sqlite_error)?;
    let mut col_stmt = conn
        .prepare(
            "INSERT INTO room_columns (
                node_id, table_id, column_name, field_path, affinity, not_null,
                default_kind, default_expr, pk_position
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .map_err(map_sqlite_error)?;
    let mut idx_stmt = conn
        .prepare(
            "INSERT INTO room_indices (
                node_id, table_id, index_name, is_unique, columns_json,
                orders_state, orders_json, raw_create_sql
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .map_err(map_sqlite_error)?;
    let mut fk_stmt = conn
        .prepare(
            "INSERT INTO room_fks (
                edge_id, from_table_id, to_table_name, columns_json, ref_columns_json,
                on_delete, on_update, is_deferrable
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .map_err(map_sqlite_error)?;

    // Index candidate FK edges by source table node ID so each edge is matched at most once.
    let mut fk_edges_by_from: BTreeMap<&str, Vec<&EdgeRecord>> = BTreeMap::new();
    for edge in edges {
        if is_room_fk_edge_kind(edge.kind()) {
            fk_edges_by_from
                .entry(edge.from_id().as_str())
                .or_default()
                .push(edge);
        }
    }
    let mut used_fk_edges: BTreeSet<&str> = BTreeSet::new();

    for (ver_id, snap) in &rp.snapshots {
        if let Some(vnode) = nodes_by_id.get(ver_id.as_str()) {
            validate_version_views_consistency(vnode.semantic_json(), &snap.views)?;
        }
        let setup_queries_json = to_canonical_json_string(&snap.setup_queries)?;
        let unknown_fields_json = to_canonical_json_string(&snap.unknown_fields)?;
        ver_stmt
            .execute(params![
                ver_id.as_str(),
                snap.history_id.as_str(),
                i64::from(snap.version),
                snap.identity_hash,
                snap.format_version,
                setup_queries_json,
                unknown_fields_json,
            ])
            .map_err(map_sqlite_error)?;

        for table in &snap.tables {
            let table_id = RoomTableId::new(ver_id, &table.table_name);
            if let Some(tnode) = nodes_by_id.get(table_id.as_str()) {
                validate_table_triggers_consistency(
                    tnode.semantic_json(),
                    &table.content_sync_triggers,
                )?;
            }
            let fts_options_json = match &table.fts_options {
                Some(opts) => Some(to_canonical_json_string(opts)?),
                None => None,
            };
            tbl_stmt
                .execute(params![
                    table_id.as_str(),
                    ver_id.as_str(),
                    table.table_name,
                    i64::from(table.is_virtual),
                    table.fts_version,
                    fts_options_json,
                    table.raw_create_sql,
                ])
                .map_err(map_sqlite_error)?;

            for col in &table.columns {
                let col_id = RoomColumnId::for_table(&table_id, &col.column_name);
                let pk_pos = table.pk_position(&col.column_name).map(|n| i64::from(n.get()));
                col_stmt
                    .execute(params![
                        col_id.as_str(),
                        table_id.as_str(),
                        col.column_name,
                        col.field_path,
                        col.affinity,
                        i64::from(col.not_null),
                        col.default_kind.as_str(),
                        col.default_kind.expr(),
                        pk_pos,
                    ])
                    .map_err(map_sqlite_error)?;
            }

            for idx in &table.indices {
                let idx_id = RoomIndexId::new(&table_id, &idx.index_name);
                let columns_json = to_canonical_json_string(&idx.columns)?;
                let orders_json = match &idx.orders_state {
                    OrdersState::Omitted | OrdersState::Empty => "[]".to_string(),
                    OrdersState::Explicit { orders } => to_canonical_json_string(orders)?,
                };
                idx_stmt
                    .execute(params![
                        idx_id.as_str(),
                        table_id.as_str(),
                        idx.index_name,
                        i64::from(idx.is_unique),
                        columns_json,
                        idx.orders_state.as_str(),
                        orders_json,
                        idx.raw_create_sql,
                    ])
                    .map_err(map_sqlite_error)?;
            }

            for (fk_idx, fk) in table.foreign_keys.iter().enumerate() {
                let matched_edge = find_matching_fk_edge(
                    fk_edges_by_from.get(table_id.as_str()).map(Vec::as_slice),
                    table_id.as_str(),
                    ver_id.as_str(),
                    fk_idx,
                    fk,
                    &used_fk_edges,
                )?;
                used_fk_edges.insert(matched_edge.id().as_str());

                let columns_json = to_canonical_json_string(&fk.columns)?;
                let ref_columns_json = to_canonical_json_string(&fk.ref_columns)?;
                fk_stmt
                    .execute(params![
                        matched_edge.id().as_str(),
                        table_id.as_str(),
                        fk.to_table_name,
                        columns_json,
                        ref_columns_json,
                        fk.on_delete,
                        fk.on_update,
                        fk.is_deferrable.as_str(),
                    ])
                    .map_err(map_sqlite_error)?;
            }
        }
    }
    Ok(())
}

fn canonical_sorted_json_list<T: serde::Serialize>(items: &[T]) -> Result<Vec<Vec<u8>>, StoreError> {
    let mut encoded = Vec::with_capacity(items.len());
    for item in items {
        encoded.push(
            analysis::contracts::canonical_json_bytes(item)
                .map_err(|e| StoreError::CorruptIndex(e.to_string()))?,
        );
    }
    encoded.sort();
    Ok(encoded)
}

/// Checks whether a Room export issue path belongs to `(export_root, database_fqn)`.
/// Matches `<export_root>/<database_fqn>/...` so multiple histories sharing one `export_root`
/// never bleed issues into each other.
pub(crate) fn issue_belongs_to_history(
    iss_path: &analysis::source::RepoPath,
    export_root: &analysis::source::RepoPath,
    database_fqn: &str,
) -> bool {
    let hist_dir = if export_root.is_root() {
        database_fqn.to_string()
    } else {
        format!("{}/{database_fqn}", export_root.as_str())
    };
    let hist_prefix = format!("{hist_dir}/");
    iss_path.as_str() == hist_dir || iss_path.as_str().starts_with(&hist_prefix)
}

fn validate_history_semantic_consistency(
    semantic_json: &str,
    h: &analysis::model::room::RoomHistoryProjection,
    rp: &RoomProjections,
) -> Result<(), StoreError> {
    let val = analysis::contracts::parse_json_no_dup_keys(semantic_json)
        .map_err(|e| StoreError::CorruptIndex(format!("invalid room history semantic_json: {e}")))?;

    // Strict per-history ownership check for auto_migration_evidence (actual typed values, not lengths!).
    let expected_migrations: Vec<analysis::model::room::AutoMigrationEvidence> = match h.db_id {
        Some(ref db_id) => rp
            .auto_migration_evidence
            .iter()
            .filter(|e| e.db_id.as_ref() == Some(db_id))
            .cloned()
            .collect(),
        None => Vec::new(),
    };
    let actual_migrations: Vec<analysis::model::room::AutoMigrationEvidence> =
        match val.get("auto_migration_evidence") {
            Some(ev_val) => serde_json::from_value(ev_val.clone()).map_err(|e| {
                StoreError::CorruptIndex(format!(
                    "malformed auto_migration_evidence in history semantic_json: {e}"
                ))
            })?,
            None => Vec::new(),
        };
    if canonical_sorted_json_list(&actual_migrations)?
        != canonical_sorted_json_list(&expected_migrations)?
    {
        return Err(StoreError::CorruptIndex(
            "history semantic_json.auto_migration_evidence does not match RoomProjections"
                .to_string(),
        ));
    }

    // Strict per-history ownership check for issues (scoped by (export_root, database_fqn)!).
    let expected_issues: Vec<analysis::model::room::RoomExportIssue> = rp
        .issues
        .iter()
        .filter(|iss| issue_belongs_to_history(&iss.path, &h.export_root, &h.database_fqn))
        .cloned()
        .collect();
    let actual_issues: Vec<analysis::model::room::RoomExportIssue> = match val.get("issues") {
        Some(iss_val) => serde_json::from_value(iss_val.clone()).map_err(|e| {
            StoreError::CorruptIndex(format!(
                "malformed issues in history semantic_json: {e}"
            ))
        })?,
        None => Vec::new(),
    };
    if canonical_sorted_json_list(&actual_issues)? != canonical_sorted_json_list(&expected_issues)?
    {
        return Err(StoreError::CorruptIndex(
            "history semantic_json.issues does not match RoomProjections".to_string(),
        ));
    }
    Ok(())
}

fn validate_version_views_consistency(
    semantic_json: &str,
    views: &[analysis::model::room::RoomView],
) -> Result<(), StoreError> {
    let val = analysis::contracts::parse_json_no_dup_keys(semantic_json)
        .map_err(|e| StoreError::CorruptIndex(format!("invalid room version semantic_json: {e}")))?;
    match val.get("views") {
        Some(v) => {
            let parsed: Vec<analysis::model::room::RoomView> =
                serde_json::from_value(v.clone()).map_err(|e| {
                    StoreError::CorruptIndex(format!(
                        "malformed views in room version semantic_json: {e}"
                    ))
                })?;
            if parsed != views {
                return Err(StoreError::CorruptIndex(
                    "room version semantic_json.views does not match RoomSchemaSnapshot.views"
                        .to_string(),
                ));
            }
        }
        None if !views.is_empty() => {
            return Err(StoreError::CorruptIndex(
                "RoomSchemaSnapshot.views missing from room version node semantic_json".to_string(),
            ));
        }
        None => {}
    }
    Ok(())
}

fn validate_table_triggers_consistency(
    semantic_json: &str,
    triggers: &[String],
) -> Result<(), StoreError> {
    let val = analysis::contracts::parse_json_no_dup_keys(semantic_json)
        .map_err(|e| StoreError::CorruptIndex(format!("invalid room table semantic_json: {e}")))?;
    match val.get("content_sync_triggers") {
        Some(v) => {
            let parsed: Vec<String> = serde_json::from_value(v.clone()).map_err(|e| {
                StoreError::CorruptIndex(format!(
                    "malformed content_sync_triggers in room table semantic_json: {e}"
                ))
            })?;
            if parsed != triggers {
                return Err(StoreError::CorruptIndex(
                    "room table semantic_json.content_sync_triggers does not match RoomTable"
                        .to_string(),
                ));
            }
        }
        None if !triggers.is_empty() => {
            return Err(StoreError::CorruptIndex(
                "RoomTable.content_sync_triggers missing from room table node semantic_json"
                    .to_string(),
            ));
        }
        None => {}
    }
    Ok(())
}

fn is_room_fk_edge_kind(kind: &str) -> bool {
    kind == "room_fk"
}

fn find_matching_fk_edge<'a>(
    candidates: Option<&[&'a EdgeRecord]>,
    table_id: &str,
    schema_version_id: &str,
    fk_idx: usize,
    fk: &RoomForeignKey,
    used: &BTreeSet<&str>,
) -> Result<&'a EdgeRecord, StoreError> {
    let Some(candidates) = candidates else {
        return Err(StoreError::CorruptIndex(format!(
            "missing canonical room_fk edge for table targeting '{}'",
            fk.to_table_name
        )));
    };
    let expected_to_id = RoomTableId::new(
        &analysis::id::RoomSchemaVersionId::from_raw(schema_version_id)
            .map_err(|e| StoreError::CorruptIndex(e.to_string()))?,
        &fk.to_table_name,
    );
    let expected_edge_id = analysis::id::EdgeId::new(
        "room_fk",
        &analysis::id::NodeId::from_raw(table_id.to_string())
            .map_err(|e| StoreError::CorruptIndex(e.to_string()))?,
        &expected_to_id.as_node_id(),
        &format!("fk_{fk_idx}"),
    );
    let mut matches: Vec<&'a EdgeRecord> = Vec::new();
    for edge in candidates {
        if used.contains(edge.id().as_str()) {
            continue;
        }
        // Strictly require the expected typed RoomTableId endpoint for resolved FKs.
        // Non-table targets (DAOs, schema versions, unrelated nodes) are rejected unconditionally.
        if edge.to_id().as_str() != expected_to_id.as_str() {
            continue;
        }
        let Ok(val) = analysis::contracts::parse_json_no_dup_keys(edge.semantic_json()) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        // Strict match: all 6 fields must be present and match exactly (no missing-field wildcards).
        let Some(to_table) = obj.get("to_table_name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(cols) = json_str_array(obj.get("columns")) else {
            continue;
        };
        let Some(ref_cols) = json_str_array(obj.get("ref_columns")) else {
            continue;
        };
        let Some(od) = obj.get("on_delete").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(ou) = obj.get("on_update").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(def) = obj.get("is_deferrable").and_then(|v| v.as_str()) else {
            continue;
        };
        if to_table == fk.to_table_name
            && cols == fk.columns
            && ref_cols == fk.ref_columns
            && od == fk.on_delete
            && ou == fk.on_update
            && def == fk.is_deferrable.as_str()
        {
            matches.push(*edge);
        }
    }
    match matches.as_slice() {
        [single] => Ok(*single),
        [] => Err(StoreError::CorruptIndex(format!(
            "missing canonical room_fk edge for target '{}'",
            fk.to_table_name
        ))),
        _ => {
            if let Some(exact) = matches
                .iter()
                .copied()
                .find(|e| e.id().as_str() == expected_edge_id.as_str())
            {
                return Ok(exact);
            }
            matches.sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
            Ok(matches[0])
        }
    }
}

fn json_str_array(val: Option<&serde_json::Value>) -> Option<Vec<String>> {
    let arr = val?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?.to_string());
    }
    Some(out)
}

fn lower_manifest_projections(
    conn: &Connection,
    mp: &ManifestProjections,
) -> Result<(), StoreError> {
    let mut file_stmt = conn
        .prepare(
            "INSERT INTO manifest_files (
                node_id, path, physical_module_dir, source_directory,
                registered_source_sets_json, has_unresolved_source_set_config,
                namespace_status, namespace_resolved, application_json,
                uses_permissions_json, top_level_directives_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .map_err(map_sqlite_error)?;

    for mf in &mp.files {
        let registered_json = to_canonical_json_string(&mf.registered_source_sets)?;
        let application_json = match &mf.application {
            Some(app) => Some(to_canonical_json_string(app)?),
            None => None,
        };
        let uses_permissions_json = to_canonical_json_string(&mf.uses_permissions)?;
        let top_level_directives_json = to_canonical_json_string(&mf.top_level_directives)?;

        file_stmt
            .execute(params![
                mf.node_id.as_str(),
                mf.path.as_str(),
                mf.physical_module_dir.as_ref().map(|p| p.as_str()),
                mf.source_directory,
                registered_json,
                i64::from(mf.has_unresolved_source_set_config),
                mf.namespace.resolution.status_str(),
                mf.namespace.resolution.resolved_value(),
                application_json,
                uses_permissions_json,
                top_level_directives_json,
            ])
            .map_err(map_sqlite_error)?;
    }

    let mut comp_stmt = conn
        .prepare(
            "INSERT INTO manifest_components (
                node_id, manifest_file_id, component_kind, declared_name, resolved_fqcn,
                target_activity, declared_exported, declared_enabled, merge_directive,
                parent_directive, permission, read_permission, write_permission,
                authorities_json, child_directives_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )
        .map_err(map_sqlite_error)?;
    let mut filter_stmt = conn
        .prepare(
            "INSERT INTO manifest_intent_filters (
                node_id, component_id, ordinal, auto_verify, priority_raw, order_raw,
                actions_json, categories_json, data_json, relative_filter_groups_json, merger_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .map_err(map_sqlite_error)?;

    for cp in &mp.components {
        let comp = &cp.component;
        let authorities_json = to_canonical_json_string(&comp.authorities)?;
        let child_directives_json = to_canonical_json_string(&comp.child_directives)?;

        comp_stmt
            .execute(params![
                cp.node_id.as_str(),
                cp.manifest_file_id.as_str(),
                comp.component_kind.as_str(),
                comp.declared_name,
                cp.resolved_fqcn,
                comp.target_activity,
                comp.declared_exported.as_db_str(),
                comp.declared_enabled.as_db_str(),
                comp.merger.node.as_db_str(),
                comp.parent_directive.map(|p| p.as_db_str()),
                string_attr_to_db(&comp.permission),
                string_attr_to_db(&comp.read_permission),
                string_attr_to_db(&comp.write_permission),
                authorities_json,
                child_directives_json,
            ])
            .map_err(map_sqlite_error)?;

        for (ordinal, filter) in comp.intent_filters.iter().enumerate() {
            let filter_id = ManifestIntentFilterId::new(&cp.node_id, ordinal);
            let actions_json = to_canonical_json_string(&filter.actions)?;
            let categories_json = to_canonical_json_string(&filter.categories)?;
            let data_json = to_canonical_json_string(&filter.data)?;
            let rfg_json = to_canonical_json_string(&filter.relative_filter_groups)?;
            let merger_json = to_canonical_json_string(&filter.merger)?;
            let ord_i64 = i64::try_from(ordinal)
                .map_err(|_| StoreError::CorruptIndex("intent filter ordinal overflow".to_string()))?;

            filter_stmt
                .execute(params![
                    filter_id.as_str(),
                    cp.node_id.as_str(),
                    ord_i64,
                    filter.auto_verify.as_db_str(),
                    string_attr_to_db(&filter.priority),
                    string_attr_to_db(&filter.order),
                    actions_json,
                    categories_json,
                    data_json,
                    rfg_json,
                    merger_json,
                ])
                .map_err(map_sqlite_error)?;
        }
    }
    Ok(())
}

fn string_attr_to_db(attr: &StringAttribute) -> Option<&str> {
    match attr {
        StringAttribute::Absent => None,
        StringAttribute::Empty => Some(""),
        StringAttribute::Literal { value } => Some(value.as_str()),
        StringAttribute::Resource { raw } => Some(raw.as_str()),
        StringAttribute::Placeholder { raw } => Some(raw.as_str()),
    }
}

fn lower_di_projections(
    conn: &Connection,
    dp: &DiProjections,
    edges: &[EdgeRecord],
) -> Result<(), StoreError> {
    let mut mod_stmt = conn
        .prepare(
            "INSERT INTO di_modules (
                node_id, binding_family, kind, build_id, gradle_project_id,
                source_set, purpose, installed_in_json, replaces_json, implements_expect_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .map_err(map_sqlite_error)?;
    for m in &dp.modules {
        let installed_in_json = to_canonical_json_string(&m.installed_in)?;
        let replaces_json = to_canonical_json_string(&m.replaces)?;
        mod_stmt
            .execute(params![
                m.node_id.as_str(),
                m.binding_family.as_str(),
                m.kind.as_str(),
                m.build_id.as_str(),
                m.gradle_project_id.as_ref().map(|p| p.as_str()),
                m.source_set,
                m.purpose.as_str(),
                installed_in_json,
                replaces_json,
                m.implements_expect_id.as_ref().map(|id| id.as_str()),
            ])
            .map_err(map_sqlite_error)?;
    }

    let mut bind_stmt = conn
        .prepare(
            "INSERT INTO di_bindings (
                node_id, binding_family, origin_tag, owner_kind, owner_id,
                gradle_project_id, build_id, source_set, purpose, binding_kind,
                lifetime, scope_label, koin_scope_kind, multibinding_kind,
                source_order, declared_override
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        )
        .map_err(map_sqlite_error)?;
    for b in &dp.bindings {
        let owner_node_id = b.owner.node_id();
        let koin_scope_kind = match &b.variant {
            analysis::model::di::DiBindingVariant::Dagger { .. } => None,
            analysis::model::di::DiBindingVariant::Koin {
                koin_scope: KoinScope::Root,
                ..
            } => Some("root"),
            analysis::model::di::DiBindingVariant::Koin {
                koin_scope: KoinScope::Qualified { .. },
                ..
            } => Some("qualified"),
            analysis::model::di::DiBindingVariant::Koin {
                koin_scope: KoinScope::Unknown,
                ..
            } => Some("unknown"),
        };
        bind_stmt
            .execute(params![
                b.node_id.as_str(),
                b.variant.binding_family().as_str(),
                b.variant.origin_tag().as_str(),
                b.owner.kind_str(),
                owner_node_id.as_str(),
                b.gradle_project_id.as_ref().map(|p| p.as_str()),
                b.build_id.as_str(),
                b.source_set,
                b.purpose.as_str(),
                b.binding_kind,
                b.lifetime.map(|l| l.as_str()),
                b.scope_label,
                koin_scope_kind,
                b.multibinding_kind,
                b.variant.source_order().map(i64::from),
                b.variant.declared_override_str(),
            ])
            .map_err(map_sqlite_error)?;
    }

    // Build edge lookup for strict di_exposes.(service_id, reg_id) == edges.(from_id, to_id) enforcement.
    let edge_endpoints: BTreeMap<&str, (&str, &str)> = edges
        .iter()
        .map(|e| (e.id().as_str(), (e.from_id().as_str(), e.to_id().as_str())))
        .collect();

    let mut exp_stmt = conn
        .prepare(
            "INSERT INTO di_exposes (
                edge_id, service_id, reg_id, is_primary, type_lookup_key,
                qualifier_key, registry_key, declared_type, declared_qualifier_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .map_err(map_sqlite_error)?;
    for ex in &dp.exposes {
        let Some(&(from_id, to_id)) = edge_endpoints.get(ex.edge_id.as_str()) else {
            return Err(StoreError::CorruptIndex(format!(
                "di_exposes edge '{}' missing from canonical edges",
                ex.edge_id.as_str()
            )));
        };
        if from_id != ex.service_id.as_str() || to_id != ex.reg_id.as_str() {
            return Err(StoreError::CorruptIndex(format!(
                "di_exposes endpoint mismatch for edge '{}'",
                ex.edge_id.as_str()
            )));
        }
        let qualifier_json = canonical_json_object_string(&ex.declared_qualifier)
            .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
        let registry_key = ex.registry_key.as_ref().map(|k| k.format_index_key());
        exp_stmt
            .execute(params![
                ex.edge_id.as_str(),
                ex.service_id.as_str(),
                ex.reg_id.as_str(),
                i64::from(ex.is_primary),
                ex.type_lookup_key,
                ex.qualifier_key,
                registry_key,
                ex.declared_type,
                qualifier_json,
            ])
            .map_err(map_sqlite_error)?;
    }

    let mut req_stmt = conn
        .prepare(
            "INSERT INTO di_requests (
                node_id, owner_node_id, owner_kind, request_kind, request_context,
                is_conditional, is_collection, is_optional_lookup, requested_type,
                type_lookup_key, qualifier_key, service_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .map_err(map_sqlite_error)?;
    for req in &dp.requests {
        req_stmt
            .execute(params![
                req.node_id.as_str(),
                req.owner_node_id.as_str(),
                req.owner_kind.as_str(),
                req.request_kind.as_str(),
                req.request_context.as_str(),
                i64::from(req.is_conditional),
                i64::from(req.is_collection),
                i64::from(req.is_optional_lookup),
                req.requested_type,
                req.type_lookup_key,
                req.qualifier_key,
                req.service_id.as_ref().map(|s| s.as_str()),
            ])
            .map_err(map_sqlite_error)?;
    }

    Ok(())
}

/// Verifies `PRAGMA foreign_key_check` returns zero rows.
pub fn verify_foreign_keys(conn: &Connection) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_check")
        .map_err(map_sqlite_error)?;
    let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
    if let Some(row) = rows.next().map_err(map_sqlite_error)? {
        let table: String = row.get(0).map_err(map_sqlite_error)?;
        let rowid: Option<i64> = row.get(1).map_err(map_sqlite_error)?;
        let parent: String = row.get(2).map_err(map_sqlite_error)?;
        return Err(StoreError::ForeignKeyViolation(format!(
            "table '{table}' rowid {rowid:?} references missing parent in '{parent}'"
        )));
    }
    Ok(())
}

/// Verifies every `di_exposes` row matches its canonical `edges` row endpoints identically.
pub fn verify_di_exposes_match(conn: &Connection) -> Result<(), StoreError> {
    let mismatches: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM di_exposes x
             LEFT JOIN edges e ON e.id = x.edge_id
             WHERE e.id IS NULL OR e.from_id != x.service_id OR e.to_id != x.reg_id",
            [],
            |r| r.get(0),
        )
        .map_err(map_sqlite_error)?;
    if mismatches != 0 {
        return Err(StoreError::CorruptIndex(format!(
            "{mismatches} di_exposes rows do not match canonical edges endpoints"
        )));
    }
    Ok(())
}

fn to_canonical_json_string<T: serde::Serialize>(val: &T) -> Result<String, StoreError> {
    let bytes = canonical_json_bytes(val).map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
    String::from_utf8(bytes)
        .map_err(|_| StoreError::CorruptIndex("canonical JSON produced invalid UTF-8".to_string()))
}
