//! Single-boundary Room snapshot validation and canonical ASCII case-insensitive reference resolution.
//!
//! All PK, index, and foreign-key table/column references are resolved once here using
//! [`sqlite_ident_fold`] so downstream consumers (`diff`, `dao_sql`, `store::lower`) operate
//! strictly on canonically declared spellings.

use std::collections::{BTreeMap, BTreeSet};

use crate::id::{RoomDatabaseId, RoomHistoryId, sqlite_ident_fold};
use crate::model::room::{
    OrdersState, RoomExportIssue, RoomExportIssueKind, RoomForeignKey, RoomIndex, RoomRawExport,
    RoomSchemaSnapshot, RoomTable,
};
use crate::source::RepoPath;

/// Validates a parsed Room v1 export and resolves all identifier references to canonical declared spellings.
pub fn validate_and_resolve_snapshot(
    raw: &RoomRawExport,
    history_id: RoomHistoryId,
    export_root: RepoPath,
    database_fqn: String,
    db_id: Option<RoomDatabaseId>,
    source_path: &RepoPath,
) -> Result<RoomSchemaSnapshot, Vec<RoomExportIssue>> {
    let mut issues = Vec::new();

    let version = match i32::try_from(raw.version) {
        Ok(v) if v >= 1 => v,
        _ => {
            issues.push(issue(
                RoomExportIssueKind::InvalidSchemaVersion,
                source_path,
                "invalid_schema_version",
            ));
            return Err(issues);
        }
    };

    // Pass 1: Build unique canonical database-wide object namespace (tables + views + indices)
    // and per-table column maps.
    let mut object_names = BTreeSet::new();
    let mut table_canon_names: BTreeMap<String, String> = BTreeMap::new();
    let mut table_col_maps: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    for table in &raw.tables {
        let folded_table = sqlite_ident_fold(&table.table_name);
        if !object_names.insert(folded_table.clone()) {
            issues.push(issue(
                RoomExportIssueKind::InvalidReference,
                source_path,
                "duplicate_table_or_view_name",
            ));
            continue;
        }
        table_canon_names.insert(folded_table.clone(), table.table_name.clone());

        if !table.is_virtual && (table.fts_version.is_some() || table.fts_options.is_some()) {
            issues.push(issue(
                RoomExportIssueKind::InvalidReference,
                source_path,
                "non_virtual_table_with_fts_metadata",
            ));
        }

        let mut col_map = BTreeMap::new();
        for col in &table.columns {
            let folded_col = sqlite_ident_fold(&col.column_name);
            if col_map
                .insert(folded_col, col.column_name.clone())
                .is_some()
            {
                issues.push(issue(
                    RoomExportIssueKind::InvalidReference,
                    source_path,
                    "duplicate_column_name",
                ));
            }
        }
        table_col_maps.insert(folded_table, col_map);
    }

    for view in &raw.views {
        let folded_view = sqlite_ident_fold(&view.view_name);
        if !object_names.insert(folded_view) {
            issues.push(issue(
                RoomExportIssueKind::InvalidReference,
                source_path,
                "duplicate_table_or_view_name",
            ));
        }
    }

    if !issues.is_empty() {
        return Err(issues);
    }

    // Pass 2: Resolve PKs, indices (sharing database-wide object_names namespace), and FKs.
    let mut resolved_tables = Vec::with_capacity(raw.tables.len());

    for table in &raw.tables {
        let folded_table = sqlite_ident_fold(&table.table_name);
        let col_map = &table_col_maps[&folded_table];

        // Primary key resolution + uniform FTS PK rule.
        let mut resolved_pk = Vec::with_capacity(table.primary_key_columns.len());
        if table.is_virtual {
            match table.primary_key_columns.as_slice() {
                [] => {}
                [only] if sqlite_ident_fold(only) == "rowid" => {
                    // Under the frozen RoomTable invariant, every PK column must be declared in columns.
                    if let Some(canon) = col_map.get("rowid") {
                        resolved_pk.push(canon.clone());
                    } else {
                        issues.push(issue(
                            RoomExportIssueKind::InvalidReference,
                            source_path,
                            "unsupported_fts_primary_key_shape",
                        ));
                    }
                }
                _ => {
                    issues.push(issue(
                        RoomExportIssueKind::InvalidReference,
                        source_path,
                        "unsupported_fts_primary_key_shape",
                    ));
                }
            }
        } else {
            let mut pk_seen = BTreeSet::new();
            for pk_col in &table.primary_key_columns {
                let folded_col = sqlite_ident_fold(pk_col);
                match col_map.get(&folded_col) {
                    Some(canon) => {
                        if !pk_seen.insert(folded_col) {
                            issues.push(issue(
                                RoomExportIssueKind::InvalidReference,
                                source_path,
                                "duplicate_primary_key_column",
                            ));
                        } else {
                            resolved_pk.push(canon.clone());
                        }
                    }
                    None => {
                        issues.push(issue(
                            RoomExportIssueKind::InvalidReference,
                            source_path,
                            "primary_key_column_not_found",
                        ));
                    }
                }
            }
        }

        // Index resolution (must be unique across tables, views, AND indices).
        let mut resolved_indices = Vec::with_capacity(table.indices.len());
        for idx in &table.indices {
            let folded_idx = sqlite_ident_fold(&idx.index_name);
            if !object_names.insert(folded_idx) {
                issues.push(issue(
                    RoomExportIssueKind::InvalidReference,
                    source_path,
                    "duplicate_object_or_index_name",
                ));
                continue;
            }
            if idx.columns.is_empty() {
                issues.push(issue(
                    RoomExportIssueKind::InvalidReference,
                    source_path,
                    "empty_index_columns",
                ));
                continue;
            }
            if let OrdersState::Explicit { orders } = &idx.orders_state {
                if orders.len() != idx.columns.len() {
                    issues.push(issue(
                        RoomExportIssueKind::InvalidReference,
                        source_path,
                        "index_orders_length_mismatch",
                    ));
                    continue;
                }
                if orders
                    .iter()
                    .any(|d| !d.eq_ignore_ascii_case("ASC") && !d.eq_ignore_ascii_case("DESC"))
                {
                    issues.push(issue(
                        RoomExportIssueKind::InvalidReference,
                        source_path,
                        "invalid_index_order_direction",
                    ));
                    continue;
                }
            }
            let mut resolved_cols = Vec::with_capacity(idx.columns.len());
            let mut ok = true;
            for ic in &idx.columns {
                match col_map.get(&sqlite_ident_fold(ic)) {
                    Some(canon) => resolved_cols.push(canon.clone()),
                    None => {
                        issues.push(issue(
                            RoomExportIssueKind::InvalidReference,
                            source_path,
                            "index_column_not_found",
                        ));
                        ok = false;
                    }
                }
            }
            if ok {
                resolved_indices.push(RoomIndex {
                    index_name: idx.index_name.clone(),
                    is_unique: idx.is_unique,
                    columns: resolved_cols,
                    orders_state: idx.orders_state.clone(),
                    raw_create_sql: idx.raw_create_sql.clone(),
                });
            }
        }

        // Foreign key resolution.
        let mut resolved_fks = Vec::with_capacity(table.foreign_keys.len());
        for fk in &table.foreign_keys {
            if fk.columns.is_empty() || fk.columns.len() != fk.ref_columns.len() {
                issues.push(issue(
                    RoomExportIssueKind::InvalidReference,
                    source_path,
                    "fk_column_length_mismatch",
                ));
                continue;
            }
            let folded_ref_table = sqlite_ident_fold(&fk.to_table_name);
            let Some(canon_ref_table) = table_canon_names.get(&folded_ref_table) else {
                issues.push(issue(
                    RoomExportIssueKind::InvalidReference,
                    source_path,
                    "fk_referenced_table_not_found",
                ));
                continue;
            };
            let ref_col_map = &table_col_maps[&folded_ref_table];

            let mut resolved_local = Vec::with_capacity(fk.columns.len());
            let mut resolved_remote = Vec::with_capacity(fk.ref_columns.len());
            let mut ok = true;

            for lc in &fk.columns {
                match col_map.get(&sqlite_ident_fold(lc)) {
                    Some(canon) => resolved_local.push(canon.clone()),
                    None => {
                        issues.push(issue(
                            RoomExportIssueKind::InvalidReference,
                            source_path,
                            "fk_local_column_not_found",
                        ));
                        ok = false;
                    }
                }
            }
            for rc in &fk.ref_columns {
                match ref_col_map.get(&sqlite_ident_fold(rc)) {
                    Some(canon) => resolved_remote.push(canon.clone()),
                    None => {
                        issues.push(issue(
                            RoomExportIssueKind::InvalidReference,
                            source_path,
                            "fk_referenced_column_not_found",
                        ));
                        ok = false;
                    }
                }
            }
            if ok {
                resolved_fks.push(RoomForeignKey {
                    to_table_name: canon_ref_table.clone(),
                    columns: resolved_local,
                    ref_columns: resolved_remote,
                    on_delete: fk.on_delete.clone(),
                    on_update: fk.on_update.clone(),
                    is_deferrable: fk.is_deferrable,
                });
            }
        }

        resolved_tables.push(RoomTable {
            table_name: table.table_name.clone(),
            is_virtual: table.is_virtual,
            fts_version: table.fts_version.clone(),
            fts_options: table.fts_options.clone(),
            content_sync_triggers: table.content_sync_triggers.clone(),
            primary_key_columns: resolved_pk,
            columns: table.columns.clone(),
            indices: resolved_indices,
            foreign_keys: resolved_fks,
            raw_create_sql: table.raw_create_sql.clone(),
        });
    }

    if !issues.is_empty() {
        return Err(issues);
    }

    let mut unknown_fields = raw.unknown_fields.clone();
    unknown_fields.sort();

    let snapshot = RoomSchemaSnapshot {
        history_id,
        export_root,
        database_fqn,
        version,
        db_id,
        identity_hash: raw.identity_hash.clone(),
        format_version: 1,
        tables: resolved_tables,
        views: raw.views.clone(),
        setup_queries: raw.setup_queries.clone(),
        unknown_fields,
    };

    if snapshot.validate().is_err() {
        issues.push(issue(
            RoomExportIssueKind::InvalidReference,
            source_path,
            "snapshot_invariant_violation",
        ));
        return Err(issues);
    }

    Ok(snapshot)
}

fn issue(kind: RoomExportIssueKind, path: &RepoPath, message_key: &str) -> RoomExportIssue {
    RoomExportIssue {
        kind,
        path: path.clone(),
        span: None,
        message_key: message_key.to_string(),
    }
}
