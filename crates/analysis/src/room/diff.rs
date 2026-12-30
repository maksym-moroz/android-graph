//! Pure structural Room schema endpoint diff engine with `AutoMigrationSpec` declaration overlay.
//!
//! Computes deterministic differences between two snapshots of the **same** `RoomHistoryId` with
//! zero dependency on Kotlin/Java or Gradle sources. Direction is derived directly from
//! `from.version > to.version`.
//!
//! Layers kept strictly separated in [`RoomDiffReport`]:
//! 1. `structural_changes` — immutable endpoint diff (never altered by AST overlays).
//! 2. `declaration_evidence` — matching, uniquely bound `AutoMigrationSpec` declarations.
//! 3. `interpreted_findings` — user-facing risk/info findings derived from (1) + (2).

use std::collections::{BTreeMap, BTreeSet};

use sqlparser::ast::{Statement, TableObject};
use sqlparser::dialect::SQLiteDialect;
use sqlparser::parser::Parser;

use crate::contracts::AnalysisError;
use crate::id::sqlite_ident_fold;
use crate::model::room::{
    AutoMigrationEvidence, AutoMigrationSpecKind, DefaultKind, DeferrableState, OrdersState,
    RoomChangeSeverity, RoomColumn, RoomDiffEntry, RoomDiffReport, RoomForeignKey, RoomIndex,
    RoomSchemaSnapshot, RoomTable, RoomView, UnknownFieldScope, UnknownFieldSummary,
};

/// Fallible comparison boundary rejecting cross-history comparisons.
pub fn try_diff_snapshots(
    from: &RoomSchemaSnapshot,
    to: &RoomSchemaSnapshot,
    overlay: &[AutoMigrationEvidence],
) -> Result<RoomDiffReport, AnalysisError> {
    if from.history_id != to.history_id {
        return Err(AnalysisError::DomainInvariant(
            "cross-history Room schema comparison is forbidden".to_string(),
        ));
    }
    Ok(diff_same_history(from, to, overlay))
}

/// Compares two Room schema snapshots with optional `AutoMigrationSpec` declaration evidence.
///
/// Direction is derived directly from `from.version > to.version`. When called with snapshots
/// from different histories, returns an explicit `cross_history_mismatch` report with
/// `coverage_incomplete = true` rather than producing an authoritative-looking diff.
pub fn diff_snapshots(
    from: &RoomSchemaSnapshot,
    to: &RoomSchemaSnapshot,
    overlay: &[AutoMigrationEvidence],
) -> RoomDiffReport {
    if from.history_id != to.history_id {
        let mut interpreted = vec![entry(
            "cross_history_mismatch",
            RoomChangeSeverity::High,
            "database:history_mismatch",
            None,
            false,
            [
                ("from_history", from.history_id.as_str()),
                ("to_history", to.history_id.as_str()),
            ],
        )];
        assign_change_ids(&mut interpreted, "f");
        return RoomDiffReport {
            history_id: from.history_id.clone(),
            from_version: from.version,
            to_version: to.version,
            is_downgrade: from.version > to.version,
            structural_changes: Vec::new(),
            declaration_evidence: Vec::new(),
            interpreted_findings: interpreted,
            potential_data_loss: false,
            raw_ddl_changed_objects: Vec::new(),
            coverage_incomplete: true,
        };
    }
    diff_same_history(from, to, overlay)
}

fn diff_same_history(
    from: &RoomSchemaSnapshot,
    to: &RoomSchemaSnapshot,
    overlay: &[AutoMigrationEvidence],
) -> RoomDiffReport {
    let is_downgrade = from.version > to.version;
    let mut structural = Vec::new();
    let mut raw_ddl_changed_objects = BTreeSet::new();
    let mut coverage_incomplete = false;

    // 1. Metadata / identityHash delta (never skips structural comparison when hashes match).
    if from.identity_hash != to.identity_hash {
        structural.push(entry(
            "identity_hash_changed",
            RoomChangeSeverity::Info,
            "database:identity_hash",
            None,
            false,
            [
                ("from", from.identity_hash.as_str()),
                ("to", to.identity_hash.as_str()),
            ],
        ));
    }

    let from_tables: BTreeMap<String, &RoomTable> = from
        .tables
        .iter()
        .map(|t| (sqlite_ident_fold(&t.table_name), t))
        .collect();
    let to_tables: BTreeMap<String, &RoomTable> = to
        .tables
        .iter()
        .map(|t| (sqlite_ident_fold(&t.table_name), t))
        .collect();

    // Pure structural table additions / removals (immutable, unmodified by overlay).
    for (key, ft) in &from_tables {
        if !to_tables.contains_key(key) {
            structural.push(entry(
                "table_dropped",
                RoomChangeSeverity::Destructive,
                &format!("table:{}", ft.table_name),
                Some(&ft.table_name),
                false,
                [("table", ft.table_name.as_str())],
            ));
        }
    }
    for (key, tt) in &to_tables {
        if !from_tables.contains_key(key) {
            structural.push(entry(
                "table_added",
                RoomChangeSeverity::Info,
                &format!("table:{}", tt.table_name),
                Some(&tt.table_name),
                false,
                [
                    ("table", tt.table_name.as_str()),
                    ("is_virtual", if tt.is_virtual { "true" } else { "false" }),
                ],
            ));
        }
    }

    // Pure structural comparison for matched tables (by resolved table name).
    let empty_table_renames = BTreeMap::new();
    let empty_col_renames_by_table = BTreeMap::new();
    for (key, ft) in &from_tables {
        if let Some(tt) = to_tables.get(key) {
            diff_table_pair(
                ft,
                tt,
                &BTreeMap::new(),
                &empty_table_renames,
                &empty_col_renames_by_table,
                &mut structural,
                &mut raw_ddl_changed_objects,
            );
        }
    }

    // 2. Views structural diff.
    let from_views: BTreeMap<String, &RoomView> = from
        .views
        .iter()
        .map(|v| (sqlite_ident_fold(&v.view_name), v))
        .collect();
    let to_views: BTreeMap<String, &RoomView> = to
        .views
        .iter()
        .map(|v| (sqlite_ident_fold(&v.view_name), v))
        .collect();
    for (key, fv) in &from_views {
        match to_views.get(key) {
            None => {
                structural.push(entry(
                    "view_dropped",
                    RoomChangeSeverity::High,
                    &format!("view:{}", fv.view_name),
                    None,
                    false,
                    [("view", fv.view_name.as_str())],
                ));
            }
            Some(tv) => {
                if fv.raw_create_sql != tv.raw_create_sql {
                    raw_ddl_changed_objects.insert(format!("view:{}", tv.view_name));
                    structural.push(entry(
                        "view_sql_changed",
                        RoomChangeSeverity::Warning,
                        &format!("view:{}", tv.view_name),
                        None,
                        false,
                        [("view", tv.view_name.as_str())],
                    ));
                }
            }
        }
    }
    for (key, tv) in &to_views {
        if !from_views.contains_key(key) {
            structural.push(entry(
                "view_added",
                RoomChangeSeverity::Info,
                &format!("view:{}", tv.view_name),
                None,
                false,
                [("view", tv.view_name.as_str())],
            ));
        }
    }

    // 3. Setup queries diff (partitioned into room_master_table bookkeeping vs other).
    let (from_master, from_other) = partition_setup_queries(&from.setup_queries);
    let (to_master, to_other) = partition_setup_queries(&to.setup_queries);
    if from_master != to_master {
        structural.push(entry(
            "room_master_table_query_changed",
            RoomChangeSeverity::Info,
            "database:setup_queries:room_master_table",
            None,
            false,
            [],
        ));
    }
    if from_other != to_other {
        structural.push(entry(
            "other_setup_queries_changed",
            RoomChangeSeverity::Warning,
            "database:setup_queries:other",
            None,
            false,
            [],
        ));
    }

    // 4. Scoped unknown JSON fields diff (multiset comparison; marks coverage incomplete
    // for genuinely unknown extensions, while recognized `autoGenerate` is handled separately).
    diff_unknown_fields(
        &from.unknown_fields,
        &to.unknown_fields,
        &BTreeMap::new(),
        &mut structural,
        &mut coverage_incomplete,
    );
    diff_auto_generate_fields(
        &from_tables,
        &to_tables,
        &from.unknown_fields,
        &to.unknown_fields,
        &BTreeMap::new(),
        &mut structural,
    );

    // 5. Stage 2: Strict evidence binding — require exact matching Some(RoomDatabaseId) on BOTH
    // snapshots AND evidence, a unique resolved spec_class for the edge, AND zero contradictory
    // rename-vs-delete operations.
    let matching_overlay: Vec<AutoMigrationEvidence> = overlay
        .iter()
        .filter(|ev| overlay_matches_edge(ev, from, to))
        .cloned()
        .collect();

    let edge_spec_unique = has_unique_spec_class(&matching_overlay);
    if !matching_overlay.is_empty() && !edge_spec_unique {
        coverage_incomplete = true;
    }

    let (deleted_table_specs, deleted_col_specs) = collect_delete_specs(&matching_overlay, edge_spec_unique);
    let (validated_table_renames, rename_delete_conflicts) = if edge_spec_unique {
        validate_table_renames(&matching_overlay, &from_tables, &to_tables, &deleted_table_specs)
    } else {
        (Vec::new(), Vec::new())
    };
    let renamed_from_map: BTreeMap<String, String> =
        validated_table_renames.iter().cloned().collect();
    let renamed_to_set: BTreeSet<String> = validated_table_renames
        .iter()
        .map(|(_, t)| t.clone())
        .collect();

    // Build ONE database-wide table & column rename correspondence map so BOTH local AND
    // referenced FK endpoints across ALL tables (including child tables with no local rename!)
    // share the exact same interpretation.
    let mut col_renames_by_from_table: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut col_rename_conflicts = Vec::new();
    for (f_key, t_key) in &validated_table_renames {
        let ft = from_tables[f_key];
        let tt = to_tables[t_key];
        let (col_map, conflicts) =
            validate_column_renames(&matching_overlay, ft, tt, edge_spec_unique, &deleted_table_specs, &deleted_col_specs);
        if !col_map.is_empty() {
            col_renames_by_from_table.insert(f_key.clone(), col_map);
        }
        col_rename_conflicts.extend(conflicts);
    }
    for (key, ft) in &from_tables {
        if renamed_from_map.contains_key(key) {
            continue;
        }
        let Some(tt) = to_tables.get(key) else {
            continue;
        };
        let (col_map, conflicts) =
            validate_column_renames(&matching_overlay, ft, tt, edge_spec_unique, &deleted_table_specs, &deleted_col_specs);
        if !col_map.is_empty() {
            col_renames_by_from_table.insert(key.clone(), col_map);
        }
        col_rename_conflicts.extend(conflicts);
    }

    let empty_col_renames = BTreeMap::new();
    let mut interpreted = Vec::new();
    let mut interpreted_tables_handled = BTreeSet::new();

    for conflict_msg in rename_delete_conflicts.into_iter().chain(col_rename_conflicts) {
        coverage_incomplete = true;
        interpreted.push(entry(
            "conflicting_spec_declaration",
            RoomChangeSeverity::Warning,
            &format!("spec_conflict:{conflict_msg}"),
            None,
            true,
            [("conflict", conflict_msg.as_str())],
        ));
    }

    if !has_non_identity_structural(&structural)
        && structural
            .iter()
            .any(|s| s.change_code == "identity_hash_changed")
    {
        let mut ih = structural
            .iter()
            .find(|s| s.change_code == "identity_hash_changed")
            .cloned()
            .expect("present");
        ih.change_code = "identity_hash_only_changed".to_string();
        interpreted.push(ih);
    }

    // Validated @RenameTable pairs.
    for (f_key, t_key) in &validated_table_renames {
        let ft = from_tables[f_key];
        let tt = to_tables[t_key];
        interpreted_tables_handled.insert(f_key.clone());
        interpreted_tables_handled.insert(t_key.clone());

        interpreted.push(entry(
            "table_renamed_via_spec",
            RoomChangeSeverity::Info,
            &format!("table:{}->{}", ft.table_name, tt.table_name),
            Some(&tt.table_name),
            true,
            [
                ("from_table", ft.table_name.as_str()),
                ("to_table", tt.table_name.as_str()),
            ],
        ));

        let col_renames = col_renames_by_from_table
            .get(f_key)
            .unwrap_or(&empty_col_renames);
        for (fc_key, tc_key) in col_renames {
            let fc = find_col(ft, fc_key);
            let tc = find_col(tt, tc_key);
            interpreted.push(entry(
                "column_renamed_via_spec",
                RoomChangeSeverity::Info,
                &format!(
                    "column:{}.{}->{}",
                    tt.table_name, fc.column_name, tc.column_name
                ),
                Some(&tt.table_name),
                true,
                [
                    ("from_column", fc.column_name.as_str()),
                    ("to_column", tc.column_name.as_str()),
                ],
            ));
        }

        let mut pair_findings = Vec::new();
        let mut pair_ddl = BTreeSet::new();
        diff_table_pair(
            ft,
            tt,
            col_renames,
            &renamed_from_map,
            &col_renames_by_from_table,
            &mut pair_findings,
            &mut pair_ddl,
        );
        for d in pair_ddl {
            raw_ddl_changed_objects.insert(d);
        }
        for mut pf in pair_findings {
            if pf.change_code == "column_dropped"
                && let Some(col) = pf.detail.get("column")
                && deleted_col_specs
                    .contains(&(sqlite_ident_fold(&ft.table_name), sqlite_ident_fold(col)))
            {
                pf.declared_by_spec = true;
            }
            interpreted.push(pf);
        }
    }

    // Same-name matched tables affected by EITHER a local column rename OR a referenced FK target
    // rename anywhere in the database!
    for (key, ft) in &from_tables {
        if interpreted_tables_handled.contains(key) {
            continue;
        }
        let Some(tt) = to_tables.get(key) else {
            continue;
        };
        let has_local_rename = col_renames_by_from_table.contains_key(key);
        let has_fk_ref_rename = ft.foreign_keys.iter().any(|fk| {
            let ref_key = sqlite_ident_fold(&fk.to_table_name);
            renamed_from_map.contains_key(&ref_key)
                || col_renames_by_from_table
                    .get(&ref_key)
                    .is_some_and(|cm| {
                        fk.ref_columns
                            .iter()
                            .any(|rc| cm.contains_key(&sqlite_ident_fold(rc)))
                    })
        });
        if !has_local_rename && !has_fk_ref_rename {
            continue;
        }
        interpreted_tables_handled.insert(key.clone());

        let col_renames = col_renames_by_from_table
            .get(key)
            .unwrap_or(&empty_col_renames);
        for (fc_key, tc_key) in col_renames {
            let fc = find_col(ft, fc_key);
            let tc = find_col(tt, tc_key);
            interpreted.push(entry(
                "column_renamed_via_spec",
                RoomChangeSeverity::Info,
                &format!(
                    "column:{}.{}->{}",
                    tt.table_name, fc.column_name, tc.column_name
                ),
                Some(&tt.table_name),
                true,
                [
                    ("from_column", fc.column_name.as_str()),
                    ("to_column", tc.column_name.as_str()),
                ],
            ));
        }

        let mut pair_findings = Vec::new();
        let mut pair_ddl = BTreeSet::new();
        diff_table_pair(
            ft,
            tt,
            col_renames,
            &renamed_from_map,
            &col_renames_by_from_table,
            &mut pair_findings,
            &mut pair_ddl,
        );
        for d in pair_ddl {
            raw_ddl_changed_objects.insert(d);
        }
        for mut pf in pair_findings {
            if pf.change_code == "column_dropped"
                && let Some(col) = pf.detail.get("column")
                && deleted_col_specs.contains(&(key.clone(), sqlite_ident_fold(col)))
            {
                pf.declared_by_spec = true;
            }
            interpreted.push(pf);
        }
    }

    // Carry forward all remaining structural entries cleanly (skipping raw unknown_field_changed
    // for recognized `autoGenerate` which is re-evaluated with rename awareness below!).
    for mut item in structural.iter().cloned() {
        if item.change_code == "identity_hash_changed"
            || item.change_code == "primary_key_auto_generate_changed"
        {
            continue;
        }
        if let Some(tbl) = item.table_name.as_deref() {
            let t_key = sqlite_ident_fold(tbl);
            if interpreted_tables_handled.contains(&t_key)
                || renamed_from_map.contains_key(&t_key)
                || renamed_to_set.contains(&t_key)
            {
                continue;
            }
            if item.change_code == "table_dropped" && deleted_table_specs.contains(&t_key) {
                item.declared_by_spec = true;
            }
            if item.change_code == "column_dropped"
                && let Some(col) = item.detail.get("column")
                && deleted_col_specs.contains(&(t_key, sqlite_ident_fold(col)))
            {
                item.declared_by_spec = true;
            }
        }
        interpreted.push(item);
    }

    // Re-evaluate recognized `autoGenerate` changes with table rename correspondence.
    diff_auto_generate_fields(
        &from_tables,
        &to_tables,
        &from.unknown_fields,
        &to.unknown_fields,
        &renamed_from_map,
        &mut interpreted,
    );

    // Sort deterministically WITHOUT collapsing distinct multiplicity entries (e.g., repeated FKs).
    structural.sort();
    assign_change_ids(&mut structural, "s");

    interpreted.sort();
    assign_change_ids(&mut interpreted, "f");

    let potential_data_loss = interpreted
        .iter()
        .any(|f| f.severity == RoomChangeSeverity::Destructive);

    RoomDiffReport {
        history_id: from.history_id.clone(),
        from_version: from.version,
        to_version: to.version,
        is_downgrade,
        structural_changes: structural,
        declaration_evidence: matching_overlay,
        interpreted_findings: interpreted,
        potential_data_loss,
        raw_ddl_changed_objects: raw_ddl_changed_objects.into_iter().collect(),
        coverage_incomplete,
    }
}

fn has_non_identity_structural(structural: &[RoomDiffEntry]) -> bool {
    structural
        .iter()
        .any(|s| s.change_code != "identity_hash_changed")
}

/// Exact database binding: overlay applies ONLY when both snapshots and the evidence carry
/// the SAME resolved `Some(RoomDatabaseId)` for the exact `(from_version, to_version)` edge.
fn overlay_matches_edge(
    ev: &AutoMigrationEvidence,
    from: &RoomSchemaSnapshot,
    to: &RoomSchemaSnapshot,
) -> bool {
    if ev.from_version != from.version || ev.to_version != to.version {
        return false;
    }
    match (&from.db_id, &to.db_id, &ev.db_id) {
        (Some(f_db), Some(t_db), Some(e_db)) => f_db == t_db && e_db == f_db,
        _ => false,
    }
}

/// Requires a unique non-empty resolved `spec_class` across all evidence on the edge.
fn has_unique_spec_class(overlay: &[AutoMigrationEvidence]) -> bool {
    let mut specs = BTreeSet::new();
    for ev in overlay {
        let Some(sc) = ev.spec_class.as_deref().filter(|s| !s.is_empty()) else {
            return false;
        };
        specs.insert(sc);
    }
    specs.len() == 1
}

fn collect_delete_specs(
    overlay: &[AutoMigrationEvidence],
    edge_spec_unique: bool,
) -> (BTreeSet<String>, BTreeSet<(String, String)>) {
    if !edge_spec_unique {
        return (BTreeSet::new(), BTreeSet::new());
    }
    let mut del_tables = BTreeSet::new();
    let mut del_cols = BTreeSet::new();
    for ev in overlay {
        match &ev.kind {
            AutoMigrationSpecKind::DeleteTable { table_name } => {
                del_tables.insert(sqlite_ident_fold(table_name));
            }
            AutoMigrationSpecKind::DeleteColumn {
                table_name,
                column_name,
            } => {
                del_cols.insert((
                    sqlite_ident_fold(table_name),
                    sqlite_ident_fold(column_name),
                ));
            }
            _ => {}
        }
    }
    (del_tables, del_cols)
}

fn validate_table_renames(
    overlay: &[AutoMigrationEvidence],
    from_tables: &BTreeMap<String, &RoomTable>,
    to_tables: &BTreeMap<String, &RoomTable>,
    deleted_table_specs: &BTreeSet<String>,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut from_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut to_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut candidates = BTreeSet::new();
    let mut conflicts = Vec::new();

    for ev in overlay {
        if let AutoMigrationSpecKind::RenameTable {
            from_table_name,
            to_table_name,
        } = &ev.kind
        {
            let f_key = sqlite_ident_fold(from_table_name);
            let t_key = sqlite_ident_fold(to_table_name);
            if f_key == t_key {
                continue;
            }
            // Reject contradictory RenameTable + DeleteTable on the same endpoint.
            if deleted_table_specs.contains(&f_key) || deleted_table_specs.contains(&t_key) {
                conflicts.push(format!("table:{f_key}->{t_key}"));
                continue;
            }
            if from_tables.contains_key(&f_key)
                && !to_tables.contains_key(&f_key)
                && to_tables.contains_key(&t_key)
                && !from_tables.contains_key(&t_key)
                && candidates.insert((f_key.clone(), t_key.clone()))
            {
                *from_counts.entry(f_key).or_insert(0) += 1;
                *to_counts.entry(t_key).or_insert(0) += 1;
            }
        }
    }

    let valid = candidates
        .into_iter()
        .filter(|(f_key, t_key)| from_counts[f_key] == 1 && to_counts[t_key] == 1)
        .collect();
    (valid, conflicts)
}

fn validate_column_renames(
    overlay: &[AutoMigrationEvidence],
    ft: &RoomTable,
    tt: &RoomTable,
    edge_spec_unique: bool,
    deleted_table_specs: &BTreeSet<String>,
    deleted_col_specs: &BTreeSet<(String, String)>,
) -> (BTreeMap<String, String>, Vec<String>) {
    if !edge_spec_unique {
        return (BTreeMap::new(), Vec::new());
    }
    let from_table_key = sqlite_ident_fold(&ft.table_name);
    let to_table_key = sqlite_ident_fold(&tt.table_name);
    let from_cols: BTreeMap<String, &RoomColumn> = ft
        .columns
        .iter()
        .map(|c| (sqlite_ident_fold(&c.column_name), c))
        .collect();
    let to_cols: BTreeMap<String, &RoomColumn> = tt
        .columns
        .iter()
        .map(|c| (sqlite_ident_fold(&c.column_name), c))
        .collect();

    let mut from_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut to_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut candidates = BTreeSet::new();
    let mut conflicts = Vec::new();

    for ev in overlay {
        if let AutoMigrationSpecKind::RenameColumn {
            table_name,
            from_column_name,
            to_column_name,
        } = &ev.kind
        {
            if sqlite_ident_fold(table_name) != from_table_key {
                continue;
            }
            let fc = sqlite_ident_fold(from_column_name);
            let tc = sqlite_ident_fold(to_column_name);
            if fc == tc {
                continue;
            }
            if deleted_table_specs.contains(&from_table_key)
                || deleted_table_specs.contains(&to_table_key)
                || deleted_col_specs.contains(&(from_table_key.clone(), fc.clone()))
                || deleted_col_specs.contains(&(from_table_key.clone(), tc.clone()))
            {
                conflicts.push(format!("column:{from_table_key}.{fc}->{tc}"));
                continue;
            }
            if from_cols.contains_key(&fc)
                && !to_cols.contains_key(&fc)
                && to_cols.contains_key(&tc)
                && !from_cols.contains_key(&tc)
                && candidates.insert((fc.clone(), tc.clone()))
            {
                *from_counts.entry(fc).or_insert(0) += 1;
                *to_counts.entry(tc).or_insert(0) += 1;
            }
        }
    }

    let valid = candidates
        .into_iter()
        .filter(|(f_key, t_key)| from_counts[f_key] == 1 && to_counts[t_key] == 1)
        .collect();
    (valid, conflicts)
}

fn find_col<'a>(table: &'a RoomTable, folded: &str) -> &'a RoomColumn {
    table
        .columns
        .iter()
        .find(|c| sqlite_ident_fold(&c.column_name) == folded)
        .expect("validated column present")
}

fn map_from_col(col: &str, col_renames: &BTreeMap<String, String>) -> String {
    let folded = sqlite_ident_fold(col);
    col_renames.get(&folded).cloned().unwrap_or(folded)
}

fn map_from_table(table: &str, table_renames: &BTreeMap<String, String>) -> String {
    let folded = sqlite_ident_fold(table);
    table_renames.get(&folded).cloned().unwrap_or(folded)
}

fn diff_table_pair(
    ft: &RoomTable,
    tt: &RoomTable,
    col_renames: &BTreeMap<String, String>,
    table_renames: &BTreeMap<String, String>,
    col_renames_by_from_table: &BTreeMap<String, BTreeMap<String, String>>,
    out: &mut Vec<RoomDiffEntry>,
    raw_ddl_changed_objects: &mut BTreeSet<String>,
) {
    let start_len = out.len();
    let table_ddl_changed = ft.raw_create_sql != tt.raw_create_sql;
    if table_ddl_changed {
        raw_ddl_changed_objects.insert(format!("table:{}", tt.table_name));
    }

    // Virtual / FTS metadata changes.
    if ft.is_virtual != tt.is_virtual
        || ft.fts_version != tt.fts_version
        || ft.fts_options != tt.fts_options
        || ft.content_sync_triggers != tt.content_sync_triggers
    {
        out.push(entry(
            "fts_options_changed",
            RoomChangeSeverity::Warning,
            &format!("table:{}:fts", tt.table_name),
            Some(&tt.table_name),
            false,
            [("table", tt.table_name.as_str())],
        ));
    }

    // Columns diff (applying optional rename correspondence in interpreted mode).
    let from_cols: BTreeMap<String, &RoomColumn> = ft
        .columns
        .iter()
        .map(|c| (map_from_col(&c.column_name, col_renames), c))
        .collect();
    let to_cols: BTreeMap<String, &RoomColumn> = tt
        .columns
        .iter()
        .map(|c| (sqlite_ident_fold(&c.column_name), c))
        .collect();

    for (key, fc) in &from_cols {
        match to_cols.get(key) {
            None => {
                out.push(entry(
                    "column_dropped",
                    RoomChangeSeverity::Destructive,
                    &format!("column:{}.{}", ft.table_name, fc.column_name),
                    Some(&ft.table_name),
                    false,
                    [("column", fc.column_name.as_str())],
                ));
            }
            Some(tc) => {
                diff_column_properties(&tt.table_name, tt.is_virtual, fc, tc, out);
            }
        }
    }

    for (key, tc) in &to_cols {
        if !from_cols.contains_key(key) {
            if tt.is_virtual {
                out.push(entry(
                    "fts_field_added",
                    RoomChangeSeverity::High,
                    &format!("column:{}.{}", tt.table_name, tc.column_name),
                    Some(&tt.table_name),
                    false,
                    [("column", tc.column_name.as_str())],
                ));
            } else if tc.not_null {
                match classify_default_usability(&tc.default_kind) {
                    DefaultUsability::Usable => {
                        // Safe addition is still a structural column_added event.
                        out.push(entry(
                            "column_added",
                            RoomChangeSeverity::Info,
                            &format!("column:{}.{}", tt.table_name, tc.column_name),
                            Some(&tt.table_name),
                            false,
                            [("column", tc.column_name.as_str())],
                        ));
                    }
                    DefaultUsability::MissingOrNull => {
                        out.push(entry(
                            "non_null_column_added_without_usable_default",
                            RoomChangeSeverity::High,
                            &format!("column:{}.{}", tt.table_name, tc.column_name),
                            Some(&tt.table_name),
                            false,
                            [("column", tc.column_name.as_str())],
                        ));
                    }
                    DefaultUsability::UnverifiedExpr => {
                        out.push(entry(
                            "default_usability_unverified",
                            RoomChangeSeverity::Warning,
                            &format!("column:{}.{}", tt.table_name, tc.column_name),
                            Some(&tt.table_name),
                            false,
                            [("column", tc.column_name.as_str())],
                        ));
                    }
                }
            } else {
                out.push(entry(
                    "column_added",
                    RoomChangeSeverity::Info,
                    &format!("column:{}.{}", tt.table_name, tc.column_name),
                    Some(&tt.table_name),
                    false,
                    [("column", tc.column_name.as_str())],
                ));
            }
        }
    }

    // Primary key diff (mapped through rename correspondence in interpreted mode).
    let from_pk: Vec<String> = ft
        .primary_key_columns
        .iter()
        .map(|c| map_from_col(c, col_renames))
        .collect();
    let to_pk: Vec<String> = tt
        .primary_key_columns
        .iter()
        .map(|c| sqlite_ident_fold(c))
        .collect();
    if from_pk != to_pk {
        out.push(entry(
            "primary_key_changed",
            RoomChangeSeverity::High,
            &format!("pk:{}", tt.table_name),
            Some(&tt.table_name),
            false,
            [
                ("from_pk", ft.primary_key_columns.join(",").as_str()),
                ("to_pk", tt.primary_key_columns.join(",").as_str()),
            ],
        ));
    }

    // Foreign keys diff (value-based, preserving multiplicity and DB-wide rename correspondence).
    diff_foreign_keys(
        &tt.table_name,
        &ft.foreign_keys,
        &tt.foreign_keys,
        col_renames,
        table_renames,
        col_renames_by_from_table,
        out,
    );

    // Indices diff + sound superkey/PK/table-DDL-aware uniqueness preservation.
    diff_indices(
        ft,
        tt,
        table_ddl_changed,
        col_renames,
        out,
        raw_ddl_changed_objects,
    );

    // If table DDL changed with zero structured changes, emit standalone warning.
    if table_ddl_changed && out.len() == start_len {
        out.push(entry(
            "raw_ddl_only_changed",
            RoomChangeSeverity::Warning,
            &format!("table:{}", tt.table_name),
            Some(&tt.table_name),
            false,
            [("table", tt.table_name.as_str())],
        ));
    }
}

fn diff_column_properties(
    table_name: &str,
    is_virtual: bool,
    fc: &RoomColumn,
    tc: &RoomColumn,
    out: &mut Vec<RoomDiffEntry>,
) {
    let mut non_field_path_change = false;

    if !fc.affinity.eq_ignore_ascii_case(&tc.affinity) {
        non_field_path_change = true;
        out.push(entry(
            "column_type_changed",
            RoomChangeSeverity::High,
            &format!("column:{}.{}", table_name, tc.column_name),
            Some(table_name),
            false,
            [
                ("column", tc.column_name.as_str()),
                ("from_affinity", fc.affinity.as_str()),
                ("to_affinity", tc.affinity.as_str()),
            ],
        ));
    }

    if !is_virtual && fc.not_null != tc.not_null {
        non_field_path_change = true;
        if tc.not_null {
            out.push(entry(
                "column_nullability_tightened",
                RoomChangeSeverity::High,
                &format!("column:{}.{}", table_name, tc.column_name),
                Some(table_name),
                false,
                [("column", tc.column_name.as_str())],
            ));
        } else {
            out.push(entry(
                "column_nullability_relaxed",
                RoomChangeSeverity::Info,
                &format!("column:{}.{}", table_name, tc.column_name),
                Some(table_name),
                false,
                [("column", tc.column_name.as_str())],
            ));
        }
    }

    if fc.default_kind != tc.default_kind {
        non_field_path_change = true;
        let from_def = format_default(&fc.default_kind);
        let to_def = format_default(&tc.default_kind);
        out.push(entry(
            "default_changed",
            RoomChangeSeverity::Warning,
            &format!("column:{}.{}", table_name, tc.column_name),
            Some(table_name),
            false,
            [
                ("column", tc.column_name.as_str()),
                ("from_default", from_def.as_str()),
                ("to_default", to_def.as_str()),
            ],
        ));
    }

    if fc.field_path != tc.field_path && !non_field_path_change {
        out.push(entry(
            "field_path_only_changed",
            RoomChangeSeverity::Info,
            &format!("column:{}.{}", table_name, tc.column_name),
            Some(table_name),
            false,
            [
                ("column", tc.column_name.as_str()),
                ("from_field_path", fc.field_path.as_str()),
                ("to_field_path", tc.field_path.as_str()),
            ],
        ));
    }
}

fn diff_foreign_keys(
    table_name: &str,
    from_fks: &[RoomForeignKey],
    to_fks: &[RoomForeignKey],
    local_col_renames: &BTreeMap<String, String>,
    table_renames: &BTreeMap<String, String>,
    col_renames_by_from_table: &BTreeMap<String, BTreeMap<String, String>>,
    out: &mut Vec<RoomDiffEntry>,
) {
    type FkFullKey = (
        String,
        Vec<String>,
        Vec<String>,
        String,
        String,
        DeferrableState,
    );
    type FkEndpointKey = (String, Vec<String>, Vec<String>);

    let empty = BTreeMap::new();
    let from_full_key = |fk: &RoomForeignKey| -> FkFullKey {
        let orig_ref_table = sqlite_ident_fold(&fk.to_table_name);
        let ref_col_renames = col_renames_by_from_table.get(&orig_ref_table).unwrap_or(&empty);
        (
            map_from_table(&fk.to_table_name, table_renames),
            fk.columns
                .iter()
                .map(|c| map_from_col(c, local_col_renames))
                .collect(),
            fk.ref_columns
                .iter()
                .map(|c| map_from_col(c, ref_col_renames))
                .collect(),
            fk.on_delete.to_ascii_uppercase(),
            fk.on_update.to_ascii_uppercase(),
            fk.is_deferrable,
        )
    };
    let to_full_key = |fk: &RoomForeignKey| -> FkFullKey {
        (
            sqlite_ident_fold(&fk.to_table_name),
            fk.columns.iter().map(|c| sqlite_ident_fold(c)).collect(),
            fk.ref_columns
                .iter()
                .map(|c| sqlite_ident_fold(c))
                .collect(),
            fk.on_delete.to_ascii_uppercase(),
            fk.on_update.to_ascii_uppercase(),
            fk.is_deferrable,
        )
    };
    let from_ep_key = |fk: &RoomForeignKey| -> FkEndpointKey {
        let orig_ref_table = sqlite_ident_fold(&fk.to_table_name);
        let ref_col_renames = col_renames_by_from_table.get(&orig_ref_table).unwrap_or(&empty);
        (
            map_from_table(&fk.to_table_name, table_renames),
            fk.columns
                .iter()
                .map(|c| map_from_col(c, local_col_renames))
                .collect(),
            fk.ref_columns
                .iter()
                .map(|c| map_from_col(c, ref_col_renames))
                .collect(),
        )
    };
    let to_ep_key = |fk: &RoomForeignKey| -> FkEndpointKey {
        (
            sqlite_ident_fold(&fk.to_table_name),
            fk.columns.iter().map(|c| sqlite_ident_fold(c)).collect(),
            fk.ref_columns
                .iter()
                .map(|c| sqlite_ident_fold(c))
                .collect(),
        )
    };

    // Exact multiset match first.
    let mut unmatched_to: BTreeMap<FkFullKey, Vec<&RoomForeignKey>> = BTreeMap::new();
    for fk in to_fks {
        unmatched_to.entry(to_full_key(fk)).or_default().push(fk);
    }

    let mut rem_from = Vec::new();
    for fk in from_fks {
        let k = from_full_key(fk);
        if let Some(bucket) = unmatched_to.get_mut(&k)
            && !bucket.is_empty()
        {
            bucket.pop();
            continue;
        }
        rem_from.push(fk);
    }
    let rem_to: Vec<&RoomForeignKey> = unmatched_to.into_values().flatten().collect();

    // Unique remaining endpoint match -> foreign_key_action_changed.
    let mut from_by_ep: BTreeMap<FkEndpointKey, Vec<&RoomForeignKey>> = BTreeMap::new();
    for fk in rem_from {
        from_by_ep.entry(from_ep_key(fk)).or_default().push(fk);
    }
    let mut to_by_ep: BTreeMap<FkEndpointKey, Vec<&RoomForeignKey>> = BTreeMap::new();
    for fk in rem_to {
        to_by_ep.entry(to_ep_key(fk)).or_default().push(fk);
    }

    let all_eps: BTreeSet<FkEndpointKey> = from_by_ep
        .keys()
        .chain(to_by_ep.keys())
        .cloned()
        .collect();

    for ep in all_eps {
        let mut f_bucket = from_by_ep.remove(&ep).unwrap_or_default();
        let mut t_bucket = to_by_ep.remove(&ep).unwrap_or_default();
        if f_bucket.len() == 1 && t_bucket.len() == 1 {
            let fk_f = f_bucket[0];
            let fk_t = t_bucket[0];
            let label = fk_label(table_name, fk_t);
            out.push(entry(
                "foreign_key_action_changed",
                RoomChangeSeverity::Warning,
                &label,
                Some(table_name),
                false,
                [
                    ("from_on_delete", fk_f.on_delete.as_str()),
                    ("to_on_delete", fk_t.on_delete.as_str()),
                    ("from_on_update", fk_f.on_update.as_str()),
                    ("to_on_update", fk_t.on_update.as_str()),
                    ("from_deferrable", fk_f.is_deferrable.as_str()),
                    ("to_deferrable", fk_t.is_deferrable.as_str()),
                ],
            ));
        } else {
            f_bucket.sort_by_key(|fk| {
                (
                    fk.on_delete.as_str(),
                    fk.on_update.as_str(),
                    fk.is_deferrable,
                )
            });
            for (occ, fk_f) in f_bucket.into_iter().enumerate() {
                let label = format!("{}#{occ}", fk_label(table_name, fk_f));
                out.push(entry(
                    "foreign_key_removed",
                    RoomChangeSeverity::Warning,
                    &label,
                    Some(table_name),
                    false,
                    [
                        ("ref_table", fk_f.to_table_name.as_str()),
                        ("on_delete", fk_f.on_delete.as_str()),
                        ("on_update", fk_f.on_update.as_str()),
                        ("is_deferrable", fk_f.is_deferrable.as_str()),
                    ],
                ));
            }
            t_bucket.sort_by_key(|fk| {
                (
                    fk.on_delete.as_str(),
                    fk.on_update.as_str(),
                    fk.is_deferrable,
                )
            });
            for (occ, fk_t) in t_bucket.into_iter().enumerate() {
                let label = format!("{}#{occ}", fk_label(table_name, fk_t));
                out.push(entry(
                    "foreign_key_added",
                    RoomChangeSeverity::High,
                    &label,
                    Some(table_name),
                    false,
                    [
                        ("ref_table", fk_t.to_table_name.as_str()),
                        ("on_delete", fk_t.on_delete.as_str()),
                        ("on_update", fk_t.on_update.as_str()),
                        ("is_deferrable", fk_t.is_deferrable.as_str()),
                    ],
                ));
            }
        }
    }
}

fn diff_indices(
    ft: &RoomTable,
    tt: &RoomTable,
    table_ddl_changed: bool,
    col_renames: &BTreeMap<String, String>,
    out: &mut Vec<RoomDiffEntry>,
    raw_ddl_changed_objects: &mut BTreeSet<String>,
) {
    let from_map: BTreeMap<String, &RoomIndex> = ft
        .indices
        .iter()
        .map(|i| (sqlite_ident_fold(&i.index_name), i))
        .collect();
    let to_map: BTreeMap<String, &RoomIndex> = tt
        .indices
        .iter()
        .map(|i| (sqlite_ident_fold(&i.index_name), i))
        .collect();

    let mut rem_from = Vec::new();
    let mut rem_to = Vec::new();

    for (key, fi) in &from_map {
        match to_map.get(key) {
            Some(ti) => {
                let ddl_changed = fi.raw_create_sql != ti.raw_create_sql;
                if ddl_changed {
                    raw_ddl_changed_objects
                        .insert(format!("index:{}.{}", tt.table_name, ti.index_name));
                }
                let f_cols: Vec<String> = fi
                    .columns
                    .iter()
                    .map(|c| map_from_col(c, col_renames))
                    .collect();
                let t_cols: Vec<String> =
                    ti.columns.iter().map(|c| sqlite_ident_fold(c)).collect();
                let f_ord = effective_orders(fi);
                let t_ord = effective_orders(ti);

                let structured_changed =
                    fi.is_unique != ti.is_unique || f_cols != t_cols || f_ord != t_ord;

                if !structured_changed && !ddl_changed {
                    if ti.is_unique && table_ddl_changed {
                        out.push(entry(
                            "uniqueness_preservation_unverified",
                            RoomChangeSeverity::Warning,
                            &format!("index:{}.{}", tt.table_name, ti.index_name),
                            Some(&tt.table_name),
                            false,
                            [
                                ("index", ti.index_name.as_str()),
                                ("reason", "owning_table_ddl_changed"),
                            ],
                        ));
                    }
                    continue;
                }

                if fi.is_unique && !ti.is_unique {
                    evaluate_uniqueness_loss(tt, fi, table_ddl_changed, col_renames, out);
                } else if !fi.is_unique && ti.is_unique {
                    out.push(entry(
                        "unique_constraint_added",
                        RoomChangeSeverity::High,
                        &format!("index:{}.{}", tt.table_name, ti.index_name),
                        Some(&tt.table_name),
                        false,
                        [("index", ti.index_name.as_str())],
                    ));
                } else if fi.is_unique && ti.is_unique {
                    let f_set: BTreeSet<String> = f_cols.iter().cloned().collect();
                    let t_set: BTreeSet<String> = t_cols.iter().cloned().collect();
                    if f_set != t_set {
                        // Evaluate BOTH loss of old uniqueness AND addition of new constraint.
                        evaluate_uniqueness_loss(tt, fi, table_ddl_changed, col_renames, out);
                        out.push(entry(
                            "unique_constraint_added",
                            RoomChangeSeverity::High,
                            &format!("index:{}.{}", tt.table_name, ti.index_name),
                            Some(&tt.table_name),
                            false,
                            [("index", ti.index_name.as_str())],
                        ));
                    } else if f_cols != t_cols || f_ord != t_ord {
                        out.push(entry(
                            "index_changed",
                            RoomChangeSeverity::Info,
                            &format!("index:{}.{}", tt.table_name, ti.index_name),
                            Some(&tt.table_name),
                            false,
                            [("index", ti.index_name.as_str())],
                        ));
                        // Allow permutation + ASC/DESC when owning table DDL is unchanged and
                        // remaining index DDL is equivalent.
                        if table_ddl_changed
                            || !unique_index_ddl_equiv_ignoring_name_order_dir(
                                fi,
                                ti,
                                col_renames,
                            )
                        {
                            out.push(entry(
                                "uniqueness_preservation_unverified",
                                RoomChangeSeverity::Warning,
                                &format!("index:{}.{}", tt.table_name, ti.index_name),
                                Some(&tt.table_name),
                                false,
                                [
                                    ("index", ti.index_name.as_str()),
                                    ("reason", "index_or_table_ddl_changed"),
                                ],
                            ));
                        }
                    } else if ddl_changed || table_ddl_changed {
                        out.push(entry(
                            "uniqueness_preservation_unverified",
                            RoomChangeSeverity::Warning,
                            &format!("index:{}.{}", tt.table_name, ti.index_name),
                            Some(&tt.table_name),
                            false,
                            [
                                ("index", ti.index_name.as_str()),
                                ("reason", "index_or_table_ddl_changed"),
                            ],
                        ));
                    }
                } else if !structured_changed && ddl_changed {
                    out.push(entry(
                        "raw_ddl_only_changed",
                        RoomChangeSeverity::Warning,
                        &format!("index:{}.{}", tt.table_name, ti.index_name),
                        Some(&tt.table_name),
                        false,
                        [("index", ti.index_name.as_str())],
                    ));
                } else if structured_changed {
                    out.push(entry(
                        "index_changed",
                        RoomChangeSeverity::Warning,
                        &format!("index:{}.{}", tt.table_name, ti.index_name),
                        Some(&tt.table_name),
                        false,
                        [("index", ti.index_name.as_str())],
                    ));
                }
            }
            None => rem_from.push(*fi),
        }
    }

    for (key, ti) in &to_map {
        if !from_map.contains_key(key) {
            rem_to.push(*ti);
        }
    }

    // Match unambiguous remaining index replacements by (is_unique, mapped_columns, effective_orders).
    type IdxSig = (bool, Vec<String>, Vec<String>);
    let from_sig = |i: &RoomIndex| -> IdxSig {
        (
            i.is_unique,
            i.columns
                .iter()
                .map(|c| map_from_col(c, col_renames))
                .collect(),
            effective_orders(i),
        )
    };
    let to_sig = |i: &RoomIndex| -> IdxSig {
        (
            i.is_unique,
            i.columns.iter().map(|c| sqlite_ident_fold(c)).collect(),
            effective_orders(i),
        )
    };

    let mut from_by_sig: BTreeMap<IdxSig, Vec<&RoomIndex>> = BTreeMap::new();
    for fi in rem_from {
        from_by_sig.entry(from_sig(fi)).or_default().push(fi);
    }
    let mut to_by_sig: BTreeMap<IdxSig, Vec<&RoomIndex>> = BTreeMap::new();
    for ti in rem_to {
        to_by_sig.entry(to_sig(ti)).or_default().push(ti);
    }

    let all_sigs: BTreeSet<IdxSig> = from_by_sig
        .keys()
        .chain(to_by_sig.keys())
        .cloned()
        .collect();

    for s in all_sigs {
        let fb = from_by_sig.remove(&s).unwrap_or_default();
        let tb = to_by_sig.remove(&s).unwrap_or_default();
        if fb.len() == 1 && tb.len() == 1 {
            let fi = fb[0];
            let ti = tb[0];
            if fi.raw_create_sql != ti.raw_create_sql {
                raw_ddl_changed_objects
                    .insert(format!("index:{}.{}", tt.table_name, ti.index_name));
            }
            out.push(entry(
                "index_structural_replacement",
                RoomChangeSeverity::Info,
                &format!(
                    "index:{}.{}->{}",
                    tt.table_name, fi.index_name, ti.index_name
                ),
                Some(&tt.table_name),
                false,
                [
                    ("from_index", fi.index_name.as_str()),
                    ("to_index", ti.index_name.as_str()),
                ],
            ));
            if fi.is_unique
                && (table_ddl_changed
                    || !unique_index_ddl_equiv_ignoring_name_order_dir(fi, ti, col_renames))
            {
                out.push(entry(
                    "uniqueness_preservation_unverified",
                    RoomChangeSeverity::Warning,
                    &format!("index:{}.{}", tt.table_name, ti.index_name),
                    Some(&tt.table_name),
                    false,
                    [
                        ("index", ti.index_name.as_str()),
                        ("reason", "replacement_ddl_or_table_changed"),
                    ],
                ));
            }
        } else {
            for fi in fb {
                if fi.is_unique {
                    evaluate_uniqueness_loss(tt, fi, table_ddl_changed, col_renames, out);
                } else {
                    out.push(entry(
                        "ordinary_index_dropped",
                        RoomChangeSeverity::Warning,
                        &format!("index:{}.{}", tt.table_name, fi.index_name),
                        Some(&tt.table_name),
                        false,
                        [("index", fi.index_name.as_str())],
                    ));
                }
            }
            for ti in tb {
                if ti.is_unique {
                    out.push(entry(
                        "unique_constraint_added",
                        RoomChangeSeverity::High,
                        &format!("index:{}.{}", tt.table_name, ti.index_name),
                        Some(&tt.table_name),
                        false,
                        [("index", ti.index_name.as_str())],
                    ));
                } else {
                    out.push(entry(
                        "index_added",
                        RoomChangeSeverity::Info,
                        &format!("index:{}.{}", tt.table_name, ti.index_name),
                        Some(&tt.table_name),
                        false,
                        [("index", ti.index_name.as_str())],
                    ));
                }
            }
        }
    }
}

/// Sound superkey + PK + `table.ddl_changed`-aware uniqueness preservation check.
fn evaluate_uniqueness_loss(
    to_table: &RoomTable,
    removed_unique: &RoomIndex,
    table_ddl_changed: bool,
    col_renames: &BTreeMap<String, String>,
    out: &mut Vec<RoomDiffEntry>,
) {
    let removed_cols: BTreeSet<String> = removed_unique
        .columns
        .iter()
        .map(|c| map_from_col(c, col_renames))
        .collect();

    if removed_cols.is_empty() {
        out.push(entry(
            "uniqueness_removed",
            RoomChangeSeverity::High,
            &format!("index:{}.{}", to_table.table_name, removed_unique.index_name),
            Some(&to_table.table_name),
            false,
            [("index", removed_unique.index_name.as_str())],
        ));
        return;
    }

    let mut exact_verified = false;
    let mut has_candidate_enforcer = false;

    for cand in &to_table.indices {
        if !cand.is_unique {
            continue;
        }
        let cand_cols: BTreeSet<String> = cand
            .columns
            .iter()
            .map(|c| sqlite_ident_fold(c))
            .collect();
        if !cand_cols.is_empty() && cand_cols.is_subset(&removed_cols) {
            has_candidate_enforcer = true;
            if cand_cols == removed_cols
                && !table_ddl_changed
                && unique_index_ddl_equiv_ignoring_name_order_dir(
                    removed_unique,
                    cand,
                    col_renames,
                )
            {
                exact_verified = true;
                break;
            }
        }
    }

    if !exact_verified && !to_table.is_virtual && !to_table.primary_key_columns.is_empty() {
        let pk_cols: BTreeSet<String> = to_table
            .primary_key_columns
            .iter()
            .map(|c| sqlite_ident_fold(c))
            .collect();
        if !pk_cols.is_empty() && pk_cols.is_subset(&removed_cols) {
            has_candidate_enforcer = true;
        }
    }

    if exact_verified {
        return;
    }

    if has_candidate_enforcer {
        out.push(entry(
            "uniqueness_preservation_unverified",
            RoomChangeSeverity::Warning,
            &format!("index:{}.{}", to_table.table_name, removed_unique.index_name),
            Some(&to_table.table_name),
            false,
            [
                ("index", removed_unique.index_name.as_str()),
                ("reason", "subset_pk_or_ddl_enforcer"),
            ],
        ));
    } else {
        out.push(entry(
            "uniqueness_removed",
            RoomChangeSeverity::High,
            &format!("index:{}.{}", to_table.table_name, removed_unique.index_name),
            Some(&to_table.table_name),
            false,
            [("index", removed_unique.index_name.as_str())],
        ));
    }
}

fn unique_index_ddl_equiv_ignoring_name_order_dir(
    a: &RoomIndex,
    b: &RoomIndex,
    a_col_renames: &BTreeMap<String, String>,
) -> bool {
    let (Some(sa), Some(sb)) = (
        extract_simple_unique_index_cols(&a.raw_create_sql, a_col_renames),
        extract_simple_unique_index_cols(&b.raw_create_sql, &BTreeMap::new()),
    ) else {
        return false;
    };
    sa == sb
}

fn extract_simple_unique_index_cols(
    sql: &str,
    col_renames: &BTreeMap<String, String>,
) -> Option<BTreeSet<String>> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let normalized_upper = trimmed
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    if !normalized_upper.starts_with("CREATE UNIQUE INDEX") {
        return None;
    }
    if normalized_upper.contains(" WHERE ")
        || normalized_upper.contains(" COLLATE ")
        || normalized_upper.contains(")WHERE")
        || normalized_upper.contains(")COLLATE")
    {
        return None;
    }
    let open = trimmed.find('(')?;
    let close = trimmed.rfind(')')?;
    if close <= open || trimmed[close + 1..].trim() != "" {
        return None;
    }
    let inner = &trimmed[open + 1..close];
    let mut cols = BTreeSet::new();
    for part in inner.split(',') {
        let mut tokens = part.split_ascii_whitespace();
        let col_tok = tokens.next()?;
        let col_clean = strip_sqlite_ident_quotes(col_tok)?;
        if let Some(dir) = tokens.next()
            && !dir.eq_ignore_ascii_case("ASC")
            && !dir.eq_ignore_ascii_case("DESC")
        {
            return None;
        }
        if tokens.next().is_some() {
            return None;
        }
        cols.insert(map_from_col(col_clean, col_renames));
    }
    if cols.is_empty() { None } else { Some(cols) }
}

fn strip_sqlite_ident_quotes(tok: &str) -> Option<&str> {
    if tok.len() >= 2
        && ((tok.starts_with('`') && tok.ends_with('`'))
            || (tok.starts_with('"') && tok.ends_with('"'))
            || (tok.starts_with('[') && tok.ends_with(']')))
    {
        Some(&tok[1..tok.len() - 1])
    } else if !tok.is_empty()
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    {
        Some(tok)
    } else {
        None
    }
}

fn effective_orders(idx: &RoomIndex) -> Vec<String> {
    match &idx.orders_state {
        OrdersState::Explicit { orders } => {
            orders.iter().map(|o| o.to_ascii_uppercase()).collect()
        }
        OrdersState::Omitted | OrdersState::Empty => {
            vec!["ASC".to_string(); idx.columns.len()]
        }
    }
}

enum DefaultUsability {
    Usable,
    MissingOrNull,
    UnverifiedExpr,
}

fn classify_default_usability(def: &DefaultKind) -> DefaultUsability {
    match def {
        DefaultKind::Absent | DefaultKind::NullLiteral => DefaultUsability::MissingOrNull,
        DefaultKind::Expr { value } => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return DefaultUsability::UnverifiedExpr;
            }
            // Strip outer parentheses BEFORE checking for SQL NULL so `(NULL)` and `((NULL))`
            // classify as MissingOrNull rather than UnverifiedExpr.
            let inner = strip_outer_parens(trimmed);
            if inner.eq_ignore_ascii_case("NULL") {
                return DefaultUsability::MissingOrNull;
            }
            if is_safe_non_null_sql_literal(inner) {
                DefaultUsability::Usable
            } else {
                DefaultUsability::UnverifiedExpr
            }
        }
    }
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') && t.len() >= 2 {
            s = &t[1..t.len() - 1];
        } else {
            return t;
        }
    }
}

fn is_safe_non_null_sql_literal(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2 {
        let inner = &s[1..s.len() - 1];
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    return false;
                }
            }
        }
        return true;
    }
    let num = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    if !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && num.bytes().filter(|&b| b == b'.').count() <= 1
        && num.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    if (s.starts_with("X'") || s.starts_with("x'")) && s.ends_with('\'') && s.len() >= 3 {
        let hex = &s[2..s.len() - 1];
        return hex.len().is_multiple_of(2) && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Strictly classifies Room bookkeeping statements by parsing target table name via `sqlparser`
/// (never substring matching `'room_master_table'` inside arbitrary application literals).
fn is_room_master_bookkeeping(sql: &str) -> bool {
    let dialect = SQLiteDialect {};
    let Ok(stmts) = Parser::parse_sql(&dialect, sql.trim()) else {
        return false;
    };
    if stmts.len() != 1 {
        return false;
    }
    match &stmts[0] {
        Statement::CreateTable(ct) => is_room_master_name(&ct.name),
        Statement::Insert(ins) => matches!(&ins.table, TableObject::TableName(n) if is_room_master_name(n)),
        Statement::Update(upd) => matches!(
            &upd.table.relation,
            sqlparser::ast::TableFactor::Table { name, .. } if is_room_master_name(name)
        ),
        Statement::Delete(del) => {
            let tables = match &del.from {
                sqlparser::ast::FromTable::WithFromKeyword(t)
                | sqlparser::ast::FromTable::WithoutKeyword(t) => t,
            };
            tables.len() == 1
                && matches!(
                    &tables[0].relation,
                    sqlparser::ast::TableFactor::Table { name, .. } if is_room_master_name(name)
                )
        }
        _ => false,
    }
}

fn is_room_master_name(name: &sqlparser::ast::ObjectName) -> bool {
    name.0.len() == 1
        && name.0[0]
            .as_ident()
            .is_some_and(|i| i.value.eq_ignore_ascii_case("room_master_table"))
}

fn partition_setup_queries(queries: &[String]) -> (Vec<&str>, Vec<&str>) {
    let mut master = Vec::new();
    let mut other = Vec::new();
    for q in queries {
        if is_room_master_bookkeeping(q) {
            master.push(q.as_str());
        } else {
            other.push(q.as_str());
        }
    }
    (master, other)
}

/// Multiset comparison of scoped unknown JSON field digests so repeated FK endpoints cannot
/// overwrite each other's digests. Recognized `autoGenerate` PK metadata is handled separately
/// by [`diff_auto_generate_fields`] so renames never trigger artificial incomplete coverage.
fn diff_unknown_fields(
    from: &[UnknownFieldSummary],
    to: &[UnknownFieldSummary],
    _table_renames: &BTreeMap<String, String>,
    out: &mut Vec<RoomDiffEntry>,
    coverage_incomplete: &mut bool,
) {
    let is_auto_gen = |u: &UnknownFieldSummary| {
        u.key == "autoGenerate" && matches!(u.scope, UnknownFieldScope::PrimaryKey { .. })
    };
    let mut from_map: BTreeMap<(&UnknownFieldScope, &str), Vec<[u8; 32]>> = BTreeMap::new();
    for u in from.iter().filter(|u| !is_auto_gen(u)) {
        from_map
            .entry((&u.scope, u.key.as_str()))
            .or_default()
            .push(u.value_sha256);
    }
    let mut to_map: BTreeMap<(&UnknownFieldScope, &str), Vec<[u8; 32]>> = BTreeMap::new();
    for u in to.iter().filter(|u| !is_auto_gen(u)) {
        to_map
            .entry((&u.scope, u.key.as_str()))
            .or_default()
            .push(u.value_sha256);
    }
    for v in from_map.values_mut() {
        v.sort_unstable();
    }
    for v in to_map.values_mut() {
        v.sort_unstable();
    }

    let all_keys: BTreeSet<_> = from_map.keys().chain(to_map.keys()).copied().collect();
    for (scope, key) in all_keys {
        if from_map.get(&(scope, key)) != to_map.get(&(scope, key)) {
            *coverage_incomplete = true;
            let scope_tag = format!("{scope:?}");
            let object_key = format!("unknown_field:{key}");
            out.push(entry(
                "unknown_field_changed",
                RoomChangeSeverity::Warning,
                &object_key,
                None,
                false,
                [("scope", scope_tag.as_str()), ("key", key)],
            ));
        }
    }
}

/// Compares recognized Room v1 `primaryKey.autoGenerate` optional digests across matched (or
/// renamed) tables, catching `absent <-> true/false` presence changes as well as `false <-> true`
/// while excluding whole-table additions and removals.
fn diff_auto_generate_fields(
    from_tables: &BTreeMap<String, &RoomTable>,
    to_tables: &BTreeMap<String, &RoomTable>,
    from: &[UnknownFieldSummary],
    to: &[UnknownFieldSummary],
    table_renames: &BTreeMap<String, String>,
    out: &mut Vec<RoomDiffEntry>,
) {
    let mut from_ag: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    for u in from {
        if u.key == "autoGenerate"
            && let UnknownFieldScope::PrimaryKey { table } = &u.scope
        {
            from_ag.insert(map_from_table(table, table_renames), u.value_sha256);
        }
    }
    let mut to_ag: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    for u in to {
        if u.key == "autoGenerate"
            && let UnknownFieldScope::PrimaryKey { table } = &u.scope
        {
            to_ag.insert(sqlite_ident_fold(table), u.value_sha256);
        }
    }
    for f_key in from_tables.keys() {
        let t_key = table_renames.get(f_key).unwrap_or(f_key);
        let Some(tt) = to_tables.get(t_key) else {
            continue;
        };
        if from_ag.get(t_key) != to_ag.get(t_key) {
            out.push(entry(
                "primary_key_auto_generate_changed",
                RoomChangeSeverity::Warning,
                &format!("pk:{}:autoGenerate", tt.table_name),
                Some(&tt.table_name),
                false,
                [("table", tt.table_name.as_str())],
            ));
        }
    }
}

fn format_default(def: &DefaultKind) -> String {
    match def {
        DefaultKind::Absent => "<absent>".to_string(),
        DefaultKind::NullLiteral => "<json_null>".to_string(),
        DefaultKind::Expr { value } => value.clone(),
    }
}

fn fk_label(table_name: &str, fk: &RoomForeignKey) -> String {
    format!(
        "fk:{}.({})->{}.({})",
        table_name,
        fk.columns.join(","),
        fk.to_table_name,
        fk.ref_columns.join(",")
    )
}

fn entry<const N: usize>(
    change_code: &str,
    severity: RoomChangeSeverity,
    object_key: &str,
    table_name: Option<&str>,
    declared_by_spec: bool,
    details: [(&str, &str); N],
) -> RoomDiffEntry {
    let mut detail = BTreeMap::new();
    for (k, v) in details {
        detail.insert(k.to_string(), v.to_string());
    }
    RoomDiffEntry {
        change_id: String::new(),
        change_code: change_code.to_string(),
        severity,
        object_key: object_key.to_string(),
        table_name: table_name.map(str::to_string),
        declared_by_spec,
        detail,
    }
}

fn assign_change_ids(entries: &mut [RoomDiffEntry], prefix: &str) {
    for (idx, item) in entries.iter_mut().enumerate() {
        item.change_id = format!("{prefix}:{idx}");
    }
}
