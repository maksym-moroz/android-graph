//! Phase B Room resolver: 3-way JSON classification, history grouping, canonical validation,
//! unique source binding, full currency/missing-schema/conflict diagnostics, snapshot-aware
//! DAO linking, and validated `DomainOutput` emission.

use std::collections::{BTreeMap, BTreeSet};

use crate::contracts::{
    DomainKind, DomainOutput, DomainProjections, EdgeRecord, IntrinsicFile, NodeRecord,
    ResolutionOptions,
};
use crate::id::{
    DiagnosticId, EdgeId, RoomColumnId, RoomDaoId, RoomDatabaseId, RoomHistoryId, RoomIndexId,
    RoomSchemaVersionId, RoomTableId, RoomViewId, sqlite_ident_fold,
};
use crate::model::gradle::GradleContextFacts;
use crate::model::room::{
    AutoMigrationEvidence, AutoMigrationSpecRef, RoomAccessKind, RoomAutoMigrationSpecFact,
    RoomDaoFact, RoomDatabaseSourceFact, RoomExportIssue, RoomExportIssueKind, RoomFileFacts,
    RoomHistoryProjection, RoomJsonCandidate, RoomProjections, RoomSchemaSnapshot,
};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, Evidence, Knowledge,
    ReasonCode, Span,
};
use crate::room::validate::validate_and_resolve_snapshot;
use crate::source::{RepoInventory, RepoPath};

enum NumericStem {
    NonNumeric,
    Overflow,
    Value { value: i64, has_leading_zero: bool },
}

struct DiscoveredJsonFile<'a> {
    file: &'a IntrinsicFile,
    candidate: &'a RoomJsonCandidate,
    dir: RepoPath,
    numeric_stem: NumericStem,
}

struct HistorySummary {
    history_id: RoomHistoryId,
    valid_versions: BTreeSet<i32>,
    invalid_versions: BTreeSet<i64>,
    conflicting_versions: BTreeSet<i64>,
}

/// Phase B resolver performing 3-way Room JSON classification, snapshot validation, and DAO access linking.
pub fn resolve(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &RoomFileFacts)],
    inv: &RepoInventory,
    gradle: &GradleContextFacts,
    opts: &ResolutionOptions,
) -> DomainOutput {
    let mut nodes: Vec<NodeRecord> = Vec::new();
    let mut edges: Vec<EdgeRecord> = Vec::new();
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut issues: Vec<RoomExportIssue> = Vec::new();
    let mut histories: Vec<RoomHistoryProjection> = Vec::new();
    let mut pending_history_nodes: Vec<(RoomHistoryProjection, RepoPath)> = Vec::new();
    let mut snapshots: Vec<(RoomSchemaVersionId, RoomSchemaSnapshot)> = Vec::new();
    let mut daos_out: Vec<(RoomDaoId, RoomDaoFact)> = Vec::new();
    let mut auto_migration_evidence: Vec<AutoMigrationEvidence> = Vec::new();
    let mut diag_ord = 0usize;

    let mut room_schema_roots: BTreeSet<RepoPath> = gradle
        .room_schema_dirs
        .iter()
        .chain(inv.room_schema_roots.iter())
        .cloned()
        .collect();
    for raw_dir in &opts.room.schema_dirs {
        if let Ok(rp) = RepoPath::new_non_empty(raw_dir) {
            room_schema_roots.insert(rp);
        }
    }
    let room_schema_roots: BTreeSet<&RepoPath> = room_schema_roots.iter().collect();

    // 1. Collect JSON candidates (strictly order-independent).
    let mut json_files: Vec<DiscoveredJsonFile<'_>> = Vec::new();
    for (file, rf) in facts {
        if let Some(candidate) = &rf.json_candidate {
            let dir = file.path.parent().unwrap_or_else(RepoPath::root);
            let file_name = file.path.file_name().unwrap_or("");
            let stem = file_name.strip_suffix(".json").unwrap_or(file_name);
            let numeric_stem = parse_numeric_stem(stem);
            json_files.push(DiscoveredJsonFile {
                file,
                candidate,
                dir,
                numeric_stem,
            });
        }
    }
    json_files.sort_by(|a, b| a.file.path.as_str().cmp(b.file.path.as_str()));

    let mut history_dirs: BTreeSet<RepoPath> = BTreeSet::new();
    for jf in &json_files {
        if matches!(
            jf.candidate,
            RoomJsonCandidate::ParsedV1(_) | RoomJsonCandidate::UnsupportedFormatVersion { .. }
        ) || is_direct_child_of_any(&jf.dir, &room_schema_roots)
            || (!matches!(jf.numeric_stem, NumericStem::NonNumeric)
                && is_conventional_room_history_dir(&jf.dir))
        {
            history_dirs.insert(jf.dir.clone());
        }
    }

    // 2. Collect ALL source candidates with exact module + physical source root.
    // Never overwrite or pick first-wins across duplicate FQNs!
    type DbCandidate<'a> = (
        &'a IntrinsicFile,
        &'a RoomDatabaseSourceFact,
        Option<RoomDatabaseId>,
        Option<&'a str>,
    );
    type EntityCandidate = (Option<crate::id::ModuleId>, String, Option<String>);
    type SpecCandidate<'a> = (
        Option<crate::id::ModuleId>,
        String,
        &'a RepoPath,
        &'a RoomAutoMigrationSpecFact,
    );
    let mut db_candidates_by_fqn: BTreeMap<String, Vec<DbCandidate<'_>>> = BTreeMap::new();
    let mut entity_candidates_by_fqn: BTreeMap<String, Vec<EntityCandidate>> = BTreeMap::new();
    let mut spec_candidates_by_fqn: BTreeMap<String, Vec<SpecCandidate<'_>>> = BTreeMap::new();

    for (file, rf) in facts {
        let physical_root = physical_source_root(&file.path, gradle);
        let owning_module = find_owning_module(&file.path, gradle);
        let owning_module_id = owning_module.map(|m| m.module_id.clone());

        for db in &rf.databases {
            let maybe_db_id = owning_module
                .map(|m| RoomDatabaseId::new(&m.module_id, &physical_root, &db.class_fqn));
            db_candidates_by_fqn
                .entry(db.class_fqn.clone())
                .or_default()
                .push((*file, db, maybe_db_id, rf.package_name.as_deref()));
        }
        // Preserve unresolved `table_name: None` entity declarations so a second declaration
        // with the same FQN cannot silently win as the sole candidate!
        for ent in &rf.entities {
            entity_candidates_by_fqn
                .entry(ent.class_fqn.clone())
                .or_default()
                .push((
                    owning_module_id.clone(),
                    physical_root.clone(),
                    ent.table_name.clone(),
                ));
        }
        for spec in &rf.auto_migration_specs {
            spec_candidates_by_fqn
                .entry(spec.class_fqn.clone())
                .or_default()
                .push((
                    owning_module_id.clone(),
                    physical_root.clone(),
                    &file.path,
                    spec,
                ));
        }
    }

    // Sort candidate lists deterministically.
    for list in db_candidates_by_fqn.values_mut() {
        list.sort_by(|a, b| a.0.path.as_str().cmp(b.0.path.as_str()));
    }
    for list in spec_candidates_by_fqn.values_mut() {
        list.sort_by(|a, b| a.2.as_str().cmp(b.2.as_str()));
    }

    // Unique-only DB binding map: ambiguous FQNs stay unbound (None) with explicit diagnostic.
    let mut unique_db_id_by_fqn: BTreeMap<String, RoomDatabaseId> = BTreeMap::new();
    let mut ambiguous_db_fqns: BTreeSet<String> = BTreeSet::new();
    for (fqn, cands) in &db_candidates_by_fqn {
        let distinct_ids: BTreeSet<&RoomDatabaseId> = cands
            .iter()
            .filter_map(|(_, _, id, _)| id.as_ref())
            .collect();
        if cands.len() == 1 && distinct_ids.len() == 1 {
            unique_db_id_by_fqn.insert(fqn.clone(), (*distinct_ids.iter().next().unwrap()).clone());
        } else if cands.len() > 1 || distinct_ids.len() > 1 {
            ambiguous_db_fqns.insert(fqn.clone());
            for (file, db, _, _) in cands {
                push_source_diag(
                    &mut diagnostics,
                    &mut diag_ord,
                    &file.path,
                    db.span,
                    ReasonCode::AmbiguousBinding,
                    DiagnosticSeverity::Warning,
                    "ambiguous_room_database_declaration",
                    None,
                );
            }
        }
    }

    // Unique-only entity FQN -> (module_id, source_root, table_name) map.
    // Preserves unresolved `None` entries and exact declaration ownership so unrelated modules
    // or incompatible source sets cannot silently win!
    let entity_by_fqn: BTreeMap<String, (crate::id::ModuleId, String, String)> =
        entity_candidates_by_fqn
            .into_iter()
            .filter_map(|(fqn, cands)| {
                if cands.len() == 1
                    && let Some(ref mod_id) = cands[0].0
                    && let Some(ref tbl) = cands[0].2
                {
                    Some((fqn, (mod_id.clone(), cands[0].1.clone(), tbl.clone())))
                } else {
                    None
                }
            })
            .collect();

    // Unique-only, ownership-compatible AutoMigrationSpec evidence binding.
    // Never borrows a spec from an unrelated module or incompatible source set!
    for (fqn, cands) in &db_candidates_by_fqn {
        let Some(db_id) = unique_db_id_by_fqn.get(fqn) else {
            continue;
        };
        let (db_file, db, _, db_pkg) = cands[0];
        let db_mod_id = find_owning_module(&db_file.path, gradle).map(|m| &m.module_id);
        let db_root = physical_source_root(&db_file.path, gradle);

        for (from_v, to_v, spec_opt, am_span) in &db.auto_migrations {
            let Some(spec_ref) = spec_opt else {
                continue;
            };
            // Explicit imports and local nested types are final (`Resolved`).
            // Unimported dotted refs (`DottedUnimported`) follow Kotlin name-resolution precedence:
            // same-package declarations first, then already-qualified FQN.
            let candidate_fqns: Vec<String> = match spec_ref {
                AutoMigrationSpecRef::Resolved { fqn } => vec![fqn.clone()],
                AutoMigrationSpecRef::DottedUnimported { raw } => {
                    let mut list = Vec::with_capacity(2);
                    if let Some(pkg) = db_pkg
                        && !pkg.is_empty()
                    {
                        list.push(format!("{pkg}.{raw}"));
                    }
                    list.push(raw.clone());
                    list
                }
            };
            let mut saw_any = false;
            let mut found: Option<Result<(String, &SpecCandidate<'_>), &'static str>> = None;
            for fqn in candidate_fqns {
                let Some(entries) = spec_candidates_by_fqn.get(&fqn) else {
                    continue;
                };
                saw_any = true;
                let compatible: Vec<&SpecCandidate<'_>> = entries
                    .iter()
                    .filter(|(s_mod, s_root, _, _)| {
                        source_owner_compatible(db_mod_id, &db_root, s_mod.as_ref(), s_root)
                    })
                    .collect();
                if compatible.len() > 1 {
                    found = Some(Err("ambiguous_auto_migration_spec"));
                    break;
                }
                if compatible.len() == 1 {
                    found = Some(Ok((fqn, compatible[0])));
                    break;
                }
            }
            let resolved_match = found.unwrap_or(if saw_any {
                Err("unresolved_auto_migration_spec_scope")
            } else {
                Err("unresolved_auto_migration_spec")
            });
            let (resolved_spec_fqn, (_, _, spec_path, spec_fact)) = match resolved_match {
                Ok(pair) => pair,
                Err(msg_key) => {
                    let reason_code = if msg_key == "ambiguous_auto_migration_spec" {
                        ReasonCode::AmbiguousBinding
                    } else {
                        ReasonCode::UnresolvedSymbol
                    };
                    push_source_diag(
                        &mut diagnostics,
                        &mut diag_ord,
                        &db_file.path,
                        *am_span,
                        reason_code,
                        DiagnosticSeverity::Warning,
                        msg_key,
                        Some(db_id.as_node_id()),
                    );
                    continue;
                }
            };
            for (op, op_span) in &spec_fact.operations {
                auto_migration_evidence.push(AutoMigrationEvidence {
                    db_id: Some(db_id.clone()),
                    from_version: *from_v,
                    to_version: *to_v,
                    spec_class: Some(resolved_spec_fqn.clone()),
                    kind: op.clone(),
                    evidence: Evidence {
                        path: (*spec_path).clone(),
                        span: *op_span,
                        snippet_role: "auto_migration_spec".to_string(),
                    },
                });
            }
        }
    }

    // 3. Group JSON files strictly by RoomHistoryId (never merge across directories or by identityHash).
    let mut by_dir: BTreeMap<RepoPath, Vec<&DiscoveredJsonFile<'_>>> = BTreeMap::new();
    for jf in &json_files {
        if history_dirs.contains(&jf.dir) {
            by_dir.entry(jf.dir.clone()).or_default().push(jf);
        }
    }

    let mut history_summaries_by_fqn: BTreeMap<String, Vec<HistorySummary>> = BTreeMap::new();

    for (dir, files_in_dir) in by_dir {
        let (export_root, database_fqn) = split_history_dir(&dir);
        let history_id = RoomHistoryId::new(export_root.as_str(), &database_fqn);
        let db_id = unique_db_id_by_fqn.get(&database_fqn).cloned();

        let mut numeric_version_files: BTreeMap<i64, Vec<&RepoPath>> = BTreeMap::new();
        let mut invalid_versions: BTreeSet<i64> = BTreeSet::new();
        let mut valid_snapshots_in_dir: Vec<(&RepoPath, RoomSchemaSnapshot)> = Vec::new();
        let mut latest_seen_version: Option<i32> = None;

        for jf in &files_in_dir {
            // Classify filename stem FIRST before inspecting JSON candidate kind!
            let (stem_val, has_leading_zero) = match jf.numeric_stem {
                NumericStem::NonNumeric => {
                    push_issue_and_diag(
                        &mut issues,
                        &mut diagnostics,
                        &mut diag_ord,
                        RoomExportIssueKind::NonNumericFileInHistoryDir,
                        &jf.file.path,
                        ReasonCode::ConflictingRoomExport,
                        DiagnosticSeverity::Warning,
                        "non_numeric_file_in_history_dir",
                    );
                    continue;
                }
                NumericStem::Overflow => {
                    push_issue_and_diag(
                        &mut issues,
                        &mut diagnostics,
                        &mut diag_ord,
                        RoomExportIssueKind::InvalidSchemaVersion,
                        &jf.file.path,
                        ReasonCode::MalformedInput,
                        DiagnosticSeverity::Error,
                        "numeric_version_overflow",
                    );
                    continue;
                }
                NumericStem::Value {
                    value,
                    has_leading_zero,
                } => (value, has_leading_zero),
            };

            // Track observed numeric version BEFORE validation or conflict exclusion
            // so a malformed `14.json` next to a valid `13.json` never makes `13` look current!
            if let Ok(v_i32) = i32::try_from(stem_val)
                && v_i32 >= 1
            {
                latest_seen_version =
                    Some(latest_seen_version.map_or(v_i32, |cur| cur.max(v_i32)));
            }

            numeric_version_files
                .entry(stem_val)
                .or_default()
                .push(&jf.file.path);
            if has_leading_zero {
                push_issue_and_diag(
                    &mut issues,
                    &mut diagnostics,
                    &mut diag_ord,
                    RoomExportIssueKind::LeadingZeroVersion,
                    &jf.file.path,
                    ReasonCode::ConflictingRoomExport,
                    DiagnosticSeverity::Warning,
                    "leading_zero_room_version",
                );
            }

            match jf.candidate {
                RoomJsonCandidate::NotRoom => {
                    invalid_versions.insert(stem_val);
                    push_issue_and_diag(
                        &mut issues,
                        &mut diagnostics,
                        &mut diag_ord,
                        RoomExportIssueKind::MalformedJson,
                        &jf.file.path,
                        ReasonCode::MalformedInput,
                        DiagnosticSeverity::Error,
                        "non_room_numeric_json_in_history_dir",
                    );
                }
                RoomJsonCandidate::InvalidUtf8 => {
                    invalid_versions.insert(stem_val);
                    push_issue_and_diag(
                        &mut issues,
                        &mut diagnostics,
                        &mut diag_ord,
                        RoomExportIssueKind::MalformedJson,
                        &jf.file.path,
                        ReasonCode::SourceDecodeError,
                        DiagnosticSeverity::Error,
                        "invalid_utf8_room_export",
                    );
                }
                RoomJsonCandidate::Malformed { reason_key } => {
                    invalid_versions.insert(stem_val);
                    push_issue_and_diag(
                        &mut issues,
                        &mut diagnostics,
                        &mut diag_ord,
                        RoomExportIssueKind::MalformedJson,
                        &jf.file.path,
                        ReasonCode::MalformedInput,
                        DiagnosticSeverity::Error,
                        reason_key,
                    );
                }
                RoomJsonCandidate::UnsupportedFormatVersion { .. } => {
                    invalid_versions.insert(stem_val);
                    push_issue_and_diag(
                        &mut issues,
                        &mut diagnostics,
                        &mut diag_ord,
                        RoomExportIssueKind::UnsupportedFormatVersion,
                        &jf.file.path,
                        ReasonCode::UnsupportedFormatVersion,
                        DiagnosticSeverity::Error,
                        "unsupported_room_format_version",
                    );
                }
                RoomJsonCandidate::ParsedV1(raw) => {
                    if stem_val != raw.version {
                        invalid_versions.insert(stem_val);
                        push_issue_and_diag(
                            &mut issues,
                            &mut diagnostics,
                            &mut diag_ord,
                            RoomExportIssueKind::FilenameVersionMismatch,
                            &jf.file.path,
                            ReasonCode::ConflictingRoomExport,
                            DiagnosticSeverity::Error,
                            "room_filename_version_mismatch",
                        );
                        continue;
                    }

                    match validate_and_resolve_snapshot(
                        raw,
                        history_id.clone(),
                        export_root.clone(),
                        database_fqn.clone(),
                        db_id.clone(),
                        &jf.file.path,
                    ) {
                        Ok(snap) => {
                            valid_snapshots_in_dir.push((&jf.file.path, snap));
                        }
                        Err(val_issues) => {
                            invalid_versions.insert(stem_val);
                            for vi in val_issues {
                                let rc = match vi.kind {
                                    RoomExportIssueKind::InvalidSchemaVersion => {
                                        ReasonCode::MalformedInput
                                    }
                                    _ => ReasonCode::ConflictingRoomExport,
                                };
                                push_issue_and_diag(
                                    &mut issues,
                                    &mut diagnostics,
                                    &mut diag_ord,
                                    vi.kind,
                                    &vi.path,
                                    rc,
                                    DiagnosticSeverity::Error,
                                    &vi.message_key,
                                );
                            }
                        }
                    }
                }
            }
        }

        // Detect duplicate numeric versions (e.g. `14.json` and `014.json`).
        let mut conflicting_versions = BTreeSet::new();
        for (ver, paths) in numeric_version_files {
            if paths.len() > 1 {
                conflicting_versions.insert(ver);
                for p in paths {
                    push_issue_and_diag(
                        &mut issues,
                        &mut diagnostics,
                        &mut diag_ord,
                        RoomExportIssueKind::DuplicateNumericVersion,
                        p,
                        ReasonCode::ConflictingRoomExport,
                        DiagnosticSeverity::Error,
                        "duplicate_numeric_room_version",
                    );
                }
            }
        }

        // Emit valid non-conflicting snapshots + canonical nodes/edges.
        let mut emitted_any_file = None;
        let mut valid_versions = BTreeSet::new();
        for (snap_path, snap) in valid_snapshots_in_dir {
            if conflicting_versions.contains(&(snap.version as i64)) {
                continue;
            }
            if emitted_any_file.is_none() {
                emitted_any_file = Some(snap_path);
            }
            valid_versions.insert(snap.version);

            let ver_id = RoomSchemaVersionId::new(&history_id, snap.version);
            emit_snapshot_graph(
                &ver_id,
                &snap,
                snap_path,
                &mut nodes,
                &mut edges,
                &mut diagnostics,
                &mut diag_ord,
            );
            snapshots.push((ver_id, snap));
        }

        let hist_evidence_path =
            emitted_any_file.or_else(|| files_in_dir.first().map(|jf| &jf.file.path));

        history_summaries_by_fqn
            .entry(database_fqn.clone())
            .or_default()
            .push(HistorySummary {
                history_id: history_id.clone(),
                valid_versions,
                invalid_versions,
                conflicting_versions,
            });

        let proj = RoomHistoryProjection {
            history_id,
            export_root,
            database_fqn,
            db_id,
            latest_seen_version,
        };
        if let Some(ev_path) = hist_evidence_path {
            pending_history_nodes.push((proj.clone(), ev_path.clone()));
        }
        histories.push(proj);
    }

    // 4. Emit @Database nodes + unified currency matrix & eligible-snapshot selection!
    // Preserve physical source root for EVERY @Database in a module BEFORE currency filtering
    // so `module/src/test/TestDb.kt` is never visible to `module/src/main/UsersDao.kt` (M1).
    let mut db_roots_by_module: BTreeMap<crate::id::ModuleId, Vec<String>> = BTreeMap::new();
    for cands in db_candidates_by_fqn.values() {
        for (file, _, _, _) in cands {
            if let Some(owner_mod) = find_owning_module(&file.path, gradle) {
                db_roots_by_module
                    .entry(owner_mod.module_id.clone())
                    .or_default()
                    .push(physical_source_root(&file.path, gradle));
            }
        }
    }
    let mut eligible_snapshot_by_module: BTreeMap<
        crate::id::ModuleId,
        Vec<(String, RoomHistoryId, i32)>,
    > = BTreeMap::new();

    for (fqn, cands) in &db_candidates_by_fqn {
        let matching_histories = history_summaries_by_fqn
            .get(fqn)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        for (file, db, maybe_db_id, _) in cands {
            let related_node = maybe_db_id.as_ref().map(RoomDatabaseId::as_node_id);

            if !ambiguous_db_fqns.contains(fqn) {
                let eligible = evaluate_currency_matrix(
                    file,
                    db,
                    matching_histories,
                    related_node,
                    &mut diagnostics,
                    &mut diag_ord,
                );
                if let (Some((hist_id, ver)), Some(owner_mod)) =
                    (eligible, find_owning_module(&file.path, gradle))
                {
                    let db_root = physical_source_root(&file.path, gradle);
                    eligible_snapshot_by_module
                        .entry(owner_mod.module_id.clone())
                        .or_default()
                        .push((db_root, hist_id, ver));
                }
            }

            if let Some(db_id) = maybe_db_id
                && !ambiguous_db_fqns.contains(fqn)
            {
                let mut sem = BTreeMap::new();
                sem.insert("class_fqn".to_string(), db.class_fqn.clone());
                if let Some(v) = db.version {
                    sem.insert("version".to_string(), v.to_string());
                }
                if let Some(exp) = db.export_schema {
                    sem.insert("export_schema".to_string(), exp.to_string());
                }
                record_node(
                    &mut nodes,
                    &mut diagnostics,
                    &mut diag_ord,
                    &file.path,
                    NodeRecord::new_source_backed(
                        db_id.as_node_id(),
                        DomainKind::Room,
                        "room_database",
                        &db.class_fqn,
                        Knowledge::Declared,
                        None,
                        None,
                        &sem,
                        vec![Evidence {
                            path: file.path.clone(),
                            span: db.span,
                            snippet_role: "declaration".to_string(),
                        }],
                    ),
                );
            }
        }
    }

    // Build canonical table/view map strictly per (history_id, version) for exact eligible snapshots.
    let mut snapshot_canon_maps: BTreeMap<(RoomHistoryId, i32), BTreeMap<String, String>> =
        BTreeMap::new();
    for (_, snap) in &snapshots {
        let mut map = BTreeMap::new();
        for t in &snap.tables {
            map.insert(sqlite_ident_fold(&t.table_name), t.table_name.clone());
        }
        for v in &snap.views {
            map.insert(sqlite_ident_fold(&v.view_name), v.view_name.clone());
        }
        snapshot_canon_maps.insert((snap.history_id.clone(), snap.version), map);
    }

    // 5. Emit @Dao facts, separating entity-origin writes from SQL identifiers and resolving SQL
    // targets strictly against the owning module's SINGLE eligible snapshot (no repo-global fallback).
    let mut all_daos_sorted = Vec::new();
    for (file, rf) in facts {
        for dao in &rf.daos {
            all_daos_sorted.push((*file, dao));
        }
    }
    all_daos_sorted.sort_by(|a, b| {
        (a.0.path.as_str(), a.1.class_fqn.as_str())
            .cmp(&(b.0.path.as_str(), b.1.class_fqn.as_str()))
    });

    for (file, dao) in all_daos_sorted {
        let owning_module = find_owning_module(&file.path, gradle);
        let dao_root = physical_source_root(&file.path, gradle);
        let dao_mod_id = owning_module.map(|m| &m.module_id);
        let eligible_canon_map: Option<&BTreeMap<String, String>> = owning_module
            .and_then(|m| {
                let compat_db_count = db_roots_by_module
                    .get(&m.module_id)
                    .map(|roots| {
                        roots
                            .iter()
                            .filter(|r| {
                                source_owner_compatible(
                                    Some(&m.module_id),
                                    &dao_root,
                                    Some(&m.module_id),
                                    r,
                                )
                            })
                            .count()
                    })
                    .unwrap_or(0);
                if compat_db_count != 1 {
                    return None;
                }
                let list = eligible_snapshot_by_module.get(&m.module_id)?;
                let mut compat_eligible = list.iter().filter(|(r, _, _)| {
                    source_owner_compatible(
                        Some(&m.module_id),
                        &dao_root,
                        Some(&m.module_id),
                        r,
                    )
                });
                let only = compat_eligible.next()?;
                if compat_eligible.next().is_some() {
                    return None;
                }
                snapshot_canon_maps.get(&(only.1.clone(), only.2))
            });

        let mut resolved_dao = dao.clone();
        for method in &mut resolved_dao.methods {
            let is_pure_entity_write_method = method.sql_literals.is_empty();
            for (kind, target) in &mut method.accesses {
                // NEVER substitute entity FQNs into SQL reads (e.g. quoted `SELECT * FROM "com.example.User"`).
                // Map entity FQNs strictly for entity-origin direct writes / invalidation deps, AND
                // enforce module/source-set compatibility!
                let map_as_entity = matches!(
                    kind,
                    RoomAccessKind::InvalidationDependency
                        | RoomAccessKind::RelationRead
                        | RoomAccessKind::JunctionRead
                ) || (*kind == RoomAccessKind::SqlWrite && is_pure_entity_write_method);
                if map_as_entity {
                    if let Some((e_mod, e_root, table_name)) = entity_by_fqn.get(target.as_str()) {
                        if source_owner_compatible(dao_mod_id, &dao_root, Some(e_mod), e_root) {
                            *target = table_name.clone();
                        } else {
                            method.incomplete_coverage = true;
                        }
                    } else if *kind == RoomAccessKind::SqlWrite && target.contains('.') {
                        method.incomplete_coverage = true;
                    }
                }
                // Resolve SQL identifiers against the owning module's SINGLE eligible snapshot.
                if matches!(kind, RoomAccessKind::SqlRead | RoomAccessKind::SqlWrite) {
                    if let Some(canon_map) = eligible_canon_map {
                        let folded = sqlite_ident_fold(target);
                        if let Some(canon) = canon_map.get(&folded) {
                            *target = canon.clone();
                        } else {
                            method.incomplete_coverage = true;
                        }
                    } else {
                        method.incomplete_coverage = true;
                    }
                }
            }
            method.accesses.sort();
            method.accesses.dedup();
        }
        if let Some(module_ctx) = owning_module {
            let source_root = physical_source_root(&file.path, gradle);
            let dao_id = RoomDaoId::new(&module_ctx.module_id, &source_root, &dao.class_fqn);
            let mut sem = BTreeMap::new();
            sem.insert("class_fqn".to_string(), dao.class_fqn.clone());
            record_node(
                &mut nodes,
                &mut diagnostics,
                &mut diag_ord,
                &file.path,
                NodeRecord::new_source_backed(
                    dao_id.as_node_id(),
                    DomainKind::Room,
                    "room_dao",
                    &dao.class_fqn,
                    Knowledge::Declared,
                    None,
                    None,
                    &sem,
                    vec![Evidence {
                        path: file.path.clone(),
                        span: dao.span,
                        snippet_role: "declaration".to_string(),
                    }],
                ),
            );
            daos_out.push((dao_id, resolved_dao));
        } else {
            push_source_diag(
                &mut diagnostics,
                &mut diag_ord,
                &file.path,
                dao.span,
                ReasonCode::UnresolvedSymbol,
                DiagnosticSeverity::Warning,
                "room_unbound_dao_source",
                None,
            );
        }
    }

    // Emit `room_history` nodes now that `issues` and `auto_migration_evidence` are finalized,
    // keeping each history's `semantic_json` strictly consistent with `RoomProjections`.
    for (h, ev_path) in &pending_history_nodes {
        let hist_dir = if h.export_root.is_root() {
            h.database_fqn.clone()
        } else {
            format!("{}/{}", h.export_root.as_str(), h.database_fqn)
        };
        let hist_prefix = format!("{hist_dir}/");
        let hist_issues: Vec<&RoomExportIssue> = issues
            .iter()
            .filter(|iss| iss.path.as_str() == hist_dir || iss.path.as_str().starts_with(&hist_prefix))
            .collect();
        let hist_migrations: Vec<&AutoMigrationEvidence> = match h.db_id {
            Some(ref db_id) => auto_migration_evidence
                .iter()
                .filter(|e| e.db_id.as_ref() == Some(db_id))
                .collect(),
            None => Vec::new(),
        };
        let sem = serde_json::json!({
            "export_root": h.export_root.as_str(),
            "database_fqn": h.database_fqn,
            "auto_migration_evidence": hist_migrations,
            "issues": hist_issues,
        });
        record_node(
            &mut nodes,
            &mut diagnostics,
            &mut diag_ord,
            ev_path,
            NodeRecord::new_source_backed(
                h.history_id.as_node_id(),
                DomainKind::Room,
                "room_history",
                &h.database_fqn,
                Knowledge::Declared,
                None,
                None,
                &sem,
                vec![Evidence {
                    path: ev_path.clone(),
                    span: Span::point(1, 1).expect("1:1 valid"),
                    snippet_role: "schema_history".to_string(),
                }],
            ),
        );
    }

    nodes.sort_by(|a, b| a.id().cmp(b.id()));
    nodes.dedup_by(|a, b| a.id() == b.id());
    edges.sort_by(|a, b| a.id().cmp(b.id()));
    edges.dedup_by(|a, b| a.id() == b.id());
    diagnostics.sort();
    diagnostics.dedup();

    DomainOutput {
        domain: DomainKind::Room,
        input_digest,
        nodes,
        edges,
        diagnostics,
        projections: DomainProjections::Room(RoomProjections {
            histories,
            snapshots,
            daos: daos_out,
            auto_migration_evidence,
            issues,
        }),
    }
}

/// Evaluates the source/export currency matrix and returns the SINGLE eligible
/// `(history_id, version)` snapshot usable for canonical DAO SQL resolution (if any).
fn evaluate_currency_matrix(
    file: &IntrinsicFile,
    db: &RoomDatabaseSourceFact,
    matching_histories: &[HistorySummary],
    related_node: Option<crate::id::NodeId>,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
) -> Option<(RoomHistoryId, i32)> {
    if db.export_schema == Some(false) {
        push_source_diag(
            diagnostics,
            diag_ord,
            &file.path,
            db.span,
            ReasonCode::MissingRoomSchema,
            DiagnosticSeverity::Warning,
            "room_export_schema_disabled",
            related_node,
        );
        return None;
    }

    if matching_histories.is_empty() {
        push_source_diag(
            diagnostics,
            diag_ord,
            &file.path,
            db.span,
            ReasonCode::MissingRoomSchema,
            DiagnosticSeverity::Warning,
            "missing_room_schema_export",
            related_node,
        );
        return None;
    }

    if matching_histories.len() > 1 {
        push_source_diag(
            diagnostics,
            diag_ord,
            &file.path,
            db.span,
            ReasonCode::AmbiguousBinding,
            DiagnosticSeverity::Warning,
            "room_selection_required",
            related_node,
        );
        return None;
    }

    let hist = &matching_histories[0];
    let Some(src_ver) = db.version else {
        push_source_diag(
            diagnostics,
            diag_ord,
            &file.path,
            db.span,
            ReasonCode::MissingRoomSchema,
            DiagnosticSeverity::Warning,
            "room_currency_unknown",
            related_node,
        );
        return None;
    };

    let src_ver_i64 = src_ver as i64;
    if hist.invalid_versions.contains(&src_ver_i64)
        || hist.conflicting_versions.contains(&src_ver_i64)
    {
        push_source_diag(
            diagnostics,
            diag_ord,
            &file.path,
            db.span,
            ReasonCode::ConflictingRoomExport,
            DiagnosticSeverity::Error,
            "room_current_snapshot_invalid",
            related_node,
        );
        return None;
    }

    if hist.valid_versions.is_empty() {
        push_source_diag(
            diagnostics,
            diag_ord,
            &file.path,
            db.span,
            ReasonCode::MissingRoomSchema,
            DiagnosticSeverity::Warning,
            "missing_room_schema_export",
            related_node,
        );
        return None;
    }

    // Distinguish interior gap (`room_exact_version_unavailable`), source older than every export
    // (`room_source_export_disagreement`), and source newer than every export (`room_current_schema_unavailable`).
    if !hist.valid_versions.contains(&src_ver) {
        let has_lower = hist.valid_versions.iter().any(|&v| v < src_ver);
        let has_higher = hist.valid_versions.iter().any(|&v| v > src_ver);
        let (rc, msg) = match (has_lower, has_higher) {
            (true, true) => (ReasonCode::MissingRoomSchema, "room_exact_version_unavailable"),
            (false, true) => (
                ReasonCode::ConflictingRoomExport,
                "room_source_export_disagreement",
            ),
            _ => (ReasonCode::MissingRoomSchema, "room_current_schema_unavailable"),
        };
        push_source_diag(
            diagnostics,
            diag_ord,
            &file.path,
            db.span,
            rc,
            DiagnosticSeverity::Warning,
            msg,
            related_node,
        );
        return None;
    }

    if let Some(&max_valid) = hist.valid_versions.iter().next_back()
        && max_valid > src_ver
    {
        push_source_diag(
            diagnostics,
            diag_ord,
            &file.path,
            db.span,
            ReasonCode::ConflictingRoomExport,
            DiagnosticSeverity::Warning,
            "room_source_export_disagreement",
            related_node,
        );
        return None;
    }

    Some((hist.history_id.clone(), src_ver))
}

fn emit_snapshot_graph(
    ver_id: &RoomSchemaVersionId,
    snap: &RoomSchemaSnapshot,
    source_path: &RepoPath,
    nodes: &mut Vec<NodeRecord>,
    edges: &mut Vec<EdgeRecord>,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
) {
    let ev = vec![Evidence {
        path: source_path.clone(),
        span: Span::point(1, 1).expect("1:1 valid"),
        snippet_role: "schema_export".to_string(),
    }];

    let ver_sem = serde_json::json!({
        "version": snap.version.to_string(),
        "identity_hash": snap.identity_hash,
        "format_version": snap.format_version.to_string(),
        "views": snap.views,
    });
    record_node(
        nodes,
        diagnostics,
        diag_ord,
        source_path,
        NodeRecord::new_source_backed(
            ver_id.as_node_id(),
            DomainKind::Room,
            "room_schema_version",
            format!("{}@v{}", snap.database_fqn, snap.version),
            Knowledge::Declared,
            None,
            None,
            &ver_sem,
            ev.clone(),
        ),
    );

    let ver_node = ver_id.as_node_id();
    for table in &snap.tables {
        let table_id = RoomTableId::new(ver_id, &table.table_name);
        let t_sem = serde_json::json!({
            "table_name": table.table_name,
            "is_virtual": table.is_virtual.to_string(),
            "content_sync_triggers": table.content_sync_triggers,
        });
        record_node(
            nodes,
            diagnostics,
            diag_ord,
            source_path,
            NodeRecord::new_source_backed(
                table_id.as_node_id(),
                DomainKind::Room,
                "room_table",
                &table.table_name,
                Knowledge::Declared,
                None,
                None,
                &t_sem,
                ev.clone(),
            ),
        );
        let eid = EdgeId::new("contains", &ver_node, &table_id.as_node_id(), "");
        record_edge(
            edges,
            diagnostics,
            diag_ord,
            source_path,
            EdgeRecord::new_source_backed(
                eid,
                DomainKind::Room,
                "contains",
                ver_node.clone(),
                table_id.as_node_id(),
                Knowledge::Declared,
                None,
                None,
                &BTreeMap::<String, String>::new(),
                ev.clone(),
            ),
        );

        for col in &table.columns {
            let col_id = RoomColumnId::for_table(&table_id, &col.column_name);
            let c_sem = serde_json::json!({
                "column_name": col.column_name,
                "field_path": col.field_path,
                "affinity": col.affinity,
                "not_null": col.not_null,
            });
            record_node(
                nodes,
                diagnostics,
                diag_ord,
                source_path,
                NodeRecord::new_source_backed(
                    col_id.as_node_id(),
                    DomainKind::Room,
                    "room_column",
                    &col.column_name,
                    Knowledge::Declared,
                    None,
                    None,
                    &c_sem,
                    ev.clone(),
                ),
            );
        }

        for (fk_idx, fk) in table.foreign_keys.iter().enumerate() {
            let to_table_id = RoomTableId::new(ver_id, &fk.to_table_name);
            let fk_eid = EdgeId::new(
                "room_fk",
                &table_id.as_node_id(),
                &to_table_id.as_node_id(),
                &format!("fk_{fk_idx}"),
            );
            let fk_sem = serde_json::json!({
                "to_table_name": fk.to_table_name,
                "columns": fk.columns,
                "ref_columns": fk.ref_columns,
                "on_delete": fk.on_delete,
                "on_update": fk.on_update,
                "is_deferrable": fk.is_deferrable.as_str(),
            });
            record_edge(
                edges,
                diagnostics,
                diag_ord,
                source_path,
                EdgeRecord::new_source_backed(
                    fk_eid,
                    DomainKind::Room,
                    "room_fk",
                    table_id.as_node_id(),
                    to_table_id.as_node_id(),
                    Knowledge::Declared,
                    None,
                    None,
                    &fk_sem,
                    ev.clone(),
                ),
            );
        }

        for idx in &table.indices {
            let idx_id = RoomIndexId::new(&table_id, &idx.index_name);
            let mut i_sem = BTreeMap::new();
            i_sem.insert("index_name".to_string(), idx.index_name.clone());
            i_sem.insert("is_unique".to_string(), idx.is_unique.to_string());
            record_node(
                nodes,
                diagnostics,
                diag_ord,
                source_path,
                NodeRecord::new_source_backed(
                    idx_id.as_node_id(),
                    DomainKind::Room,
                    "room_index",
                    &idx.index_name,
                    Knowledge::Declared,
                    None,
                    None,
                    &i_sem,
                    ev.clone(),
                ),
            );
        }
    }

    for view in &snap.views {
        let view_id = RoomViewId::new(ver_id, &view.view_name);
        let mut v_sem = BTreeMap::new();
        v_sem.insert("view_name".to_string(), view.view_name.clone());
        record_node(
            nodes,
            diagnostics,
            diag_ord,
            source_path,
            NodeRecord::new_source_backed(
                view_id.as_node_id(),
                DomainKind::Room,
                "room_view",
                &view.view_name,
                Knowledge::Declared,
                None,
                None,
                &v_sem,
                ev.clone(),
            ),
        );
    }
}

fn record_node(
    nodes: &mut Vec<NodeRecord>,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
    path: &RepoPath,
    res: Result<NodeRecord, crate::contracts::AnalysisError>,
) {
    match res {
        Ok(n) => nodes.push(n),
        Err(_) => push_source_diag(
            diagnostics,
            diag_ord,
            path,
            Span::point(1, 1).expect("1:1 valid"),
            ReasonCode::MalformedInput,
            DiagnosticSeverity::Error,
            "room_node_construction_failed",
            None,
        ),
    }
}

fn record_edge(
    edges: &mut Vec<EdgeRecord>,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
    path: &RepoPath,
    res: Result<EdgeRecord, crate::contracts::AnalysisError>,
) {
    match res {
        Ok(e) => edges.push(e),
        Err(_) => push_source_diag(
            diagnostics,
            diag_ord,
            path,
            Span::point(1, 1).expect("1:1 valid"),
            ReasonCode::MalformedInput,
            DiagnosticSeverity::Error,
            "room_edge_construction_failed",
            None,
        ),
    }
}

fn parse_numeric_stem(stem: &str) -> NumericStem {
    if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return NumericStem::NonNumeric;
    }
    let has_leading_zero = stem.len() > 1 && stem.starts_with('0');
    match stem.parse::<i64>() {
        Ok(value) => NumericStem::Value {
            value,
            has_leading_zero,
        },
        Err(_) => NumericStem::Overflow,
    }
}

fn is_direct_child_of_any(dir: &RepoPath, roots: &BTreeSet<&RepoPath>) -> bool {
    if dir.parent().is_some_and(|p| roots.contains(&p)) {
        return true;
    }
    // Also recognize `<root>/<variant>/<db.fqn>` (2 levels below a configured Room schema root).
    dir.parent()
        .and_then(|p| p.parent())
        .is_some_and(|gp| roots.contains(&gp))
}

/// Returns true when `dir` matches Room's conventional `schemas/<db.fqn>` export layout.
pub fn is_conventional_room_history_dir(dir: &RepoPath) -> bool {
    let Some(parent) = dir.parent() else {
        return false;
    };
    if parent.file_name() != Some("schemas") {
        return false;
    }
    let Some(name) = dir.file_name() else {
        return false;
    };
    if !name.contains('.') {
        return false;
    }
    name.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
    })
}

fn split_history_dir(dir: &RepoPath) -> (RepoPath, String) {
    let fqn = dir.file_name().unwrap_or("unknown").to_string();
    let parent = dir.parent().unwrap_or_else(RepoPath::root);
    (parent, fqn)
}

fn source_owner_compatible(
    consumer_mod: Option<&crate::id::ModuleId>,
    consumer_root: &str,
    cand_mod: Option<&crate::id::ModuleId>,
    cand_root: &str,
) -> bool {
    let (Some(cm), Some(sm)) = (consumer_mod, cand_mod) else {
        return false;
    };
    if cm != sm {
        return false;
    }
    if cand_root == consumer_root {
        return true;
    }
    // `src/main` is visible from sibling source sets (`src/debug`, `src/test`, `src/androidTest`),
    // but test/debug declarations are NOT visible to `src/main` or unrelated variants.
    cand_root == "src/main" || cand_root.ends_with("/src/main")
}

/// Derives the physical source root relative to the owning module's `project_dir` using path
/// segments so root-module `src/main` vs `src/debug` remain strictly distinct and a parent
/// directory named `src` never confuses the lookup.
fn physical_source_root(file_path: &RepoPath, gradle: &GradleContextFacts) -> String {
    let pdir = find_owning_module(file_path, gradle)
        .and_then(|m| m.project_dir.as_ref())
        .map(RepoPath::as_str)
        .unwrap_or("");
    let rel = if pdir.is_empty() {
        file_path.as_str()
    } else if let Some(rest) = file_path.as_str().strip_prefix(pdir) {
        rest.strip_prefix('/').unwrap_or(rest)
    } else {
        file_path.as_str()
    };
    let mut parts = rel.split('/');
    if matches!(parts.next(), Some("src"))
        && let Some(source_set) = parts.next().filter(|s| !s.is_empty())
    {
        return if pdir.is_empty() {
            format!("src/{source_set}")
        } else {
            format!("{pdir}/src/{source_set}")
        };
    }
    pdir.to_string()
}

fn find_owning_module<'a>(
    file_path: &RepoPath,
    gradle: &'a GradleContextFacts,
) -> Option<&'a crate::model::gradle::GradleModuleContext> {
    let mut best: Option<(&crate::model::gradle::GradleModuleContext, usize)> = None;
    let f = file_path.as_str();
    for module in gradle.modules.values() {
        let Some(pdir) = &module.project_dir else {
            continue;
        };
        let p = pdir.as_str();
        let matches = if p.is_empty() {
            true
        } else {
            f == p || f.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
        };
        if matches {
            let len = p.len();
            if best.is_none_or(|(_, blen)| len > blen) {
                best = Some((module, len));
            }
        }
    }
    best.map(|(m, _)| m)
}

#[allow(clippy::too_many_arguments)]
fn push_source_diag(
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
    path: &RepoPath,
    span: Span,
    reason_code: ReasonCode,
    severity: DiagnosticSeverity,
    message_key: &str,
    related_node_id: Option<crate::id::NodeId>,
) {
    diagnostics.push(Diagnostic {
        id: DiagnosticId::new("room", reason_code.as_str(), path.as_str(), *diag_ord),
        domain: DiagnosticScope::Room,
        severity,
        reason_code,
        message_key: message_key.to_string(),
        params: BTreeMap::new(),
        location: DiagnosticLocation::Source {
            path: path.clone(),
            span,
        },
        related_node_id,
    });
    *diag_ord += 1;
}

#[allow(clippy::too_many_arguments)]
fn push_issue_and_diag(
    issues: &mut Vec<RoomExportIssue>,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ord: &mut usize,
    issue_kind: RoomExportIssueKind,
    path: &RepoPath,
    reason_code: ReasonCode,
    severity: DiagnosticSeverity,
    message_key: &str,
) {
    issues.push(RoomExportIssue {
        kind: issue_kind,
        path: path.clone(),
        span: None,
        message_key: message_key.to_string(),
    });
    push_source_diag(
        diagnostics,
        diag_ord,
        path,
        Span::point(1, 1).expect("1:1 valid"),
        reason_code,
        severity,
        message_key,
        None,
    );
}
