//! `android-room-schema` extractor (`database/v0`, `database`).
//!
//! Emits a single-history (or explicitly configured multi-history) `database/v0` projection
//! with `exportRoot + dbFqn` stable IDs, exclusive `constraint` entities (never duplicate
//! `primary-key`), collision-free mutable-action-free FK IDs with deferrability preserved,
//! FTS4 metadata omitting physical SQLite column nullability, and owner-computed
//! ordered-prefix `hasSupportingIndex`.

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::{DomainProjections, IntrinsicFile, ParserKind};
use analysis::id::{pct_enc, sqlite_ident_fold};
use analysis::model::room::{
    DefaultKind, OrdersState, RoomExportIssueKind, RoomSchemaSnapshot, RoomTable,
};
use analysis::provenance::{Knowledge, ReasonCode};
use serde_json::{Map, Value};

use crate::projections::protocol::{
    ExtractedRepo, Presence, ProjectionsContext, WireDiagnostic, WireEntity, WireEvidence,
    WireExtraction, WireFailure, WireRelationship, diag_to_unresolved_entry,
};

pub const SCHEMA: &str = "database/v0";

pub fn emit(ctx: &ProjectionsContext, repo: &ExtractedRepo) -> Result<WireExtraction, WireFailure> {
    let (_gradle_out, gradle_ctx) = ctx.resolve_gradle(repo);
    let room_pairs: Vec<(&IntrinsicFile, &analysis::model::room::RoomFileFacts)> = repo
        .intrinsics
        .iter()
        .filter_map(|f| f.facts.room.as_ref().map(|r| (f, r)))
        .collect();
    let domain_out = analysis::room::resolve(
        [0u8; 32],
        &room_pairs,
        &repo.inventory,
        &gradle_ctx,
        &ctx.resolution_opts,
    );

    let DomainProjections::Room(ref rp) = domain_out.projections else {
        return Err(WireFailure::summary_only(
            "internal error: room resolver did not emit RoomProjections",
        ));
    };

    // Fail loudly on invalid/corrupt Room export candidates — never skip or fall back to version - 1.
    let mut non_fatal_issues = Vec::new();
    for issue in &rp.issues {
        match issue.kind {
            RoomExportIssueKind::NonNumericFileInHistoryDir => {
                non_fatal_issues.push(issue);
            }
            RoomExportIssueKind::MalformedJson
            | RoomExportIssueKind::UnsupportedFormatVersion
            | RoomExportIssueKind::FilenameVersionMismatch
            | RoomExportIssueKind::LeadingZeroVersion
            | RoomExportIssueKind::DuplicateNumericVersion
            | RoomExportIssueKind::ConflictingExport
            | RoomExportIssueKind::InvalidSchemaVersion
            | RoomExportIssueKind::InvalidReference => {
                return Err(WireFailure::with_first(
                    format!("invalid Room schema export: {}", issue.message_key),
                    WireDiagnostic {
                        message: issue.message_key.clone(),
                        path: Some(ctx.analysis_to_project_rel(&issue.path)),
                        line: issue.span.map(|s| s.line()),
                        column: issue.span.map(|s| s.col()),
                        code: Some(format!("{:?}", issue.kind)),
                    },
                ));
            }
        }
    }

    // Preserve analyzer's filename-first classification: `rp.issues` already marks numeric JSON
    // candidates as fatal `MalformedJson` and unrelated non-numeric files (e.g. `notes.json`)
    // as `NonNumericFileInHistoryDir`. Only additionally fail on Phase A errors for numeric
    // Room candidate filenames (`^[0-9]+\.json$`).
    let mut room_roots: BTreeSet<analysis::source::RepoPath> = gradle_ctx
        .room_schema_dirs
        .iter()
        .cloned()
        .collect();
    for raw_dir in &ctx.resolution_opts.room.schema_dirs {
        if let Ok(rp) = analysis::source::RepoPath::new_non_empty(raw_dir) {
            room_roots.insert(rp);
        }
    }
    let intrinsic_errors = ctx.collect_intrinsic_issues(repo, false, |f| {
        f.parser_kind == ParserKind::Json
            && f.path.file_name().is_some_and(is_numeric_json_filename)
            && (room_roots
                .iter()
                .any(|r| f.path.as_str().starts_with(&format!("{}/", r.as_str())))
                || f.path
                    .parent()
                    .is_some_and(|p| analysis::room::is_conventional_room_history_dir(&p)))
    });
    if let Some(first) = intrinsic_errors.into_iter().next() {
        return Err(WireFailure::with_first(
            "Room schema JSON input failed to parse",
            first,
        ));
    }

    // Strict input configuration validation (never silently coerce wrong types!).
    let pinned_version: Option<i32> = match ctx.inputs.get("version") {
        None => None,
        Some(v) => {
            let n = v.as_i64().ok_or_else(|| {
                WireFailure::summary_only("invalid inputs.version: expected positive integer")
            })?;
            let ver = i32::try_from(n).ok().filter(|&x| x >= 1).ok_or_else(|| {
                WireFailure::summary_only("invalid inputs.version: must be integer >= 1")
            })?;
            Some(ver)
        }
    };

    let history_aliases = parse_history_aliases(&ctx.inputs)?;
    let explicit_multi = match ctx.inputs.get("multiHistory") {
        None => false,
        Some(v) => v.as_bool().ok_or_else(|| {
            WireFailure::summary_only("invalid inputs.multiHistory: expected boolean")
        })?,
    };

    // Build non-fatal `unresolved` metadata BEFORE any empty-history return so
    // `NonNumericFileInHistoryDir` diagnostics are never lost when zero snapshots exist.
    let mut unresolved_meta: Vec<Value> = Vec::new();
    for issue in non_fatal_issues {
        let mut u = Map::new();
        u.insert(
            "code".to_string(),
            Value::String("NON_NUMERIC_IN_HISTORY_DIR".to_string()),
        );
        u.insert(
            "source".to_string(),
            Value::String(ctx.analysis_to_project_rel(&issue.path)),
        );
        u.insert("reason".to_string(), Value::String(issue.message_key.clone()));
        unresolved_meta.push(Value::Object(u));
    }
    for d in &domain_out.diagnostics {
        if matches!(
            d.reason_code,
            ReasonCode::MissingRoomSchema | ReasonCode::ConflictingRoomExport
        ) && d.message_key != "non_numeric_file_in_history_dir"
        {
            unresolved_meta.push(diag_to_unresolved_entry(d, ctx));
        }
    }

    // Group snapshots by `(exportRoot, databaseFqn)`.
    let mut by_history: BTreeMap<(String, String), Vec<&RoomSchemaSnapshot>> = BTreeMap::new();
    for (_ver_id, snap) in &rp.snapshots {
        let key = (
            if snap.export_root.is_root() {
                String::new()
            } else {
                ctx.analysis_to_project_rel(&snap.export_root)
            },
            snap.database_fqn.clone(),
        );
        by_history.entry(key).or_default().push(snap);
    }

    if by_history.is_empty() {
        if let Some(target_ver) = pinned_version {
            return Err(WireFailure::summary_only(format!(
                "requested Room schema version {target_ver} is unavailable: no Room schema export histories discovered in permitted scope"
            )));
        }
        // NOTE: `gradle_ctx.room_schema_dirs` holds *existing* resolved directories, NOT missing ones!
        // Only treat a path as `missingInputs` when `declared_resolutions` explicitly recorded it
        // as `Resolved(ResolutionOutcome::Missing)` for `DeclaredPathKind::RoomSchemaDir`.
        let mut missing = Vec::new();
        for dr in &repo.inventory.declared_resolutions {
            if dr.kind == analysis::source::DeclaredPathKind::RoomSchemaDir
                && dr.outcome
                    == analysis::source::DeclaredResolutionOutcome::Resolved(
                        analysis::source::ResolutionOutcome::Missing,
                    )
                && let Some(ref mp) = dr.resolved_path
            {
                let repo_mp = ctx.resolve_project_anchor(mp.as_str())?;
                if ctx.is_within_scope_or_declared(&repo_mp) {
                    missing.push(repo_mp.as_str().to_string());
                }
            }
        }
        if !missing.is_empty() && unresolved_meta.is_empty() {
            let mut metadata = Map::new();
            ctx.attach_config_assumptions(&mut metadata);
            return WireExtraction::absent_with_metadata(SCHEMA, Vec::new(), missing, metadata);
        }
        if ctx.completeness == crate::projections::protocol::Completeness::Strict
            && !unresolved_meta.is_empty()
        {
            return Err(WireFailure::from_unresolved_or_summary(
                "strict Room schema extraction failed: unresolved or conflicting Room schema diagnostics present; use completeness=exploration",
                &unresolved_meta,
            ));
        }
        let mut metadata = Map::new();
        metadata.insert("databases".to_string(), Value::Array(Vec::new()));
        metadata.insert("unresolved".to_string(), Value::Array(unresolved_meta));
        metadata.insert(
            "limitations".to_string(),
            Value::Array(vec![Value::String(if !gradle_ctx.room_schema_dirs.is_empty() {
                "Room schema directory exists but contains zero valid schema histories".to_string()
            } else {
                "no Room schema export histories discovered in permitted scope".to_string()
            })]),
        );
        ctx.attach_config_assumptions(&mut metadata);
        return Ok(WireExtraction::empty_present(SCHEMA, Vec::new(), metadata));
    }

    // Select one snapshot per history (explicit pinned version or highest numeric version).
    let mut selected: Vec<((String, String), &RoomSchemaSnapshot)> = Vec::new();
    for (hist_key, mut snaps) in by_history {
        snaps.sort_by_key(|s| s.version);
        let chosen = if let Some(target_ver) = pinned_version {
            snaps
                .into_iter()
                .find(|s| s.version == target_ver)
                .ok_or_else(|| {
                    WireFailure::summary_only(format!(
                        "Room history '{}' ({}) does not contain requested version {target_ver}",
                        hist_key.1, hist_key.0
                    ))
                })?
        } else {
            *snaps.last().expect("group is non-empty")
        };
        selected.push((hist_key, chosen));
    }

    // Resolve and validate label prefixes AFTER matching selected histories (prevents ambiguous
    // FQN-only aliases from collapsing two distinct histories onto the same prefix).
    let use_qualified_labels = explicit_multi || selected.len() > 1 || !history_aliases.is_empty();
    let resolved_prefixes = resolve_history_prefixes(&selected, &history_aliases, use_qualified_labels)?;

    let mut entities: Vec<WireEntity> = Vec::new();
    let mut relationships: Vec<WireRelationship> = Vec::new();
    let mut databases_meta: Vec<Value> = Vec::new();
    let mut emits_raw_sql = false;

    for (hist_idx, ((export_root_rel, db_fqn), snap)) in selected.iter().enumerate() {
        let source_rel = format!(
            "{}/{}/{}.json",
            export_root_rel.trim_end_matches('/'),
            db_fqn,
            snap.version
        );
        let source_ev = vec![WireEvidence {
            kind: "file",
            source: source_rel.clone(),
            location: None,
        }];
        let label_prefix = resolved_prefixes[hist_idx].as_deref();

        let mut db_meta = Map::new();
        db_meta.insert("exportRoot".to_string(), Value::String(export_root_rel.clone()));
        db_meta.insert("name".to_string(), Value::String(db_fqn.clone()));
        db_meta.insert("version".to_string(), Value::from(snap.version));
        db_meta.insert("identityHash".to_string(), Value::String(snap.identity_hash.clone()));
        db_meta.insert("source".to_string(), Value::String(source_rel));
        db_meta.insert("formatVersion".to_string(), Value::from(snap.format_version));
        databases_meta.push(Value::Object(db_meta));

        let mut table_id_by_folded: BTreeMap<String, (&RoomTable, String)> = BTreeMap::new();
        let mut col_id_by_table_and_col: BTreeMap<(String, String), String> = BTreeMap::new();

        for table in &snap.tables {
            let table_id = format!(
                "table:{}/{}/{}",
                pct_enc(export_root_rel),
                pct_enc(db_fqn),
                pct_enc(&table.table_name)
            );
            table_id_by_folded.insert(sqlite_ident_fold(&table.table_name), (table, table_id.clone()));
            for col in &table.columns {
                let col_id = format!(
                    "column:{}/{}",
                    pct_enc(&table_id),
                    pct_enc(&col.column_name)
                );
                col_id_by_table_and_col.insert(
                    (
                        sqlite_ident_fold(&table.table_name),
                        sqlite_ident_fold(&col.column_name),
                    ),
                    col_id,
                );
            }
        }

        for table in &snap.tables {
            let (_, table_id) = table_id_by_folded
                .get(&sqlite_ident_fold(&table.table_name))
                .expect("table precomputed");
            let table_label = match label_prefix {
                Some(pfx) => format!("{pfx}.{}", table.table_name),
                None => table.table_name.clone(),
            };

            let mut t_data = Map::new();
            t_data.insert("namespace".to_string(), Value::String(db_fqn.clone()));
            t_data.insert("virtual".to_string(), Value::Bool(table.is_virtual));
            t_data.insert(
                "primaryKeyColumns".to_string(),
                Value::Array(
                    table
                        .primary_key_columns
                        .iter()
                        .map(|c| Value::String(c.clone()))
                        .collect(),
                ),
            );
            if table.is_virtual {
                if let Some(ref fts_ver) = table.fts_version {
                    t_data.insert("ftsVersion".to_string(), Value::String(fts_ver.clone()));
                }
                if let Some(ref fts_opts) = table.fts_options {
                    let mut opts_map = Map::new();
                    for (k, v) in fts_opts {
                        opts_map.insert(k.clone(), Value::String(v.clone()));
                    }
                    t_data.insert("ftsOptions".to_string(), Value::Object(opts_map));
                }
            }

            entities.push(WireEntity {
                id: table_id.clone(),
                kind: "table".to_string(),
                label: table_label,
                label_format: Some("code"),
                data: t_data,
                evidence: source_ev.clone(),
                confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
            });

            for col in &table.columns {
                let col_id = col_id_by_table_and_col
                    .get(&(
                        sqlite_ident_fold(&table.table_name),
                        sqlite_ident_fold(&col.column_name),
                    ))
                    .expect("col precomputed");
                let affinity = col.affinity.trim();
                if affinity.is_empty() {
                    return Err(WireFailure::summary_only(format!(
                        "Room column '{}.{}' has blank affinity; refusing to fabricate type",
                        table.table_name, col.column_name
                    )));
                }
                let mut c_data = Map::new();
                c_data.insert("table".to_string(), Value::String(table_id.clone()));
                c_data.insert("type".to_string(), Value::String(affinity.to_string()));
                if !table.is_virtual {
                    c_data.insert("nullable".to_string(), Value::Bool(!col.not_null));
                }
                c_data.insert(
                    "primaryKey".to_string(),
                    Value::Bool(table.pk_position(&col.column_name).is_some()),
                );
                match &col.default_kind {
                    DefaultKind::Absent => {
                        c_data.insert("hasDefault".to_string(), Value::Bool(false));
                    }
                    DefaultKind::NullLiteral => {
                        c_data.insert("hasDefault".to_string(), Value::Bool(true));
                        c_data.insert("default".to_string(), Value::String("NULL".to_string()));
                    }
                    DefaultKind::Expr { value } => {
                        emits_raw_sql = true;
                        c_data.insert("hasDefault".to_string(), Value::Bool(true));
                        c_data.insert("default".to_string(), Value::String(value.clone()));
                    }
                }

                entities.push(WireEntity {
                    id: col_id.clone(),
                    kind: "column".to_string(),
                    label: col.column_name.clone(),
                    label_format: Some("code"),
                    data: c_data,
                    evidence: source_ev.clone(),
                    confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
                });
                relationships.push(WireRelationship::simple(
                    format!("contains:{}/{}", pct_enc(table_id), pct_enc(col_id)),
                    "contains",
                    table_id.clone(),
                    col_id.clone(),
                    source_ev.clone(),
                    "authoritative",
                ));
            }

            if !table.primary_key_columns.is_empty() {
                let pk_id = format!("constraint:{}/primary-key", pct_enc(table_id));
                let mut pk_data = Map::new();
                pk_data.insert("type".to_string(), Value::String("primary-key".to_string()));
                pk_data.insert("table".to_string(), Value::String(table.table_name.clone()));
                pk_data.insert(
                    "columns".to_string(),
                    Value::Array(
                        table
                            .primary_key_columns
                            .iter()
                            .map(|c| Value::String(c.clone()))
                            .collect(),
                    ),
                );
                entities.push(WireEntity {
                    id: pk_id.clone(),
                    kind: "constraint".to_string(),
                    label: format!("pk({})", table.primary_key_columns.join(", ")),
                    label_format: Some("code"),
                    data: pk_data,
                    evidence: source_ev.clone(),
                    confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
                });
                relationships.push(WireRelationship::simple(
                    format!("contains:{}/{}", pct_enc(table_id), pct_enc(&pk_id)),
                    "contains",
                    table_id.clone(),
                    pk_id.clone(),
                    source_ev.clone(),
                    "authoritative",
                ));
                let mut seen_pk_cols = BTreeSet::new();
                for col_name in &table.primary_key_columns {
                    if let Some(col_id) = col_id_by_table_and_col.get(&(
                        sqlite_ident_fold(&table.table_name),
                        sqlite_ident_fold(col_name),
                    )) && seen_pk_cols.insert(col_id.as_str())
                    {
                        relationships.push(WireRelationship::simple(
                            format!("constrains:{}/{}", pct_enc(&pk_id), pct_enc(col_id)),
                            "constrains",
                            pk_id.clone(),
                            col_id.clone(),
                            source_ev.clone(),
                            "authoritative",
                        ));
                    }
                }
            }

            // Index / unique `constraint` (accepts `orders: []` and omitted `orders`; length validated by analyzer).
            for idx in &table.indices {
                let orders_val: Vec<Value> = match &idx.orders_state {
                    OrdersState::Omitted | OrdersState::Empty => Vec::new(),
                    OrdersState::Explicit { orders } => {
                        orders.iter().map(|o| Value::String(o.clone())).collect()
                    }
                };
                let c_type = if idx.is_unique { "unique" } else { "index" };
                let idx_id = format!(
                    "constraint:{}/index/{}",
                    pct_enc(table_id),
                    pct_enc(&idx.index_name)
                );
                let mut i_data = Map::new();
                i_data.insert("type".to_string(), Value::String(c_type.to_string()));
                i_data.insert("table".to_string(), Value::String(table.table_name.clone()));
                i_data.insert(
                    "columns".to_string(),
                    Value::Array(
                        idx.columns.iter().map(|c| Value::String(c.clone())).collect(),
                    ),
                );
                i_data.insert("unique".to_string(), Value::Bool(idx.is_unique));
                i_data.insert("orders".to_string(), Value::Array(orders_val));

                entities.push(WireEntity {
                    id: idx_id.clone(),
                    kind: "constraint".to_string(),
                    label: idx.index_name.clone(),
                    label_format: Some("code"),
                    data: i_data,
                    evidence: source_ev.clone(),
                    confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
                });
                relationships.push(WireRelationship::simple(
                    format!("contains:{}/{}", pct_enc(table_id), pct_enc(&idx_id)),
                    "contains",
                    table_id.clone(),
                    idx_id.clone(),
                    source_ev.clone(),
                    "authoritative",
                ));
                // Deduplicate `constrains` edges for valid repeated index columns while preserving
                // full ordered column list in `data.columns`.
                let mut seen_idx_cols = BTreeSet::new();
                for col_name in &idx.columns {
                    if let Some(col_id) = col_id_by_table_and_col.get(&(
                        sqlite_ident_fold(&table.table_name),
                        sqlite_ident_fold(col_name),
                    )) && seen_idx_cols.insert(col_id.as_str())
                    {
                        relationships.push(WireRelationship::simple(
                            format!("constrains:{}/{}", pct_enc(&idx_id), pct_enc(col_id)),
                            "constrains",
                            idx_id.clone(),
                            col_id.clone(),
                            source_ev.clone(),
                            "authoritative",
                        ));
                    }
                }
            }

            // Foreign keys with collision-free mutable-action-free IDs + deferrability preserved.
            let mut seen_fk_specs: BTreeMap<String, (String, String, &'static str)> = BTreeMap::new();
            for fk in &table.foreign_keys {
                let Some((ref_table, ref_table_id)) =
                    table_id_by_folded.get(&sqlite_ident_fold(&fk.to_table_name))
                else {
                    return Err(WireFailure::summary_only(format!(
                        "Room foreign key on '{}' references missing table '{}'",
                        table.table_name, fk.to_table_name
                    )));
                };

                let child_cols_key = encode_column_tuple(&fk.columns);
                let ref_cols_key = encode_column_tuple(&fk.ref_columns);
                let fk_id = format!(
                    "constraint:{}/foreign-key/{}/{}/{}",
                    pct_enc(table_id),
                    child_cols_key,
                    pct_enc(ref_table_id),
                    ref_cols_key
                );

                let deferrable = fk.is_deferrable.as_str();
                let fk_spec = (fk.on_delete.clone(), fk.on_update.clone(), deferrable);
                if let Some(prev) = seen_fk_specs.insert(fk_id.clone(), fk_spec.clone()) {
                    if prev != fk_spec {
                        return Err(WireFailure::summary_only(format!(
                            "ambiguous duplicate Room foreign key on '{}' -> '{}' with differing actions or deferrability",
                            table.table_name, fk.to_table_name
                        )));
                    }
                    continue;
                }

                let has_supporting_index = table_has_supporting_index(table, &fk.columns);
                let mut fk_data = Map::new();
                fk_data.insert("type".to_string(), Value::String("foreign-key".to_string()));
                fk_data.insert("table".to_string(), Value::String(table.table_name.clone()));
                fk_data.insert(
                    "columns".to_string(),
                    Value::Array(fk.columns.iter().map(|c| Value::String(c.clone())).collect()),
                );
                fk_data.insert(
                    "referencedTable".to_string(),
                    Value::String(ref_table.table_name.clone()),
                );
                fk_data.insert(
                    "referencedColumns".to_string(),
                    Value::Array(
                        fk.ref_columns
                            .iter()
                            .map(|c| Value::String(c.clone()))
                            .collect(),
                    ),
                );
                fk_data.insert("onDelete".to_string(), Value::String(fk.on_delete.clone()));
                fk_data.insert("onUpdate".to_string(), Value::String(fk.on_update.clone()));
                fk_data.insert("deferrable".to_string(), Value::String(deferrable.to_string()));
                fk_data.insert(
                    "hasSupportingIndex".to_string(),
                    Value::Bool(has_supporting_index),
                );

                entities.push(WireEntity {
                    id: fk_id.clone(),
                    kind: "constraint".to_string(),
                    label: format!(
                        "fk({}) -> {}({})",
                        fk.columns.join(", "),
                        ref_table.table_name,
                        fk.ref_columns.join(", ")
                    ),
                    label_format: Some("code"),
                    data: fk_data,
                    evidence: source_ev.clone(),
                    confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
                });

                relationships.push(WireRelationship::simple(
                    format!("contains:{}/{}", pct_enc(table_id), pct_enc(&fk_id)),
                    "contains",
                    table_id.clone(),
                    fk_id.clone(),
                    source_ev.clone(),
                    "authoritative",
                ));
                relationships.push(WireRelationship::simple(
                    format!("references:{}/{}", pct_enc(&fk_id), pct_enc(ref_table_id)),
                    "references",
                    fk_id.clone(),
                    ref_table_id.clone(),
                    source_ev.clone(),
                    "authoritative",
                ));

                let mut child_col_ids = Vec::with_capacity(fk.columns.len());
                let mut ref_col_ids = Vec::with_capacity(fk.ref_columns.len());
                for lc in &fk.columns {
                    let cid = col_id_by_table_and_col
                        .get(&(sqlite_ident_fold(&table.table_name), sqlite_ident_fold(lc)))
                        .ok_or_else(|| {
                            WireFailure::summary_only(format!(
                                "Room FK column '{}' missing on table '{}'",
                                lc, table.table_name
                            ))
                        })?;
                    child_col_ids.push(cid.clone());
                }
                for rc in &fk.ref_columns {
                    let rcid = col_id_by_table_and_col
                        .get(&(
                            sqlite_ident_fold(&ref_table.table_name),
                            sqlite_ident_fold(rc),
                        ))
                        .ok_or_else(|| {
                            WireFailure::summary_only(format!(
                                "Room FK referenced column '{}' missing on table '{}'",
                                rc, ref_table.table_name
                            ))
                        })?;
                    ref_col_ids.push(rcid.clone());
                }

                let mut seen_fk_cols = BTreeSet::new();
                for cid in &child_col_ids {
                    if seen_fk_cols.insert(cid.as_str()) {
                        relationships.push(WireRelationship::simple(
                            format!("constrains:{}/{}", pct_enc(&fk_id), pct_enc(cid)),
                            "constrains",
                            fk_id.clone(),
                            cid.clone(),
                            source_ev.clone(),
                            "authoritative",
                        ));
                    }
                }

                if child_col_ids.len() == 1 {
                    relationships.push(WireRelationship::simple(
                        format!(
                            "foreign-key:{}/{}",
                            pct_enc(&child_col_ids[0]),
                            pct_enc(&ref_col_ids[0])
                        ),
                        "foreign-key",
                        child_col_ids[0].clone(),
                        ref_col_ids[0].clone(),
                        source_ev.clone(),
                        "authoritative",
                    ));
                } else {
                    let mut rel_data = Map::new();
                    rel_data.insert(
                        "columns".to_string(),
                        Value::Array(fk.columns.iter().map(|c| Value::String(c.clone())).collect()),
                    );
                    rel_data.insert(
                        "principalColumns".to_string(),
                        Value::Array(
                            fk.ref_columns
                                .iter()
                                .map(|c| Value::String(c.clone()))
                                .collect(),
                        ),
                    );
                    relationships.push(WireRelationship {
                        id: format!(
                            "foreign-key:{}/{}/{}/{}",
                            pct_enc(table_id),
                            child_cols_key,
                            pct_enc(ref_table_id),
                            ref_cols_key
                        ),
                        kind: "foreign-key".to_string(),
                        from: table_id.clone(),
                        to: ref_table_id.clone(),
                        label: None,
                        label_format: None,
                        data: rel_data,
                        evidence: source_ev.clone(),
                        confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
                    });
                }
            }
        }

        for view in &snap.views {
            emits_raw_sql = true;
            let view_id = format!(
                "view:{}/{}/{}",
                pct_enc(export_root_rel),
                pct_enc(db_fqn),
                pct_enc(&view.view_name)
            );
            let view_label = match label_prefix {
                Some(pfx) => format!("{pfx}.{}", view.view_name),
                None => view.view_name.clone(),
            };
            let mut v_data = Map::new();
            v_data.insert("namespace".to_string(), Value::String(db_fqn.clone()));
            v_data.insert(
                "definition".to_string(),
                Value::String(view.raw_create_sql.clone()),
            );
            entities.push(WireEntity {
                id: view_id,
                kind: "view".to_string(),
                label: view_label,
                label_format: Some("code"),
                data: v_data,
                evidence: source_ev.clone(),
                confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
            });
        }
    }

    entities.sort_by(|a, b| a.id.cmp(&b.id));
    relationships.sort_by(|a, b| a.id.cmp(&b.id));

    let mut limitations = Vec::new();
    if emits_raw_sql {
        limitations.push(Value::String(
            "schema contains verbatim SQL DDL expressions (view definition or column default)"
                .to_string(),
        ));
    }

    if ctx.completeness == crate::projections::protocol::Completeness::Strict
        && !unresolved_meta.is_empty()
    {
        return Err(WireFailure::from_unresolved_or_summary(
            "strict Room schema extraction failed: unresolved or conflicting Room schema diagnostics present; use completeness=exploration",
            &unresolved_meta,
        ));
    }

    let mut metadata = Map::new();
    metadata.insert("databases".to_string(), Value::Array(databases_meta));
    metadata.insert("unresolved".to_string(), Value::Array(unresolved_meta));
    metadata.insert("limitations".to_string(), Value::Array(limitations));
    ctx.attach_config_assumptions(&mut metadata);

    Ok(WireExtraction {
        protocol_version: crate::projections::protocol::PROTOCOL_VERSION,
        schema: SCHEMA,
        vocabularies: Vec::new(),
        entities,
        relationships,
        missing_inputs: Vec::new(),
        presence: Presence::Present,
        metadata,
    })
}

/// Bijective column-tuple encoding: encodes each column independently BEFORE joining with `,`
/// so `["a,b", "c"]` and `["a", "b,c"]` never collide.
pub fn encode_column_tuple(cols: &[String]) -> String {
    cols.iter()
        .map(|c| pct_enc(c))
        .collect::<Vec<_>>()
        .join(",")
}

/// Returns `true` iff `name` matches `<digits>.json` (Room schema version candidate filename).
fn is_numeric_json_filename(name: &str) -> bool {
    name.strip_suffix(".json")
        .is_some_and(|stem| !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit()))
}

/// Ordered-prefix FK index support check matching SQLite ASCII case-insensitive identifier folding.
pub fn table_has_supporting_index(table: &RoomTable, fk_columns: &[String]) -> bool {
    if fk_columns.is_empty() {
        return false;
    }
    let folded_fk: Vec<String> = fk_columns.iter().map(|c| sqlite_ident_fold(c)).collect();

    if table.primary_key_columns.len() >= folded_fk.len()
        && table
            .primary_key_columns
            .iter()
            .zip(&folded_fk)
            .all(|(pk, fk)| sqlite_ident_fold(pk) == *fk)
    {
        return true;
    }

    table.indices.iter().any(|idx| {
        idx.columns.len() >= folded_fk.len()
            && idx
                .columns
                .iter()
                .zip(&folded_fk)
                .all(|(ic, fk)| sqlite_ident_fold(ic) == *fk)
    })
}

fn parse_history_aliases(
    inputs: &Map<String, Value>,
) -> Result<BTreeMap<String, String>, WireFailure> {
    let mut out = BTreeMap::new();
    let Some(val) = inputs.get("historyAliases") else {
        return Ok(out);
    };
    let obj = val.as_object().ok_or_else(|| {
        WireFailure::summary_only(
            "invalid inputs.historyAliases: expected object mapping history to alias",
        )
    })?;
    for (k, v) in obj {
        let alias = v
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WireFailure::summary_only(format!(
                    "invalid inputs.historyAliases entry for '{k}': expected non-empty string"
                ))
            })?;
        out.insert(k.clone(), alias.to_string());
    }
    Ok(out)
}

fn resolve_history_prefixes(
    selected: &[((String, String), &RoomSchemaSnapshot)],
    history_aliases: &BTreeMap<String, String>,
    use_qualified_labels: bool,
) -> Result<Vec<Option<String>>, WireFailure> {
    if !use_qualified_labels {
        return Ok(vec![None; selected.len()]);
    }
    let mut prefixes = Vec::with_capacity(selected.len());
    let mut seen = BTreeSet::new();
    for ((export_root_rel, db_fqn), _snap) in selected {
        let alias_key = if export_root_rel.is_empty() {
            db_fqn.clone()
        } else {
            format!("{export_root_rel}/{db_fqn}")
        };
        let resolved = if let Some(alias) = history_aliases.get(&alias_key) {
            alias.clone()
        } else if let Some(alias) = history_aliases.get(db_fqn) {
            alias.clone()
        } else {
            alias_key
        };
        if !seen.insert(resolved.clone()) {
            return Err(WireFailure::summary_only(format!(
                "duplicate resolved Room history label prefix '{resolved}'; qualify keys as '<exportRoot>/<databaseFqn>' in inputs.historyAliases"
            )));
        }
        prefixes.push(Some(resolved));
    }
    Ok(prefixes)
}
