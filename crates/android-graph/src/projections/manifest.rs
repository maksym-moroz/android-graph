//! `android-manifest` extractor (`graph/v0`, `graph`).
//!
//! Models source manifest declarations using shared `analysis::model::manifest` helpers
//! (`interpret_exported`, `is_launcher_only`) and reuses analyzer-resolved `aliases-activity`
//! edges directly (no duplicate alias resolver). Emits coherent `exported`/`enabled` states,
//! paired `<data>` authorities, strict launcher-only exemption flags, and permission-owner
//! coverage without leaking `<meta-data android:value>` or raw XML excerpts.

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::{DomainProjections, IntrinsicFile, ParserKind};
use analysis::id::pct_enc;
use analysis::model::manifest::{
    BooleanDeclaration, DataElement, ExportedState, StringAttribute, interpret_exported,
    is_launcher_only,
};
use analysis::provenance::{DiagnosticSeverity, Knowledge};
use serde_json::{Map, Value};

use crate::projections::protocol::{
    ExtractedRepo, Presence, ProjectionsContext, WireEntity, WireEvidence, WireExtraction,
    WireFailure, WireLocation, WireRelationship, diag_to_unresolved_entry,
};

pub const SCHEMA: &str = "graph/v0";

pub fn emit(ctx: &ProjectionsContext, repo: &ExtractedRepo) -> Result<WireExtraction, WireFailure> {
    // Fail loudly if any XML manifest failed to decode/parse at Phase A — never misreport
    // an unreadable manifest as `presence: "absent"`!
    let xml_errors = ctx.collect_intrinsic_issues(repo, false, |f| f.parser_kind == ParserKind::Xml);
    if let Some(first) = xml_errors.into_iter().next() {
        return Err(WireFailure::with_first(
            "AndroidManifest.xml input failed to decode or parse",
            first,
        ));
    }

    // Reject declaration-dropping duplicate <application> diagnostics loudly and preserve
    // non-fatal XML warnings in `metadata.unresolved` across both empty and non-empty outputs.
    let mut xml_warnings: Vec<Value> = Vec::new();
    for intr in &repo.intrinsics {
        if intr.parser_kind != ParserKind::Xml {
            continue;
        }
        for diag in &intr.file_diagnostics {
            if diag.message_key == "manifest_duplicate_application" {
                return Err(WireFailure::with_first(
                    format!("manifest resolution failed: {}", diag.message_key),
                    crate::projections::protocol::WireDiagnostic::from_analysis_diag(diag, ctx),
                ));
            }
            if diag.severity == DiagnosticSeverity::Warning {
                xml_warnings.push(diag_to_unresolved_entry(diag, ctx));
            }
        }
    }

    let (_gradle_out, gradle_ctx) = ctx.resolve_gradle(repo);
    let pairs: Vec<(&IntrinsicFile, &analysis::model::manifest::ManifestFileFacts)> = repo
        .intrinsics
        .iter()
        .filter_map(|f| f.facts.manifest.as_ref().map(|m| (f, m)))
        .collect();
    let domain_out = analysis::manifest::resolve(
        [0u8; 32],
        &pairs,
        &repo.inventory,
        &gradle_ctx,
        &ctx.resolution_opts,
    );

    let DomainProjections::Manifest(ref mp) = domain_out.projections else {
        return Err(WireFailure::summary_only(
            "internal error: manifest resolver did not emit ManifestProjections",
        ));
    };

    // Fail loudly on manifest resolver error diagnostics (e.g. graph expansion budget exceeded)
    // BEFORE checking `mp.files.is_empty()` — otherwise a skipped manifest looks like deleted declarations!
    for diag in &domain_out.diagnostics {
        if diag.severity == DiagnosticSeverity::Error {
            return Err(WireFailure::with_first(
                format!("manifest resolution failed: {}", diag.message_key),
                crate::projections::protocol::WireDiagnostic::from_analysis_diag(diag, ctx),
            ));
        }
    }

    if mp.files.is_empty() {
        let mut metadata = Map::new();
        metadata.insert(
            "scope".to_string(),
            Value::String("source-declarations".to_string()),
        );
        let mut unresolved: Vec<Value> = xml_warnings;
        unresolved.extend(
            domain_out
                .diagnostics
                .iter()
                .map(|d| diag_to_unresolved_entry(d, ctx)),
        );
        if ctx.completeness == crate::projections::protocol::Completeness::Strict
            && !unresolved.is_empty()
        {
            return Err(WireFailure::from_unresolved_or_summary(
                "strict AndroidManifest extraction failed: unresolved manifest diagnostics present; use completeness=exploration",
                &unresolved,
            ));
        }
        metadata.insert("unresolved".to_string(), Value::Array(unresolved));
        ctx.attach_config_assumptions(&mut metadata);
        return Ok(WireExtraction::empty_present(SCHEMA, Vec::new(), metadata));
    }

    let mut entities: BTreeMap<String, WireEntity> = BTreeMap::new();
    let mut relationships: BTreeMap<String, WireRelationship> = BTreeMap::new();
    let mut unresolved: Vec<Value> = xml_warnings;
    unresolved.extend(
        domain_out
            .diagnostics
            .iter()
            .map(|d| diag_to_unresolved_entry(d, ctx)),
    );

    let mut manifest_wire_by_id: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut comp_wire_by_analysis_id: BTreeMap<String, String> = BTreeMap::new();

    // Collect permission metadata from canonical analyzer nodes.
    let mut perm_declared_meta: BTreeMap<String, (bool, Option<String>, Vec<WireEvidence>, Knowledge)> =
        BTreeMap::new();
    for node in &domain_out.nodes {
        if node.kind() == "android-permission" {
            let sem: Map<String, Value> =
                serde_json::from_str(node.semantic_json()).map_err(|_| {
                    WireFailure::summary_only(
                        "internal error: malformed android-permission semantic payload",
                    )
                })?;
            let declared = sem
                .get("declaration_kinds")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("permission")));
            let prot = sem
                .get("protection_level")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let ev: Vec<WireEvidence> = node
                .evidence()
                .iter()
                .map(|e| WireEvidence::from_analysis(e, ctx))
                .collect();
            perm_declared_meta.insert(
                node.label().to_string(),
                (declared, prot, ev, node.knowledge()),
            );
        }
    }

    let ensure_permission_entity = |entities: &mut BTreeMap<String, WireEntity>,
                                    perm_name: &str,
                                    is_symbolic: bool,
                                    declared_override: Option<bool>,
                                    prot_override: Option<&str>,
                                    ev: &[WireEvidence]|
     -> String {
        let pid = format!("permission:{}", pct_enc(perm_name));
        let (meta_decl, meta_prot, meta_ev, meta_k) = perm_declared_meta
            .get(perm_name)
            .cloned()
            .unwrap_or((false, None, Vec::new(), Knowledge::Declared));
        let declared = declared_override.unwrap_or(meta_decl);
        let prot = prot_override.map(ToString::to_string).or(meta_prot);
        let knowledge = if is_symbolic {
            Knowledge::Unresolved
        } else {
            meta_k
        };
        let init_ev = if declared && !meta_ev.is_empty() {
            meta_ev
        } else {
            ev.to_vec()
        };

        let entry = entities.entry(pid.clone()).or_insert_with(|| {
            let mut data = Map::new();
            data.insert("name".to_string(), Value::String(perm_name.to_string()));
            data.insert("declared".to_string(), Value::Bool(declared));
            if let Some(ref p) = prot {
                data.insert("protectionLevel".to_string(), Value::String(p.clone()));
            }
            if is_symbolic {
                data.insert("symbolic".to_string(), Value::Bool(true));
            }
            WireEntity {
                id: pid.clone(),
                kind: "android-permission".to_string(),
                label: perm_name.to_string(),
                label_format: Some("code"),
                data,
                evidence: init_ev,
                confidence: Some(ProjectionsContext::confidence_for(knowledge)),
            }
        });
        if declared {
            let was_declared = entry.data.get("declared") == Some(&Value::Bool(true));
            entry.data.insert("declared".to_string(), Value::Bool(true));
            if !was_declared && !ev.is_empty() {
                // Ensure evidence points at the declaration owner rather than an earlier usage.
                entry.evidence = ev.to_vec();
            }
        }
        if let Some(ref p) = prot {
            entry
                .data
                .insert("protectionLevel".to_string(), Value::String(p.clone()));
        }
        if is_symbolic {
            entry.data.insert("symbolic".to_string(), Value::Bool(true));
            entry.confidence = Some(ProjectionsContext::confidence_for(Knowledge::Unresolved));
        }
        pid
    };

    for mf in &mp.files {
        let rel_path = ctx.analysis_to_project_rel(&mf.path);
        if mf.has_unresolved_source_set_config {
            let mut u = Map::new();
            u.insert(
                "code".to_string(),
                Value::String("UNRESOLVED_SOURCE_SET_CONFIG".to_string()),
            );
            u.insert("source".to_string(), Value::String(rel_path.clone()));
            u.insert(
                "reason".to_string(),
                Value::String("manifest_source_set_config_unresolved".to_string()),
            );
            unresolved.push(Value::Object(u));
        }
        let manifest_wire_id = format!("android-manifest:{}", pct_enc(&rel_path));
        let ev = vec![WireEvidence::file_only(&mf.path, ctx)];

        let mut data = Map::new();
        data.insert("manifestPath".to_string(), Value::String(rel_path.clone()));
        if let Some(ref pkg) = mf.namespace.manifest_package {
            data.insert("packageName".to_string(), Value::String(pkg.clone()));
        }
        if let Some(ns) = mf.namespace.resolution.resolved_value() {
            data.insert("namespace".to_string(), Value::String(ns.to_string()));
        }

        entities.insert(
            manifest_wire_id.clone(),
            WireEntity {
                id: manifest_wire_id.clone(),
                kind: "android-manifest".to_string(),
                label: rel_path.clone(),
                label_format: Some("code"),
                data,
                evidence: ev.clone(),
                confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
            },
        );
        manifest_wire_by_id.insert(
            mf.node_id.as_str().to_string(),
            (manifest_wire_id.clone(), rel_path.clone()),
        );

        if let Some(ref app) = mf.application {
            let app_id = format!("android-application:{}", pct_enc(&rel_path));
            let (app_enabled, app_enabled_res) = interpret_enabled(&app.enabled);
            let mut app_data = Map::new();
            app_data.insert("manifestPath".to_string(), Value::String(rel_path));
            if let Some(ref name) = app.name {
                app_data.insert("name".to_string(), Value::String(name.clone()));
            }
            app_data.insert("enabled".to_string(), opt_bool_to_json(app_enabled));
            app_data.insert(
                "enabledResolution".to_string(),
                Value::String(app_enabled_res.to_string()),
            );
            if let Some((perm, is_sym)) = string_attr_info(&app.permission) {
                app_data.insert("permission".to_string(), Value::String(perm.clone()));
                if is_sym {
                    app_data.insert("permissionSymbolic".to_string(), Value::Bool(true));
                }
                if !perm.is_empty() {
                    let pid = ensure_permission_entity(
                        &mut entities,
                        &perm,
                        is_sym,
                        None,
                        None,
                        &ev,
                    );
                    let conf = if is_sym { "inferred" } else { "authoritative" };
                    let rel_id = format!(
                        "requires-permission:{}/{}",
                        pct_enc(&app_id),
                        pct_enc(&pid)
                    );
                    relationships.insert(
                        rel_id.clone(),
                        WireRelationship::simple(
                            rel_id,
                            "requires-permission",
                            app_id.clone(),
                            pid,
                            ev.clone(),
                            conf,
                        ),
                    );
                }
            }
            entities.insert(
                app_id.clone(),
                WireEntity {
                    id: app_id.clone(),
                    kind: "android-application".to_string(),
                    label: app.name.clone().unwrap_or_else(|| "application".to_string()),
                    label_format: Some("code"),
                    data: app_data,
                    evidence: ev.clone(),
                    confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
                },
            );
            let has_app_id = format!(
                "has-application:{}/{}",
                pct_enc(&manifest_wire_id),
                pct_enc(&app_id)
            );
            relationships.insert(
                has_app_id.clone(),
                WireRelationship::simple(
                    has_app_id,
                    "has-application",
                    manifest_wire_id.clone(),
                    app_id,
                    ev.clone(),
                    "authoritative",
                ),
            );
        }

        // Stable `uses-permission` IDs keyed by `(manifest, tag, permission)` + per-tuple ordinal
        // (no global ordinal churn on unrelated insertions, no mutable `maxSdkVersion` in ID).
        let mut uses_perm_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        for up in &mf.uses_permissions {
            if let Some((perm, is_sym)) = string_attr_info(&up.name)
                && !perm.is_empty()
            {
                let pid =
                    ensure_permission_entity(&mut entities, &perm, is_sym, None, None, &ev);
                let tuple = (up.tag.clone(), pid.clone());
                let dup_ord = *uses_perm_counts
                    .entry(tuple)
                    .and_modify(|c| *c += 1)
                    .or_insert(0);
                let rel_id = if dup_ord == 0 {
                    format!(
                        "uses-permission:{}/{}/{}",
                        pct_enc(&manifest_wire_id),
                        pct_enc(&up.tag),
                        pct_enc(&pid)
                    )
                } else {
                    format!(
                        "uses-permission:{}/{}/{}/dup-{dup_ord}",
                        pct_enc(&manifest_wire_id),
                        pct_enc(&up.tag),
                        pct_enc(&pid)
                    )
                };
                let mut udata = Map::new();
                udata.insert("tag".to_string(), Value::String(up.tag.clone()));
                if let Some(ref max_sdk) = up.max_sdk_version {
                    udata.insert("maxSdkVersion".to_string(), Value::String(max_sdk.clone()));
                }
                if !up.uses_permission_flags.is_empty() {
                    udata.insert(
                        "flags".to_string(),
                        Value::Array(
                            up.uses_permission_flags
                                .iter()
                                .map(|f| Value::String(f.clone()))
                                .collect(),
                        ),
                    );
                }
                relationships.insert(
                    rel_id.clone(),
                    WireRelationship {
                        id: rel_id,
                        kind: "uses-permission".to_string(),
                        from: manifest_wire_id.clone(),
                        to: pid,
                        label: None,
                        label_format: None,
                        data: udata,
                        evidence: ev.clone(),
                        confidence: Some(if is_sym { "inferred" } else { "authoritative" }),
                    },
                );
            }
        }
    }

    // Track declared `<permission>` owner nodes even when no component references them yet.
    for mf in &mp.files {
        let ev = vec![WireEvidence::file_only(&mf.path, ctx)];
        for dir in &mf.top_level_directives {
            if dir.tag == "permission"
                && let Some(ref name) = dir.name
                && !name.is_empty()
            {
                let is_sym = is_symbolic_value(name);
                let _ = ensure_permission_entity(&mut entities, name, is_sym, Some(true), None, &ev);
            }
        }
    }

    let mut component_tuple_counts: BTreeMap<(String, String, String), usize> = BTreeMap::new();

    for cp in &mp.components {
        let Some((manifest_wire_id, rel_path)) =
            manifest_wire_by_id.get(cp.manifest_file_id.as_str())
        else {
            continue;
        };
        let comp = &cp.component;
        let comp_type = comp.component_kind.as_str();
        let tuple_key = (
            manifest_wire_id.clone(),
            comp_type.to_string(),
            comp.declared_name.clone(),
        );
        let ordinal = *component_tuple_counts
            .entry(tuple_key)
            .and_modify(|c| *c += 1)
            .or_insert(0);

        let comp_id = if ordinal == 0 {
            format!(
                "component:{}/{}/{}",
                pct_enc(rel_path),
                pct_enc(comp_type),
                pct_enc(&comp.declared_name)
            )
        } else {
            unresolved.push(serde_json::json!({
                "code": "DUPLICATE_DECLARATION",
                "source": rel_path,
                "line": comp.span.line(),
                "column": comp.span.col(),
                "reason": "duplicate component declaration tuple in manifest"
            }));
            format!(
                "component:{}/{}/{}/dup-{}",
                pct_enc(rel_path),
                pct_enc(comp_type),
                pct_enc(&comp.declared_name),
                ordinal
            )
        };
        comp_wire_by_analysis_id.insert(cp.node_id.as_str().to_string(), comp_id.clone());

        let comp_ev = vec![WireEvidence {
            kind: "file",
            source: rel_path.clone(),
            location: Some(WireLocation {
                line: comp.span.line(),
                column: Some(comp.span.col()),
            }),
        }];

        let exported_state = interpret_exported(
            &comp.declared_exported,
            comp.component_kind,
            comp.intent_filters.len(),
            &comp.merger.node,
            comp.parent_directive,
        );
        let (exported_bool, exported_res) = map_exported_state(exported_state);
        let (enabled_bool, enabled_res) = interpret_enabled(&comp.declared_enabled);
        let launcher_only = is_launcher_only(&comp.intent_filters);

        let mut data = Map::new();
        data.insert("componentType".to_string(), Value::String(comp_type.to_string()));
        data.insert("name".to_string(), Value::String(comp.declared_name.clone()));
        if let Some(ref fqcn) = cp.resolved_fqcn {
            data.insert("resolvedName".to_string(), Value::String(fqcn.clone()));
        }
        data.insert("exported".to_string(), opt_bool_to_json(exported_bool));
        data.insert(
            "exportedResolution".to_string(),
            Value::String(exported_res.to_string()),
        );
        data.insert("enabled".to_string(), opt_bool_to_json(enabled_bool));
        data.insert(
            "enabledResolution".to_string(),
            Value::String(enabled_res.to_string()),
        );
        data.insert("isLauncherOnly".to_string(), Value::Bool(launcher_only));

        if let Some((perm, is_sym)) = string_attr_info(&comp.permission) {
            data.insert("permission".to_string(), Value::String(perm.clone()));
            if is_sym {
                data.insert("permissionSymbolic".to_string(), Value::Bool(true));
            }
            if !perm.is_empty() {
                let pid =
                    ensure_permission_entity(&mut entities, &perm, is_sym, None, None, &comp_ev);
                let rel_id = format!(
                    "requires-permission:{}/{}",
                    pct_enc(&comp_id),
                    pct_enc(&pid)
                );
                relationships.insert(
                    rel_id.clone(),
                    WireRelationship::simple(
                        rel_id,
                        "requires-permission",
                        comp_id.clone(),
                        pid,
                        comp_ev.clone(),
                        if is_sym { "inferred" } else { "authoritative" },
                    ),
                );
            }
        }
        if let Some((rp, is_sym)) = string_attr_info(&comp.read_permission) {
            data.insert("readPermission".to_string(), Value::String(rp.clone()));
            if !rp.is_empty() {
                let pid =
                    ensure_permission_entity(&mut entities, &rp, is_sym, None, None, &comp_ev);
                let rel_id = format!(
                    "requires-permission:{}/{}/read",
                    pct_enc(&comp_id),
                    pct_enc(&pid)
                );
                let mut rd = Map::new();
                rd.insert("access".to_string(), Value::String("read".to_string()));
                relationships.insert(
                    rel_id.clone(),
                    WireRelationship {
                        id: rel_id,
                        kind: "requires-permission".to_string(),
                        from: comp_id.clone(),
                        to: pid,
                        label: None,
                        label_format: None,
                        data: rd,
                        evidence: comp_ev.clone(),
                        confidence: Some(if is_sym { "inferred" } else { "authoritative" }),
                    },
                );
            }
        }
        if let Some((wp, is_sym)) = string_attr_info(&comp.write_permission) {
            data.insert("writePermission".to_string(), Value::String(wp.clone()));
            if !wp.is_empty() {
                let pid =
                    ensure_permission_entity(&mut entities, &wp, is_sym, None, None, &comp_ev);
                let rel_id = format!(
                    "requires-permission:{}/{}/write",
                    pct_enc(&comp_id),
                    pct_enc(&pid)
                );
                let mut wd = Map::new();
                wd.insert("access".to_string(), Value::String("write".to_string()));
                relationships.insert(
                    rel_id.clone(),
                    WireRelationship {
                        id: rel_id,
                        kind: "requires-permission".to_string(),
                        from: comp_id.clone(),
                        to: pid,
                        label: None,
                        label_format: None,
                        data: wd,
                        evidence: comp_ev.clone(),
                        confidence: Some(if is_sym { "inferred" } else { "authoritative" }),
                    },
                );
            }
        }
        if !comp.authorities.is_empty() {
            data.insert(
                "authorities".to_string(),
                Value::Array(
                    comp.authorities
                        .iter()
                        .map(|a| Value::String(a.clone()))
                        .collect(),
                ),
            );
        }
        if let Some(ref target) = comp.target_activity {
            data.insert("targetActivity".to_string(), Value::String(target.clone()));
        }

        let confidence = match exported_state {
            ExportedState::Resource
            | ExportedState::Placeholder
            | ExportedState::Invalid
            | ExportedState::Unknown => Knowledge::Unresolved,
            _ => Knowledge::Declared,
        };

        entities.insert(
            comp_id.clone(),
            WireEntity {
                id: comp_id.clone(),
                kind: "android-component".to_string(),
                label: comp.declared_name.clone(),
                label_format: Some("code"),
                data,
                evidence: comp_ev.clone(),
                confidence: Some(ProjectionsContext::confidence_for(confidence)),
            },
        );

        let decl_rel_id = format!(
            "declares-component:{}/{}",
            pct_enc(manifest_wire_id),
            pct_enc(&comp_id)
        );
        relationships.insert(
            decl_rel_id.clone(),
            WireRelationship::simple(
                decl_rel_id,
                "declares-component",
                manifest_wire_id.clone(),
                comp_id.clone(),
                comp_ev.clone(),
                "authoritative",
            ),
        );

        for (idx, filter) in comp.intent_filters.iter().enumerate() {
            let if_id = format!("intent-filter:{}/{idx}", pct_enc(&comp_id));
            let mut if_data = Map::new();
            let actions: Vec<Value> = filter.actions.iter().map(|s| Value::String(s.clone())).collect();
            let categories: Vec<Value> =
                filter.categories.iter().map(|s| Value::String(s.clone())).collect();

            let mut schemes = BTreeSet::new();
            let mut authorities: Vec<Value> = Vec::new();
            let mut paths = Vec::new();
            let mut path_prefixes = Vec::new();
            let mut path_patterns = Vec::new();
            let mut path_suffixes = Vec::new();
            let mut path_advanced = Vec::new();
            let mut mime_types = BTreeSet::new();

            for d in &filter.data {
                collect_data_element(
                    d,
                    &mut schemes,
                    &mut authorities,
                    &mut paths,
                    &mut path_prefixes,
                    &mut path_patterns,
                    &mut path_suffixes,
                    &mut path_advanced,
                    &mut mime_types,
                );
            }

            if_data.insert("actions".to_string(), Value::Array(actions));
            if_data.insert("categories".to_string(), Value::Array(categories));
            if_data.insert(
                "schemes".to_string(),
                Value::Array(schemes.into_iter().map(Value::String).collect()),
            );
            if_data.insert("authorities".to_string(), Value::Array(authorities));
            if_data.insert("paths".to_string(), Value::Array(paths));
            if_data.insert("pathPrefixes".to_string(), Value::Array(path_prefixes));
            if_data.insert("pathPatterns".to_string(), Value::Array(path_patterns));
            if_data.insert("pathSuffixes".to_string(), Value::Array(path_suffixes));
            if_data.insert(
                "pathAdvancedPatterns".to_string(),
                Value::Array(path_advanced),
            );
            if_data.insert(
                "mimeTypes".to_string(),
                Value::Array(mime_types.into_iter().map(Value::String).collect()),
            );
            let (auto_verify, _) = interpret_enabled_opt(&filter.auto_verify);
            if_data.insert("autoVerify".to_string(), opt_bool_to_json(auto_verify));

            entities.insert(
                if_id.clone(),
                WireEntity {
                    id: if_id.clone(),
                    kind: "intent-filter".to_string(),
                    label: format!("{}:intent-filter#{idx}", comp.declared_name),
                    label_format: Some("code"),
                    data: if_data,
                    evidence: comp_ev.clone(),
                    confidence: Some(ProjectionsContext::confidence_for(Knowledge::Declared)),
                },
            );
            let rel_id = format!("declares:{}/{}", pct_enc(&comp_id), pct_enc(&if_id));
            relationships.insert(
                rel_id.clone(),
                WireRelationship::simple(
                    rel_id,
                    "declares",
                    comp_id.clone(),
                    if_id,
                    comp_ev.clone(),
                    "authoritative",
                ),
            );
        }
    }

    // Reuse analyzer-resolved `aliases-activity` edges directly (zero duplicate alias resolution!).
    for edge in &domain_out.edges {
        if edge.kind() != "aliases-activity" {
            continue;
        }
        let (Some(from_wire), Some(to_wire)) = (
            comp_wire_by_analysis_id.get(edge.from_id().as_str()),
            comp_wire_by_analysis_id.get(edge.to_id().as_str()),
        ) else {
            return Err(WireFailure::summary_only(
                "internal error: aliases-activity edge references missing component endpoint",
            ));
        };
        let ev: Vec<WireEvidence> = edge
            .evidence()
            .iter()
            .map(|e| WireEvidence::from_analysis(e, ctx))
            .collect();
        let rel_id = format!(
            "aliases-activity:{}/{}",
            pct_enc(from_wire),
            pct_enc(to_wire)
        );
        relationships.insert(
            rel_id.clone(),
            WireRelationship::simple(
                rel_id,
                "aliases-activity",
                from_wire.clone(),
                to_wire.clone(),
                ev,
                ProjectionsContext::confidence_for(edge.knowledge()),
            ),
        );
    }

    if ctx.completeness == crate::projections::protocol::Completeness::Strict
        && !unresolved.is_empty()
    {
        return Err(WireFailure::from_unresolved_or_summary(
            "strict AndroidManifest extraction failed: unresolved manifest diagnostics present; use completeness=exploration",
            &unresolved,
        ));
    }

    let mut metadata = Map::new();
    metadata.insert(
        "scope".to_string(),
        Value::String("source-declarations".to_string()),
    );
    metadata.insert("unresolved".to_string(), Value::Array(unresolved));
    ctx.attach_config_assumptions(&mut metadata);
    let any_declared_perm = entities
        .values()
        .any(|e| e.kind == "android-permission" && e.data.get("declared") == Some(&Value::Bool(true)));
    let any_missing_prot = entities.values().any(|e| {
        e.kind == "android-permission"
            && e.data.get("declared") == Some(&Value::Bool(true))
            && !e.data.contains_key("protectionLevel")
    });
    if any_declared_perm && any_missing_prot {
        metadata.insert(
            "limitations".to_string(),
            Value::Array(vec![Value::String(
                "android:protectionLevel is not yet exposed by analysis::manifest::xml; protectionLevel diffs require extending ManifestFileFacts".to_string(),
            )]),
        );
    }

    Ok(WireExtraction {
        protocol_version: crate::projections::protocol::PROTOCOL_VERSION,
        schema: SCHEMA,
        vocabularies: Vec::new(),
        entities: entities.into_values().collect(),
        relationships: relationships.into_values().collect(),
        missing_inputs: Vec::new(),
        presence: Presence::Present,
        metadata,
    })
}

fn map_exported_state(state: ExportedState) -> (Option<bool>, &'static str) {
    match state {
        ExportedState::True => (Some(true), "explicit"),
        ExportedState::False => (Some(false), "explicit"),
        ExportedState::AbsentInternalDefault => (Some(false), "legacy-default-false"),
        ExportedState::AbsentProviderLegacyDefault => (None, "provider-legacy-default"),
        ExportedState::AbsentExplicitRequired => (None, "missing-required-api31"),
        ExportedState::Placeholder => (None, "placeholder"),
        ExportedState::Resource => (None, "resource"),
        ExportedState::Invalid => (None, "invalid"),
        ExportedState::RemovedByMerger => (None, "removed-directive"),
        ExportedState::Unknown => (None, "unresolved"),
    }
}

fn interpret_enabled(decl: &BooleanDeclaration) -> (Option<bool>, &'static str) {
    match decl {
        BooleanDeclaration::Literal { value } => (Some(*value), "explicit"),
        BooleanDeclaration::Absent => (Some(true), "default-true"),
        BooleanDeclaration::Placeholder { .. } => (None, "placeholder"),
        BooleanDeclaration::Resource { .. } => (None, "resource"),
        BooleanDeclaration::Invalid { .. } => (None, "invalid"),
    }
}

fn interpret_enabled_opt(decl: &BooleanDeclaration) -> (Option<bool>, &'static str) {
    match decl {
        BooleanDeclaration::Literal { value } => (Some(*value), "explicit"),
        BooleanDeclaration::Absent => (None, "absent"),
        BooleanDeclaration::Placeholder { .. } => (None, "placeholder"),
        BooleanDeclaration::Resource { .. } => (None, "resource"),
        BooleanDeclaration::Invalid { .. } => (None, "invalid"),
    }
}

fn string_attr_info(attr: &StringAttribute) -> Option<(String, bool)> {
    match attr {
        StringAttribute::Absent => None,
        StringAttribute::Empty => Some((String::new(), false)),
        StringAttribute::Literal { value } => Some((value.clone(), false)),
        StringAttribute::Resource { raw } | StringAttribute::Placeholder { raw } => {
            Some((raw.clone(), true))
        }
    }
}

fn is_symbolic_value(raw: &str) -> bool {
    raw.starts_with('@') || raw.starts_with('?') || raw.contains("${")
}

fn opt_bool_to_json(v: Option<bool>) -> Value {
    match v {
        Some(b) => Value::Bool(b),
        None => Value::Null,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_data_element(
    d: &DataElement,
    schemes: &mut BTreeSet<String>,
    authorities: &mut Vec<Value>,
    paths: &mut Vec<Value>,
    path_prefixes: &mut Vec<Value>,
    path_patterns: &mut Vec<Value>,
    path_suffixes: &mut Vec<Value>,
    path_advanced: &mut Vec<Value>,
    mime_types: &mut BTreeSet<String>,
) {
    if let Some(ref s) = d.scheme {
        schemes.insert(s.clone());
    }
    if d.host.is_some() || d.port.is_some() {
        let mut auth = Map::new();
        if let Some(ref h) = d.host {
            auth.insert("host".to_string(), Value::String(h.clone()));
        }
        if let Some(ref p) = d.port {
            auth.insert("port".to_string(), Value::String(p.clone()));
        }
        authorities.push(Value::Object(auth));
    }
    if let Some(ref p) = d.path {
        paths.push(Value::String(p.clone()));
    }
    if let Some(ref p) = d.path_prefix {
        path_prefixes.push(Value::String(p.clone()));
    }
    if let Some(ref p) = d.path_pattern {
        path_patterns.push(Value::String(p.clone()));
    }
    if let Some(ref p) = d.path_suffix {
        path_suffixes.push(Value::String(p.clone()));
    }
    if let Some(ref p) = d.path_advanced_pattern {
        path_advanced.push(Value::String(p.clone()));
    }
    if let Some(ref mt) = d.mime_type {
        mime_types.insert(mt.clone());
    }
}
