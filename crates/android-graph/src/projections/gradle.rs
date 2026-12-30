//! `android-gradle-modules` extractor (`graph/v0`, `graph-horizontal`).
//!
//! Emits static primary-build module declarations and merged `depends-on` edges.
//! Included builds are recorded in `metadata.includedBuilds` and never merged under
//! colliding module IDs.

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::{DomainOutput, DomainProjections, ParserKind};
use analysis::id::{BuildId, pct_enc};
use analysis::model::gradle::{
    ComponentKind, DepOrigin, DepRole, GradleContextFacts, GradleDepProjection,
    GradleModuleContext, TargetRequest,
};
use analysis::provenance::{DiagnosticSeverity, Knowledge, ReasonCode};
use analysis::source::RepoPath;
use serde_json::{Map, Value};

use crate::projections::protocol::{
    Completeness, ExtractedRepo, Presence, ProjectionsContext, WireDiagnostic, WireEntity,
    WireEvidence, WireExtraction, WireFailure, WireLocation, WireRelationship, cap_warnings,
    diag_to_unresolved_entry,
};

pub const SCHEMA: &str = "graph/v0";

pub fn emit(ctx: &ProjectionsContext, repo: &ExtractedRepo) -> Result<WireExtraction, WireFailure> {
    let settings_anchors = ["settings.gradle", "settings.gradle.kts"];
    let mut found_settings = false;
    let mut missing_anchors = Vec::new();
    for anchor in settings_anchors {
        let local = RepoPath::new_non_empty(anchor).expect("static valid anchor");
        let repo_anchor = ctx.resolve_project_anchor(anchor)?;
        let exists = repo.intrinsics.iter().any(|f| f.path == local);
        if exists {
            found_settings = true;
        } else if ctx.is_within_scope_or_declared(&repo_anchor) {
            missing_anchors.push(repo_anchor.as_str().to_string());
        }
    }

    if !found_settings {
        if missing_anchors.is_empty() {
            return Err(WireFailure::summary_only(
                "The anchor settings.gradle / settings.gradle.kts is outside the declared scope",
            ));
        }
        let mut metadata = Map::new();
        ctx.attach_config_assumptions(&mut metadata);
        return WireExtraction::absent_with_metadata(SCHEMA, Vec::new(), missing_anchors, metadata);
    }

    let (domain_out, gradle_ctx) = ctx.resolve_gradle(repo);
    emit_from_resolved(ctx, repo, &domain_out, &gradle_ctx)
}

pub fn emit_from_resolved(
    ctx: &ProjectionsContext,
    repo: &ExtractedRepo,
    domain_out: &DomainOutput,
    gradle_ctx: &GradleContextFacts,
) -> Result<WireExtraction, WireFailure> {
    let primary_build_id = BuildId::root();

    // Index module context once (avoids quadratic `.values().find(...)` scans).
    let module_ctx_by_id: BTreeMap<&str, &GradleModuleContext> = gradle_ctx
        .modules
        .values()
        .map(|m| (m.module_id.as_str(), m))
        .collect();

    // Single unified completeness ledger driving BOTH strict rejection AND exploration coverage.
    let mut completeness_findings: Vec<WireDiagnostic> = Vec::new();
    let mut unresolved_entries: Vec<Value> = Vec::new();
    let mut has_convention_plugin_partial = false;

    // Include intrinsic parse errors AND all extractor warnings (syntax errors, rejected catalog
    // entries, dynamic DSL helpers) so strict mode never hides incomplete coverage.
    let intrinsic_errors = ctx.collect_intrinsic_warnings_and_errors(repo, |f| {
        matches!(
            f.parser_kind,
            ParserKind::GradleKts | ParserKind::GradleGroovy | ParserKind::Toml | ParserKind::Properties
        )
    });
    for wd in intrinsic_errors {
        unresolved_entries.push(wire_diag_to_unresolved(&wd));
        completeness_findings.push(wd);
    }

    // Collect namespaces declared in build scripts (when manifest facts are present).
    let mut namespaces_by_dir: BTreeMap<String, String> = BTreeMap::new();
    for intr in &repo.intrinsics {
        if let Some(ref mf) = intr.facts.manifest
            && let Some(dir) = intr.path.parent()
        {
            let ns_vals: BTreeSet<&str> = mf
                .gradle_namespaces
                .iter()
                .filter(|o| !o.is_test_namespace && !o.is_dynamic_or_conditional)
                .filter_map(|o| o.namespace.as_deref())
                .collect();
            if ns_vals.len() == 1
                && let Some(&only) = ns_vals.iter().next()
            {
                namespaces_by_dir.insert(dir.as_str().to_string(), only.to_string());
            }
        }
    }

    // Identify module nodes referenced by any `dep` edge so implicit containers with edges survive.
    let mut dep_endpoint_ids: BTreeSet<&str> = BTreeSet::new();
    for edge in &domain_out.edges {
        if edge.kind() == "dep" {
            dep_endpoint_ids.insert(edge.from_id().as_str());
            dep_endpoint_ids.insert(edge.to_id().as_str());
        }
    }

    let mut included_builds: BTreeMap<String, Value> = BTreeMap::new();
    let mut primary_module_wire_ids: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    let mut entities: Vec<WireEntity> = Vec::new();

    for node in &domain_out.nodes {
        match node.kind() {
            "build" if node.id().as_str() != primary_build_id.as_str() => {
                let mut obj = Map::new();
                obj.insert(
                    "buildId".to_string(),
                    Value::String(node.id().as_str().to_string()),
                );
                obj.insert("label".to_string(), Value::String(node.label().to_string()));
                if let Some(ev) = node.evidence().first() {
                    obj.insert(
                        "source".to_string(),
                        Value::String(ctx.analysis_to_project_rel(&ev.path)),
                    );
                }
                included_builds.insert(node.id().as_str().to_string(), Value::Object(obj));
            }
            "module" => {
                let sem: Map<String, Value> = serde_json::from_str(node.semantic_json())
                    .map_err(|_| {
                        WireFailure::summary_only(
                            "internal error: malformed Gradle module semantic payload",
                        )
                    })?;
                let mctx = module_ctx_by_id.get(node.id().as_str()).copied();
                let build_id = sem
                    .get("build_id")
                    .and_then(Value::as_str)
                    .or_else(|| mctx.map(|m| m.build_id.as_str()))
                    .ok_or_else(|| {
                        WireFailure::summary_only(
                            "internal error: Gradle module missing build_id",
                        )
                    })?
                    .to_string();
                if build_id != primary_build_id.as_str() {
                    continue;
                }
                let build_script_state = match sem.get("build_script_state").and_then(Value::as_str)
                {
                    Some("present") => "present",
                    Some("absent") => "absent",
                    Some("unresolved") => "unresolved",
                    _ => {
                        return Err(WireFailure::summary_only(
                            "internal error: Gradle module missing or invalid build_script_state",
                        ));
                    }
                };
                if build_script_state == "unresolved" {
                    let mut wd = WireDiagnostic::message("unresolved_build_script");
                    wd.code = Some("UNRESOLVED_BUILD_SCRIPT".to_string());
                    if let Some(ev) = node.evidence().first() {
                        wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
                        wd.line = Some(ev.span.line());
                        wd.column = Some(ev.span.col());
                    }
                    unresolved_entries.push(wire_diag_to_unresolved(&wd));
                    completeness_findings.push(wd);
                }
                let explicitly_included = match sem.get("explicitly_included").and_then(Value::as_str)
                {
                    Some("true") => true,
                    Some("false") => false,
                    _ => {
                        return Err(WireFailure::summary_only(
                            "internal error: Gradle module missing explicitly_included flag",
                        ));
                    }
                };
                if !explicitly_included && !dep_endpoint_ids.contains(node.id().as_str()) {
                    continue;
                }
                let gradle_path = sem
                    .get("effective_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        WireFailure::summary_only(
                            "internal error: Gradle module missing effective_path",
                        )
                    })?
                    .to_string();
                let project_dir_opt = sem.get("project_dir").and_then(Value::as_str);
                let wire_id = format!("module:{}/{}", pct_enc(&build_id), pct_enc(&gradle_path));

                let plugin_kind = mctx.map_or("other", infer_plugin_kind);
                let mut data = Map::new();
                data.insert("buildId".to_string(), Value::String(build_id.clone()));
                data.insert("gradlePath".to_string(), Value::String(gradle_path.clone()));
                // Only emit `path` and `namespace` when `project_dir` is actually established!
                // Never fabricate `"."` or inherit the root project's namespace on an unresolved module.
                if let Some(project_dir) = project_dir_opt {
                    let display_path = if project_dir.is_empty() {
                        ".".to_string()
                    } else {
                        RepoPath::new_non_empty(project_dir)
                            .map(|rp| ctx.analysis_to_project_rel(&rp))
                            .unwrap_or_else(|_| project_dir.to_string())
                    };
                    data.insert("path".to_string(), Value::String(display_path));
                    if let Some(ns) = namespaces_by_dir.get(project_dir) {
                        data.insert("namespace".to_string(), Value::String(ns.clone()));
                    }
                }
                data.insert("pluginKind".to_string(), Value::String(plugin_kind.to_string()));

                let evidence: Vec<WireEvidence> = node
                    .evidence()
                    .iter()
                    .map(|e| WireEvidence::from_analysis(e, ctx))
                    .collect();

                entities.push(WireEntity {
                    id: wire_id.clone(),
                    kind: "module".to_string(),
                    label: gradle_path.clone(),
                    label_format: Some("code"),
                    data,
                    evidence,
                    confidence: Some(ProjectionsContext::confidence_for(node.knowledge())),
                });
                primary_module_wire_ids.insert(
                    node.id().as_str().to_string(),
                    (wire_id, build_id, gradle_path),
                );
            }
            "unresolved_ref" => {
                let mut wd = WireDiagnostic::message(node.label());
                wd.code = Some(
                    node.reason_code()
                        .map_or("UNRESOLVED_SYMBOL", ReasonCode::as_str)
                        .to_string(),
                );
                if let Some(ev) = node.evidence().first() {
                    wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
                    wd.line = Some(ev.span.line());
                    wd.column = Some(ev.span.col());
                }
                unresolved_entries.push(wire_diag_to_unresolved(&wd));
                completeness_findings.push(wd);
            }
            _ => {}
        }
    }

    let mut dep_proj_by_edge: BTreeMap<&str, &GradleDepProjection> = BTreeMap::new();
    if let DomainProjections::Gradle(ref gp) = domain_out.projections {
        for dp in &gp.deps {
            dep_proj_by_edge.insert(dp.edge_id.as_str(), dp);
        }
    } else {
        return Err(WireFailure::summary_only(
            "internal error: gradle resolver did not emit GradleProjections",
        ));
    }

    for diag in &domain_out.diagnostics {
        if diag.reason_code == ReasonCode::ConventionPluginPartial {
            has_convention_plugin_partial = true;
        }
        if matches!(
            diag.severity,
            DiagnosticSeverity::Error | DiagnosticSeverity::Warning
        ) {
            unresolved_entries.push(diag_to_unresolved_entry(diag, ctx));
            completeness_findings.push(WireDiagnostic::from_analysis_diag(diag, ctx));
        }
    }

    struct MergedEdge {
        rel_kind: &'static str,
        from_wire_id: String,
        to_wire_id: String,
        label: String,
        data: Map<String, Value>,
        evidence: BTreeSet<(String, u32, u32)>,
        worst_knowledge: Knowledge,
    }
    let mut merged: BTreeMap<String, MergedEdge> = BTreeMap::new();

    for edge in &domain_out.edges {
        let edge_kind = edge.kind();
        if !matches!(edge_kind, "dep" | "test_target" | "profile_producer") {
            continue;
        }
        let Some((from_wire, from_build, from_path)) =
            primary_module_wire_ids.get(edge.from_id().as_str())
        else {
            continue;
        };
        let Some((to_wire, to_build, to_path)) =
            primary_module_wire_ids.get(edge.to_id().as_str())
        else {
            if edge.knowledge() == Knowledge::Unresolved
                || edge.reason_code() == Some(ReasonCode::ConditionalSubstitution)
            {
                let mut wd = WireDiagnostic::message(
                    edge.reason_code()
                        .map_or("unresolved_dependency", ReasonCode::as_str),
                );
                if let Some(ev) = edge.evidence().first() {
                    wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
                    wd.line = Some(ev.span.line());
                    wd.column = Some(ev.span.col());
                }
                wd.code = edge.reason_code().map(|c| c.as_str().to_string());
                unresolved_entries.push(wire_diag_to_unresolved(&wd));
                completeness_findings.push(wd);
            }
            continue;
        };

        if edge_kind != "dep" {
            let (rel_kind, base_label) = if edge_kind == "test_target" {
                ("tests-target", "targetProjectPath")
            } else {
                ("produces-profile", "baselineProfile")
            };
            let qualifier = serde_json::from_str::<Value>(edge.semantic_json())
                .ok()
                .and_then(|v| v.get("qualifier").and_then(Value::as_str).map(str::to_string));
            let rel_id = if let Some(ref q) = qualifier {
                format!(
                    "{rel_kind}:{}/{}/{}/{}/{}",
                    pct_enc(from_build),
                    pct_enc(from_path),
                    pct_enc(to_build),
                    pct_enc(to_path),
                    pct_enc(q)
                )
            } else {
                format!(
                    "{rel_kind}:{}/{}/{}/{}",
                    pct_enc(from_build),
                    pct_enc(from_path),
                    pct_enc(to_build),
                    pct_enc(to_path)
                )
            };
            let label = match qualifier {
                Some(ref q) => format!("{base_label} ({q})"),
                None => base_label.to_string(),
            };
            if matches!(edge.knowledge(), Knowledge::Heuristic | Knowledge::Unresolved) {
                let mut wd = WireDiagnostic::message(
                    edge.reason_code()
                        .map_or("non_exact_relation", ReasonCode::as_str),
                );
                wd.code = edge.reason_code().map(|c| c.as_str().to_string());
                if let Some(ev) = edge.evidence().first() {
                    wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
                    wd.line = Some(ev.span.line());
                    wd.column = Some(ev.span.col());
                }
                unresolved_entries.push(wire_diag_to_unresolved(&wd));
                completeness_findings.push(wd);
            }
            let mut data = Map::new();
            data.insert("relationKind".to_string(), Value::String(edge_kind.to_string()));
            if let Some(q) = qualifier {
                data.insert("qualifier".to_string(), Value::String(q));
            }
            let entry = merged.entry(rel_id).or_insert_with(|| MergedEdge {
                rel_kind,
                from_wire_id: from_wire.clone(),
                to_wire_id: to_wire.clone(),
                label,
                data,
                evidence: BTreeSet::new(),
                worst_knowledge: edge.knowledge(),
            });
            for ev in edge.evidence() {
                entry
                    .evidence
                    .insert((ctx.analysis_to_project_rel(&ev.path), ev.span.line(), ev.span.col()));
            }
            entry.worst_knowledge = worse_knowledge(entry.worst_knowledge, edge.knowledge());
            continue;
        }

        let dp = dep_proj_by_edge
            .get(edge.id().as_str())
            .copied()
            .ok_or_else(|| {
                WireFailure::summary_only(
                    "internal error: Gradle dependency edge missing typed projection",
                )
            })?;
        let configuration = dp.config_name.clone();
        let target_request = dp.target_request;
        let scope = scope_label(dp.component_kind, dp.dep_role);

        if matches!(dp.origin, DepOrigin::ConventionPlugin { .. }) {
            has_convention_plugin_partial = true;
            let mut wd = WireDiagnostic::message("convention_plugin_dependency");
            wd.code = Some(ReasonCode::ConventionPluginPartial.as_str().to_string());
            if let Some(ev) = edge.evidence().first() {
                wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
                wd.line = Some(ev.span.line());
                wd.column = Some(ev.span.col());
            }
            unresolved_entries.push(wire_diag_to_unresolved(&wd));
            completeness_findings.push(wd);
        }

        if matches!(edge.knowledge(), Knowledge::Heuristic | Knowledge::Unresolved) {
            let mut wd = WireDiagnostic::message(
                edge.reason_code()
                    .map_or("non_exact_dependency", ReasonCode::as_str),
            );
            wd.code = edge.reason_code().map(|c| c.as_str().to_string());
            if let Some(ev) = edge.evidence().first() {
                wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
                wd.line = Some(ev.span.line());
                wd.column = Some(ev.span.col());
            }
            unresolved_entries.push(wire_diag_to_unresolved(&wd));
            completeness_findings.push(wd);
        }

        let rel_id = if target_request == TargetRequest::Default {
            format!(
                "depends-on:{}/{}/{}/{}/{}",
                pct_enc(from_build),
                pct_enc(from_path),
                pct_enc(to_build),
                pct_enc(to_path),
                pct_enc(&configuration)
            )
        } else {
            format!(
                "depends-on:{}/{}/{}/{}/{}/{}",
                pct_enc(from_build),
                pct_enc(from_path),
                pct_enc(to_build),
                pct_enc(to_path),
                pct_enc(&configuration),
                pct_enc(target_request.as_str())
            )
        };
        let label = match target_request {
            TargetRequest::Default => configuration.clone(),
            TargetRequest::TestFixtures => format!("{configuration} (testFixtures)"),
            TargetRequest::Platform => format!("{configuration} (platform)"),
            TargetRequest::EnforcedPlatform => format!("{configuration} (enforcedPlatform)"),
        };
        let mut data = Map::new();
        data.insert("configuration".to_string(), Value::String(configuration));
        data.insert("scope".to_string(), Value::String(scope.to_string()));
        data.insert(
            "targetRequest".to_string(),
            Value::String(target_request.as_str().to_string()),
        );
        let entry = merged.entry(rel_id).or_insert_with(|| MergedEdge {
            rel_kind: "depends-on",
            from_wire_id: from_wire.clone(),
            to_wire_id: to_wire.clone(),
            label,
            data,
            evidence: BTreeSet::new(),
            worst_knowledge: edge.knowledge(),
        });
        for ev in edge.evidence() {
            entry
                .evidence
                .insert((ctx.analysis_to_project_rel(&ev.path), ev.span.line(), ev.span.col()));
        }
        entry.worst_knowledge = worse_knowledge(entry.worst_knowledge, edge.knowledge());
    }

    // Deduplicate completeness findings BEFORE capping warnings or checking strictness so
    // strict failures and `metadata.unresolved` share the exact same deduplicated ledger.
    let deduped_unresolved = dedup_unresolved_entries(unresolved_entries);
    let mut seen_wd: BTreeSet<(String, String, u32, u32, String)> = BTreeSet::new();
    let deduped_findings: Vec<WireDiagnostic> = completeness_findings
        .into_iter()
        .filter(|wd| {
            seen_wd.insert((
                wd.code.clone().unwrap_or_default(),
                wd.path.clone().unwrap_or_default(),
                wd.line.unwrap_or(0),
                wd.column.unwrap_or(0),
                wd.message.clone(),
            ))
        })
        .collect();

    // Unified completeness decision: strict fails on ANY finding; exploration marks `partial`.
    let is_incomplete = !deduped_findings.is_empty()
        || !deduped_unresolved.is_empty()
        || has_convention_plugin_partial;
    if ctx.completeness == Completeness::Strict && is_incomplete {
        let first = deduped_findings.first().cloned().unwrap_or_else(|| {
            WireDiagnostic::message("unresolved or convention-plugin Gradle declarations present")
        });
        let summary = if has_convention_plugin_partial {
            "strict Gradle extraction failed: convention plugins or unresolved dynamic declarations make module invariants incomplete; use android-gradle-modules-exploration without required negative rules"
        } else {
            "strict Gradle extraction failed: unresolved or dynamic dependency declarations present; use android-gradle-modules-exploration without required negative rules"
        };
        return Err(
            WireFailure::with_first(summary, first).with_warnings(cap_warnings(deduped_findings))
        );
    }

    let mut relationships: Vec<WireRelationship> = Vec::with_capacity(merged.len());
    for (rel_id, me) in merged {
        let evidence = me
            .evidence
            .into_iter()
            .map(|(source, line, column)| WireEvidence {
                kind: "file",
                source,
                location: Some(WireLocation {
                    line,
                    column: Some(column),
                }),
            })
            .collect();
        relationships.push(WireRelationship {
            id: rel_id,
            kind: me.rel_kind.to_string(),
            from: me.from_wire_id,
            to: me.to_wire_id,
            label: Some(me.label),
            label_format: Some("code"),
            data: me.data,
            evidence,
            confidence: Some(ProjectionsContext::confidence_for(me.worst_knowledge)),
        });
    }

    entities.sort_by(|a, b| a.id.cmp(&b.id));
    relationships.sort_by(|a, b| a.id.cmp(&b.id));

    let mut metadata = Map::new();
    metadata.insert(
        "includedBuilds".to_string(),
        Value::Array(included_builds.into_values().collect()),
    );
    metadata.insert(
        "coverage".to_string(),
        Value::String(if is_incomplete {
            "partial".to_string()
        } else {
            "complete-static".to_string()
        }),
    );
    metadata.insert(
        "completeness".to_string(),
        Value::String(ctx.completeness.as_str().to_string()),
    );
    if !deduped_unresolved.is_empty() {
        metadata.insert("unresolved".to_string(), Value::Array(deduped_unresolved));
    }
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

/// Deduplicates repeated unresolved entries emitted from `unresolved_ref` + `diagnostic` + `edge`
/// at the exact same `(code, source, line, column)` site while keeping distinct reasons intact.
fn dedup_unresolved_entries(entries: Vec<Value>) -> Vec<Value> {
    let key_of = |v: &Value| -> (String, String, i64, i64, String) {
        (
            v.get("code").and_then(Value::as_str).unwrap_or("").to_string(),
            v.get("source").and_then(Value::as_str).unwrap_or("").to_string(),
            v.get("line").and_then(Value::as_i64).unwrap_or(-1),
            v.get("column").and_then(Value::as_i64).unwrap_or(-1),
            v.get("reason").and_then(Value::as_str).unwrap_or("").to_string(),
        )
    };
    let mut has_specific: BTreeSet<(String, String, i64, i64)> = BTreeSet::new();
    for v in &entries {
        let (code, src, line, col, reason) = key_of(v);
        if !reason.is_empty() && reason != code {
            has_specific.insert((code, src, line, col));
        }
    }
    let mut seen: BTreeSet<(String, String, i64, i64, String)> = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for v in entries {
        let k = key_of(&v);
        if k.4 == k.0 && has_specific.contains(&(k.0.clone(), k.1.clone(), k.2, k.3)) {
            continue;
        }
        if seen.insert(k) {
            out.push(v);
        }
    }
    out
}

/// Exact Gradle plugin ID classification (never substring guesses like `contains("application")`).
fn infer_plugin_kind(module: &GradleModuleContext) -> &'static str {
    let prefix = analysis::id::PluginId::PREFIX;
    let mut is_android_app = false;
    let mut is_android_lib = false;
    let mut is_android_test = false;
    let mut is_kmp = false;
    let mut is_gradle_plugin = false;
    let mut is_jvm = false;
    for pid in &module.applied_plugins {
        let raw = pid.as_str().strip_prefix(prefix).unwrap_or(pid.as_str());
        match raw {
            "com.android.application" => is_android_app = true,
            "com.android.library" | "com.android.dynamic-feature" => is_android_lib = true,
            "com.android.test" => is_android_test = true,
            "org.jetbrains.kotlin.multiplatform" => is_kmp = true,
            "java-gradle-plugin" | "org.gradle.kotlin.kotlin-dsl" => is_gradle_plugin = true,
            "org.jetbrains.kotlin.jvm" | "java-library" | "java" | "application" => is_jvm = true,
            _ => {}
        }
    }
    if is_android_app {
        "android-app"
    } else if is_android_lib {
        "android-library"
    } else if is_android_test {
        "android-test"
    } else if is_kmp {
        "kmp"
    } else if is_gradle_plugin {
        "gradle-plugin"
    } else if is_jvm {
        "jvm-library"
    } else {
        "other"
    }
}

fn scope_label(component: ComponentKind, role: DepRole) -> &'static str {
    if matches!(
        component,
        ComponentKind::UnitTest
            | ComponentKind::AndroidTest
            | ComponentKind::TestFixtures
            | ComponentKind::ScreenshotTest
    ) {
        return "test";
    }
    match role {
        DepRole::Api | DepRole::CompileOnlyApi => "api",
        DepRole::Implementation => "implementation",
        DepRole::CompileOnly => "compile-only",
        DepRole::RuntimeOnly => "runtime-only",
        DepRole::Processor => "processor",
        DepRole::NonRuntime => "other",
        _ => "other",
    }
}

fn worse_knowledge(a: Knowledge, b: Knowledge) -> Knowledge {
    use Knowledge::{Declared, Derived, Heuristic, Unresolved};
    match (a, b) {
        (Unresolved, _) | (_, Unresolved) => Unresolved,
        (Heuristic, _) | (_, Heuristic) => Heuristic,
        (Derived, _) | (_, Derived) => Derived,
        (Declared, Declared) => Declared,
    }
}

fn wire_diag_to_unresolved(wd: &WireDiagnostic) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "code".to_string(),
        Value::String(wd.code.clone().unwrap_or_else(|| "UNRESOLVED_SYMBOL".to_string())),
    );
    obj.insert("reason".to_string(), Value::String(wd.message.clone()));
    if let Some(ref p) = wd.path {
        obj.insert("source".to_string(), Value::String(p.clone()));
    }
    if let Some(l) = wd.line {
        obj.insert("line".to_string(), Value::from(l));
    }
    if let Some(c) = wd.column {
        obj.insert("column".to_string(), Value::from(c));
    }
    Value::Object(obj)
}
