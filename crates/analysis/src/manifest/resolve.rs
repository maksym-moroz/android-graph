//! Phase B Manifest resolver: source-set attribution, namespace resolution, and canonical graph emission.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::contracts::{
    DomainKind, DomainOutput, DomainProjections, EdgeRecord, IntrinsicFile, NodeRecord,
    ParserKind, ResolutionOptions,
};
use crate::id::{
    DiagnosticId, EdgeId, ManifestComponentId, ManifestFileId, ManifestIntentFilterId,
    ManifestMergeDirectiveId, ModuleId, NodeId, PermissionId,
};
use crate::model::gradle::GradleContextFacts;
use crate::model::manifest::{
    BooleanDeclaration, ChildDirective, DataElement, IntentFilter, ManifestApplication,
    ManifestComponent, ManifestComponentKind, ManifestComponentProjection, ManifestFileFacts,
    ManifestFileProjection, ManifestNamespaceObservation, ManifestProjections,
    ManifestSrcFileObservation, ManifestUsesPermission, MergerDirectives, NamespaceEvidence,
    NamespaceResolution, ParentRemovalDirective, SourceSetRegistration,
    SourceSetRegistrationOrigin, StringAttribute,
};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, DiagnosticValue, Evidence,
    Knowledge, ReasonCode, Span,
};
use crate::source::{
    DeclaredPathKind, DeclaredResolutionOutcome, RepoInventory, RepoPath, ResolutionOutcome,
};

use super::xml::{contains_placeholder, has_merger_directives};

const MAX_GRAPH_EXPANSION_BYTES: usize = 16 * 1024 * 1024;

const KNOWN_CONVENTIONAL_SOURCE_SETS: &[&str] = &[
    "main",
    "androidMain",
    "debug",
    "release",
    "test",
    "androidTest",
    "androidUnitTest",
    "androidInstrumentedTest",
    "androidDeviceTest",
];

#[derive(Serialize)]
struct ManifestNodeSemantic<'a> {
    path: &'a str,
    physical_module_dir: Option<&'a str>,
    source_directory: Option<&'a str>,
    registered_source_sets: &'a [SourceSetRegistration],
    has_unresolved_source_set_config: bool,
    namespace: &'a NamespaceEvidence,
    application: Option<&'a ManifestApplication>,
    uses_permissions: &'a [ManifestUsesPermission],
    top_level_directives: &'a [ChildDirective],
}

#[derive(Serialize)]
struct ComponentNodeSemantic<'a> {
    manifest_path: &'a str,
    component_kind: &'a str,
    declared_name: &'a str,
    resolved_fqcn: Option<&'a str>,
    target_activity: Option<&'a str>,
    declared_exported: &'a BooleanDeclaration,
    declared_enabled: &'a BooleanDeclaration,
    permission: &'a StringAttribute,
    read_permission: &'a StringAttribute,
    write_permission: &'a StringAttribute,
    authorities: &'a [String],
    grant_uri_permissions: &'a BooleanDeclaration,
    merger: &'a MergerDirectives,
    parent_directive: Option<ParentRemovalDirective>,
    child_directives: &'a [ChildDirective],
}

#[derive(Serialize)]
struct IntentFilterNodeSemantic<'a> {
    ordinal: usize,
    filter: &'a IntentFilter,
}

#[derive(Serialize)]
struct PermissionNodeSemantic<'a> {
    name: &'a str,
    is_placeholder: bool,
    is_resource: bool,
    declaration_kinds: Vec<&'static str>,
}

#[derive(Serialize)]
struct MergeDirectiveNodeSemantic<'a> {
    element_kind: &'a str,
    element_name: Option<&'a str>,
    merger: &'a MergerDirectives,
}

#[derive(Serialize)]
struct DeclaresComponentEdgeSemantic {
    component_kind: &'static str,
}

#[derive(Serialize)]
struct AliasesActivityEdgeSemantic {
    match_basis: &'static str,
}

#[derive(Default)]
struct NormalizedNsContext {
    literals: BTreeSet<String>,
    any_dynamic_or_invalid: bool,
    has_any_obs: bool,
}

struct BuildScriptEntry<'a> {
    path: &'a RepoPath,
    src_files: &'a [ManifestSrcFileObservation],
    main_ns: NormalizedNsContext,
    test_ns: NormalizedNsContext,
}

impl<'a> BuildScriptEntry<'a> {
    fn from_facts(
        path: &'a RepoPath,
        namespaces: &[ManifestNamespaceObservation],
        src_files: &'a [ManifestSrcFileObservation],
    ) -> Self {
        let mut main_ns = NormalizedNsContext::default();
        let mut test_ns = NormalizedNsContext::default();
        for obs in namespaces {
            let slot = if obs.is_test_namespace {
                &mut test_ns
            } else {
                &mut main_ns
            };
            slot.has_any_obs = true;
            if obs.is_dynamic_or_conditional || obs.namespace.is_none() {
                slot.any_dynamic_or_invalid = true;
            } else if let Some(ns) = &obs.namespace {
                if is_valid_non_symbolic_package_name(ns) {
                    slot.literals.insert(ns.clone());
                } else {
                    slot.any_dynamic_or_invalid = true;
                }
            }
        }
        Self {
            path,
            src_files,
            main_ns,
            test_ns,
        }
    }
}

struct PendingPermission {
    label: String,
    declaration_kinds: BTreeSet<&'static str>,
    is_placeholder: bool,
    is_resource: bool,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    evidence: Vec<Evidence>,
}

struct IndexedComponent<'a> {
    comp: &'a ManifestComponent,
    node_id: ManifestComponentId,
    doc_index: usize,
    has_duplicate_sibling: bool,
}

pub fn resolve_manifests(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &ManifestFileFacts)],
    inv: &RepoInventory,
    gradle: &GradleContextFacts,
    _opts: &ResolutionOptions,
) -> DomainOutput {
    let mut nodes: Vec<NodeRecord> = Vec::new();
    let mut edges: Vec<EdgeRecord> = Vec::new();
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut manifest_file_projections: Vec<ManifestFileProjection> = Vec::new();
    let mut manifest_component_projections: Vec<ManifestComponentProjection> = Vec::new();
    let mut permissions_acc: BTreeMap<PermissionId, PendingPermission> = BTreeMap::new();
    let mut diag_ords: BTreeMap<(ReasonCode, String), usize> = BTreeMap::new();
    // Deduplicate placeholder diagnostics by `(path, related_node_id, field)` so repeated
    // children lacking distinct locations cannot multiply component-ID strings.
    let mut seen_placeholders: BTreeSet<(String, Option<String>, &'static str)> = BTreeSet::new();

    // 1. Index Gradle module build scripts.
    // Explicit `gradle.modules` `build_script` mappings ALWAYS take precedence over
    // conventional `build.gradle.kts` / `build.gradle` discovery in the same directory.
    let mut script_to_module: BTreeMap<RepoPath, ModuleId> = BTreeMap::new();
    let mut dir_to_module: BTreeMap<RepoPath, ModuleId> = BTreeMap::new();
    let mut explicit_module_scripts: BTreeSet<RepoPath> = BTreeSet::new();
    let mut explicit_module_dirs: BTreeSet<RepoPath> = BTreeSet::new();
    let mut build_dir_to_script: BTreeMap<RepoPath, RepoPath> = BTreeMap::new();

    for (mod_id, mctx) in &gradle.modules {
        if let Some(bs) = &mctx.build_script {
            script_to_module.insert(bs.clone(), mod_id.clone());
            explicit_module_scripts.insert(bs.clone());
        }
        if let Some(pd) = &mctx.project_dir {
            dir_to_module.insert(pd.clone(), mod_id.clone());
            if let Some(bs) = &mctx.build_script {
                explicit_module_dirs.insert(pd.clone());
                build_dir_to_script.insert(pd.clone(), bs.clone());
            }
        }
    }

    // Pass 1: discover conventional scripts ONLY for directories without an explicit module script.
    for (file, _) in facts {
        if matches!(
            file.parser_kind,
            ParserKind::GradleKts | ParserKind::GradleGroovy
        ) && is_module_build_script(&file.path)
        {
            let dir = file.path.parent().unwrap_or_else(RepoPath::root);
            if !explicit_module_dirs.contains(&dir) {
                register_preferred_build_script(&mut build_dir_to_script, dir, file.path.clone());
            }
        }
    }
    for df in &inv.files {
        if matches!(
            df.parser_kind,
            ParserKind::GradleKts | ParserKind::GradleGroovy
        ) && is_module_build_script(&df.path)
        {
            let dir = df.path.parent().unwrap_or_else(RepoPath::root);
            if !explicit_module_dirs.contains(&dir) {
                register_preferred_build_script(&mut build_dir_to_script, dir, df.path.clone());
            }
        }
    }

    // Pass 2: accept ONLY selected module build scripts or explicit Gradle-mapped scripts.
    let selected_scripts: BTreeSet<RepoPath> = build_dir_to_script
        .values()
        .cloned()
        .chain(explicit_module_scripts.iter().cloned())
        .collect();

    let mut build_scripts: BTreeMap<RepoPath, BuildScriptEntry<'_>> = BTreeMap::new();
    for (file, mf) in facts {
        if !matches!(
            file.parser_kind,
            ParserKind::GradleKts | ParserKind::GradleGroovy
        ) {
            continue;
        }
        if !selected_scripts.contains(&file.path) {
            continue;
        }
        build_scripts.insert(
            file.path.clone(),
            BuildScriptEntry::from_facts(
                &file.path,
                &mf.gradle_namespaces,
                &mf.gradle_src_files,
            ),
        );
    }

    // 2. Index declared `manifest.srcFile(...)` resolutions strictly from `inv.declared_resolutions`.
    let mut declared_lookup: BTreeMap<(RepoPath, [u8; 32]), Vec<RepoPath>> = BTreeMap::new();
    for dr in &inv.declared_resolutions {
        if dr.kind == DeclaredPathKind::ManifestSrcFile
            && matches!(
                dr.outcome,
                DeclaredResolutionOutcome::Resolved(
                    ResolutionOutcome::RegularFile | ResolutionOutcome::SymlinkInRepo
                )
            )
            && let Some(resolved) = &dr.resolved_path
        {
            declared_lookup
                .entry((dr.base.clone(), dr.literal_sha256))
                .or_default()
                .push(resolved.clone());
        }
    }

    let mut explicit_regs_by_path: BTreeMap<RepoPath, Vec<SourceSetRegistration>> = BTreeMap::new();
    let mut explicit_or_dynamic_overrides: BTreeSet<(RepoPath, String)> = BTreeSet::new();
    let mut unresolved_src_file_owners: BTreeSet<(RepoPath, String)> = BTreeSet::new();
    let mut unresolved_src_file_build_files: BTreeSet<RepoPath> = BTreeSet::new();

    for entry in build_scripts.values() {
        let owner_module_id = lookup_owner_module(entry.path, &script_to_module, &dir_to_module);
        for obs in entry.src_files {
            if obs.source_set_name.is_empty() {
                // Dynamic/collection receiver (`configureEach`, `getByName(var)`):
                // mark owner build file unresolved without fabricating a source-set name.
                unresolved_src_file_build_files.insert(entry.path.clone());
                continue;
            }

            explicit_or_dynamic_overrides
                .insert((entry.path.clone(), obs.source_set_name.clone()));

            if obs.is_dynamic_or_conditional || obs.target_literal.is_none() {
                // Conditional or dynamic observation suppresses conventional attribution
                // and marks unresolved; NEVER emits a certain explicit registration.
                unresolved_src_file_owners
                    .insert((entry.path.clone(), obs.source_set_name.clone()));
                continue;
            }

            if let Some(lit) = &obs.target_literal {
                let key = (entry.path.clone(), lit.literal_sha256());
                match declared_lookup.get(&key) {
                    Some(targets) if !targets.is_empty() => {
                        for target in targets {
                            explicit_regs_by_path.entry(target.clone()).or_default().push(
                                SourceSetRegistration {
                                    owner_build_file: entry.path.clone(),
                                    owner_module_id: owner_module_id.clone(),
                                    source_set_name: obs.source_set_name.clone(),
                                    origin: SourceSetRegistrationOrigin::ManifestSrcFile,
                                },
                            );
                        }
                    }
                    _ => {
                        // Unconditional literal whose resolution is missing/invalid/escaping/out-of-scope.
                        unresolved_src_file_owners
                            .insert((entry.path.clone(), obs.source_set_name.clone()));
                    }
                }
            }
        }
    }

    // Merge registrations synthesized by `gradle::resolve`.
    // Imported `Conventional` entries are treated as candidates subject to the exact same
    // override suppression rule as locally derived conventional registrations.
    let mut imported_conventional_by_path: BTreeMap<RepoPath, Vec<SourceSetRegistration>> =
        BTreeMap::new();
    for (target_path, regs) in &gradle.source_set_registrations {
        for reg in regs {
            match reg.origin {
                SourceSetRegistrationOrigin::ManifestSrcFile => {
                    explicit_or_dynamic_overrides
                        .insert((reg.owner_build_file.clone(), reg.source_set_name.clone()));
                    explicit_regs_by_path
                        .entry(target_path.clone())
                        .or_default()
                        .push(reg.clone());
                }
                SourceSetRegistrationOrigin::Conventional => {
                    imported_conventional_by_path
                        .entry(target_path.clone())
                        .or_default()
                        .push(reg.clone());
                }
            }
        }
    }

    for regs in explicit_regs_by_path.values_mut() {
        regs.sort();
        regs.dedup();
    }

    // 3. Include ALL `ParserKind::Xml` files (matching Phase A's contract so empty conditional
    // nonstandard manifests remain discoverable regardless of XML contents).
    let mut manifest_files: Vec<(&IntrinsicFile, &ManifestFileFacts)> = facts
        .iter()
        .copied()
        .filter(|(file, _)| file.parser_kind == ParserKind::Xml)
        .collect();
    manifest_files.sort_by(|a, b| a.0.path.as_str().as_bytes().cmp(b.0.path.as_str().as_bytes()));

    // 4. Resolve each manifest file.
    for (file, mf) in manifest_files {
        let manifest_id = match ManifestFileId::try_new(file.path.as_str()) {
            Ok(id) => id,
            Err(_) => continue,
        };

        let physical_module_dir =
            find_physical_module_dir(&file.path, &build_dir_to_script, &dir_to_module);
        let owner_build_file = physical_module_dir
            .as_ref()
            .and_then(|pd| build_dir_to_script.get(pd))
            .cloned();
        let source_directory = physical_module_dir
            .as_ref()
            .and_then(|pd| extract_source_directory(&file.path, pd));

        let mut registered_source_sets = explicit_regs_by_path
            .get(&file.path)
            .cloned()
            .unwrap_or_default();

        let has_explicit_for_path = registered_source_sets
            .iter()
            .any(|r| r.origin == SourceSetRegistrationOrigin::ManifestSrcFile);

        let has_override = match (&owner_build_file, &source_directory) {
            (Some(bf), Some(sd)) => {
                explicit_or_dynamic_overrides.contains(&(bf.clone(), sd.clone()))
            }
            _ => false,
        };

        let allow_conventional = match (&owner_build_file, &source_directory) {
            (Some(_), Some(sd)) => {
                !has_override
                    && (KNOWN_CONVENTIONAL_SOURCE_SETS.contains(&sd.as_str())
                        || !has_explicit_for_path)
            }
            _ => false,
        };

        if allow_conventional
            && let (Some(bf), Some(sd)) = (&owner_build_file, &source_directory)
        {
            let owner_mod = lookup_owner_module(bf, &script_to_module, &dir_to_module);
            registered_source_sets.push(SourceSetRegistration {
                owner_build_file: bf.clone(),
                owner_module_id: owner_mod,
                source_set_name: sd.clone(),
                origin: SourceSetRegistrationOrigin::Conventional,
            });
        }

        if let Some(candidates) = imported_conventional_by_path.get(&file.path) {
            for cand in candidates {
                let overridden = explicit_or_dynamic_overrides
                    .contains(&(cand.owner_build_file.clone(), cand.source_set_name.clone()));
                let allowed = !overridden
                    && (KNOWN_CONVENTIONAL_SOURCE_SETS.contains(&cand.source_set_name.as_str())
                        || !has_explicit_for_path);
                if allowed {
                    registered_source_sets.push(cand.clone());
                }
            }
        }

        registered_source_sets.sort();
        registered_source_sets.dedup();

        // Scope BOTH physical-owner unresolved fallbacks strictly to actual registrations
        // (or to the physical owner ONLY when no registrations exist).
        let mut has_unresolved_source_set_config = registered_source_sets.iter().any(|r| {
            unresolved_src_file_owners
                .contains(&(r.owner_build_file.clone(), r.source_set_name.clone()))
                || unresolved_src_file_build_files.contains(&r.owner_build_file)
        });
        if !has_unresolved_source_set_config
            && registered_source_sets.is_empty()
            && let Some(bf) = &owner_build_file
        {
            if unresolved_src_file_build_files.contains(bf) {
                has_unresolved_source_set_config = true;
            } else if let Some(sd) = &source_directory
                && unresolved_src_file_owners.contains(&(bf.clone(), sd.clone()))
            {
                has_unresolved_source_set_config = true;
            }
        }

        let (namespace, obs_bytes_est) = resolve_namespace_bounded(
            &registered_source_sets,
            owner_build_file.as_ref(),
            source_directory.as_deref(),
            mf.manifest_package.as_deref(),
            &build_scripts,
            MAX_GRAPH_EXPANSION_BYTES,
        );

        let file_point = Span::point(1, 1).expect("1:1 is valid");

        // Strictly independent per-file expansion budget check executed BEFORE emitting any
        // node-referencing diagnostics, nodes, or projections (guarantees zero dangling FKs
        // and zero filename-order-dependent eviction).
        let ns_len = namespace
            .resolution
            .resolved_value()
            .map_or(0, str::len)
            .max(mf.manifest_package.as_ref().map_or(0, String::len));
        let has_alias = mf
            .components
            .iter()
            .any(|c| c.component_kind == ManifestComponentKind::ActivityAlias);
        let est_file_expansion: usize = mf.components.iter().fold(obs_bytes_est, |acc, comp| {
            let enc_name_est = comp.declared_name.len().saturating_mul(3);
            let comp_id_est = manifest_id.as_str().len().saturating_mul(3)
                + comp.component_kind.as_str().len()
                + enc_name_est
                + 16;
            // `resolved_fqcn` + semantic JSON copy + optional qualified alias lookup key.
            let fqcn_copies = if has_alias { 3usize } else { 2usize };
            let fqcn_est = ns_len
                .saturating_add(comp.declared_name.len())
                .saturating_add(1)
                .saturating_mul(fqcn_copies);
            let comp_bytes = comp_id_est.saturating_mul(2) + comp.declared_name.len() + fqcn_est + 64;
            // `ManifestIntentFilterId::new` percent-encodes an ALREADY encoded component ID (`%` -> `%25`).
            let filter_id_est = comp_id_est.saturating_mul(3).saturating_add(16);
            let filter_bytes = comp.intent_filters.len().saturating_mul(
                filter_id_est
                    .saturating_add(comp.declared_name.len())
                    .saturating_add(32),
            );
            acc.saturating_add(comp_bytes).saturating_add(filter_bytes)
        });
        if est_file_expansion > MAX_GRAPH_EXPANSION_BYTES {
            push_manifest_diag(
                &mut diagnostics,
                &mut diag_ords,
                file.path.clone(),
                file_point,
                ReasonCode::MalformedInput,
                DiagnosticSeverity::Error,
                "manifest_graph_expansion_limit_exceeded",
                None,
                BTreeMap::new(),
            );
            continue;
        }

        if mf.manifest_package.as_deref().is_some_and(contains_placeholder) {
            push_placeholder_diag(
                &mut diagnostics,
                &mut diag_ords,
                &mut seen_placeholders,
                &file.path,
                file_point,
                Some(manifest_id.as_node_id()),
                "manifest_package",
            );
        }

        match &namespace.resolution {
            NamespaceResolution::Conflict => {
                push_manifest_diag(
                    &mut diagnostics,
                    &mut diag_ords,
                    file.path.clone(),
                    file_point,
                    ReasonCode::MalformedInput,
                    DiagnosticSeverity::Warning,
                    "manifest_namespace_conflict",
                    Some(manifest_id.as_node_id()),
                    BTreeMap::new(),
                );
            }
            NamespaceResolution::AmbiguousMultiple => {
                push_manifest_diag(
                    &mut diagnostics,
                    &mut diag_ords,
                    file.path.clone(),
                    file_point,
                    ReasonCode::AmbiguousBinding,
                    DiagnosticSeverity::Warning,
                    "manifest_namespace_ambiguous",
                    Some(manifest_id.as_node_id()),
                    BTreeMap::new(),
                );
            }
            _ => {}
        }

        // Emit `android.manifest` node with full semantic payload (excluding spans and secret values).
        if let Ok(node) = NodeRecord::new_source_backed(
            manifest_id.as_node_id(),
            DomainKind::Manifest,
            "android-manifest",
            file.path.as_str(),
            Knowledge::Declared,
            None,
            None,
            &ManifestNodeSemantic {
                path: file.path.as_str(),
                physical_module_dir: physical_module_dir.as_ref().map(|p| p.as_str()),
                source_directory: source_directory.as_deref(),
                registered_source_sets: &registered_source_sets,
                has_unresolved_source_set_config,
                namespace: &namespace,
                application: mf.application.as_ref(),
                uses_permissions: &mf.uses_permissions,
                top_level_directives: &mf.top_level_directives,
            },
            vec![Evidence {
                path: file.path.clone(),
                span: file_point,
                snippet_role: "manifest".to_string(),
            }],
        ) {
            nodes.push(node);
        }

        manifest_file_projections.push(ManifestFileProjection {
            node_id: manifest_id.clone(),
            path: file.path.clone(),
            physical_module_dir,
            source_directory,
            registered_source_sets,
            has_unresolved_source_set_config,
            namespace: namespace.clone(),
            application: mf.application.clone(),
            uses_permissions: mf.uses_permissions.clone(),
            top_level_directives: mf.top_level_directives.clone(),
        });

        let mut merge_dir_ord = 0usize;

        // Emit `<uses-permission>` / `<uses-permission-sdk-23>` permission, placeholder & merger nodes.
        for up in &mf.uses_permissions {
            let decl_kind = match up.tag.as_str() {
                "uses-permission-sdk-23" => "uses-permission-sdk-23",
                _ => "uses-permission",
            };
            record_permission_attr(
                &mut permissions_acc,
                &mut diagnostics,
                &mut diag_ords,
                &mut seen_placeholders,
                &file.path,
                file_point,
                &up.name,
                decl_kind,
            );
            if up.max_sdk_version.as_deref().is_some_and(contains_placeholder) {
                push_placeholder_diag(
                    &mut diagnostics,
                    &mut diag_ords,
                    &mut seen_placeholders,
                    &file.path,
                    file_point,
                    Some(manifest_id.as_node_id()),
                    "uses_permission_max_sdk",
                );
            }
            if up
                .uses_permission_flags
                .iter()
                .any(|f| contains_placeholder(f))
            {
                push_placeholder_diag(
                    &mut diagnostics,
                    &mut diag_ords,
                    &mut seen_placeholders,
                    &file.path,
                    file_point,
                    Some(manifest_id.as_node_id()),
                    "uses_permission_flags",
                );
            }
            check_merger_placeholders(
                &up.merger,
                &file.path,
                file_point,
                Some(manifest_id.as_node_id()),
                &mut diagnostics,
                &mut diag_ords,
                &mut seen_placeholders,
            );
            emit_merge_directive_node(
                &mut nodes,
                &manifest_id,
                &file.path,
                file_point,
                &up.tag,
                string_attr_display(&up.name),
                &up.merger,
                &mut merge_dir_ord,
            );
        }

        // Emit `<permission>` / `<permission-group>` / top-level directives.
        for dir in &mf.top_level_directives {
            if (dir.tag == "permission" || dir.tag == "permission-group")
                && let Some(name) = &dir.name
            {
                let attr = super::xml::classify_string(Some(name.as_str()));
                let decl_kind = if dir.tag == "permission" {
                    "permission"
                } else {
                    "permission-group"
                };
                record_permission_attr(
                    &mut permissions_acc,
                    &mut diagnostics,
                    &mut diag_ords,
                    &mut seen_placeholders,
                    &file.path,
                    file_point,
                    &attr,
                    decl_kind,
                );
            } else if dir.name.as_deref().is_some_and(contains_placeholder) {
                push_placeholder_diag(
                    &mut diagnostics,
                    &mut diag_ords,
                    &mut seen_placeholders,
                    &file.path,
                    file_point,
                    Some(manifest_id.as_node_id()),
                    "directive_name",
                );
            }
            check_merger_placeholders(
                &dir.merger,
                &file.path,
                file_point,
                Some(manifest_id.as_node_id()),
                &mut diagnostics,
                &mut diag_ords,
                &mut seen_placeholders,
            );
            emit_merge_directive_node(
                &mut nodes,
                &manifest_id,
                &file.path,
                file_point,
                &dir.tag,
                dir.name.as_deref(),
                &dir.merger,
                &mut merge_dir_ord,
            );
        }

        // Emit `<application>` placeholder diagnostics and merger directives.
        if let Some(app) = &mf.application {
            check_application_placeholders(
                app,
                &file.path,
                file_point,
                &manifest_id.as_node_id(),
                &mut diagnostics,
                &mut diag_ords,
                &mut seen_placeholders,
            );
            emit_merge_directive_node(
                &mut nodes,
                &manifest_id,
                &file.path,
                file_point,
                "application",
                app.name.as_deref(),
                &app.merger,
                &mut merge_dir_ord,
            );
            for cd in &app.child_directives {
                if cd.name.as_deref().is_some_and(contains_placeholder) {
                    push_placeholder_diag(
                        &mut diagnostics,
                        &mut diag_ords,
                        &mut seen_placeholders,
                        &file.path,
                        file_point,
                        Some(manifest_id.as_node_id()),
                        "child_directive_name",
                    );
                }
                check_merger_placeholders(
                    &cd.merger,
                    &file.path,
                    file_point,
                    Some(manifest_id.as_node_id()),
                    &mut diagnostics,
                    &mut diag_ords,
                    &mut seen_placeholders,
                );
                emit_child_directive_node(
                    &mut nodes,
                    &manifest_id,
                    &file.path,
                    file_point,
                    cd,
                    &mut merge_dir_ord,
                );
            }
        }

        // Count duplicate `(component_kind, declared_name)` siblings across the file.
        let mut sibling_totals: BTreeMap<(ManifestComponentKind, &str), usize> = BTreeMap::new();
        for comp in &mf.components {
            *sibling_totals
                .entry((comp.component_kind, comp.declared_name.as_str()))
                .or_insert(0) += 1;
        }

        let mut sibling_seen: BTreeMap<(ManifestComponentKind, &str), usize> = BTreeMap::new();
        let mut indexed_components: Vec<IndexedComponent<'_>> =
            Vec::with_capacity(mf.components.len());

        for (doc_index, comp) in mf.components.iter().enumerate() {
            let key = (comp.component_kind, comp.declared_name.as_str());
            let ord = sibling_seen.entry(key).or_insert(0);
            let sibling_ordinal = *ord;
            *ord += 1;
            let has_duplicate_sibling = sibling_totals.get(&key).copied().unwrap_or(0) > 1;

            let comp_id = ManifestComponentId::new(
                &manifest_id,
                comp.component_kind.as_str(),
                &comp.declared_name,
                sibling_ordinal,
            );

            if has_duplicate_sibling && sibling_ordinal == 0 {
                push_manifest_diag(
                    &mut diagnostics,
                    &mut diag_ords,
                    file.path.clone(),
                    comp.span,
                    ReasonCode::DuplicateDeclaration,
                    DiagnosticSeverity::Warning,
                    "manifest_duplicate_component",
                    Some(comp_id.as_node_id()),
                    BTreeMap::new(),
                );
            }

            let resolved_fqcn = resolve_component_fqcn(&comp.declared_name, &namespace.resolution);

            if let Ok(node) = NodeRecord::new_source_backed(
                comp_id.as_node_id(),
                DomainKind::Manifest,
                "android-component",
                comp.declared_name.as_str(),
                Knowledge::Declared,
                None,
                None,
                &ComponentNodeSemantic {
                    manifest_path: file.path.as_str(),
                    component_kind: comp.component_kind.as_str(),
                    declared_name: comp.declared_name.as_str(),
                    resolved_fqcn: resolved_fqcn.as_deref(),
                    target_activity: comp.target_activity.as_deref(),
                    declared_exported: &comp.declared_exported,
                    declared_enabled: &comp.declared_enabled,
                    permission: &comp.permission,
                    read_permission: &comp.read_permission,
                    write_permission: &comp.write_permission,
                    authorities: &comp.authorities,
                    grant_uri_permissions: &comp.grant_uri_permissions,
                    merger: &comp.merger,
                    parent_directive: comp.parent_directive,
                    child_directives: &comp.child_directives,
                },
                vec![Evidence {
                    path: file.path.clone(),
                    span: comp.span,
                    snippet_role: "component".to_string(),
                }],
            ) {
                nodes.push(node);
            }

            let declares_edge_id = EdgeId::new(
                "declares-component",
                &manifest_id.as_node_id(),
                &comp_id.as_node_id(),
                "",
            );
            if let Ok(edge) = EdgeRecord::new_source_backed(
                declares_edge_id,
                DomainKind::Manifest,
                "declares-component",
                manifest_id.as_node_id(),
                comp_id.as_node_id(),
                Knowledge::Declared,
                None,
                None,
                &DeclaresComponentEdgeSemantic {
                    component_kind: comp.component_kind.as_str(),
                },
                vec![Evidence {
                    path: file.path.clone(),
                    span: comp.span,
                    snippet_role: "declares-component".to_string(),
                }],
            ) {
                edges.push(edge);
            }

            // Emit intent-filter nodes carrying the FULL `IntentFilter` semantic record
            // so `canonical_digest` captures every `<data>`, authority pair, action, category,
            // `relative_filter_groups` order, and merger directive.
            for (if_ord, filter) in comp.intent_filters.iter().enumerate() {
                let if_id = ManifestIntentFilterId::new(&comp_id, if_ord);
                if let Ok(node) = NodeRecord::new_source_backed(
                    if_id.as_node_id(),
                    DomainKind::Manifest,
                    "android-intent-filter",
                    format!("{}:if#{if_ord}", comp.declared_name),
                    Knowledge::Declared,
                    None,
                    None,
                    &IntentFilterNodeSemantic {
                        ordinal: if_ord,
                        filter,
                    },
                    vec![Evidence {
                        path: file.path.clone(),
                        span: comp.span,
                        snippet_role: "intent-filter".to_string(),
                    }],
                ) {
                    nodes.push(node);
                }
                emit_merge_directive_node(
                    &mut nodes,
                    &manifest_id,
                    &file.path,
                    comp.span,
                    "intent-filter",
                    Some(comp.declared_name.as_str()),
                    &filter.merger,
                    &mut merge_dir_ord,
                );
            }

            emit_merge_directive_node(
                &mut nodes,
                &manifest_id,
                &file.path,
                comp.span,
                comp.component_kind.as_str(),
                Some(comp.declared_name.as_str()),
                &comp.merger,
                &mut merge_dir_ord,
            );
            for cd in &comp.child_directives {
                emit_child_directive_node(
                    &mut nodes,
                    &manifest_id,
                    &file.path,
                    comp.span,
                    cd,
                    &mut merge_dir_ord,
                );
            }

            check_component_placeholders(
                comp,
                &file.path,
                &comp_id.as_node_id(),
                &mut diagnostics,
                &mut diag_ords,
                &mut seen_placeholders,
            );

            manifest_component_projections.push(ManifestComponentProjection {
                node_id: comp_id.clone(),
                manifest_file_id: manifest_id.clone(),
                component: comp.clone(),
                resolved_fqcn,
            });

            indexed_components.push(IndexedComponent {
                comp,
                node_id: comp_id,
                doc_index,
                has_duplicate_sibling,
            });
        }

        // 5. Emit `aliases-activity` edges using O(N) indexed uniqueness-before-ordering matching.
        emit_alias_edges(&indexed_components, &namespace, &file.path, &mut edges);
    }

    // 6. Emit deduplicated permission nodes preserving all distinct declaration kinds.
    for (perm_id, pending) in permissions_acc {
        let mut ev = pending.evidence;
        ev.sort();
        ev.dedup();
        let declaration_kinds: Vec<&'static str> =
            pending.declaration_kinds.into_iter().collect();
        if let Ok(node) = NodeRecord::new_source_backed(
            perm_id.as_node_id(),
            DomainKind::Manifest,
            "android-permission",
            pending.label.as_str(),
            pending.knowledge,
            pending.reason_code,
            None,
            &PermissionNodeSemantic {
                name: pending.label.as_str(),
                is_placeholder: pending.is_placeholder,
                is_resource: pending.is_resource,
                declaration_kinds,
            },
            ev,
        ) {
            nodes.push(node);
        }
    }

    nodes.sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    edges.sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
    diagnostics.sort();
    diagnostics.dedup();
    manifest_file_projections
        .sort_by(|a, b| a.path.as_str().as_bytes().cmp(b.path.as_str().as_bytes()));
    manifest_component_projections.sort_by(|a, b| a.node_id.as_str().cmp(b.node_id.as_str()));

    let out = DomainOutput {
        domain: DomainKind::Manifest,
        input_digest,
        nodes,
        edges,
        diagnostics,
        projections: DomainProjections::Manifest(ManifestProjections {
            files: manifest_file_projections,
            components: manifest_component_projections,
        }),
    };
    debug_assert!(
        out.validate().is_ok(),
        "manifest DomainOutput failed validation: {:?}",
        out.validate().err()
    );
    out
}

fn is_module_build_script(path: &RepoPath) -> bool {
    matches!(path.file_name(), Some("build.gradle.kts" | "build.gradle"))
}

fn register_preferred_build_script(
    map: &mut BTreeMap<RepoPath, RepoPath>,
    dir: RepoPath,
    path: RepoPath,
) {
    match map.get(&dir) {
        Some(existing) if existing.file_name() == Some("build.gradle.kts") => {}
        _ => {
            map.insert(dir, path);
        }
    }
}

fn lookup_owner_module(
    build_script: &RepoPath,
    script_to_module: &BTreeMap<RepoPath, ModuleId>,
    dir_to_module: &BTreeMap<RepoPath, ModuleId>,
) -> Option<ModuleId> {
    if let Some(id) = script_to_module.get(build_script) {
        return Some(id.clone());
    }
    let dir = build_script.parent().unwrap_or_else(RepoPath::root);
    dir_to_module.get(&dir).cloned()
}

fn find_physical_module_dir(
    manifest_path: &RepoPath,
    build_dir_to_script: &BTreeMap<RepoPath, RepoPath>,
    dir_to_module: &BTreeMap<RepoPath, ModuleId>,
) -> Option<RepoPath> {
    let mut cur = manifest_path.parent();
    while let Some(dir) = cur {
        if build_dir_to_script.contains_key(&dir) || dir_to_module.contains_key(&dir) {
            return Some(dir);
        }
        cur = dir.parent();
    }
    None
}

/// Returns `<name>` iff `manifest_path` equals `<physical_module_dir>/src/<name>/AndroidManifest.xml`.
fn extract_source_directory(manifest_path: &RepoPath, module_dir: &RepoPath) -> Option<String> {
    let prefix_segs: Vec<&str> = module_dir.segments().collect();
    let path_segs: Vec<&str> = manifest_path.segments().collect();
    if path_segs.len() != prefix_segs.len() + 3 {
        return None;
    }
    if &path_segs[..prefix_segs.len()] != prefix_segs.as_slice() {
        return None;
    }
    if path_segs[prefix_segs.len()] != "src"
        || path_segs[prefix_segs.len() + 2] != "AndroidManifest.xml"
    {
        return None;
    }
    Some(path_segs[prefix_segs.len() + 1].to_string())
}

fn resolve_namespace_bounded(
    registered_source_sets: &[SourceSetRegistration],
    fallback_build_file: Option<&RepoPath>,
    fallback_source_set: Option<&str>,
    manifest_package: Option<&str>,
    build_scripts: &BTreeMap<RepoPath, BuildScriptEntry<'_>>,
    max_obs_bytes: usize,
) -> (NamespaceEvidence, usize) {
    let mut owners: BTreeSet<(RepoPath, String)> = BTreeSet::new();
    if !registered_source_sets.is_empty() {
        for r in registered_source_sets {
            owners.insert((r.owner_build_file.clone(), r.source_set_name.clone()));
        }
    } else if let Some(bf) = fallback_build_file {
        owners.insert((bf.clone(), fallback_source_set.unwrap_or("main").to_string()));
    }

    let mut obs_bytes_est = 0usize;
    let mut obs_overflow = false;
    let mut observations: Vec<(RepoPath, String, Option<String>)> = Vec::new();
    let mut literal_values: BTreeSet<String> = BTreeSet::new();
    let mut any_dynamic_or_invalid = false;
    let mut owners_with_value = 0usize;
    let mut owners_missing_value = 0usize;

    for (owner_bf, ss_name) in &owners {
        let is_test = ss_name == "androidTest";
        let Some(entry) = build_scripts.get(owner_bf) else {
            owners_missing_value += 1;
            continue;
        };
        let state = if is_test {
            &entry.test_ns
        } else {
            &entry.main_ns
        };
        if !state.has_any_obs {
            owners_missing_value += 1;
            continue;
        }
        if state.any_dynamic_or_invalid {
            any_dynamic_or_invalid = true;
            obs_bytes_est = obs_bytes_est
                .saturating_add(owner_bf.as_str().len())
                .saturating_add(ss_name.len());
            if obs_bytes_est > max_obs_bytes {
                obs_overflow = true;
                break;
            }
            observations.push((owner_bf.clone(), ss_name.clone(), None));
        }
        if !state.literals.is_empty() {
            owners_with_value += 1;
            for ns in &state.literals {
                obs_bytes_est = obs_bytes_est
                    .saturating_add(owner_bf.as_str().len())
                    .saturating_add(ss_name.len())
                    .saturating_add(ns.len());
                if obs_bytes_est > max_obs_bytes {
                    obs_overflow = true;
                    break;
                }
                literal_values.insert(ns.clone());
                observations.push((owner_bf.clone(), ss_name.clone(), Some(ns.clone())));
            }
            if obs_overflow {
                break;
            }
        }
    }

    if obs_overflow {
        return (
            NamespaceEvidence {
                resolution: NamespaceResolution::AmbiguousMultiple,
                manifest_package: manifest_package.map(str::to_string),
                observations: Vec::new(),
            },
            obs_bytes_est,
        );
    }

    observations.sort();
    observations.dedup();

    let valid_manifest_pkg = manifest_package.filter(|p| is_valid_non_symbolic_package_name(p));

    let resolution = if any_dynamic_or_invalid || literal_values.len() > 1 {
        NamespaceResolution::AmbiguousMultiple
    } else if let Some(gradle_ns) = literal_values.iter().next() {
        // Every relevant owner must provide the same literal before resolving uniquely.
        if owners_missing_value > 0 && owners_with_value > 0 {
            NamespaceResolution::AmbiguousMultiple
        } else {
            match manifest_package {
                None => NamespaceResolution::ResolvedGradle(gradle_ns.clone()),
                Some(m_pkg) if valid_manifest_pkg == Some(m_pkg) && m_pkg == gradle_ns => {
                    NamespaceResolution::ResolvedAgreed(gradle_ns.clone())
                }
                Some(_) => NamespaceResolution::Conflict,
            }
        }
    } else if observations.is_empty() {
        match valid_manifest_pkg {
            Some(m_pkg) => NamespaceResolution::LegacyManifestOnly(m_pkg.to_string()),
            None => NamespaceResolution::Unresolved,
        }
    } else {
        NamespaceResolution::Unresolved
    };

    (
        NamespaceEvidence {
            resolution,
            manifest_package: manifest_package.map(str::to_string),
            observations,
        },
        obs_bytes_est,
    )
}

fn resolve_component_fqcn(declared_name: &str, ns: &NamespaceResolution) -> Option<String> {
    if !is_valid_non_symbolic_class_name(declared_name) {
        return None;
    }
    // A name containing `.` without a leading `.` is already fully qualified per Android rules.
    if declared_name.contains('.') && !declared_name.starts_with('.') {
        return Some(declared_name.to_string());
    }
    ns.resolved_value()
        .map(|pkg| qualify_class_name(declared_name, pkg))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AliasMatchBasis {
    NamespaceIndependent,
    GradleNamespace,
    LegacyNamespace,
}

impl AliasMatchBasis {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NamespaceIndependent => "namespace_independent",
            Self::GradleNamespace => "gradle_namespace",
            Self::LegacyNamespace => "legacy_namespace",
        }
    }
}

/// O(N) indexed alias matching preserving uniqueness-before-ordering across ALL `<activity>` tags.
fn emit_alias_edges(
    components: &[IndexedComponent<'_>],
    ns: &NamespaceEvidence,
    path: &RepoPath,
    edges: &mut Vec<EdgeRecord>,
) {
    // Avoid allocating any alias lookup indexes when the file contains no `<activity-alias>`.
    if !components
        .iter()
        .any(|c| c.comp.component_kind == ManifestComponentKind::ActivityAlias)
    {
        return;
    }
    let qualified_pkg: Option<(&str, AliasMatchBasis)> = match &ns.resolution {
        NamespaceResolution::ResolvedGradle(pkg) | NamespaceResolution::ResolvedAgreed(pkg) => {
            Some((pkg.as_str(), AliasMatchBasis::GradleNamespace))
        }
        NamespaceResolution::LegacyManifestOnly(pkg) => {
            Some((pkg.as_str(), AliasMatchBasis::LegacyNamespace))
        }
        NamespaceResolution::Conflict
        | NamespaceResolution::AmbiguousMultiple
        | NamespaceResolution::Unresolved => None,
    };

    // Map key -> (count, single_matching_activity_index)
    let mut by_rel_form: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut by_qualified: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    for (idx, item) in components.iter().enumerate() {
        if item.comp.component_kind != ManifestComponentKind::Activity {
            continue;
        }
        let raw = item.comp.declared_name.as_str();
        if !is_valid_non_symbolic_class_name(raw) {
            continue;
        }
        let rf = relative_form(raw).into_owned();
        by_rel_form
            .entry(rf)
            .and_modify(|(c, _)| *c += 1)
            .or_insert((1, idx));
        if let Some((pkg, _)) = qualified_pkg {
            let q = qualify_class_name(raw, pkg);
            by_qualified
                .entry(q)
                .and_modify(|(c, _)| *c += 1)
                .or_insert((1, idx));
        }
    }

    for alias in components {
        if alias.comp.component_kind != ManifestComponentKind::ActivityAlias {
            continue;
        }
        if is_removed_component(alias.comp) || alias.has_duplicate_sibling {
            continue;
        }
        let Some(target_name) = alias.comp.target_activity.as_deref() else {
            continue;
        };
        if !is_valid_non_symbolic_class_name(&alias.comp.declared_name)
            || !is_valid_non_symbolic_class_name(target_name)
        {
            continue;
        }

        // Check qualified equivalence class first when a namespace is available so
        // `MainActivity` + `com.example.MainActivity` co-declared yields ambiguity (count == 2),
        // never a false unique relative-form match!
        let (target_idx, basis) = if let Some((pkg, q_basis)) = qualified_pkg {
            let q_key = qualify_class_name(target_name, pkg);
            match by_qualified.get(&q_key).copied() {
                Some((1, idx)) => {
                    let act = &components[idx];
                    let effective_basis = if relative_form(target_name)
                        == relative_form(act.comp.declared_name.as_str())
                    {
                        AliasMatchBasis::NamespaceIndependent
                    } else {
                        q_basis
                    };
                    (idx, effective_basis)
                }
                _ => continue,
            }
        } else {
            let rf_key = relative_form(target_name);
            match by_rel_form.get(rf_key.as_ref()).copied() {
                Some((1, idx)) => (idx, AliasMatchBasis::NamespaceIndependent),
                _ => continue,
            }
        };

        let target = &components[target_idx];
        if is_removed_component(target.comp)
            || target.has_duplicate_sibling
            || target.doc_index >= alias.doc_index
        {
            continue;
        }

        let (knowledge, reason_code, reason_detail) = match basis {
            AliasMatchBasis::NamespaceIndependent | AliasMatchBasis::GradleNamespace => {
                (Knowledge::Derived, None, None)
            }
            AliasMatchBasis::LegacyNamespace => (
                Knowledge::Heuristic,
                Some(ReasonCode::VariantApplicabilityUnknown),
                Some("legacy_manifest_package_only".to_string()),
            ),
        };

        let edge_id = EdgeId::new(
            "aliases-activity",
            &alias.node_id.as_node_id(),
            &target.node_id.as_node_id(),
            "",
        );
        if let Ok(edge) = EdgeRecord::new_source_backed(
            edge_id,
            DomainKind::Manifest,
            "aliases-activity",
            alias.node_id.as_node_id(),
            target.node_id.as_node_id(),
            knowledge,
            reason_code,
            reason_detail,
            &AliasesActivityEdgeSemantic {
                match_basis: basis.as_str(),
            },
            vec![Evidence {
                path: path.clone(),
                span: alias.comp.span,
                snippet_role: "aliases-activity".to_string(),
            }],
        ) {
            edges.push(edge);
        }
    }
}

fn is_removed_component(comp: &ManifestComponent) -> bool {
    comp.merger.node.is_removal() || comp.parent_directive.is_some()
}

fn relative_form(name: &str) -> Cow<'_, str> {
    if name.contains('.') {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(format!(".{name}"))
    }
}

fn qualify_class_name(name: &str, pkg: &str) -> String {
    if name.starts_with('.') {
        format!("{pkg}{name}")
    } else if name.contains('.') {
        name.to_string()
    } else {
        format!("{pkg}.{name}")
    }
}

fn is_valid_non_symbolic_package_name(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.starts_with('.') || pkg.ends_with('.') || pkg.contains("${") {
        return false;
    }
    for seg in pkg.split('.') {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    true
}

fn is_valid_non_symbolic_class_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('@')
        || name.starts_with('?')
        || name.contains("${")
    {
        return false;
    }
    let body = name.strip_prefix('.').unwrap_or(name);
    if body.is_empty() {
        return false;
    }
    for seg in body.split('.') {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn record_permission_attr(
    acc: &mut BTreeMap<PermissionId, PendingPermission>,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ords: &mut BTreeMap<(ReasonCode, String), usize>,
    seen_placeholders: &mut BTreeSet<(String, Option<String>, &'static str)>,
    path: &RepoPath,
    span: Span,
    attr: &StringAttribute,
    decl_kind: &'static str,
) {
    let (id_input, label, is_placeholder, is_resource, knowledge, reason_code) = match attr {
        StringAttribute::Literal { value } if !value.is_empty() => (
            value.clone(),
            value.clone(),
            false,
            false,
            Knowledge::Declared,
            None,
        ),
        StringAttribute::Placeholder { raw } => {
            push_placeholder_diag(
                diagnostics,
                diag_ords,
                seen_placeholders,
                path,
                span,
                None,
                "permission_name",
            );
            (
                format!("{}#{raw}", path.as_str()),
                raw.clone(),
                true,
                false,
                Knowledge::Unresolved,
                Some(ReasonCode::PlaceholderUnresolved),
            )
        }
        StringAttribute::Resource { raw } => (
            format!("{}#{raw}", path.as_str()),
            raw.clone(),
            false,
            true,
            Knowledge::Unresolved,
            Some(ReasonCode::UnresolvedSymbol),
        ),
        _ => return,
    };

    let Ok(perm_id) = PermissionId::try_new(&id_input) else {
        return;
    };
    let ev = Evidence {
        path: path.clone(),
        span,
        snippet_role: "permission".to_string(),
    };
    acc.entry(perm_id)
        .and_modify(|p| {
            p.declaration_kinds.insert(decl_kind);
            p.evidence.push(ev.clone());
        })
        .or_insert_with(|| {
            let mut declaration_kinds = BTreeSet::new();
            declaration_kinds.insert(decl_kind);
            PendingPermission {
                label,
                declaration_kinds,
                is_placeholder,
                is_resource,
                knowledge,
                reason_code,
                evidence: vec![ev],
            }
        });
}

fn string_attr_display(attr: &StringAttribute) -> Option<&str> {
    match attr {
        StringAttribute::Literal { value } => Some(value.as_str()),
        StringAttribute::Placeholder { raw } | StringAttribute::Resource { raw } => {
            Some(raw.as_str())
        }
        StringAttribute::Absent | StringAttribute::Empty => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_merge_directive_node(
    nodes: &mut Vec<NodeRecord>,
    manifest_id: &ManifestFileId,
    path: &RepoPath,
    span: Span,
    element_kind: &str,
    element_name: Option<&str>,
    merger: &MergerDirectives,
    ord: &mut usize,
) {
    if !has_merger_directives(merger) {
        return;
    }
    let directive = merger.node.as_db_str();
    let dir_id = ManifestMergeDirectiveId::new(manifest_id, element_kind, directive, *ord);
    *ord += 1;
    let label = match element_name {
        Some(n) => format!("{element_kind}:{n}:{directive}"),
        None => format!("{element_kind}:{directive}"),
    };
    if let Ok(node) = NodeRecord::new_source_backed(
        dir_id.as_node_id(),
        DomainKind::Manifest,
        "android-merge-directive",
        label,
        Knowledge::Declared,
        None,
        None,
        &MergeDirectiveNodeSemantic {
            element_kind,
            element_name,
            merger,
        },
        vec![Evidence {
            path: path.clone(),
            span,
            snippet_role: "merge-directive".to_string(),
        }],
    ) {
        nodes.push(node);
    }
}

fn emit_child_directive_node(
    nodes: &mut Vec<NodeRecord>,
    manifest_id: &ManifestFileId,
    path: &RepoPath,
    span: Span,
    cd: &ChildDirective,
    ord: &mut usize,
) {
    emit_merge_directive_node(
        nodes,
        manifest_id,
        path,
        span,
        cd.tag.as_str(),
        cd.name.as_deref(),
        &cd.merger,
        ord,
    );
}

#[allow(clippy::too_many_arguments)]
fn check_merger_placeholders(
    merger: &MergerDirectives,
    path: &RepoPath,
    span: Span,
    related: Option<NodeId>,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ords: &mut BTreeMap<(ReasonCode, String), usize>,
    seen_placeholders: &mut BTreeSet<(String, Option<String>, &'static str)>,
) {
    if merger.selector.as_deref().is_some_and(contains_placeholder) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            related.clone(),
            "merger_selector",
        );
    }
    if merger
        .replace
        .iter()
        .chain(merger.remove.iter())
        .chain(merger.strict.iter())
        .any(|r| contains_placeholder(&r.raw))
    {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            related,
            "merger_attr_ref",
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn check_application_placeholders(
    app: &ManifestApplication,
    path: &RepoPath,
    span: Span,
    related: &NodeId,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ords: &mut BTreeMap<(ReasonCode, String), usize>,
    seen_placeholders: &mut BTreeSet<(String, Option<String>, &'static str)>,
) {
    if app.name.as_deref().is_some_and(contains_placeholder) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "application_name",
        );
    }
    if matches!(app.enabled, BooleanDeclaration::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "application_enabled",
        );
    }
    if matches!(app.allow_backup, BooleanDeclaration::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "application_allow_backup",
        );
    }
    if matches!(app.permission, StringAttribute::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "application_permission",
        );
    }
    check_merger_placeholders(
        &app.merger,
        path,
        span,
        Some(related.clone()),
        diagnostics,
        diag_ords,
        seen_placeholders,
    );
}

#[allow(clippy::too_many_arguments)]
fn check_component_placeholders(
    comp: &ManifestComponent,
    path: &RepoPath,
    related: &NodeId,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ords: &mut BTreeMap<(ReasonCode, String), usize>,
    seen_placeholders: &mut BTreeSet<(String, Option<String>, &'static str)>,
) {
    let span = comp.span;
    if contains_placeholder(&comp.declared_name) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "component_name",
        );
    }
    if comp
        .target_activity
        .as_deref()
        .is_some_and(contains_placeholder)
    {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "target_activity",
        );
    }
    if matches!(comp.declared_exported, BooleanDeclaration::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "exported",
        );
    }
    if matches!(comp.declared_enabled, BooleanDeclaration::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "enabled",
        );
    }
    if matches!(comp.permission, StringAttribute::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "permission",
        );
    }
    if matches!(comp.read_permission, StringAttribute::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "read_permission",
        );
    }
    if matches!(comp.write_permission, StringAttribute::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "write_permission",
        );
    }
    if comp.authorities.iter().any(|a| contains_placeholder(a)) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "authorities",
        );
    }
    if matches!(
        comp.grant_uri_permissions,
        BooleanDeclaration::Placeholder { .. }
    ) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "grant_uri_permissions",
        );
    }
    check_merger_placeholders(
        &comp.merger,
        path,
        span,
        Some(related.clone()),
        diagnostics,
        diag_ords,
        seen_placeholders,
    );
    for cd in &comp.child_directives {
        if cd.name.as_deref().is_some_and(contains_placeholder) {
            push_placeholder_diag(
                diagnostics,
                diag_ords,
                seen_placeholders,
                path,
                span,
                Some(related.clone()),
                "child_directive_name",
            );
        }
        check_merger_placeholders(
            &cd.merger,
            path,
            span,
            Some(related.clone()),
            diagnostics,
            diag_ords,
            seen_placeholders,
        );
    }
    for f in &comp.intent_filters {
        check_filter_placeholders(
            f,
            path,
            span,
            related,
            diagnostics,
            diag_ords,
            seen_placeholders,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn check_filter_placeholders(
    filter: &IntentFilter,
    path: &RepoPath,
    span: Span,
    related: &NodeId,
    diagnostics: &mut Vec<Diagnostic>,
    diag_ords: &mut BTreeMap<(ReasonCode, String), usize>,
    seen_placeholders: &mut BTreeSet<(String, Option<String>, &'static str)>,
) {
    if filter.actions.iter().any(|a| contains_placeholder(a)) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "intent_filter_action",
        );
    }
    if filter.categories.iter().any(|c| contains_placeholder(c)) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "intent_filter_category",
        );
    }
    if matches!(filter.auto_verify, BooleanDeclaration::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "auto_verify",
        );
    }
    if matches!(filter.priority, StringAttribute::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "priority",
        );
    }
    if matches!(filter.order, StringAttribute::Placeholder { .. }) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "order",
        );
    }
    if filter.data.iter().any(data_has_placeholder) {
        push_placeholder_diag(
            diagnostics,
            diag_ords,
            seen_placeholders,
            path,
            span,
            Some(related.clone()),
            "intent_filter_data",
        );
    }
    for group in &filter.relative_filter_groups {
        if matches!(group.allow, BooleanDeclaration::Placeholder { .. })
            || group.data.iter().any(data_has_placeholder)
        {
            push_placeholder_diag(
                diagnostics,
                diag_ords,
                seen_placeholders,
                path,
                span,
                Some(related.clone()),
                "relative_filter_group",
            );
        }
    }
    check_merger_placeholders(
        &filter.merger,
        path,
        span,
        Some(related.clone()),
        diagnostics,
        diag_ords,
        seen_placeholders,
    );
}

fn data_has_placeholder(d: &DataElement) -> bool {
    let known = [
        d.scheme.as_deref(),
        d.host.as_deref(),
        d.port.as_deref(),
        d.path.as_deref(),
        d.path_prefix.as_deref(),
        d.path_pattern.as_deref(),
        d.path_suffix.as_deref(),
        d.path_advanced_pattern.as_deref(),
        d.ssp.as_deref(),
        d.ssp_prefix.as_deref(),
        d.ssp_pattern.as_deref(),
        d.ssp_suffix.as_deref(),
        d.mime_type.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(contains_placeholder);
    known || d.extra.values().any(|v| contains_placeholder(v))
}

fn push_placeholder_diag(
    diagnostics: &mut Vec<Diagnostic>,
    diag_ords: &mut BTreeMap<(ReasonCode, String), usize>,
    seen_placeholders: &mut BTreeSet<(String, Option<String>, &'static str)>,
    path: &RepoPath,
    span: Span,
    related: Option<NodeId>,
    field: &'static str,
) {
    let dedup_key = (
        path.as_str().to_string(),
        related.as_ref().map(|r| r.as_str().to_string()),
        field,
    );
    if !seen_placeholders.insert(dedup_key) {
        return;
    }
    let mut params = BTreeMap::new();
    params.insert(
        "field".to_string(),
        DiagnosticValue::String(field.to_string()),
    );
    push_manifest_diag(
        diagnostics,
        diag_ords,
        path.clone(),
        span,
        ReasonCode::PlaceholderUnresolved,
        DiagnosticSeverity::Warning,
        "manifest_placeholder_unresolved",
        related,
        params,
    );
}

#[allow(clippy::too_many_arguments)]
fn push_manifest_diag(
    diagnostics: &mut Vec<Diagnostic>,
    diag_ords: &mut BTreeMap<(ReasonCode, String), usize>,
    path: RepoPath,
    span: Span,
    reason_code: ReasonCode,
    severity: DiagnosticSeverity,
    message_key: &str,
    related_node_id: Option<NodeId>,
    params: BTreeMap<String, DiagnosticValue>,
) {
    let ord_key = (reason_code, path.as_str().to_string());
    let entry = diag_ords.entry(ord_key).or_insert(0);
    let ordinal = *entry;
    *entry += 1;
    diagnostics.push(Diagnostic {
        id: DiagnosticId::new("manifest", reason_code.as_str(), path.as_str(), ordinal),
        domain: DiagnosticScope::Manifest,
        severity,
        reason_code,
        message_key: message_key.to_string(),
        params,
        location: DiagnosticLocation::Source { path, span },
        related_node_id,
    });
}
