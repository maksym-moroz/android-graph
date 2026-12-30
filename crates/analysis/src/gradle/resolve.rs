//! Phase B Gradle topology, version catalog, convention plugin, and dependency resolver.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use sha2::{Digest, Sha256};

use crate::contracts::{
    DomainKind, DomainOutput, DomainProjections, EdgeRecord, IntrinsicFile, NodeRecord,
    ParseStatus, ResolutionOptions,
};
use crate::gradle::ast_util::{
    is_valid_gradle_plugin_id, is_valid_gradle_project_name, is_valid_gradle_project_path,
    is_valid_jvm_class_name, is_valid_maven_module_coord,
};
use crate::gradle::catalog::normalize_catalog_alias;
use crate::gradle::classify::classify_configuration;
use crate::gradle::convention::plugin_id_digest;
use crate::id::{
    BuildId, DeclarationId, DiagnosticId, EdgeId, InclusionId, ModuleId, NodeId, PluginId,
    SubstitutionRuleId, UnresolvedRefId,
};
use crate::model::gradle::{
    BuildRole, DepOrigin, DepVersionSpec, GradleCatalogFacts, GradleContextFacts,
    GradleDepEdgeContext, GradleDepProjection, GradleDependencySite, GradleFileFacts,
    GradleIncludeSite, GradleModuleContext, GradlePluginApplySite, GradlePluginSourceFacts,
    GradleProjections,
    GradleRawTargetKind, GradleSettingsFacts, Guard, Origin, PluginApplyStep, ProjectRelationKind,
    SubstitutionProvenance, TargetRequest, VersionConstraintKind,
};
use crate::model::manifest::{SourceSetRegistration, SourceSetRegistrationOrigin};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, DiagnosticValue, Evidence,
    GlobalDiagnosticKind, Knowledge, ReasonCode, Span,
};
use crate::source::{
    DeclaredLiteral, DeclaredPathKind, DeclaredPathResolution, DeclaredResolutionOutcome,
    PathResolutionEntry, RepoInventory, RepoPath, ResolutionOutcome, ResolvedTargetKind,
};

const MAX_PLUGIN_EXPAND_DEPTH: usize = 32;
const MAX_PLUGIN_EXPANSIONS_PER_MODULE: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuildScriptState {
    Present,
    Absent,
    Unresolved,
}

impl BuildScriptState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "absent",
            Self::Unresolved => "unresolved",
        }
    }
}

#[derive(Clone, Debug)]
struct ResolvedModuleState {
    declared_path: String,
    effective_path: String,
    explicitly_included: bool,
    project_dir: Option<RepoPath>,
    project_dir_id: Option<usize>,
    project_dir_unresolved: bool,
    build_file_name_override: Option<String>,
    build_file_name_unresolved: bool,
    build_script_state: BuildScriptState,
    build_script: Option<RepoPath>,
    identity_uncertain: bool,
    decl_file: RepoPath,
    decl_span: Span,
    applied_plugins: Vec<PluginId>,
}

#[derive(Clone, Debug)]
struct ResolvedInclusion {
    id: InclusionId,
    target: Option<BuildId>,
    role: BuildRole,
    build_path_name: Option<String>,
    guards: Vec<Guard>,
    file: RepoPath,
    span: Span,
}

#[derive(Clone, Debug)]
struct ResolvedSubstRule {
    id: SubstitutionRuleId,
    target_build: Option<BuildId>,
    /// `None` when the substitution rule's target expression is dynamic/malformed (retained for cardinality!).
    target_project_path: Option<String>,
    guards: Vec<Guard>,
    inclusion_guards: Vec<Guard>,
    span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CondDirSnap {
    /// Every observation saw the exact same interned known parent directory ID.
    Unique(usize),
    /// Multiple observations saw different parent directories, or at least one observation
    /// saw an unresolved/unknown parent directory.
    Ambiguous,
}

#[derive(Clone, Debug)]
struct BuildState {
    id: BuildId,
    dir: RepoPath,
    settings_path: RepoPath,
    root_project_name: Option<String>,
    typesafe_accessors_enabled: bool,
    typesafe_accessors_dynamic: bool,
    modules: BTreeMap<String, ResolvedModuleState>,
    /// Known literal paths from conditional `include(...)` calls (and their implicit parent paths),
    /// kept outside `modules` so they participate in accessor collision detection without
    /// materializing unconditional descriptors.
    conditional_include_paths: BTreeSet<String>,
    /// Pending unresolved `projectDir` mutations targeting paths not yet in `modules`.
    pending_project_dir_unresolved: BTreeSet<String>,
    /// Pending unresolved `buildFileName` mutations targeting paths not yet in `modules`.
    pending_build_file_name_unresolved: BTreeSet<String>,
    /// True if any `include(...)` call contained a dynamic/unresolved expression (e.g.
    /// `include(selectedModule)`), preventing plugin-build indexes from asserting completeness.
    has_unresolved_dynamic_include: bool,
    has_unhandled_custom_settings_call: bool,
    settings_plugins: Vec<GradlePluginApplySite>,
    /// Directory mutation epoch counter; incremented whenever an existing module's effective
    /// `projectDir` actually changes.
    dir_epoch: u64,
    /// Epoch of the most recent effective `projectDir` change for each module path.
    last_dir_change_epoch: BTreeMap<String, u64>,
    /// Canonical directory-segment trie (`(parent_id, segment) -> id`, root `""` = `0`).
    /// Shares common prefixes across all derived directories (`O(L + N)` instead of `O(N * L)`).
    dir_trie: BTreeMap<(usize, String), usize>,
    /// Parent-directory snapshot across all conditional include sites for each unmaterialized path.
    cond_include_snap: BTreeMap<String, CondDirSnap>,
    /// Epoch when the first and most recent dynamic `include(...)` was observed, if any.
    first_dynamic_include_epoch: Option<u64>,
    last_dynamic_include_epoch: Option<u64>,
    /// Lazy parent-directory snapshot for modules whose `projectDir` changed after a dynamic
    /// `include(...)`, sharing `CondDirSnap` equality semantics.
    dyn_parent_dir_snap: BTreeMap<String, CondDirSnap>,
    /// Root paths whose module and all existing descendants have already been marked
    /// `identity_uncertain = true`, preventing repeated `O(R * D)` subtree scans.
    uncertain_subtrees: BTreeSet<String>,
    /// Conditional rename destination roots (`dest_path -> origin_paths`), kept compact at O(R)
    /// without eagerly expanding descendants.
    possible_rename_dest_origins: BTreeMap<String, BTreeSet<String>>,
    /// Normalized accessor keys of conditional rename destination roots (`dest_acc -> origin_paths`),
    /// populated only when type-safe project accessors are enabled.
    possible_rename_dest_acc_origins: BTreeMap<String, BTreeSet<String>>,
    accessor_index: BTreeMap<String, AccessorEntry>,
    catalogs: BTreeMap<String, (RepoPath, GradleCatalogFacts)>,
    uncertain_catalogs: BTreeSet<String>,
    inclusions: Vec<ResolvedInclusion>,
    plugin_inclusions: Vec<(BuildId, Vec<Guard>)>,
    has_unresolved_plugin_inclusion: bool,
    subst_rules_by_coord: BTreeMap<String, Vec<ResolvedSubstRule>>,
    subst_inventory_incomplete: bool,
}

enum SettingsLookup {
    Found(RepoPath),
    Missing,
    Unavailable(ReasonCode),
}

#[derive(Clone, Debug)]
enum AccessorEntry {
    Unique(String),
    Ambiguous,
}

#[derive(Clone, Debug)]
struct IndexedPlugin {
    plugin_file: RepoPath,
    dependencies: Vec<GradleDependencySite>,
    applied_plugins: Vec<GradlePluginApplySite>,
    has_unresolved_effect: bool,
    is_java_or_missing: bool,
}

#[derive(Clone, Debug, Default)]
struct BuildPluginIndex {
    constants: BTreeMap<String, String>,
    constant_digests: BTreeMap<String, String>,
    ambiguous_constants: BTreeSet<String>,
    /// Precomputed top-level packaged shorthand index (`Object.CONST` only, `O(C)` space/time).
    suffix_constants: BTreeMap<String, String>,
    suffix_digests: BTreeMap<String, String>,
    ambiguous_suffixes: BTreeSet<String>,
    plugins: BTreeMap<String, IndexedPlugin>,
    ambiguous_plugins: BTreeSet<String>,
    /// True when any module descriptor in this plugin build is uncertain (e.g., conditional
    /// `projectDir` reassignment or truncated `settings.gradle(.kts)`), preventing any candidate
    /// in this or competing visible plugin builds from resolving authoritatively.
    has_uncertain_descriptor: bool,
}

struct ResolvedPluginApplyId {
    plugin_id: String,
    const_build_id: Option<BuildId>,
    const_guards: Vec<Guard>,
}

#[derive(Clone, Debug)]
struct ResolvedTargetInfo {
    node_id: NodeId,
    target_module: Option<ModuleId>,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    reason_detail: Option<String>,
    substitution: Option<SubstitutionProvenance>,
    subst_guards: Vec<Guard>,
    candidate_rule_ids: Vec<String>,
    version_spec: DepVersionSpec,
    version_constraint_kind: VersionConstraintKind,
    extra_evidence: Vec<Evidence>,
}

/// Phase B resolver building canonical Gradle topology, dependency graph, and shared [`GradleContextFacts`].
pub fn resolve(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &GradleFileFacts)],
    inv: &RepoInventory,
    opts: &ResolutionOptions,
) -> (DomainOutput, GradleContextFacts) {
    let mut resolver = GradleResolver::new(facts, inv, opts);
    resolver.run();
    resolver.into_output(input_digest)
}

const MAX_GRADLE_PATH_DEPTH: usize = 64;

struct GradleResolver<'a> {
    files_by_path: BTreeMap<RepoPath, (&'a IntrinsicFile, &'a GradleFileFacts)>,
    /// String-keyed ordered path index allowing direct `"{dir}/".."{dir}0"` seeks without
    /// scanning adjacent sibling directories like `tools/logic-extra/`.
    files_by_str: BTreeMap<String, RepoPath>,
    /// All file paths present in `RepoInventory.files` (including undecodable/non-Gradle files),
    /// preventing higher-precedence undecodable scripts from appearing absent and enabling
    /// target-kind verification for `SymlinkInRepo` entries.
    inv_files: BTreeSet<String>,
    declared_res_index: BTreeMap<(RepoPath, DeclaredPathKind, [u8; 32]), &'a DeclaredPathResolution>,
    res_index: BTreeMap<RepoPath, &'a PathResolutionEntry>,
    has_declared_resolutions: bool,
    opts: &'a ResolutionOptions,
    builds: BTreeMap<BuildId, BuildState>,
    plugin_builds: BTreeSet<BuildId>,
    plugin_indices: BTreeMap<BuildId, BuildPluginIndex>,
    nodes: BTreeMap<NodeId, NodeRecord>,
    edges: BTreeMap<EdgeId, EdgeRecord>,
    diagnostics: Vec<Diagnostic>,
    diag_ordinals: BTreeMap<String, usize>,
    decl_dup_counts: BTreeMap<(String, String, String), usize>,
    deps_proj: Vec<GradleDepProjection>,
    inclusions_proj: Vec<(InclusionId, BuildRole, Option<BuildId>)>,
    declarations_proj: Vec<(DeclarationId, ModuleId, Evidence)>,
    dep_edges_ctx: Vec<GradleDepEdgeContext>,
    source_set_regs: BTreeMap<RepoPath, Vec<SourceSetRegistration>>,
    room_schema_dirs: BTreeSet<RepoPath>,
    root_project_name: Option<String>,
    root_settings_path: Option<RepoPath>,
}

impl<'a> GradleResolver<'a> {
    fn new(
        facts: &[(&'a IntrinsicFile, &'a GradleFileFacts)],
        inv: &'a RepoInventory,
        opts: &'a ResolutionOptions,
    ) -> Self {
        let mut files_by_path = BTreeMap::new();
        let mut files_by_str = BTreeMap::new();
        for &(intrinsic, gfacts) in facts {
            files_by_path.insert(intrinsic.path.clone(), (intrinsic, gfacts));
            files_by_str.insert(intrinsic.path.as_str().to_string(), intrinsic.path.clone());
        }
        let inv_files: BTreeSet<String> = inv
            .files
            .iter()
            .map(|f| f.path.as_str().to_string())
            .collect();
        let mut declared_res_index = BTreeMap::new();
        for r in &inv.declared_resolutions {
            declared_res_index.insert((r.base.clone(), r.kind, r.literal_sha256), r);
        }
        let mut res_index = BTreeMap::new();
        for r in &inv.resolutions {
            res_index.insert(r.logical_path.clone(), r);
        }
        Self {
            files_by_path,
            files_by_str,
            inv_files,
            declared_res_index,
            res_index,
            has_declared_resolutions: !inv.declared_resolutions.is_empty(),
            opts,
            builds: BTreeMap::new(),
            plugin_builds: BTreeSet::new(),
            plugin_indices: BTreeMap::new(),
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            diagnostics: Vec::new(),
            diag_ordinals: BTreeMap::new(),
            decl_dup_counts: BTreeMap::new(),
            deps_proj: Vec::new(),
            inclusions_proj: Vec::new(),
            declarations_proj: Vec::new(),
            dep_edges_ctx: Vec::new(),
            source_set_regs: BTreeMap::new(),
            room_schema_dirs: BTreeSet::new(),
            root_project_name: None,
            root_settings_path: None,
        }
    }

    fn next_diag_ord(&mut self, key: &str) -> usize {
        let entry = self.diag_ordinals.entry(key.to_string()).or_insert(0);
        let cur = *entry;
        *entry += 1;
        cur
    }

    fn emit_source_diag(
        &mut self,
        path: &RepoPath,
        span: Span,
        severity: DiagnosticSeverity,
        reason: ReasonCode,
        message_key: &str,
        related_node_id: Option<NodeId>,
    ) {
        self.emit_source_diag_with_params(
            path,
            span,
            severity,
            reason,
            message_key,
            BTreeMap::new(),
            related_node_id,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_source_diag_with_params(
        &mut self,
        path: &RepoPath,
        span: Span,
        severity: DiagnosticSeverity,
        reason: ReasonCode,
        message_key: &str,
        params: BTreeMap<String, DiagnosticValue>,
        related_node_id: Option<NodeId>,
    ) {
        let ord = self.next_diag_ord(&format!("{}:{}", reason.as_str(), path.as_str()));
        self.diagnostics.push(Diagnostic {
            id: DiagnosticId::new("gradle", reason.as_str(), path.as_str(), ord),
            domain: DiagnosticScope::Gradle,
            severity,
            reason_code: reason,
            message_key: message_key.to_string(),
            params,
            location: DiagnosticLocation::Source {
                path: path.clone(),
                span,
            },
            related_node_id,
        });
    }

    fn emit_global_diag(
        &mut self,
        global_kind: GlobalDiagnosticKind,
        severity: DiagnosticSeverity,
        reason: ReasonCode,
        message_key: &str,
    ) {
        let ord = self.next_diag_ord(&format!("{}:{}", reason.as_str(), global_kind.as_str()));
        self.diagnostics.push(Diagnostic {
            id: DiagnosticId::new("gradle", reason.as_str(), global_kind.as_str(), ord),
            domain: DiagnosticScope::Gradle,
            severity,
            reason_code: reason,
            message_key: message_key.to_string(),
            params: BTreeMap::new(),
            location: DiagnosticLocation::Global { global_kind },
            related_node_id: None,
        });
    }

    fn run(&mut self) {
        // 1. Detect buildSrc/ presence.
        if self.has_build_src() {
            self.emit_global_diag(
                GlobalDiagnosticKind::CoverageGapBuildSrc,
                DiagnosticSeverity::Warning,
                ReasonCode::ConventionPluginPartial,
                "unsupported_build_src",
            );
        }

        // 2. Discover root settings.gradle / settings.gradle.kts ONLY (never crawl standalone builds!).
        let root_dir = RepoPath::root();
        let root_settings = match self.find_settings_file(&root_dir) {
            SettingsLookup::Found(p) => p,
            SettingsLookup::Missing => {
                self.emit_global_diag(
                    GlobalDiagnosticKind::MissingRootSettings,
                    DiagnosticSeverity::Warning,
                    ReasonCode::MalformedInput,
                    "missing_root_settings",
                );
                return;
            }
            SettingsLookup::Unavailable(reason) => {
                self.emit_global_diag(
                    GlobalDiagnosticKind::MissingRootSettings,
                    DiagnosticSeverity::Warning,
                    reason,
                    "unavailable_root_settings",
                );
                return;
            }
        };
        self.root_settings_path = Some(root_settings.clone());

        // Iterative BFS worklist prevents stack overflow on deeply nested composite inclusions.
        let mut queue: VecDeque<(BuildId, RepoPath, RepoPath)> = VecDeque::new();
        queue.push_back((BuildId::root(), root_dir, root_settings));
        while let Some((bid, dir, settings_path)) = queue.pop_front() {
            let children = self.discover_build(bid, dir, settings_path);
            queue.extend(children);
        }
        if let Some(root_build) = self.builds.get(&BuildId::root()) {
            self.root_project_name = root_build.root_project_name.clone();
        }

        // 2b. Fail loud when unowned build scripts remain alongside unhandled custom settings DSL
        // or settings plugins.
        self.check_unindexed_build_scripts();

        // 3. Emit Build, Module, and BuildInclusion nodes & edges (all endpoints guaranteed to exist!).
        self.emit_topology_nodes_and_edges();

        // 4. Index convention plugins strictly per PluginBuild.
        if self.opts.include_convention_plugins {
            self.index_convention_plugins();
        }

        // 5. Extract direct declarations, relations, room schema dirs, source sets, and scoped plugins.
        let build_ids: Vec<BuildId> = self.builds.keys().cloned().collect();
        for bid in build_ids {
            self.process_build_modules(&bid);
        }
    }

    fn files_under_dir(&self, dir: &RepoPath) -> std::collections::btree_map::Range<'_, String, RepoPath> {
        let prefix = format!("{}/", dir.as_str());
        let prefix_hi = format!("{}0", dir.as_str());
        self.files_by_str.range(prefix..prefix_hi)
    }

    fn inv_has_files_under_dir(&self, dir: &RepoPath) -> bool {
        if dir.is_root() {
            return !self.inv_files.is_empty();
        }
        let prefix = format!("{}/", dir.as_str());
        let prefix_hi = format!("{}0", dir.as_str());
        self.inv_files.range(prefix..prefix_hi).next().is_some()
    }

    fn has_files_under_dir(&self, dir: &RepoPath) -> bool {
        if dir.is_root() {
            return !self.files_by_path.is_empty() || !self.inv_files.is_empty();
        }
        self.files_under_dir(dir).next().is_some() || self.inv_has_files_under_dir(dir)
    }

    fn has_build_src(&self) -> bool {
        RepoPath::new_non_empty("buildSrc")
            .ok()
            .is_some_and(|bs| self.has_files_under_dir(&bs))
    }

    fn unavailable_reason(&self, candidate: &RepoPath) -> ReasonCode {
        match self.res_index.get(candidate).map(|r| r.outcome) {
            Some(ResolutionOutcome::SymlinkOutsideRepo) => ReasonCode::PathOutsideRepo,
            Some(ResolutionOutcome::SymlinkBroken | ResolutionOutcome::SymlinkCycle) => {
                ReasonCode::SymlinkError
            }
            _ => ReasonCode::MalformedInput,
        }
    }

    fn res_entry_is_absent(&self, candidate: &RepoPath) -> bool {
        if self.inv_files.contains(candidate.as_str()) {
            return false;
        }
        match self.res_index.get(candidate) {
            Some(res) => matches!(res.outcome, ResolutionOutcome::Missing),
            None => true,
        }
    }

    /// Gradle script precedence (verified against Gradle `ScriptingLanguages`): `.gradle` before `.gradle.kts`.
    /// Never falls back past a higher-precedence script recorded as unavailable in `res_index`
    /// or present in `inv_files` without usable Gradle facts (e.g., invalid UTF-8).
    fn find_settings_file(&self, dir: &RepoPath) -> SettingsLookup {
        let Ok(groovy) = dir.join_segment("settings.gradle") else {
            return SettingsLookup::Missing;
        };
        if let Some((_, gf)) = self.files_by_path.get(&groovy) {
            return if gf.settings.is_some() {
                SettingsLookup::Found(groovy)
            } else {
                SettingsLookup::Unavailable(ReasonCode::MalformedInput)
            };
        }
        if !self.res_entry_is_absent(&groovy) {
            return SettingsLookup::Unavailable(self.unavailable_reason(&groovy));
        }
        let Ok(kts) = dir.join_segment("settings.gradle.kts") else {
            return SettingsLookup::Missing;
        };
        if let Some((_, gf)) = self.files_by_path.get(&kts) {
            return if gf.settings.is_some() {
                SettingsLookup::Found(kts)
            } else {
                SettingsLookup::Unavailable(ReasonCode::MalformedInput)
            };
        }
        if !self.res_entry_is_absent(&kts) {
            return SettingsLookup::Unavailable(self.unavailable_reason(&kts));
        }
        SettingsLookup::Missing
    }

    /// Returns `(script_path, BuildScriptState)` following Gradle precedence: `.gradle`, `.gradle.kts`, then unsupported `.gradle.dcl`.
    /// Never marks an unsupported `.dcl` override or a script lacking `build_file` facts as `Present`,
    /// never falls back past an unavailable higher-precedence script, and treats recorded `Missing` as `Absent`.
    fn find_build_script(
        &self,
        dir: &RepoPath,
        override_name: Option<&str>,
    ) -> (Option<RepoPath>, BuildScriptState) {
        if let Some(name) = override_name {
            return match join_relative_repo_path(dir, name) {
                Some(candidate) => {
                    if let Some((_, gf)) = self.files_by_path.get(&candidate) {
                        if name.ends_with(".dcl") || gf.build_file.is_none() {
                            (None, BuildScriptState::Unresolved)
                        } else {
                            (Some(candidate), BuildScriptState::Present)
                        }
                    } else if matches!(
                        self.res_index.get(&candidate).map(|r| r.outcome),
                        Some(ResolutionOutcome::Missing)
                    ) && !self.inv_files.contains(candidate.as_str())
                    {
                        (None, BuildScriptState::Absent)
                    } else if name.ends_with(".dcl") || !self.res_entry_is_absent(&candidate) {
                        (None, BuildScriptState::Unresolved)
                    } else {
                        (None, BuildScriptState::Absent)
                    }
                }
                None => (None, BuildScriptState::Unresolved),
            };
        }
        if let Ok(groovy) = dir.join_segment("build.gradle") {
            if let Some((_, gf)) = self.files_by_path.get(&groovy) {
                return if gf.build_file.is_some() {
                    (Some(groovy), BuildScriptState::Present)
                } else {
                    (None, BuildScriptState::Unresolved)
                };
            }
            if !self.res_entry_is_absent(&groovy) {
                return (None, BuildScriptState::Unresolved);
            }
        }
        if let Ok(kts) = dir.join_segment("build.gradle.kts") {
            if let Some((_, gf)) = self.files_by_path.get(&kts) {
                return if gf.build_file.is_some() {
                    (Some(kts), BuildScriptState::Present)
                } else {
                    (None, BuildScriptState::Unresolved)
                };
            }
            if !self.res_entry_is_absent(&kts) {
                return (None, BuildScriptState::Unresolved);
            }
        }
        if let Ok(dcl) = dir.join_segment("build.gradle.dcl")
            && (self.files_by_path.contains_key(&dcl) || !self.res_entry_is_absent(&dcl))
        {
            return (None, BuildScriptState::Unresolved);
        }
        (None, BuildScriptState::Absent)
    }

    fn discover_build(
        &mut self,
        build_id: BuildId,
        dir: RepoPath,
        settings_path: RepoPath,
    ) -> Vec<(BuildId, RepoPath, RepoPath)> {
        if self.builds.contains_key(&build_id) {
            return Vec::new();
        }
        let Some((settings_intrinsic, gfacts)) = self.files_by_path.get(&settings_path) else {
            return Vec::new();
        };
        let Some(settings) = gfacts.settings.clone() else {
            return Vec::new();
        };
        let settings_truncated = settings_intrinsic
            .file_diagnostics
            .iter()
            .any(|d| d.message_key == "conditional_nesting_limit");

        let has_root_rename_op = settings
            .project_renames
            .iter()
            .any(|(p, ..)| normalize_gradle_path(p) == ":");
        let mut build = BuildState {
            id: build_id.clone(),
            dir: dir.clone(),
            settings_path: settings_path.clone(),
            root_project_name: if has_root_rename_op {
                None
            } else {
                settings.root_project_name.clone()
            },
            typesafe_accessors_enabled: settings.typesafe_accessors_enabled,
            typesafe_accessors_dynamic: settings.typesafe_accessors_dynamic,
            modules: BTreeMap::new(),
            conditional_include_paths: BTreeSet::new(),
            pending_project_dir_unresolved: BTreeSet::new(),
            pending_build_file_name_unresolved: BTreeSet::new(),
            has_unresolved_dynamic_include: false,
            has_unhandled_custom_settings_call: false,
            settings_plugins: settings.settings_plugins.clone(),
            dir_epoch: 0,
            last_dir_change_epoch: BTreeMap::new(),
            dir_trie: BTreeMap::new(),
            cond_include_snap: BTreeMap::new(),
            first_dynamic_include_epoch: None,
            last_dynamic_include_epoch: None,
            dyn_parent_dir_snap: BTreeMap::new(),
            uncertain_subtrees: BTreeSet::new(),
            possible_rename_dest_origins: BTreeMap::new(),
            possible_rename_dest_acc_origins: BTreeMap::new(),
            accessor_index: BTreeMap::new(),
            catalogs: BTreeMap::new(),
            uncertain_catalogs: BTreeSet::new(),
            inclusions: Vec::new(),
            plugin_inclusions: Vec::new(),
            has_unresolved_plugin_inclusion: false,
            subst_rules_by_coord: BTreeMap::new(),
            subst_inventory_incomplete: settings_truncated,
        };
        if settings_truncated {
            self.emit_source_diag(
                &settings_path,
                Span::point(1, 1).expect("1:1"),
                DiagnosticSeverity::Warning,
                ReasonCode::AmbiguousBinding,
                "incomplete_substitution_inventory",
                Some(build_id.as_node_id()),
            );
        }

        if settings.root_project_name_dynamic {
            self.emit_source_diag(
                &settings_path,
                Span::point(1, 1).expect("1:1"),
                DiagnosticSeverity::Warning,
                ReasonCode::DynamicContextMutation,
                "dynamic_root_project_name",
                Some(build_id.as_node_id()),
            );
        }
        if settings.typesafe_accessors_dynamic {
            self.emit_source_diag(
                &settings_path,
                Span::point(1, 1).expect("1:1"),
                DiagnosticSeverity::Warning,
                ReasonCode::DynamicContextMutation,
                "dynamic_enable_feature_preview",
                Some(build_id.as_node_id()),
            );
        }

        let root_dir_id = intern_repo_path(&mut build, &dir);
        build.modules.insert(
            ":".to_string(),
            ResolvedModuleState {
                declared_path: ":".to_string(),
                effective_path: ":".to_string(),
                explicitly_included: true,
                project_dir: Some(dir.clone()),
                project_dir_id: Some(root_dir_id),
                project_dir_unresolved: false,
                build_file_name_override: None,
                build_file_name_unresolved: false,
                build_script_state: BuildScriptState::Absent,
                build_script: None,
                identity_uncertain: false,
                decl_file: settings_path.clone(),
                decl_span: Span::point(1, 1).expect("1:1"),
                applied_plugins: Vec::new(),
            },
        );

        let mut expanded_custom_includes: Vec<GradleIncludeSite> = Vec::new();
        for call in &settings.custom_include_calls {
            if self.opts.gradle_settings.include_calls.contains(&call.call_name) {
                let mut paths = Vec::new();
                for raw in &call.string_args {
                    let norm = normalize_gradle_path(raw);
                    if is_valid_gradle_project_path(&norm, false) && norm != ":" {
                        paths.push(norm);
                    }
                }
                expanded_custom_includes.push(GradleIncludeSite {
                    paths,
                    conditional: call.conditional,
                    dynamic: call.has_dynamic_arg,
                    span: call.span,
                });
            } else if self
                .opts
                .gradle_settings
                .include_tree_calls
                .contains(&call.call_name)
            {
                let mut paths = Vec::new();
                for raw in &call.string_args {
                    paths.extend(self.discover_module_tree_paths(&dir, raw, &settings));
                }
                paths.sort();
                paths.dedup();
                expanded_custom_includes.push(GradleIncludeSite {
                    paths,
                    conditional: call.conditional,
                    dynamic: call.has_dynamic_arg,
                    span: call.span,
                });
            } else {
                build.has_unhandled_custom_settings_call = true;
            }
        }

        if dir.is_root() && !self.opts.gradle_settings.include_globs.is_empty() {
            let paths = self.discover_include_glob_paths(&dir, &settings);
            if !paths.is_empty() {
                expanded_custom_includes.push(GradleIncludeSite {
                    paths,
                    conditional: false,
                    dynamic: false,
                    span: Span::point(1, 1).expect("1:1 is valid"),
                });
            }
        }

        let mut ops: Vec<(Span, SettingsOp<'_>)> = Vec::new();
        for inc in &settings.includes {
            ops.push((inc.span, SettingsOp::Include(inc)));
        }
        for inc in &expanded_custom_includes {
            ops.push((inc.span, SettingsOp::Include(inc)));
        }
        for (p, lit, cond, span) in &settings.project_dir_overrides {
            ops.push((*span, SettingsOp::ProjectDir(p, lit.as_ref(), *cond)));
        }
        for (p, name, cond, span) in &settings.project_renames {
            ops.push((*span, SettingsOp::Rename(p, name.as_deref(), *cond)));
        }
        for (p, lit, cond, span) in &settings.build_file_name_overrides {
            ops.push((*span, SettingsOp::BuildFileName(p, lit.as_ref(), *cond)));
        }
        ops.sort_by_key(|(sp, _)| *sp);

        for (span, op) in ops {
            match op {
                SettingsOp::Include(inc) => {
                    if inc.dynamic {
                        build.has_unresolved_dynamic_include = true;
                        build
                            .first_dynamic_include_epoch
                            .get_or_insert(build.dir_epoch);
                        build.last_dynamic_include_epoch = Some(build.dir_epoch);
                    }
                    if inc.conditional {
                        for raw in &inc.paths {
                            if !is_valid_gradle_project_path(raw, false) {
                                continue;
                            }
                            let norm = normalize_gradle_path(raw);
                            if norm == ":" || norm.is_empty() {
                                continue;
                            }
                            let segs: Vec<&str> = norm
                                .trim_start_matches(':')
                                .split(':')
                                .filter(|s| !s.is_empty())
                                .collect();
                            if segs.len() > MAX_GRADLE_PATH_DEPTH {
                                build.has_unresolved_dynamic_include = true;
                                build
                                    .first_dynamic_include_epoch
                                    .get_or_insert(build.dir_epoch);
                                build.last_dynamic_include_epoch = Some(build.dir_epoch);
                                self.emit_source_diag(
                                    &settings_path,
                                    span,
                                    DiagnosticSeverity::Warning,
                                    ReasonCode::UnsupportedExpression,
                                    "include_depth_limit",
                                    Some(build_id.as_node_id()),
                                );
                                continue;
                            }
                            let mut cur = String::new();
                            let mut prev_dir_id: Option<usize> =
                                build.modules.get(":").and_then(|r| {
                                    if r.project_dir_unresolved {
                                        None
                                    } else {
                                        r.project_dir_id
                                    }
                                });
                            let last_idx = segs.len().saturating_sub(1);
                            for (i, seg) in segs.iter().enumerate() {
                                cur.push(':');
                                cur.push_str(seg);
                                if !build.modules.contains_key(&cur) {
                                    build.conditional_include_paths.insert(cur.clone());
                                    let observed_snap = match prev_dir_id {
                                        Some(id) => CondDirSnap::Unique(id),
                                        None => CondDirSnap::Ambiguous,
                                    };
                                    // Record/merge directory snapshot on EVERY conditional include site
                                    // so conflicting repeated sites stay permanently Ambiguous.
                                    let merged_ambig = match build.cond_include_snap.get_mut(&cur) {
                                        None => {
                                            build
                                                .cond_include_snap
                                                .insert(cur.clone(), observed_snap);
                                            observed_snap == CondDirSnap::Ambiguous
                                        }
                                        Some(entry) => {
                                            if *entry != observed_snap {
                                                *entry = CondDirSnap::Ambiguous;
                                            }
                                            *entry == CondDirSnap::Ambiguous
                                        }
                                    };
                                    // Only derive the implicit parent's default trie node when a
                                    // deeper segment needs it; propagate both pending mutations and
                                    // merged CondDirSnap::Ambiguous state to descendants.
                                    if i < last_idx {
                                        if merged_ambig
                                            || build.pending_project_dir_unresolved.contains(&cur)
                                        {
                                            prev_dir_id = None;
                                        } else {
                                            prev_dir_id =
                                                prev_dir_id.map(|pid| join_dir_id(&mut build, pid, seg));
                                        }
                                    }
                                } else if i < last_idx {
                                    // Reuse the cached canonical directory ID directly (O(1),
                                    // zero RepoPath cloning or re-interning).
                                    prev_dir_id = build.modules.get(&cur).and_then(|m| {
                                        if m.project_dir_unresolved {
                                            None
                                        } else {
                                            m.project_dir_id
                                        }
                                    });
                                }
                            }
                        }
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            ReasonCode::ConditionalBranch,
                            "unresolved_conditional_include",
                            Some(build_id.as_node_id()),
                        );
                        continue;
                    }
                    if inc.dynamic {
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            ReasonCode::UnsupportedExpression,
                            "unresolved_dynamic_include",
                            Some(build_id.as_node_id()),
                        );
                    }
                    for raw in &inc.paths {
                        if !is_valid_gradle_project_path(raw, false) {
                            continue;
                        }
                        let norm = normalize_gradle_path(raw);
                        if norm == ":" || norm.is_empty() {
                            continue;
                        }
                        if norm
                            .trim_start_matches(':')
                            .split(':')
                            .filter(|s| !s.is_empty())
                            .count()
                            > MAX_GRADLE_PATH_DEPTH
                        {
                            build.has_unresolved_dynamic_include = true;
                            build
                                .first_dynamic_include_epoch
                                .get_or_insert(build.dir_epoch);
                            build.last_dynamic_include_epoch = Some(build.dir_epoch);
                            self.emit_source_diag(
                                &settings_path,
                                span,
                                DiagnosticSeverity::Warning,
                                ReasonCode::UnsupportedExpression,
                                "include_depth_limit",
                                Some(build_id.as_node_id()),
                            );
                            continue;
                        }
                        self.materialize_module_with_parents(
                            &mut build,
                            &norm,
                            &settings_path,
                            span,
                        );
                    }
                }
                SettingsOp::ProjectDir(raw_path, lit_opt, conditional) => {
                    let norm = normalize_gradle_path(raw_path);
                    let Some(m) = build.modules.get_mut(&norm) else {
                        if conditional
                            || !matches!(lit_opt, Some(DeclaredLiteral::Relative(_)))
                        {
                            build.pending_project_dir_unresolved.insert(norm);
                            self.emit_source_diag(
                                &settings_path,
                                span,
                                DiagnosticSeverity::Warning,
                                if conditional {
                                    ReasonCode::ConditionalBranch
                                } else {
                                    ReasonCode::UnsupportedExpression
                                },
                                "unresolved_project_dir",
                                Some(build_id.as_node_id()),
                            );
                        } else {
                            self.emit_source_diag(
                                &settings_path,
                                span,
                                DiagnosticSeverity::Warning,
                                ReasonCode::UnresolvedSymbol,
                                "unresolved_project_lookup",
                                Some(build_id.as_node_id()),
                            );
                        }
                        continue;
                    };
                    let prev_dir = m.project_dir.clone();
                    let prev_dir_id = m.project_dir_id;
                    let prev_unres = m.project_dir_unresolved;
                    let mut new_dir_id_pending: Option<RepoPath> = None;
                    if conditional || lit_opt.is_none() {
                        m.project_dir = None;
                        m.project_dir_id = None;
                        m.project_dir_unresolved = true;
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            if conditional {
                                ReasonCode::ConditionalBranch
                            } else {
                                ReasonCode::UnsupportedExpression
                            },
                            "unresolved_project_dir",
                            // Use BuildId (immutable across subsequent renames!) so related_node_id never dangles.
                            Some(build_id.as_node_id()),
                        );
                    } else if let Some(DeclaredLiteral::Relative(rel)) = lit_opt {
                        match join_relative_repo_path(&build.dir, rel.as_str()) {
                            Some(resolved) => {
                                // Unconditional literal projectDir restores directory resolution.
                                new_dir_id_pending = Some(resolved.clone());
                                m.project_dir = Some(resolved);
                                m.project_dir_unresolved = false;
                            }
                            None => {
                                m.project_dir = None;
                                m.project_dir_id = None;
                                m.project_dir_unresolved = true;
                                self.emit_source_diag(
                                    &settings_path,
                                    span,
                                    DiagnosticSeverity::Warning,
                                    ReasonCode::PathOutsideRepo,
                                    "unresolved_project_dir_escape",
                                    Some(build_id.as_node_id()),
                                );
                            }
                        }
                    } else {
                        m.project_dir = None;
                        m.project_dir_id = None;
                        m.project_dir_unresolved = true;
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            ReasonCode::PathOutsideRepo,
                            "unresolved_project_dir_escape",
                            Some(build_id.as_node_id()),
                        );
                    }
                    let dir_changed =
                        m.project_dir_unresolved != prev_unres || m.project_dir != prev_dir;
                    if let Some(resolved) = new_dir_id_pending {
                        let new_id = intern_repo_path(&mut build, &resolved);
                        if let Some(m_mut) = build.modules.get_mut(&norm) {
                            m_mut.project_dir_id = Some(new_id);
                        }
                    }
                    if dir_changed {
                        let prev_mod_ep = build
                            .last_dir_change_epoch
                            .get(&norm)
                            .copied()
                            .unwrap_or(0);
                        build.dir_epoch += 1;
                        build
                            .last_dir_change_epoch
                            .insert(norm.clone(), build.dir_epoch);
                        if build.first_dynamic_include_epoch.is_some() {
                            let prev_snap = if prev_unres {
                                CondDirSnap::Ambiguous
                            } else {
                                match prev_dir_id {
                                    Some(id) => CondDirSnap::Unique(id),
                                    None => CondDirSnap::Ambiguous,
                                }
                            };
                            match build.dyn_parent_dir_snap.get_mut(&norm) {
                                None => {
                                    build.dyn_parent_dir_snap.insert(norm, prev_snap);
                                }
                                Some(entry) => {
                                    // Merge only when a dynamic include could have observed
                                    // `prev_dir`; identical restored dirs preserve `Unique`.
                                    if build
                                        .last_dynamic_include_epoch
                                        .is_some_and(|dyn_ep| prev_mod_ep <= dyn_ep)
                                        && *entry != prev_snap
                                    {
                                        *entry = CondDirSnap::Ambiguous;
                                    }
                                }
                            }
                        }
                    }
                }
                SettingsOp::Rename(raw_path, new_name_opt, conditional) => {
                    let norm = normalize_gradle_path(raw_path);
                    if norm == ":" {
                        // `project(":").name = ...` renames the root project descriptor — it must
                        // NEVER remove or rename the root module's effective path `":"`!
                        if conditional
                            || new_name_opt.is_none_or(|n| !is_valid_gradle_project_name(n))
                        {
                            build.root_project_name = None;
                        } else if let Some(n) = new_name_opt {
                            build.root_project_name = Some(n.to_string());
                        }
                        continue;
                    }
                    let prefix = format!("{norm}:");
                    let has_descendants = build
                        .modules
                        .range(prefix.clone()..)
                        .next()
                        .is_some_and(|(k, _)| k.starts_with(&prefix))
                        || build
                            .conditional_include_paths
                            .range(prefix.clone()..)
                            .next()
                            .is_some_and(|k| k.starts_with(&prefix));
                    if conditional
                        || new_name_opt.is_none_or(|n| !is_valid_gradle_project_name(n))
                    {
                        if conditional
                            && let Some(new_name) = new_name_opt
                            && is_valid_gradle_project_name(new_name)
                        {
                            record_rename_dest_uncertainty(&mut build, &norm, new_name);
                        }
                        mark_subtree_uncertain(&mut build, &norm);
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            if conditional {
                                ReasonCode::ConditionalBranch
                            } else {
                                ReasonCode::UnsupportedExpression
                            },
                            "unsupported_rename_operation",
                            Some(build_id.as_node_id()),
                        );
                        continue;
                    }
                    let new_name = new_name_opt.unwrap_or_default();
                    if has_descendants || build.has_unresolved_dynamic_include {
                        record_rename_dest_uncertainty(&mut build, &norm, new_name);
                        mark_subtree_uncertain(&mut build, &norm);
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            if has_descendants {
                                ReasonCode::UnsupportedDsl
                            } else {
                                ReasonCode::DynamicContextMutation
                            },
                            if has_descendants {
                                "unsupported_parent_rename"
                            } else {
                                "uncertain_rename_under_dynamic_include"
                            },
                            Some(build_id.as_node_id()),
                        );
                        continue;
                    }
                    if !build.modules.contains_key(&norm) {
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            ReasonCode::UnresolvedSymbol,
                            "unresolved_project_lookup",
                            Some(build_id.as_node_id()),
                        );
                        continue;
                    }
                    let parent = parent_gradle_path(&norm);
                    let new_path = if parent == ":" {
                        format!(":{new_name}")
                    } else {
                        format!("{parent}:{new_name}")
                    };
                    // Reject rename collisions without destroying either declaration, marking each
                    // subtree uncertain at most once per root (O(D + R log R), never O(R * D)).
                    if new_path != norm && build.modules.contains_key(&new_path) {
                        mark_subtree_uncertain(&mut build, &norm);
                        mark_subtree_uncertain(&mut build, &new_path);
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Error,
                            ReasonCode::DuplicateDeclaration,
                            "rename_path_collision",
                            Some(build_id.as_node_id()),
                        );
                        continue;
                    }
                    if let Some(mut mod_state) = build.modules.remove(&norm) {
                        // Invalidate cached subtree marker when this descriptor leaves `norm` so a
                        // later descriptor included at `norm` is never silently skipped.
                        build.uncertain_subtrees.remove(&norm);
                        // Preserve destination uncertainty when an unconditional leaf rename lands
                        // on a conditional include path, a conditional rename destination, or
                        // under an uncertain parent.
                        let cond_collision = build.conditional_include_paths.remove(&new_path);
                        build.cond_include_snap.remove(&new_path);
                        if cond_collision
                            || is_under_possible_rename_dest(&build, &new_path)
                            || build.modules.get(&parent).is_some_and(|p| p.identity_uncertain)
                        {
                            mod_state.identity_uncertain = true;
                        }
                        if build.pending_project_dir_unresolved.remove(&new_path) {
                            mod_state.project_dir = None;
                            mod_state.project_dir_id = None;
                            mod_state.project_dir_unresolved = true;
                        }
                        if build.pending_build_file_name_unresolved.remove(&new_path) {
                            mod_state.build_file_name_override = None;
                            mod_state.build_file_name_unresolved = true;
                        }
                        mod_state.effective_path = new_path.clone();
                        build.modules.insert(new_path, mod_state);
                    }
                }
                SettingsOp::BuildFileName(raw_path, lit_opt, conditional) => {
                    let norm = normalize_gradle_path(raw_path);
                    let Some(m) = build.modules.get_mut(&norm) else {
                        if conditional
                            || !matches!(lit_opt, Some(DeclaredLiteral::Relative(_)))
                        {
                            build.pending_build_file_name_unresolved.insert(norm);
                            self.emit_source_diag(
                                &settings_path,
                                span,
                                DiagnosticSeverity::Warning,
                                if conditional {
                                    ReasonCode::ConditionalBranch
                                } else {
                                    ReasonCode::UnsupportedExpression
                                },
                                "unresolved_build_file_name",
                                Some(build_id.as_node_id()),
                            );
                        } else {
                            self.emit_source_diag(
                                &settings_path,
                                span,
                                DiagnosticSeverity::Warning,
                                ReasonCode::UnresolvedSymbol,
                                "unresolved_project_lookup",
                                Some(build_id.as_node_id()),
                            );
                        }
                        continue;
                    };
                    if conditional || lit_opt.is_none() {
                        m.build_file_name_unresolved = true;
                        m.build_file_name_override = None;
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            if conditional {
                                ReasonCode::ConditionalBranch
                            } else {
                                ReasonCode::UnsupportedExpression
                            },
                            "unresolved_build_file_name",
                            Some(build_id.as_node_id()),
                        );
                    } else if let Some(DeclaredLiteral::Relative(rel)) = lit_opt {
                        m.build_file_name_override = Some(rel.as_str().to_string());
                        m.build_file_name_unresolved = false;
                    } else {
                        m.build_file_name_unresolved = true;
                        m.build_file_name_override = None;
                        self.emit_source_diag(
                            &settings_path,
                            span,
                            DiagnosticSeverity::Warning,
                            ReasonCode::PathOutsideRepo,
                            "unresolved_build_file_name_escape",
                            Some(build_id.as_node_id()),
                        );
                    }
                }
            }
        }

        // Resolve build scripts distinguishing Present / Absent / Unresolved (incl. `.gradle.dcl`).
        for mod_state in build.modules.values_mut() {
            if mod_state.project_dir_unresolved || mod_state.build_file_name_unresolved {
                mod_state.build_script = None;
                mod_state.build_script_state = BuildScriptState::Unresolved;
            } else if let Some(ref pdir) = mod_state.project_dir {
                let (script, state) =
                    self.find_build_script(pdir, mod_state.build_file_name_override.as_deref());
                mod_state.build_script = script;
                mod_state.build_script_state = state;
            } else {
                mod_state.build_script = None;
                mod_state.build_script_state = BuildScriptState::Absent;
            }
        }

        // Build forward-validated projects.* accessor index (only when feature enabled & unambiguous).
        self.build_accessor_index(&mut build);

        // Load version catalogs (implicit `libs` + explicit versionCatalogs).
        self.load_catalogs_for_build(&mut build, &settings);

        // Process build inclusions (composite & plugin builds).
        let mut child_discoveries: Vec<(BuildId, RepoPath, RepoPath)> = Vec::new();
        for (inc_ord, inc) in settings.build_inclusions.iter().enumerate() {
            let role_str = match inc.role {
                BuildRole::CompositeBuild => "composite",
                BuildRole::PluginBuild => "plugin",
            };
            let target_expr = inc
                .target_literal
                .as_ref()
                .map(|l| match l {
                    DeclaredLiteral::Relative(rel) => rel.as_str().to_string(),
                    DeclaredLiteral::InvalidOrAbsolute { .. } => "invalid_or_abs".to_string(),
                })
                .unwrap_or_else(|| "dynamic".to_string());
            let inc_id = InclusionId::new(&build_id, role_str, &target_expr, inc_ord);

            let target_resolution = self.resolve_declared_dir(
                &settings_path,
                DeclaredPathKind::BuildInclusion,
                &dir,
                inc.target_literal.as_ref(),
            );
            // ONLY allocate a BuildId when a settings file with parsed settings facts exists,
            // guaranteeing every `includes_build` target node exists in `nodes`.
            let (target_build_id, target_dir_and_settings, diag_reason) = match target_resolution {
                DirResolveOutcome::Resolved(target_dir) => {
                    match self.find_settings_file(&target_dir) {
                        SettingsLookup::Found(sf) => {
                            let has_settings_facts = self
                                .files_by_path
                                .get(&sf)
                                .is_some_and(|(_, gf)| gf.settings.is_some());
                            if has_settings_facts {
                                match BuildId::try_new(target_dir.as_str()) {
                                    Ok(bid) => (Some(bid), Some((target_dir, sf)), None),
                                    Err(_) => {
                                        (None, None, Some(ReasonCode::ExternalBuildUnavailable))
                                    }
                                }
                            } else {
                                (None, None, Some(ReasonCode::MalformedInput))
                            }
                        }
                        SettingsLookup::Unavailable(reason) => (None, None, Some(reason)),
                        SettingsLookup::Missing => {
                            (None, None, Some(ReasonCode::ExternalBuildUnavailable))
                        }
                    }
                }
                DirResolveOutcome::Unresolved(reason) => (None, None, Some(reason)),
            };

            let build_path_name = match inc.explicit_name.as_deref() {
                // Invalidated/conditional/dynamic `name = ...` assignment MUST NOT fall back to basename!
                Some("") => None,
                Some(n) if is_valid_gradle_project_name(n) => Some(n.to_string()),
                Some(_) => None,
                None => {
                    if let Some(DeclaredLiteral::Relative(ref rel)) = inc.target_literal {
                        rel.as_str()
                            .trim_end_matches('/')
                            .rsplit('/')
                            .next()
                            .filter(|s| !s.is_empty() && *s != "." && *s != "..")
                            .map(str::to_string)
                    } else {
                        None
                    }
                }
            };
            if inc.explicit_name.as_deref() == Some("") {
                self.emit_source_diag(
                    &settings_path,
                    inc.span,
                    DiagnosticSeverity::Warning,
                    ReasonCode::DynamicContextMutation,
                    "uncertain_included_build_name",
                    Some(build_id.as_node_id()),
                );
            }

            if let Some(ref tid) = target_build_id {
                if inc.role == BuildRole::PluginBuild {
                    self.plugin_builds.insert(tid.clone());
                    build.plugin_inclusions.push((tid.clone(), inc.guards.clone()));
                }
                if let Some((tdir, tsettings)) = target_dir_and_settings {
                    child_discoveries.push((tid.clone(), tdir, tsettings));
                }
            } else if inc.role == BuildRole::PluginBuild {
                // An unresolved plugin-build inclusion makes plugin visibility incomplete,
                // blocking any competing visible plugin build from claiming uniqueness!
                build.has_unresolved_plugin_inclusion = true;
            }

            if let Some(reason) = diag_reason {
                // Attach to `build_id` (an emitted node), NEVER `inc_id.as_node_id()`!
                self.emit_source_diag(
                    &settings_path,
                    inc.span,
                    DiagnosticSeverity::Warning,
                    reason,
                    "unresolved_build_inclusion",
                    Some(build_id.as_node_id()),
                );
            }

            for (s_ord, sub) in inc.substitutions.iter().enumerate() {
                if sub.module_coord.as_deref() == Some("?truncated") {
                    build.subst_inventory_incomplete = true;
                    self.emit_source_diag(
                        &settings_path,
                        sub.span,
                        DiagnosticSeverity::Warning,
                        ReasonCode::AmbiguousBinding,
                        "incomplete_substitution_inventory",
                        Some(build_id.as_node_id()),
                    );
                    continue;
                }
                if let Some(ref coord) = sub.module_coord
                    && is_valid_maven_module_coord(coord)
                {
                    let norm_target = sub
                        .target_project_path
                        .as_deref()
                        .filter(|p| is_valid_gradle_project_path(p, true))
                        .map(normalize_gradle_path);
                    let rule_id = SubstitutionRuleId::new(
                        &inc_id,
                        coord,
                        norm_target.as_deref().unwrap_or("dynamic"),
                        s_ord,
                    );
                    if norm_target.is_none() {
                        self.emit_source_diag(
                            &settings_path,
                            sub.span,
                            DiagnosticSeverity::Warning,
                            ReasonCode::UnsupportedExpression,
                            "unresolved_substitution_target_expr",
                            Some(build_id.as_node_id()),
                        );
                    }
                    // Retain ALL rules with known `module_coord` (even dynamic targets!) for cardinality!
                    build
                        .subst_rules_by_coord
                        .entry(coord.clone())
                        .or_default()
                        .push(ResolvedSubstRule {
                            id: rule_id,
                            target_build: target_build_id.clone(),
                            target_project_path: norm_target,
                            guards: sub.guards.clone(),
                            inclusion_guards: inc.guards.clone(),
                            span: sub.span,
                        });
                } else {
                    // An explicit substitution rule with a dynamic/invalid module selector may
                    // match any coordinate, preventing surviving literal rules from proving uniqueness!
                    build.subst_inventory_incomplete = true;
                    self.emit_source_diag(
                        &settings_path,
                        sub.span,
                        DiagnosticSeverity::Warning,
                        ReasonCode::UnsupportedExpression,
                        "unresolved_substitution_rule",
                        Some(build_id.as_node_id()),
                    );
                }
            }

            build.inclusions.push(ResolvedInclusion {
                id: inc_id,
                target: target_build_id,
                role: inc.role,
                build_path_name,
                guards: inc.guards.clone(),
                file: settings_path.clone(),
                span: inc.span,
            });
        }

        if settings_truncated {
            // Truncated settings traversal may have hidden `rootProject.name`,
            // `project(...).projectDir`, or rename mutations, so neither root name nor discovered
            // module identities can be asserted authoritative.
            build.root_project_name = None;
            for m in build.modules.values_mut() {
                m.identity_uncertain = true;
            }
        }

        self.builds.insert(build_id, build);
        child_discoveries
    }

    fn materialize_module_with_parents(
        &self,
        build: &mut BuildState,
        norm_path: &str,
        settings_path: &RepoPath,
        span: Span,
    ) {
        let segs: Vec<&str> = norm_path.trim_start_matches(':').split(':').collect();
        let mut cur_path = String::new();
        for (i, seg) in segs.iter().enumerate() {
            if seg.is_empty() {
                continue;
            }
            cur_path.push(':');
            cur_path.push_str(seg);
            let is_leaf = i + 1 == segs.len();
            let dest_uncertain = is_under_possible_rename_dest(build, &cur_path);
            if let Some(existing) = build.modules.get_mut(&cur_path) {
                build.conditional_include_paths.remove(&cur_path);
                build.cond_include_snap.remove(&cur_path);
                if is_leaf {
                    existing.explicitly_included = true;
                    existing.decl_span = span;
                }
                if dest_uncertain {
                    existing.identity_uncertain = true;
                }
                continue;
            }
            let parent_path = parent_gradle_path(&cur_path);
            let parent_known_dir_id: Option<usize> = build.modules.get(&parent_path).and_then(|p| {
                if p.project_dir_unresolved {
                    None
                } else {
                    p.project_dir_id
                }
            });
            let (proj_dir, proj_dir_unres, parent_uncertain) =
                if let Some(parent) = build.modules.get(&parent_path) {
                    let p_unc = parent.identity_uncertain;
                    if parent.project_dir_unresolved {
                        (None, true, p_unc)
                    } else if let Some(ref pdir) = parent.project_dir {
                        match pdir.join_segment(seg) {
                            Ok(joined) => (Some(joined), false, p_unc),
                            Err(_) => (None, true, p_unc),
                        }
                    } else {
                        (None, true, p_unc)
                    }
                } else {
                    match build.dir.join_segment(seg) {
                        Ok(joined) => (Some(joined), false, false),
                        Err(_) => (None, true, false),
                    }
                };
            build.conditional_include_paths.remove(&cur_path);
            let cond_dir_ambig = build
                .cond_include_snap
                .remove(&cur_path)
                .is_some_and(|snap| match snap {
                    CondDirSnap::Ambiguous => true,
                    CondDirSnap::Unique(id) => parent_known_dir_id != Some(id),
                });
            let dyn_dir_ambig = build
                .dyn_parent_dir_snap
                .get(&parent_path)
                .is_some_and(|snap| match snap {
                    CondDirSnap::Ambiguous => true,
                    CondDirSnap::Unique(id) => parent_known_dir_id != Some(*id),
                });
            let pend_dir = build.pending_project_dir_unresolved.remove(&cur_path);
            let pend_bfn = build.pending_build_file_name_unresolved.remove(&cur_path);
            let final_dir_unres = proj_dir_unres || pend_dir || cond_dir_ambig || dyn_dir_ambig;
            let (final_dir, final_dir_id) = if final_dir_unres {
                (None, None)
            } else {
                let id = match parent_known_dir_id {
                    Some(pid) => Some(join_dir_id(build, pid, seg)),
                    None => proj_dir.as_ref().map(|d| intern_repo_path(build, d)),
                };
                (proj_dir, id)
            };
            build.modules.insert(
                cur_path.clone(),
                ResolvedModuleState {
                    declared_path: cur_path.clone(),
                    effective_path: cur_path.clone(),
                    explicitly_included: is_leaf,
                    project_dir: final_dir,
                    project_dir_id: final_dir_id,
                    project_dir_unresolved: final_dir_unres,
                    build_file_name_override: None,
                    build_file_name_unresolved: pend_bfn,
                    build_script_state: if final_dir_unres || pend_bfn {
                        BuildScriptState::Unresolved
                    } else {
                        BuildScriptState::Absent
                    },
                    build_script: None,
                    identity_uncertain: parent_uncertain || dest_uncertain,
                    decl_file: settings_path.clone(),
                    decl_span: span,
                    applied_plugins: Vec::new(),
                },
            );
        }
    }

    fn discover_module_tree_paths(
        &self,
        build_dir: &RepoPath,
        raw_root: &str,
        settings: &GradleSettingsFacts,
    ) -> Vec<String> {
        let trimmed = raw_root.trim().trim_matches('/');
        if trimmed.is_empty() || trimmed.contains('\\') || trimmed.starts_with('/') {
            return Vec::new();
        }
        let tree_root = if trimmed == "." {
            build_dir.clone()
        } else {
            let Some(tr) = join_relative_repo_path(build_dir, trimmed) else {
                return Vec::new();
            };
            tr
        };
        let extra_ignores = &self.opts.gradle_settings.ignore_dirs;
        let default_ignores = ["build", "src", "gradle", "build-logic", "buildSrc"];

        // Never crawl into included builds declared in this settings file.
        let included_dirs: BTreeSet<String> = settings
            .build_inclusions
            .iter()
            .filter_map(|inc| match inc.target_literal.as_ref()? {
                DeclaredLiteral::Relative(rel) => {
                    join_relative_repo_path(build_dir, rel.as_str()).map(|p| p.as_str().to_string())
                }
                DeclaredLiteral::InvalidOrAbsolute { .. } => None,
            })
            .collect();

        // Collect nested settings.gradle(.kts) directories strictly below tree_root so we never
        // claim standalone/included builds as submodules.
        let nested_settings_dirs: BTreeSet<String> = self
            .files_by_str
            .iter()
            .filter_map(|(p, rp)| {
                let fname = rp.file_name()?;
                if fname != "settings.gradle.kts" && fname != "settings.gradle" {
                    return None;
                }
                let parent = p.rsplit_once('/').map(|(d, _)| d)?;
                if parent == build_dir.as_str() {
                    return None;
                }
                if !tree_root.is_root()
                    && parent != tree_root.as_str()
                    && !parent
                        .strip_prefix(tree_root.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
                {
                    return None;
                }
                Some(parent.to_string())
            })
            .collect();

        let build_prefix = if build_dir.is_root() {
            String::new()
        } else {
            format!("{}/", build_dir.as_str())
        };

        let mut discovered = Vec::new();
        let iter: Box<dyn Iterator<Item = (&String, &RepoPath)>> = if tree_root.is_root() {
            Box::new(self.files_by_str.iter())
        } else {
            let lower = format!("{}/", tree_root.as_str());
            let upper = format!("{}0", tree_root.as_str());
            Box::new(self.files_by_str.range(lower..upper))
        };
        for (p, rp) in iter {
            let Some(fname) = rp.file_name() else {
                continue;
            };
            if fname != "build.gradle.kts" && fname != "build.gradle" {
                continue;
            }
            let Some((mod_dir, _)) = p.rsplit_once('/') else {
                continue;
            };
            let rel_from_build = if build_prefix.is_empty() {
                mod_dir
            } else if let Some(rest) = mod_dir.strip_prefix(&build_prefix) {
                rest
            } else {
                continue;
            };
            if rel_from_build.is_empty() {
                continue;
            }
            let skip_seg = rel_from_build.split('/').any(|seg| {
                seg.starts_with('.')
                    || default_ignores.contains(&seg)
                    || extra_ignores.contains(seg)
            });
            if skip_seg {
                continue;
            }
            let under_nested = included_dirs.iter().chain(nested_settings_dirs.iter()).any(|root| {
                mod_dir == root.as_str()
                    || mod_dir
                        .strip_prefix(root.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            });
            if under_nested {
                continue;
            }
            let gradle_path = format!(":{}", rel_from_build.replace('/', ":"));
            if is_valid_gradle_project_path(&gradle_path, false) {
                discovered.push(gradle_path);
            }
        }
        discovered
    }

    fn discover_include_glob_paths(
        &self,
        build_dir: &RepoPath,
        settings: &GradleSettingsFacts,
    ) -> Vec<String> {
        let default_ignores = ["build", "src", "gradle", "buildSrc"];
        let extra_ignores = &self.opts.gradle_settings.ignore_dirs;
        let mut glob_builder = globset::GlobSetBuilder::new();
        for pat in &self.opts.gradle_settings.include_globs {
            if let Ok(g) = globset::GlobBuilder::new(pat)
                .literal_separator(true)
                .build()
            {
                glob_builder.add(g);
            }
        }
        let Ok(glob_set) = glob_builder.build() else {
            return Vec::new();
        };
        let included_dirs: BTreeSet<String> = settings
            .build_inclusions
            .iter()
            .filter_map(|inc| match &inc.target_literal {
                Some(DeclaredLiteral::Relative(rel)) => {
                    join_relative_repo_path(build_dir, rel.as_str()).map(|p| p.as_str().to_string())
                }
                _ => None,
            })
            .collect();
        let nested_settings_dirs: BTreeSet<String> = self
            .files_by_str
            .iter()
            .filter_map(|(p, rp)| {
                let fname = rp.file_name()?;
                if fname == "settings.gradle.kts" || fname == "settings.gradle" {
                    let parent = p.rsplit_once('/').map(|(d, _)| d)?;
                    Some(parent.to_string())
                } else {
                    None
                }
            })
            .collect();
        let mut discovered = BTreeSet::new();
        for (p, rp) in &self.files_by_str {
            let Some(fname) = rp.file_name() else {
                continue;
            };
            if fname != "build.gradle.kts" && fname != "build.gradle" {
                continue;
            }
            let Some((mod_dir, _)) = p.rsplit_once('/') else {
                continue;
            };
            if mod_dir.is_empty() {
                continue;
            }
            let skip_seg = mod_dir.split('/').any(|seg| {
                seg.starts_with('.')
                    || default_ignores.contains(&seg)
                    || extra_ignores.contains(seg)
            });
            if skip_seg {
                continue;
            }
            let under_nested = included_dirs.iter().chain(nested_settings_dirs.iter()).any(|root| {
                mod_dir == root.as_str()
                    || mod_dir
                        .strip_prefix(root.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            });
            if under_nested {
                continue;
            }
            if glob_set.is_match(mod_dir) {
                let gradle_path = format!(":{}", mod_dir.replace('/', ":"));
                if is_valid_gradle_project_path(&gradle_path, false) {
                    discovered.insert(gradle_path);
                }
            }
        }
        discovered.into_iter().collect()
    }

    fn check_unindexed_build_scripts(&mut self) {
        let mut all_build_dirs: BTreeSet<String> = self
            .builds
            .values()
            .filter(|b| !b.dir.is_root())
            .map(|b| b.dir.as_str().to_string())
            .collect();
        // Also exclude standalone nested Gradle builds so sample/demo sub-builds never falsely
        // poison the root build's `has_unresolved_dynamic_include` flag.
        for (p, rp) in &self.files_by_str {
            if matches!(
                rp.file_name(),
                Some("settings.gradle.kts" | "settings.gradle")
            ) && let Some((parent, _)) = p.rsplit_once('/')
                && !parent.is_empty()
            {
                all_build_dirs.insert(parent.to_string());
            }
        }
        if self.has_build_src() {
            all_build_dirs.insert("buildSrc".to_string());
        }
        let build_ids: Vec<BuildId> = self.builds.keys().cloned().collect();
        let default_ignores = ["build", "src", "gradle", "buildSrc"];
        let mut to_emit: Vec<(BuildId, RepoPath, usize)> = Vec::new();

        for bid in build_ids {
            let Some(build) = self.builds.get(&bid) else {
                continue;
            };
            let has_applied_settings_plugin =
                build.settings_plugins.iter().any(|p| !p.apply_false);
            let suspicious = build.has_unhandled_custom_settings_call
                || (has_applied_settings_plugin
                    && (build.modules.len() <= 1 || !build.plugin_inclusions.is_empty()));
            if !suspicious {
                continue;
            }
            let bdir_str = build.dir.as_str().to_string();
            let build_prefix = if build.dir.is_root() {
                String::new()
            } else {
                format!("{bdir_str}/")
            };
            let owned_dirs: BTreeSet<String> = build
                .modules
                .values()
                .filter_map(|m| m.project_dir.as_ref().map(|p| p.as_str().to_string()))
                .collect();

            let mut unowned_dirs: BTreeSet<String> = BTreeSet::new();
            let iter: Box<dyn Iterator<Item = (&String, &RepoPath)>> = if build.dir.is_root() {
                Box::new(self.files_by_str.iter())
            } else {
                let lower = build_prefix.clone();
                let upper = format!("{bdir_str}0");
                Box::new(self.files_by_str.range(lower..upper))
            };
            for (p, rp) in iter {
                let Some(fname) = rp.file_name() else {
                    continue;
                };
                if fname != "build.gradle.kts" && fname != "build.gradle" {
                    continue;
                }
                let Some((mod_dir, _)) = p.rsplit_once('/') else {
                    continue;
                };
                if mod_dir == bdir_str || owned_dirs.contains(mod_dir) {
                    continue;
                }
                let rel_from_build = if build_prefix.is_empty() {
                    mod_dir
                } else if let Some(rest) = mod_dir.strip_prefix(&build_prefix) {
                    rest
                } else {
                    continue;
                };
                if rel_from_build
                    .split('/')
                    .any(|seg| {
                        seg.starts_with('.')
                            || default_ignores.contains(&seg)
                            || self.opts.gradle_settings.ignore_dirs.contains(seg)
                    })
                {
                    continue;
                }
                // Only exclude other builds strictly nested BENEATH the build currently inspected
                // (never let an ancestor build suppress its nested included build's warning!).
                let under_nested_build = all_build_dirs.iter().any(|other| {
                    let strictly_below = if build_prefix.is_empty() {
                        !other.is_empty()
                    } else {
                        other.starts_with(&build_prefix)
                    };
                    strictly_below
                        && (mod_dir == other.as_str()
                            || mod_dir
                                .strip_prefix(other.as_str())
                                .is_some_and(|rest| rest.starts_with('/')))
                });
                if under_nested_build {
                    continue;
                }
                unowned_dirs.insert(mod_dir.to_string());
            }
            if !unowned_dirs.is_empty() {
                to_emit.push((bid, build.settings_path.clone(), unowned_dirs.len()));
            }
        }

        for (bid, settings_path, count) in to_emit {
            if let Some(b) = self.builds.get_mut(&bid) {
                b.has_unresolved_dynamic_include = true;
            }
            let mut params = BTreeMap::new();
            params.insert(
                "unindexed_count".to_string(),
                DiagnosticValue::Int(count as i64),
            );
            self.emit_source_diag_with_params(
                &settings_path,
                Span::point(1, 1).expect("1:1"),
                DiagnosticSeverity::Warning,
                ReasonCode::DynamicContextMutation,
                "unindexed_build_scripts",
                params,
                Some(bid.as_node_id()),
            );
        }
    }

    fn build_accessor_index(&mut self, build: &mut BuildState) {
        if !build.typesafe_accessors_enabled {
            return;
        }
        // Build O(R) destination accessor index without expanding descendants (zero R * D blowup).
        let mut dest_acc_origins: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (dest_path, origins) in &build.possible_rename_dest_origins {
            if let Some(dest_acc) = gradle_path_to_accessor_key(dest_path) {
                let entry = dest_acc_origins.entry(dest_acc).or_default();
                for o in origins {
                    entry.insert(o.clone());
                }
            }
        }
        // Only collect single-origin destination roots into `active_single_origins`; any key with
        // >=2 distinct origins already emits `accessor_collision` at that key itself, so we never
        // scan large origin sets per descendant (eliminates O(R * D) lookup cliff).
        let mut active_single_origins: BTreeSet<String> = BTreeSet::new();
        for origins in dest_acc_origins.values() {
            if origins.len() == 1
                && let Some(o) = origins.first()
            {
                active_single_origins.insert(o.clone());
            }
        }
        // Precompute relative descendant accessor suffixes once per active single-origin root
        // (O(depth * D), NOT O(R * D)).
        let mut origin_desc_accs: BTreeMap<String, BTreeMap<String, Option<String>>> =
            BTreeMap::new();
        if !active_single_origins.is_empty() {
            for mod_path in build.modules.keys() {
                if mod_path == ":" {
                    continue;
                }
                let segs: Vec<&str> = mod_path.trim_start_matches(':').split(':').collect();
                if segs.len() < 2 {
                    continue;
                }
                let mut cur_anc = String::new();
                for i in 0..segs.len() - 1 {
                    cur_anc.push(':');
                    cur_anc.push_str(segs[i]);
                    if !active_single_origins.contains(&cur_anc) {
                        continue;
                    }
                    let tail = &segs[i + 1..];
                    if tail.iter().all(|s| is_valid_gradle_accessor_segment(s)) {
                        let suffix_acc = tail
                            .iter()
                            .map(|s| gradle_segment_to_camel_case(s))
                            .collect::<Vec<_>>()
                            .join(".");
                        let slot = origin_desc_accs
                            .entry(cur_anc.clone())
                            .or_default()
                            .entry(suffix_acc)
                            .or_insert_with(|| Some(mod_path.clone()));
                        if let Some(existing) = slot
                            && existing != mod_path
                        {
                            *slot = None;
                        }
                    }
                }
            }
        }

        // Accumulate `(distinct_module_count, any_uncertain, has_dest_collision, first_certain_path)`
        // so collision diagnostics are completely independent of lexical iteration order AND never
        // report a false self-collision between mutually exclusive names of one descriptor.
        let mut counts: BTreeMap<String, (usize, bool, bool, Option<String>)> = BTreeMap::new();
        for (path, m) in &build.modules {
            if path == ":" {
                continue;
            }
            let segs: Vec<&str> = path.trim_start_matches(':').split(':').collect();
            let mut valid = true;
            let mut acc_segs = Vec::with_capacity(segs.len());
            for seg in segs {
                if !is_valid_gradle_accessor_segment(seg) {
                    valid = false;
                    if !m.identity_uncertain {
                        self.emit_source_diag(
                            &build.settings_path,
                            Span::point(1, 1).expect("1:1"),
                            DiagnosticSeverity::Warning,
                            ReasonCode::UnsupportedExpression,
                            "invalid_accessor_segment",
                            Some(ModuleId::new(&build.id, path).as_node_id()),
                        );
                    }
                    break;
                }
                acc_segs.push(gradle_segment_to_camel_case(seg));
            }
            if !valid {
                continue;
            }
            let key = acc_segs.join(".");
            let under_dest_prefix = has_acc_prefix_in_map(&key, &dest_acc_origins);
            let dest_collision =
                has_distinct_rename_dest_collision(&key, path, &dest_acc_origins, &origin_desc_accs);
            let entry = counts.entry(key).or_insert((0, false, false, None));
            entry.0 += 1;
            if m.identity_uncertain || under_dest_prefix {
                entry.1 = true;
            } else if entry.3.is_none() {
                entry.3 = Some(path.clone());
            }
            if dest_collision {
                entry.2 = true;
            }
        }
        // Account for known literal paths from conditional `include(...)` calls that were NOT
        // unconditionally materialized so they cannot hide accessor collisions with existing modules
        // or other conditional includes (without creating phantom modules in `build.modules`).
        for cond_path in &build.conditional_include_paths {
            if build.modules.contains_key(cond_path) {
                continue;
            }
            let Some(key) = gradle_path_to_accessor_key(cond_path) else {
                continue;
            };
            let dest_collision = has_distinct_rename_dest_collision(
                &key,
                cond_path,
                &dest_acc_origins,
                &origin_desc_accs,
            );
            let entry = counts.entry(key).or_insert((0, false, false, None));
            entry.0 += 1;
            entry.1 = true;
            if dest_collision {
                entry.2 = true;
            }
        }

        let mut collided_keys: BTreeSet<String> = BTreeSet::new();
        for (key, (count, any_uncertain, has_dest_collision, first_certain)) in counts {
            if count == 1 && !any_uncertain && !has_dest_collision {
                if let Some(p) = first_certain {
                    build.accessor_index.insert(key, AccessorEntry::Unique(p));
                }
            } else {
                if count >= 2 || has_dest_collision {
                    collided_keys.insert(key.clone());
                }
                build.accessor_index.insert(key, AccessorEntry::Ambiguous);
            }
        }
        // Keep conditional destination roots ambiguous (O(R)) AND emit `accessor_collision` when
        // >=2 distinct origins target the same destination accessor key (even if no materialized
        // module currently occupies that key).
        for (dest_acc, origins) in &dest_acc_origins {
            build
                .accessor_index
                .entry(dest_acc.clone())
                .or_insert(AccessorEntry::Ambiguous);
            if origins.len() >= 2 {
                collided_keys.insert(dest_acc.clone());
            }
        }
        for _key in collided_keys {
            self.emit_source_diag(
                &build.settings_path,
                Span::point(1, 1).expect("1:1"),
                DiagnosticSeverity::Warning,
                ReasonCode::AmbiguousBinding,
                "accessor_collision",
                Some(build.id.as_node_id()),
            );
        }
        build.possible_rename_dest_acc_origins = dest_acc_origins;
    }

    fn load_catalogs_for_build(&mut self, build: &mut BuildState, settings: &GradleSettingsFacts) {
        if let Some(default_cat_path) =
            join_relative_repo_path(&build.dir, "gradle/libs.versions.toml")
            && let Some((_, gfacts)) = self.files_by_path.get(&default_cat_path)
            && let Some(cat) = gfacts.catalog.clone()
        {
            build
                .catalogs
                .insert("libs".to_string(), (default_cat_path, cat));
        }

        for decl in &settings.catalog_decls {
            if build.uncertain_catalogs.contains(&decl.alias) {
                continue;
            }
            if decl.alias == "libs" && build.catalogs.contains_key("libs") {
                build.uncertain_catalogs.insert("libs".to_string());
                build.catalogs.remove("libs");
                self.emit_source_diag(
                    &build.settings_path,
                    decl.span,
                    DiagnosticSeverity::Warning,
                    ReasonCode::DynamicContextMutation,
                    "implicit_catalog_override",
                    Some(build.id.as_node_id()),
                );
                continue;
            }
            // Reject duplicate non-`libs` catalog declarations as ambiguous rather than silently overwriting!
            if build.catalogs.contains_key(&decl.alias) {
                build.uncertain_catalogs.insert(decl.alias.clone());
                build.catalogs.remove(&decl.alias);
                self.emit_source_diag(
                    &build.settings_path,
                    decl.span,
                    DiagnosticSeverity::Warning,
                    ReasonCode::AmbiguousBinding,
                    "duplicate_catalog_declaration",
                    Some(build.id.as_node_id()),
                );
                continue;
            }
            match self.resolve_declared_file(
                &build.settings_path,
                DeclaredPathKind::CatalogFile,
                &build.dir,
                decl.file_literal.as_ref(),
            ) {
                Some(cat_path) => {
                    if let Some((_, gfacts)) = self.files_by_path.get(&cat_path)
                        && let Some(cat) = gfacts.catalog.clone()
                    {
                        build
                            .catalogs
                            .insert(decl.alias.clone(), (cat_path, cat));
                    } else {
                        build.uncertain_catalogs.insert(decl.alias.clone());
                        self.emit_source_diag(
                            &build.settings_path,
                            decl.span,
                            DiagnosticSeverity::Warning,
                            ReasonCode::MissingCatalogEntry,
                            "catalog_unavailable",
                            Some(build.id.as_node_id()),
                        );
                    }
                }
                None => {
                    build.uncertain_catalogs.insert(decl.alias.clone());
                    self.emit_source_diag(
                        &build.settings_path,
                        decl.span,
                        DiagnosticSeverity::Warning,
                        ReasonCode::MissingCatalogEntry,
                        "catalog_unavailable",
                        Some(build.id.as_node_id()),
                    );
                }
            }
        }
    }

    fn resolve_declared_dir(
        &self,
        base_file: &RepoPath,
        kind: DeclaredPathKind,
        base_dir: &RepoPath,
        literal: Option<&DeclaredLiteral>,
    ) -> DirResolveOutcome {
        let Some(lit) = literal else {
            return DirResolveOutcome::Unresolved(ReasonCode::UnsupportedExpression);
        };
        let key = (base_file.clone(), kind, lit.literal_sha256());
        if let Some(dres) = self.declared_res_index.get(&key) {
            return match dres.outcome {
                DeclaredResolutionOutcome::Resolved(
                    ResolutionOutcome::Directory | ResolutionOutcome::SymlinkInRepo,
                ) => {
                    if dres.target_kind == Some(ResolvedTargetKind::Directory)
                        && let Some(ref p) = dres.resolved_path
                    {
                        DirResolveOutcome::Resolved(p.clone())
                    } else {
                        DirResolveOutcome::Unresolved(ReasonCode::MalformedInput)
                    }
                }
                DeclaredResolutionOutcome::Resolved(ResolutionOutcome::SymlinkOutsideRepo)
                | DeclaredResolutionOutcome::InvalidOrEscaping => {
                    DirResolveOutcome::Unresolved(ReasonCode::PathOutsideRepo)
                }
                DeclaredResolutionOutcome::Resolved(
                    ResolutionOutcome::SymlinkBroken | ResolutionOutcome::SymlinkCycle,
                ) => DirResolveOutcome::Unresolved(ReasonCode::SymlinkError),
                DeclaredResolutionOutcome::Resolved(ResolutionOutcome::Missing)
                | DeclaredResolutionOutcome::OutOfScope => {
                    DirResolveOutcome::Unresolved(ReasonCode::ExternalBuildUnavailable)
                }
                DeclaredResolutionOutcome::Resolved(ResolutionOutcome::RegularFile)
                | DeclaredResolutionOutcome::WrongTargetKind(_) => {
                    DirResolveOutcome::Unresolved(ReasonCode::MalformedInput)
                }
            };
        }

        // Never bypass inventory authority when declared_resolutions is populated!
        if self.has_declared_resolutions {
            return DirResolveOutcome::Unresolved(ReasonCode::ExternalBuildUnavailable);
        }

        let DeclaredLiteral::Relative(rel) = lit else {
            return DirResolveOutcome::Unresolved(ReasonCode::PathOutsideRepo);
        };
        let Some(candidate) = join_relative_repo_path(base_dir, rel.as_str()) else {
            return DirResolveOutcome::Unresolved(ReasonCode::PathOutsideRepo);
        };
        if let Some(res) = self.res_index.get(&candidate) {
            return match res.outcome {
                ResolutionOutcome::Directory => {
                    DirResolveOutcome::Resolved(res.resolved_path.clone().unwrap_or(candidate))
                }
                ResolutionOutcome::SymlinkInRepo => {
                    let Some(ref target) = res.resolved_path else {
                        return DirResolveOutcome::Unresolved(ReasonCode::ExternalBuildUnavailable);
                    };
                    let target_outcome = self.res_index.get(target).map(|r| r.outcome);
                    let is_file = matches!(target_outcome, Some(ResolutionOutcome::RegularFile))
                        || self.inv_files.contains(target.as_str());
                    if is_file {
                        return DirResolveOutcome::Unresolved(ReasonCode::MalformedInput);
                    }
                    let is_dir = matches!(target_outcome, Some(ResolutionOutcome::Directory))
                        || self.has_files_under_dir(target);
                    if is_dir {
                        DirResolveOutcome::Resolved(target.clone())
                    } else {
                        DirResolveOutcome::Unresolved(ReasonCode::ExternalBuildUnavailable)
                    }
                }
                ResolutionOutcome::SymlinkOutsideRepo => {
                    DirResolveOutcome::Unresolved(ReasonCode::PathOutsideRepo)
                }
                ResolutionOutcome::SymlinkBroken | ResolutionOutcome::SymlinkCycle => {
                    DirResolveOutcome::Unresolved(ReasonCode::SymlinkError)
                }
                _ => DirResolveOutcome::Unresolved(ReasonCode::ExternalBuildUnavailable),
            };
        }
        if self.has_files_under_dir(&candidate) {
            DirResolveOutcome::Resolved(candidate)
        } else {
            DirResolveOutcome::Unresolved(ReasonCode::ExternalBuildUnavailable)
        }
    }

    fn resolve_declared_file(
        &self,
        base_file: &RepoPath,
        kind: DeclaredPathKind,
        base_dir: &RepoPath,
        literal: Option<&DeclaredLiteral>,
    ) -> Option<RepoPath> {
        let lit = literal?;
        let key = (base_file.clone(), kind, lit.literal_sha256());
        if let Some(dres) = self.declared_res_index.get(&key) {
            return match dres.outcome {
                DeclaredResolutionOutcome::Resolved(
                    ResolutionOutcome::RegularFile | ResolutionOutcome::SymlinkInRepo,
                ) if dres.target_kind == Some(ResolvedTargetKind::File) => {
                    dres.resolved_path.clone()
                }
                _ => None,
            };
        }
        if self.has_declared_resolutions {
            return None;
        }
        let DeclaredLiteral::Relative(rel) = lit else {
            return None;
        };
        let candidate = join_relative_repo_path(base_dir, rel.as_str())?;
        if let Some(res) = self.res_index.get(&candidate) {
            return match res.outcome {
                ResolutionOutcome::RegularFile => {
                    res.resolved_path.clone().or(Some(candidate))
                }
                ResolutionOutcome::SymlinkInRepo => {
                    let target = res.resolved_path.as_ref()?;
                    let target_outcome = self.res_index.get(target).map(|r| r.outcome);
                    let is_dir = matches!(target_outcome, Some(ResolutionOutcome::Directory))
                        || self.has_files_under_dir(target);
                    if is_dir {
                        return None;
                    }
                    let is_file = matches!(target_outcome, Some(ResolutionOutcome::RegularFile))
                        || self.inv_files.contains(target.as_str())
                        || self.files_by_path.contains_key(target);
                    is_file.then(|| target.clone())
                }
                _ => None,
            };
        }
        (self.files_by_path.contains_key(&candidate)
            || self.inv_files.contains(candidate.as_str()))
        .then_some(candidate)
    }

    fn emit_topology_nodes_and_edges(&mut self) {
        let builds_snapshot: Vec<BuildState> = self.builds.values().cloned().collect();
        for build in &builds_snapshot {
            let mut bsem = BTreeMap::new();
            bsem.insert("dir".to_string(), build.dir.as_str().to_string());
            if let Some(ref name) = build.root_project_name
                && is_valid_gradle_project_name(name)
            {
                bsem.insert("root_project_name".to_string(), name.clone());
            }
            let ev = Evidence {
                path: build.settings_path.clone(),
                span: Span::point(1, 1).expect("1:1"),
                snippet_role: "settings".to_string(),
            };
            if let Ok(rec) = NodeRecord::new_source_backed(
                build.id.as_node_id(),
                DomainKind::Gradle,
                "build",
                build
                    .root_project_name
                    .clone()
                    .unwrap_or_else(|| build.dir.as_str().to_string()),
                Knowledge::Declared,
                None,
                None,
                &bsem,
                vec![ev],
            ) {
                self.nodes.insert(rec.id().clone(), rec);
            } else {
                self.emit_global_diag(
                    GlobalDiagnosticKind::IncompleteDomainCoverage,
                    DiagnosticSeverity::Error,
                    ReasonCode::MalformedInput,
                    "internal_build_node_rejected",
                );
            }

            for m in build.modules.values() {
                let mid = ModuleId::new(&build.id, &m.effective_path);
                let mut msem = BTreeMap::new();
                msem.insert("build_id".to_string(), build.id.as_str().to_string());
                msem.insert("declared_path".to_string(), m.declared_path.clone());
                msem.insert("effective_path".to_string(), m.effective_path.clone());
                msem.insert(
                    "explicitly_included".to_string(),
                    m.explicitly_included.to_string(),
                );
                msem.insert(
                    "build_script_state".to_string(),
                    m.build_script_state.as_str().to_string(),
                );
                if let Some(ref pdir) = m.project_dir {
                    msem.insert("project_dir".to_string(), pdir.as_str().to_string());
                }
                if let Some(ref bs) = m.build_script {
                    msem.insert("build_script".to_string(), bs.as_str().to_string());
                }
                let ev = Evidence {
                    path: m.decl_file.clone(),
                    span: m.decl_span,
                    snippet_role: "include".to_string(),
                };
                let knowledge = if m.identity_uncertain {
                    Knowledge::Heuristic
                } else {
                    Knowledge::Declared
                };
                let reason = m.identity_uncertain.then_some(ReasonCode::ConditionalBranch);
                if let Ok(rec) = NodeRecord::new_source_backed(
                    mid.as_node_id(),
                    DomainKind::Gradle,
                    "module",
                    m.effective_path.clone(),
                    knowledge,
                    reason,
                    None,
                    &msem,
                    vec![ev],
                ) {
                    self.nodes.insert(rec.id().clone(), rec);
                } else {
                    self.emit_global_diag(
                        GlobalDiagnosticKind::IncompleteDomainCoverage,
                        DiagnosticSeverity::Error,
                        ReasonCode::MalformedInput,
                        "internal_module_node_rejected",
                    );
                }
            }

            for inc in &build.inclusions {
                self.inclusions_proj
                    .push((inc.id.clone(), inc.role, inc.target.clone()));
                let to_node = if let Some(ref tid) = inc.target {
                    tid.as_node_id()
                } else {
                    match self.make_unresolved_node(
                        build.id.as_str(),
                        "build_inclusion",
                        inc.id.as_str(),
                        "unresolved_build_inclusion",
                        &inc.file,
                        inc.span,
                        ReasonCode::ExternalBuildUnavailable,
                        Some("unresolved_build_inclusion".to_string()),
                    ) {
                        Some(nid) => nid,
                        None => continue,
                    }
                };

                let knowledge = if inc.target.is_none() {
                    Knowledge::Unresolved
                } else if !inc.guards.is_empty() {
                    Knowledge::Heuristic
                } else {
                    Knowledge::Declared
                };
                let reason = match knowledge {
                    Knowledge::Unresolved => Some(ReasonCode::ExternalBuildUnavailable),
                    Knowledge::Heuristic => Some(ReasonCode::ConditionalBranch),
                    _ => None,
                };
                let mut esem = BTreeMap::new();
                esem.insert("inclusion_id".to_string(), inc.id.as_str().to_string());
                esem.insert(
                    "role".to_string(),
                    match inc.role {
                        BuildRole::CompositeBuild => "composite_build".to_string(),
                        BuildRole::PluginBuild => "plugin_build".to_string(),
                    },
                );
                if let Some(ref bpn) = inc.build_path_name {
                    esem.insert("build_path_name".to_string(), bpn.clone());
                }
                let eid = EdgeId::new(
                    "includes_build",
                    &build.id.as_node_id(),
                    &to_node,
                    inc.id.as_str(),
                );
                let ev = Evidence {
                    path: inc.file.clone(),
                    span: inc.span,
                    snippet_role: "include_build".to_string(),
                };
                if let Ok(rec) = EdgeRecord::new_source_backed(
                    eid,
                    DomainKind::Gradle,
                    "includes_build",
                    build.id.as_node_id(),
                    to_node,
                    knowledge,
                    reason,
                    None,
                    &esem,
                    vec![ev],
                ) {
                    self.edges.insert(rec.id().clone(), rec);
                }
            }
        }
    }

    /// Indexes convention plugins strictly per `PluginBuild` using ONLY resolved `pbuild.modules`
    /// descriptors and their selected build scripts (handles relocated `projectDir` modules and
    /// avoids `O(M * F)` scans via `BTreeMap::range`).
    fn index_convention_plugins(&mut self) {
        let plugin_build_ids: Vec<BuildId> = self.plugin_builds.iter().cloned().collect();
        for pbid in plugin_build_ids {
            let Some(pbuild) = self.builds.get(&pbid).cloned() else {
                continue;
            };

            let mut candidate_set: Vec<(RepoPath, bool, bool, bool)> = Vec::new();
            let mut seen_paths: BTreeSet<RepoPath> = BTreeSet::new();
            let mut any_uncertain_module = pbuild.has_unresolved_dynamic_include
                || !pbuild.conditional_include_paths.is_empty();
            for m in pbuild.modules.values() {
                let module_uncertain = m.identity_uncertain
                    || m.project_dir_unresolved
                    || m.build_file_name_unresolved
                    || matches!(m.build_script_state, BuildScriptState::Unresolved);
                if module_uncertain {
                    any_uncertain_module = true;
                }
                if let Some(ref bs) = m.build_script
                    && seen_paths.insert(bs.clone())
                {
                    candidate_set.push((bs.clone(), true, false, module_uncertain));
                }
                if let Some(ref pdir) = m.project_dir {
                    for sub in ["src/main/kotlin", "src/main/java"] {
                        if let Some(root) = join_relative_repo_path(pdir, sub) {
                            // Direct O(log F) seek to "{root}/" — skips adjacent siblings like
                            // `kotlin-extra/` without scanning them!
                            for (_, p) in self.files_under_dir(&root) {
                                if seen_paths.insert(p.clone()) {
                                    candidate_set.push((
                                        p.clone(),
                                        false,
                                        true,
                                        module_uncertain,
                                    ));
                                }
                            }
                            // Also detect undecodable/missing-facts plugin source files present
                            // in `RepoInventory.files` so competing plugin builds cannot win falsely.
                            let prefix = format!("{}/", root.as_str());
                            let prefix_hi = format!("{}0", root.as_str());
                            for p_str in self.inv_files.range(prefix..prefix_hi) {
                                if (p_str.ends_with(".gradle.kts")
                                    || p_str.ends_with(".kt")
                                    || p_str.ends_with(".java"))
                                    && !self.files_by_str.contains_key(p_str)
                                {
                                    any_uncertain_module = true;
                                }
                            }
                        }
                    }
                }
            }

            let mut idx = BuildPluginIndex {
                has_uncertain_descriptor: any_uncertain_module,
                ..BuildPluginIndex::default()
            };
            let mut ambiguous_constants: BTreeSet<String> = BTreeSet::new();
            let mut class_sources: BTreeMap<String, (RepoPath, GradlePluginSourceFacts)> =
                BTreeMap::new();
            let mut ambiguous_classes: BTreeSet<String> = BTreeSet::new();
            let mut ambiguous_plugins: BTreeSet<String> = BTreeSet::new();
            let mut registrations: Vec<(RepoPath, String, String, Span)> = Vec::new();
            let mut pending_diags: Vec<(RepoPath, Span, ReasonCode, &'static str)> = Vec::new();

            let mut pending_const_digests: Vec<(String, String, RepoPath)> = Vec::new();
            let mut pending_short_digests: Vec<(String, String, RepoPath)> = Vec::new();
            for (path, is_build_script, is_main_src, is_uncertain) in candidate_set {
                let Some((intrinsic, gfacts)) = self.files_by_path.get(&path) else {
                    continue;
                };
                if is_build_script
                    && intrinsic.file_diagnostics.iter().any(|d| {
                        matches!(
                            d.message_key.as_str(),
                            "conditional_gradle_plugin_registration"
                                | "gradle_plugin_registration_incomplete"
                        )
                    })
                {
                    any_uncertain_module = true;
                }
                let Some(ref pf) = gfacts.plugin_source else {
                    // Complete parse failure drops `plugin_source` while retaining `GradleFileFacts`
                    // — distinguish it from successfully parsed non-plugin helper files!
                    if intrinsic.parse_status == ParseStatus::Error {
                        any_uncertain_module = true;
                    }
                    continue;
                };
                if intrinsic.parse_status == ParseStatus::Error {
                    any_uncertain_module = true;
                }
                for (k, v) in &pf.string_constants {
                    if let Some(cls_fqcn) = k.strip_prefix("@plugin_class:") {
                        if is_uncertain {
                            class_sources.remove(cls_fqcn);
                            ambiguous_classes.insert(cls_fqcn.to_string());
                        } else {
                            // Exact binary class name match ONLY — never bind unqualified `DemoPlugin`
                            // to `unrelated.DemoPlugin`!
                            insert_class_source(
                                &mut class_sources,
                                &mut ambiguous_classes,
                                cls_fqcn,
                                &path,
                                pf,
                            );
                        }
                    } else if let Some(short_key) = k.strip_prefix("@const_short:") {
                        if is_uncertain {
                            idx.ambiguous_suffixes.insert(short_key.to_string());
                        } else {
                            pending_short_digests.push((
                                short_key.to_string(),
                                v.clone(),
                                path.clone(),
                            ));
                        }
                    } else if !k.starts_with('@') {
                        if is_uncertain {
                            ambiguous_constants.insert(k.clone());
                        } else {
                            pending_const_digests.push((k.clone(), v.clone(), path.clone()));
                        }
                    }
                }
                if is_main_src
                    && path
                        .file_name()
                        .is_some_and(|f| f.ends_with(".gradle.kts"))
                {
                    for (pid, sp) in &pf.registered_plugin_ids {
                        if is_uncertain {
                            idx.plugins.remove(pid);
                            ambiguous_plugins.insert(pid.clone());
                            continue;
                        }
                        if ambiguous_plugins.contains(pid) {
                            continue;
                        }
                        if idx.plugins.contains_key(pid) {
                            idx.plugins.remove(pid);
                            ambiguous_plugins.insert(pid.clone());
                            pending_diags.push((
                                path.clone(),
                                *sp,
                                ReasonCode::AmbiguousBinding,
                                "duplicate_precompiled_plugin_id",
                            ));
                        } else {
                            idx.plugins.insert(
                                pid.clone(),
                                IndexedPlugin {
                                    plugin_file: path.clone(),
                                    dependencies: pf.dependencies.clone(),
                                    applied_plugins: pf.applied_plugins.clone(),
                                    has_unresolved_effect: pf.has_unresolved_effect,
                                    is_java_or_missing: false,
                                },
                            );
                        }
                    }
                    continue;
                }
                for (id_expr, span) in &pf.registered_plugin_ids {
                    let Some(resolved_id) = self.resolve_plugin_reg_id(&pbuild, id_expr) else {
                        any_uncertain_module = true;
                        pending_diags.push((
                            path.clone(),
                            *span,
                            ReasonCode::MissingCatalogEntry,
                            "unresolved_plugin_registration_id",
                        ));
                        continue;
                    };
                    if is_uncertain {
                        idx.plugins.remove(&resolved_id);
                        ambiguous_plugins.insert(resolved_id);
                        continue;
                    }
                    let impl_cls = pf
                        .string_constants
                        .get(&format!("@plugin_impl:{id_expr}"))
                        .cloned()
                        .unwrap_or_default();
                    registrations.push((path.clone(), resolved_id, impl_cls, *span));
                }
            }

            for (dp, ds, dr, dk) in pending_diags {
                self.emit_source_diag(
                    &dp,
                    ds,
                    DiagnosticSeverity::Warning,
                    dr,
                    dk,
                    Some(pbid.as_node_id()),
                );
            }

            for (reg_file, plugin_id, impl_cls, _span) in registrations {
                if ambiguous_plugins.contains(&plugin_id) {
                    continue;
                }
                if idx.plugins.contains_key(&plugin_id) {
                    // Competing duplicate registration across files -> mark ambiguous!
                    idx.plugins.remove(&plugin_id);
                    ambiguous_plugins.insert(plugin_id.clone());
                    self.emit_source_diag(
                        &reg_file,
                        Span::point(1, 1).expect("1:1"),
                        DiagnosticSeverity::Warning,
                        ReasonCode::AmbiguousBinding,
                        "duplicate_plugin_registration",
                        Some(pbid.as_node_id()),
                    );
                    continue;
                }
                if !impl_cls.is_empty()
                    && is_valid_jvm_class_name(&impl_cls)
                    && !ambiguous_classes.contains(&impl_cls)
                    && let Some((src_path, src_facts)) = class_sources.get(&impl_cls)
                {
                    let is_java = src_path.as_str().ends_with(".java");
                    idx.plugins.insert(
                        plugin_id,
                        IndexedPlugin {
                            plugin_file: src_path.clone(),
                            dependencies: src_facts.dependencies.clone(),
                            applied_plugins: src_facts.applied_plugins.clone(),
                            has_unresolved_effect: src_facts.has_unresolved_effect || is_java,
                            is_java_or_missing: is_java,
                        },
                    );
                } else {
                    idx.plugins.insert(
                        plugin_id,
                        IndexedPlugin {
                            plugin_file: reg_file,
                            dependencies: Vec::new(),
                            applied_plugins: Vec::new(),
                            has_unresolved_effect: true,
                            is_java_or_missing: true,
                        },
                    );
                }
            }

            // Join SHA-256 constant digests strictly against registered plugin IDs in this build!
            // Zero plaintext constant values (secrets/tokens/hosts/paths) are ever stored in Phase A.
            let mut plugin_id_by_digest: BTreeMap<String, String> = BTreeMap::new();
            for pid in idx.plugins.keys() {
                plugin_id_by_digest.insert(plugin_id_digest(pid), pid.clone());
            }
            for (const_name, digest_val, const_path) in pending_const_digests {
                if ambiguous_constants.contains(&const_name) {
                    continue;
                }
                // Check digest conflicts BEFORE filtering against registered plugin IDs so an
                // external/unmatched competing definition still blocks false unique selection!
                if let Some(prev_digest) = idx.constant_digests.get(&const_name) {
                    if prev_digest != &digest_val {
                        idx.constant_digests.remove(&const_name);
                        idx.constants.remove(&const_name);
                        ambiguous_constants.insert(const_name);
                        self.emit_source_diag(
                            &const_path,
                            Span::point(1, 1).expect("1:1"),
                            DiagnosticSeverity::Warning,
                            ReasonCode::AmbiguousBinding,
                            "ambiguous_plugin_constant",
                            Some(pbid.as_node_id()),
                        );
                    }
                    continue;
                }
                idx.constant_digests
                    .insert(const_name.clone(), digest_val.clone());
                if let Some(resolved_pid) = plugin_id_by_digest.get(&digest_val) {
                    idx.constants.insert(const_name, resolved_pid.clone());
                }
            }

            // Index only explicit top-level packaged shorthand keys emitted by Phase A (`O(C)`),
            // never stripping enclosing outer object/class boundaries!
            for (short_key, digest_val, _const_path) in pending_short_digests {
                if idx.ambiguous_suffixes.contains(&short_key) {
                    continue;
                }
                if let Some(prev_d) = idx.suffix_digests.get(&short_key) {
                    if prev_d != &digest_val {
                        idx.suffix_digests.remove(&short_key);
                        idx.suffix_constants.remove(&short_key);
                        idx.ambiguous_suffixes.insert(short_key);
                    }
                    continue;
                }
                idx.suffix_digests
                    .insert(short_key.clone(), digest_val.clone());
                if let Some(resolved_pid) = plugin_id_by_digest.get(&digest_val) {
                    idx.suffix_constants
                        .insert(short_key, resolved_pid.clone());
                }
            }

            idx.ambiguous_constants = ambiguous_constants;
            idx.ambiguous_plugins = ambiguous_plugins;
            idx.has_uncertain_descriptor = any_uncertain_module;
            self.plugin_indices.insert(pbid, idx);
        }
    }

    fn resolve_plugin_reg_id(&self, plugin_build: &BuildState, expr: &str) -> Option<String> {
        // Only treat as catalog expression when it matches `<catalog>.plugins.<alias>(.asProvider())?.get().pluginId`.
        // Literal plugin IDs like `"com.example.plugins.library"` pass straight through!
        if let Some(without_pid) = expr.strip_suffix(".pluginId")
            && let Some(without_get) = without_pid.strip_suffix(".get()")
        {
            let base = without_get
                .strip_suffix(".asProvider()")
                .unwrap_or(without_get);
            let (cat, rest) = base.split_once(".plugins.")?;
            if plugin_build.uncertain_catalogs.contains(cat) {
                return None;
            }
            let norm_alias = normalize_catalog_alias(rest);
            let (_, catalog) = plugin_build.catalogs.get(cat)?;
            return catalog
                .plugins
                .get(&norm_alias)?
                .plugin_id
                .clone()
                .filter(|id| is_valid_gradle_plugin_id(id));
        }
        is_valid_gradle_plugin_id(expr).then(|| expr.to_string())
    }

    fn find_visible_plugin(
        &self,
        build: &BuildState,
        plugin_id: &str,
    ) -> Result<Option<(BuildId, IndexedPlugin, Vec<Guard>)>, ReasonCode> {
        if build.has_unresolved_plugin_inclusion {
            return Err(ReasonCode::ExternalBuildUnavailable);
        }
        let mut matched_bid: Option<BuildId> = None;
        let mut matched_plugin: Option<IndexedPlugin> = None;
        let mut matched_guards: Vec<Guard> = Vec::new();
        let mut matched_unconditional = false;
        let mut distinct_guard_sets = 0usize;
        for (pbid, inc_guards) in &build.plugin_inclusions {
            if let Some(pidx) = self.plugin_indices.get(pbid) {
                if pidx.has_uncertain_descriptor {
                    // An uncertain plugin-build descriptor (e.g., conditional `projectDir` or
                    // truncated settings) prevents authoritative resolution here or in competitors.
                    return Err(ReasonCode::DynamicContextMutation);
                }
                if pidx.ambiguous_plugins.contains(plugin_id) {
                    // An ambiguous candidate inside ANY visible plugin build prevents exact
                    // selection of another visible candidate!
                    return Err(ReasonCode::AmbiguousBinding);
                }
                if let Some(plugin) = pidx.plugins.get(plugin_id) {
                    if let Some(ref prev_bid) = matched_bid {
                        if prev_bid != pbid {
                            return Err(ReasonCode::AmbiguousBinding);
                        }
                        if inc_guards.is_empty() {
                            matched_unconditional = true;
                            matched_guards.clear();
                        } else if !matched_unconditional && *inc_guards != matched_guards {
                            // Two distinct conditional inclusion paths (OR) cannot be flattened
                            // into a single AND guard list -> report ambiguous visibility!
                            distinct_guard_sets += 1;
                        }
                    } else {
                        matched_bid = Some(pbid.clone());
                        matched_plugin = Some(plugin.clone());
                        if inc_guards.is_empty() {
                            matched_unconditional = true;
                        } else {
                            matched_guards = inc_guards.clone();
                            distinct_guard_sets = 1;
                        }
                    }
                }
            }
        }
        if !matched_unconditional && distinct_guard_sets > 1 {
            return Err(ReasonCode::AmbiguousBinding);
        }
        Ok(match (matched_bid, matched_plugin) {
            (Some(bid), Some(p)) => Some((bid, p, matched_guards)),
            _ => None,
        })
    }

    /// Resolves a plugin application ID AND returns optional conditional constant-providing build & guards.
    fn resolve_plugin_apply_id(
        &self,
        build: &BuildState,
        site: &GradlePluginApplySite,
    ) -> Result<Option<ResolvedPluginApplyId>, ReasonCode> {
        if let Some(ref pid) = site.plugin_id {
            return Ok(Some(ResolvedPluginApplyId {
                plugin_id: pid.clone(),
                const_build_id: None,
                const_guards: Vec::new(),
            }));
        }
        if let Some(ref cat_expr) = site.catalog_alias {
            let trimmed = cat_expr.trim();
            let (cat, rest) = match trimmed.split_once('.') {
                Some(pair) => pair,
                None => return Ok(None),
            };
            if build.uncertain_catalogs.contains(cat) {
                return Err(ReasonCode::MissingCatalogEntry);
            }
            let Some(alias) = rest.strip_prefix("plugins.") else {
                return Ok(None);
            };
            let norm = normalize_catalog_alias(alias);
            let Some((_, catalog)) = build.catalogs.get(cat) else {
                return Err(ReasonCode::MissingCatalogEntry);
            };
            let Some(entry) = catalog.plugins.get(&norm) else {
                return Err(ReasonCode::MissingCatalogEntry);
            };
            return Ok(entry.plugin_id.clone().map(|id| ResolvedPluginApplyId {
                plugin_id: id,
                const_build_id: None,
                const_guards: Vec::new(),
            }));
        }
        if let Some(ref const_ref) = site.constant_ref {
            let (lookup_key, exact_only) = match const_ref.strip_prefix('=') {
                Some(k) => (k, true),
                None => (
                    const_ref.as_str(),
                    const_ref.split('.').nth(2).is_some()
                        || const_ref
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_lowercase()),
                ),
            };
            let mut found: Option<(String, BuildId, Vec<Guard>, bool, usize)> = None;
            let mut seen_digest: Option<String> = None;
            // Helper shared between exact and indexed shorthand lookup across visible builds.
            let mut merge_lookup = |digests: &BTreeMap<String, String>,
                                    values: &BTreeMap<String, String>,
                                    ambiguous: &BTreeSet<String>,
                                    pbid: &BuildId,
                                    inc_guards: &[Guard]|
             -> Result<bool, ReasonCode> {
                if ambiguous.contains(lookup_key) {
                    return Err(ReasonCode::AmbiguousBinding);
                }
                let mut matched = false;
                if let Some(d) = digests.get(lookup_key) {
                    matched = true;
                    if let Some(ref prev_d) = seen_digest {
                        if prev_d != d {
                            return Err(ReasonCode::AmbiguousBinding);
                        }
                    } else {
                        seen_digest = Some(d.clone());
                    }
                }
                if let Some(val) = values.get(lookup_key) {
                    matched = true;
                    if let Some((
                        ref prev_val,
                        ref prev_bid,
                        ref mut prev_guards,
                        ref mut prev_uncond,
                        ref mut guard_sets,
                    )) = found
                    {
                        if prev_val != val {
                            return Err(ReasonCode::AmbiguousBinding);
                        }
                        if inc_guards.is_empty() {
                            *prev_uncond = true;
                            prev_guards.clear();
                        } else if !*prev_uncond
                            && (*inc_guards != *prev_guards || prev_bid != pbid)
                        {
                            *guard_sets += 1;
                        }
                    } else {
                        let gs = if inc_guards.is_empty() { 0 } else { 1 };
                        found = Some((
                            val.clone(),
                            pbid.clone(),
                            inc_guards.to_vec(),
                            inc_guards.is_empty(),
                            gs,
                        ));
                    }
                }
                Ok(matched)
            };

            // First try exact qualified key match across all visible plugin builds.
            if build.has_unresolved_plugin_inclusion {
                return Err(ReasonCode::ExternalBuildUnavailable);
            }
            let mut any_exact = false;
            for (pbid, inc_guards) in &build.plugin_inclusions {
                if let Some(pidx) = self.plugin_indices.get(pbid) {
                    if pidx.has_uncertain_descriptor {
                        return Err(ReasonCode::DynamicContextMutation);
                    }
                    any_exact |= merge_lookup(
                        &pidx.constant_digests,
                        &pidx.constants,
                        &pidx.ambiguous_constants,
                        pbid,
                        inc_guards,
                    )?;
                }
            }
            // Only allow indexed O(log C) shorthand lookup for unqualified object-rooted refs.
            // Explicitly qualified / import-resolved refs MUST fail closed when absent!
            if !any_exact && !exact_only {
                for (pbid, inc_guards) in &build.plugin_inclusions {
                    if let Some(pidx) = self.plugin_indices.get(pbid) {
                        merge_lookup(
                            &pidx.suffix_digests,
                            &pidx.suffix_constants,
                            &pidx.ambiguous_suffixes,
                            pbid,
                            inc_guards,
                        )?;
                    }
                }
            }
            if let Some((_, _, _, false, gs)) = found
                && gs > 1
            {
                return Err(ReasonCode::AmbiguousBinding);
            }
            return Ok(match found {
                Some((v, bid, g, uncond, _)) => Some(ResolvedPluginApplyId {
                    plugin_id: v,
                    const_build_id: (!uncond).then_some(bid),
                    const_guards: g,
                }),
                // Explicitly referenced constant had NO matching registered plugin ID!
                None => return Err(ReasonCode::UnresolvedSymbol),
            });
        }
        // Empty application site (rejected invalid plugin ID, dynamic expression, or syntax error)
        // must surface an explicit diagnostic rather than vanishing silently.
        Err(ReasonCode::UnsupportedExpression)
    }

    fn process_build_modules(&mut self, build_id: &BuildId) {
        let Some(build) = self.builds.get(build_id).cloned() else {
            return;
        };
        let module_keys: Vec<String> = build.modules.keys().cloned().collect();
        for mkey in module_keys {
            let Some(mstate) = build.modules.get(&mkey).cloned() else {
                continue;
            };
            let Some(ref bs_path) = mstate.build_script else {
                continue;
            };
            let Some(&(intrinsic, gfacts)) = self.files_by_path.get(bs_path) else {
                continue;
            };
            let Some(ref bfacts) = gfacts.build_file else {
                continue;
            };
            let module_id = ModuleId::new(build_id, &mstate.effective_path);

            if bfacts.has_constraints_project_ref {
                self.emit_source_diag(
                    bs_path,
                    Span::point(1, 1).expect("1:1"),
                    DiagnosticSeverity::Warning,
                    ReasonCode::UnsupportedDsl,
                    "unsupported_constraint_block",
                    Some(module_id.as_node_id()),
                );
            }
            if bfacts.has_cross_project_block {
                self.emit_source_diag(
                    bs_path,
                    Span::point(1, 1).expect("1:1"),
                    DiagnosticSeverity::Warning,
                    ReasonCode::UnsupportedDsl,
                    "unsupported_cross_project_block",
                    Some(module_id.as_node_id()),
                );
            }

            let descriptor_uncertain = mstate.identity_uncertain
                || mstate.project_dir_unresolved
                || mstate.build_file_name_unresolved;

            // Collect Room schema directories respecting inventory declared_resolutions,
            // suppressing stale exports when the module descriptor itself is uncertain!
            if !descriptor_uncertain
                && let Some(ref pdir) = mstate.project_dir
            {
                for lit in &bfacts.room_schema_dirs {
                    if let Some(resolved) = self.resolve_declared_dir_opt(
                        bs_path,
                        DeclaredPathKind::RoomSchemaDir,
                        pdir,
                        lit,
                    ) {
                        self.room_schema_dirs.insert(resolved);
                    }
                }
            }

            // Collect manifest source-set registrations respecting inventory declared_resolutions,
            // suppressing stale exports when the module descriptor itself is uncertain!
            if !descriptor_uncertain
                && let Some(ref mf) = intrinsic.facts.manifest
                && let Some(ref pdir) = mstate.project_dir
            {
                for obs in &mf.gradle_src_files {
                    if obs.is_dynamic_or_conditional {
                        self.emit_source_diag(
                            bs_path,
                            obs.span,
                            DiagnosticSeverity::Warning,
                            ReasonCode::ConditionalBranch,
                            "uncertain_manifest_source_set_registration",
                            Some(module_id.as_node_id()),
                        );
                        continue;
                    }
                    if let Some(ref lit) = obs.target_literal
                        && let Some(resolved) = self.resolve_declared_file(
                            bs_path,
                            DeclaredPathKind::ManifestSrcFile,
                            pdir,
                            Some(lit),
                        )
                    {
                        self.source_set_regs
                            .entry(resolved)
                            .or_default()
                            .push(SourceSetRegistration {
                                owner_build_file: bs_path.clone(),
                                owner_module_id: Some(module_id.clone()),
                                source_set_name: obs.source_set_name.clone(),
                                origin: SourceSetRegistrationOrigin::ManifestSrcFile,
                            });
                    }
                }
            }

            // 1. Direct dependencies.
            for dep in &bfacts.dependencies {
                let origin = Origin::DirectBuildFile {
                    file: bs_path.clone(),
                    span: dep.span,
                };
                self.emit_dependency_site(
                    &build,
                    &mstate,
                    &module_id,
                    dep,
                    origin,
                    &[],
                    bs_path,
                );
            }

            // 2. Structural ProjectRelations (`baselineProfile` / `targetProjectPath`).
            for (r_ord, rel) in bfacts.relations.iter().enumerate() {
                self.emit_project_relation(&build, &mstate, &module_id, rel, bs_path, r_ord);
            }

            // 3. Applied plugins & convention plugin expansion (truly module-scoped budget!).
            let mut budget = MAX_PLUGIN_EXPANSIONS_PER_MODULE;
            let mut budget_diag_emitted = false;
            let mut seen_applied: BTreeSet<PluginId> =
                mstate.applied_plugins.iter().cloned().collect();
            for app in &bfacts.applied_plugins {
                if app.apply_false {
                    continue;
                }
                let ResolvedPluginApplyId {
                    plugin_id: pid_str,
                    const_build_id: const_bid,
                    const_guards,
                } = match self.resolve_plugin_apply_id(&build, app) {
                    Ok(Some(res)) => res,
                    Ok(None) => continue,
                    Err(reason) => {
                        self.emit_source_diag(
                            bs_path,
                            app.span,
                            DiagnosticSeverity::Warning,
                            reason,
                            "unresolved_or_ambiguous_plugin_apply",
                            Some(module_id.as_node_id()),
                        );
                        continue;
                    }
                };
                if is_valid_gradle_plugin_id(&pid_str)
                    && let Ok(pid) = PluginId::try_new(&pid_str)
                    && seen_applied.insert(pid.clone())
                    && let Some(bs) = self.builds.get_mut(build_id)
                    && let Some(ms) = bs.modules.get_mut(&mkey)
                {
                    ms.applied_plugins.push(pid);
                }
                // Keep direct applied_plugins collection INDEPENDENT of expansion budget exhaustion!
                if self.opts.include_convention_plugins {
                    if budget == 0 {
                        if !budget_diag_emitted {
                            budget_diag_emitted = true;
                            self.emit_source_diag(
                                bs_path,
                                app.span,
                                DiagnosticSeverity::Warning,
                                ReasonCode::ConventionPluginPartial,
                                "convention_plugin_expansion_limit",
                                Some(module_id.as_node_id()),
                            );
                        }
                        continue;
                    }
                    let mut combined_guards = const_guards;
                    combined_guards.extend(app.guards.iter().cloned());
                    let mut active_stack = BTreeSet::new();
                    let mut seen_plugin_builds = BTreeSet::new();
                    // Pre-seed constant-providing BuildId so find_visible_plugin does NOT duplicate
                    // the same inclusion guard when constant and implementation share a plugin build!
                    if let Some(cbid) = const_bid {
                        seen_plugin_builds.insert(cbid);
                    }
                    let mut chain = Vec::new();
                    self.expand_convention_plugin(
                        &build,
                        &mkey,
                        &mstate,
                        &module_id,
                        bs_path,
                        &pid_str,
                        app.span,
                        &combined_guards,
                        &mut active_stack,
                        &mut seen_plugin_builds,
                        &mut seen_applied,
                        &mut chain,
                        0,
                        &mut budget,
                        &mut budget_diag_emitted,
                    );
                }
            }
        }
    }

    fn resolve_declared_dir_opt(
        &self,
        base_file: &RepoPath,
        kind: DeclaredPathKind,
        base_dir: &RepoPath,
        lit: &DeclaredLiteral,
    ) -> Option<RepoPath> {
        match self.resolve_declared_dir(base_file, kind, base_dir, Some(lit)) {
            DirResolveOutcome::Resolved(p) => Some(p),
            DirResolveOutcome::Unresolved(_) => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_convention_plugin(
        &mut self,
        build: &BuildState,
        mkey: &str,
        mstate: &ResolvedModuleState,
        module_id: &ModuleId,
        build_script: &RepoPath,
        plugin_id: &str,
        apply_span: Span,
        step_guards: &[Guard],
        active_stack: &mut BTreeSet<String>,
        seen_plugin_builds: &mut BTreeSet<BuildId>,
        seen_applied: &mut BTreeSet<PluginId>,
        chain: &mut Vec<PluginApplyStep>,
        depth: usize,
        budget: &mut usize,
        budget_diag_emitted: &mut bool,
    ) {
        if depth >= MAX_PLUGIN_EXPAND_DEPTH || *budget == 0 {
            if !*budget_diag_emitted {
                *budget_diag_emitted = true;
                self.emit_source_diag(
                    build_script,
                    apply_span,
                    DiagnosticSeverity::Warning,
                    ReasonCode::ConventionPluginPartial,
                    "convention_plugin_expansion_limit",
                    Some(module_id.as_node_id()),
                );
            }
            return;
        }
        if !active_stack.insert(plugin_id.to_string()) {
            self.emit_source_diag(
                build_script,
                apply_span,
                DiagnosticSeverity::Warning,
                ReasonCode::ConventionPluginPartial,
                "convention_plugin_cycle",
                Some(module_id.as_node_id()),
            );
            return;
        }
        let (pbid, plugin, inclusion_guards) = match self.find_visible_plugin(build, plugin_id) {
            Ok(Some(found)) => found,
            Ok(None) => {
                active_stack.remove(plugin_id);
                return;
            }
            Err(reason) => {
                self.emit_source_diag(
                    build_script,
                    apply_span,
                    DiagnosticSeverity::Warning,
                    reason,
                    "ambiguous_visible_plugin",
                    Some(module_id.as_node_id()),
                );
                active_stack.remove(plugin_id);
                return;
            }
        };
        // Only charge expansion budget when actually expanding a visible local convention plugin!
        *budget -= 1;

        // Deduplicate plugin-build inclusion guards along the chain!
        let inserted_bid = seen_plugin_builds.insert(pbid.clone());
        let mut combined_step_guards = if inserted_bid {
            inclusion_guards
        } else {
            Vec::new()
        };
        combined_step_guards.extend(step_guards.iter().cloned());

        chain.push(PluginApplyStep {
            plugin_id: plugin_id.to_string(),
            span: apply_span,
            step_guards: combined_step_guards,
        });

        if plugin.has_unresolved_effect || plugin.is_java_or_missing {
            self.emit_source_diag(
                build_script,
                apply_span,
                DiagnosticSeverity::Warning,
                ReasonCode::ConventionPluginPartial,
                if plugin.is_java_or_missing {
                    "convention_plugin_java_or_missing"
                } else {
                    "convention_plugin_partial_effect"
                },
                Some(module_id.as_node_id()),
            );
        }

        let chain_guards: Vec<Guard> = chain
            .iter()
            .flat_map(|s| s.step_guards.iter().cloned())
            .collect();

        for dep in &plugin.dependencies {
            let origin = Origin::ConventionPlugin {
                plugin_id: plugin_id.to_string(),
                plugin_file: plugin.plugin_file.clone(),
                decl_span: dep.span,
                apply_chain: chain.clone(),
            };
            self.emit_dependency_site(
                build,
                mstate,
                module_id,
                dep,
                origin,
                &chain_guards,
                &plugin.plugin_file,
            );
        }

        for nested in &plugin.applied_plugins {
            if nested.apply_false {
                continue;
            }
            if *budget == 0 {
                if !*budget_diag_emitted {
                    *budget_diag_emitted = true;
                    self.emit_source_diag(
                        &plugin.plugin_file,
                        nested.span,
                        DiagnosticSeverity::Warning,
                        ReasonCode::ConventionPluginPartial,
                        "convention_plugin_expansion_limit",
                        Some(module_id.as_node_id()),
                    );
                }
                break;
            }
            let plugin_owner_build = self.builds.get(&pbid).unwrap_or(build);
            match self.resolve_plugin_apply_id(plugin_owner_build, nested) {
                Ok(Some(ResolvedPluginApplyId {
                    plugin_id: nested_pid,
                    const_build_id: nested_cbid,
                    const_guards: nested_const_guards,
                })) => {
                    if is_valid_gradle_plugin_id(&nested_pid)
                        && nested_const_guards.is_empty()
                        && nested.guards.is_empty()
                        && chain_guards.is_empty()
                        && let Ok(pid_obj) = PluginId::try_new(&nested_pid)
                        && seen_applied.insert(pid_obj.clone())
                        && let Some(bs) = self.builds.get_mut(&build.id)
                        && let Some(ms) = bs.modules.get_mut(mkey)
                    {
                        ms.applied_plugins.push(pid_obj);
                    }
                    let inserted_const = nested_cbid
                        .as_ref()
                        .is_some_and(|cbid| seen_plugin_builds.insert(cbid.clone()));
                    let mut combined = if inserted_const {
                        nested_const_guards
                    } else {
                        Vec::new()
                    };
                    combined.extend(nested.guards.iter().cloned());
                    self.expand_convention_plugin(
                        build,
                        mkey,
                        mstate,
                        module_id,
                        &plugin.plugin_file,
                        &nested_pid,
                        nested.span,
                        &combined,
                        active_stack,
                        seen_plugin_builds,
                        seen_applied,
                        chain,
                        depth + 1,
                        budget,
                        budget_diag_emitted,
                    );
                    if inserted_const && let Some(cbid) = nested_cbid {
                        seen_plugin_builds.remove(&cbid);
                    }
                }
                Ok(None) => {}
                Err(reason) => {
                    self.emit_source_diag(
                        &plugin.plugin_file,
                        nested.span,
                        DiagnosticSeverity::Warning,
                        reason,
                        "unresolved_or_ambiguous_plugin_apply",
                        Some(module_id.as_node_id()),
                    );
                }
            }
        }

        chain.pop();
        if inserted_bid {
            seen_plugin_builds.remove(&pbid);
        }
        active_stack.remove(plugin_id);
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_dependency_site(
        &mut self,
        build: &BuildState,
        mstate: &ResolvedModuleState,
        module_id: &ModuleId,
        dep: &GradleDependencySite,
        origin: Origin,
        chain_guards: &[Guard],
        evidence_file: &RepoPath,
    ) {
        let mut decl_guards: Vec<Guard> = chain_guards.to_vec();
        decl_guards.extend(dep.guards.iter().cloned());

        let interp = if let Some(&role) = self
            .opts
            .gradle_dependencies
            .custom_configurations
            .get(&dep.configuration)
        {
            crate::gradle::classify_custom_configuration(
                role,
                dep.source_set.as_deref(),
                dep.target_request,
            )
        } else if dep.is_unverified_config_callee {
            if dep.has_project_ref_arg {
                self.emit_source_diag(
                    evidence_file,
                    dep.span,
                    DiagnosticSeverity::Warning,
                    ReasonCode::UnsupportedDsl,
                    "unknown_dependency_call",
                    Some(module_id.as_node_id()),
                );
            }
            return;
        } else {
            classify_configuration(
                &dep.configuration,
                dep.source_set.as_deref(),
                dep.target_request,
            )
        };
        if interp.dep_role == crate::model::gradle::DepRole::Unknown {
            self.emit_source_diag(
                evidence_file,
                dep.span,
                DiagnosticSeverity::Warning,
                ReasonCode::UnknownConfiguration,
                "unknown_configuration",
                Some(module_id.as_node_id()),
            );
        }

        let targets = self.resolve_dependency_targets(
            build,
            &mstate.effective_path,
            module_id,
            dep,
            evidence_file,
        );
        if targets.is_empty() {
            return;
        }
        let dep_origin = match &origin {
            Origin::DirectBuildFile { .. } => DepOrigin::Direct,
            Origin::ConventionPlugin { plugin_id, .. } => DepOrigin::ConventionPlugin {
                plugin_id: plugin_id.clone(),
            },
        };
        let (decl_file, decl_span, chain_sig) = match &origin {
            Origin::DirectBuildFile { file, span } => (file.clone(), *span, "direct".to_string()),
            Origin::ConventionPlugin {
                plugin_file,
                decl_span,
                apply_chain,
                ..
            } => {
                let cs = apply_chain
                    .iter()
                    .map(|s| s.plugin_id.as_str())
                    .collect::<Vec<_>>()
                    .join(">");
                (plugin_file.clone(), *decl_span, cs)
            }
        };

        for resolved in targets {
            let mut effective_guards = decl_guards.clone();
            effective_guards.extend(resolved.subst_guards.iter().cloned());

            // Preserve target uncertainty (Heuristic/Unresolved) when combining with origin & guards!
            let unresolved_owner = mstate.identity_uncertain
                || dep.source_set.as_deref() == Some("?unresolved");
            let (knowledge, reason_code, reason_detail) = if unresolved_owner {
                (
                    Knowledge::Unresolved,
                    Some(ReasonCode::DynamicContextMutation),
                    Some(if mstate.identity_uncertain {
                        "uncertain_owner_identity".to_string()
                    } else {
                        "unresolved_source_set_owner".to_string()
                    }),
                )
            } else if resolved.knowledge == Knowledge::Unresolved {
                (
                    Knowledge::Unresolved,
                    resolved.reason_code.or(Some(ReasonCode::UnresolvedSymbol)),
                    resolved.reason_detail,
                )
            } else if resolved.substitution.is_some() && !resolved.subst_guards.is_empty() {
                (
                    Knowledge::Unresolved,
                    Some(ReasonCode::ConditionalSubstitution),
                    resolved.reason_detail,
                )
            } else if resolved.knowledge == Knowledge::Heuristic {
                (
                    Knowledge::Heuristic,
                    resolved
                        .reason_code
                        .or(Some(ReasonCode::VariantApplicabilityUnknown)),
                    resolved.reason_detail,
                )
            } else if !decl_guards.is_empty() {
                (
                    Knowledge::Heuristic,
                    Some(ReasonCode::ConditionalBranch),
                    resolved.reason_detail,
                )
            } else if matches!(origin, Origin::ConventionPlugin { .. })
                || resolved.knowledge == Knowledge::Derived
            {
                (Knowledge::Derived, None, None)
            } else {
                (Knowledge::Declared, None, None)
            };

            // Compute public source-set BEFORE building DeclarationId/EdgeId so the internal
            // `?unresolved` token can never survive percent-encoded (`%3F` / `%253F`) in public IDs!
            let public_ss = dep.source_set.as_deref().filter(|s| *s != "?unresolved");
            // Ordinal-free semantic declaration identity: includes full apply-chain, canonical
            // target identity, and target_request; only exact semantic duplicates get `#0`, `#1`, ...
            let sig = format!(
                "{}:{}:{}:{}:{}",
                dep.configuration,
                public_ss.unwrap_or(""),
                chain_sig,
                resolved.node_id.as_str(),
                dep.target_request.as_str(),
            );
            let dup_key = (
                module_id.as_str().to_string(),
                decl_file.as_str().to_string(),
                sig.clone(),
            );
            let dup_idx = *self
                .decl_dup_counts
                .entry(dup_key)
                .and_modify(|v| *v += 1)
                .or_insert(0);
            let decl_id = DeclarationId::new(module_id, decl_file.as_str(), &sig, dup_idx);
            let primary_ev = Evidence {
                path: decl_file.clone(),
                span: decl_span,
                snippet_role: "declaration".to_string(),
            };
            let mut evidence = vec![primary_ev.clone()];
            for extra in resolved.extra_evidence {
                if !evidence
                    .iter()
                    .any(|e| e.sqlite_pk_key() == extra.sqlite_pk_key())
                {
                    evidence.push(extra);
                }
            }

            let mut sem = BTreeMap::new();
            sem.insert("configuration".to_string(), dep.configuration.clone());
            sem.insert("decl_id".to_string(), decl_id.as_str().to_string());
            if dep.target_request != TargetRequest::Default {
                sem.insert(
                    "target_request".to_string(),
                    dep.target_request.as_str().to_string(),
                );
            }
            if let Some(ss) = public_ss {
                sem.insert("source_set".to_string(), ss.to_string());
            }
            if let Some(ref sp) = resolved.substitution {
                sem.insert("substitution_rule_id".to_string(), sp.rule.as_str().to_string());
                sem.insert("substitution_coord".to_string(), sp.coord.clone());
                if let Some(ref ca) = sp.catalog_alias {
                    sem.insert("catalog_alias".to_string(), ca.clone());
                }
                if let Some(ref ba) = sp.bundle_alias {
                    sem.insert("bundle_alias".to_string(), ba.clone());
                }
                if let Some(ref ma) = sp.member_alias {
                    sem.insert("member_alias".to_string(), ma.clone());
                }
            }
            if !resolved.candidate_rule_ids.is_empty() {
                sem.insert(
                    "candidate_rule_ids".to_string(),
                    resolved.candidate_rule_ids.join(","),
                );
            }

            let disc = if dep.target_request == TargetRequest::Default {
                format!("{}:{}", decl_id.as_str(), dep.configuration)
            } else {
                format!(
                    "{}:{}:{}",
                    decl_id.as_str(),
                    dep.configuration,
                    dep.target_request.as_str(),
                )
            };
            let eid = EdgeId::new("dep", &module_id.as_node_id(), &resolved.node_id, &disc);

            let Ok(edge_rec) = EdgeRecord::new_source_backed(
                eid.clone(),
                DomainKind::Gradle,
                "dep",
                module_id.as_node_id(),
                resolved.node_id.clone(),
                knowledge,
                reason_code,
                reason_detail,
                &sem,
                evidence,
            ) else {
                self.emit_global_diag(
                    GlobalDiagnosticKind::IncompleteDomainCoverage,
                    DiagnosticSeverity::Error,
                    ReasonCode::MalformedInput,
                    "internal_dep_edge_rejected",
                );
                continue;
            };
            self.edges.insert(edge_rec.id().clone(), edge_rec);
            self.declarations_proj
                .push((decl_id, module_id.clone(), primary_ev));

            let app_json = serde_json::json!({
                "kind": interp.applicability_kind.as_str(),
                "variant_hint": interp.variant_hint,
                "source_set": public_ss,
            })
            .to_string();

            self.deps_proj.push(GradleDepProjection {
                edge_id: eid,
                config_name: dep.configuration.clone(),
                component_kind: interp.component_kind,
                dep_role: interp.dep_role,
                target_request: dep.target_request,
                applicability_kind: interp.applicability_kind,
                variant_hint: interp.variant_hint.clone(),
                applicability_json: app_json,
                source_set: public_ss.map(str::to_string),
                origin: dep_origin.clone(),
                substitution_rule_id: resolved.substitution.as_ref().map(|s| s.rule.clone()),
                modifiers: dep.modifiers.clone(),
                guards: effective_guards.clone(),
                version_spec: resolved.version_spec,
                version_constraint_kind: resolved.version_constraint_kind,
            });

            // Never export unresolved/uncertain-identity edges into downstream context as authoritative!
            if knowledge != Knowledge::Unresolved
                && let Some(target_mod) = resolved.target_module
            {
                self.dep_edges_ctx.push(GradleDepEdgeContext {
                    build_id: build.id.clone(),
                    owning_project: module_id.clone(),
                    target_project: target_mod,
                    config_name: dep.configuration.clone(),
                    interpretation: interp.clone(),
                    origin: dep_origin.clone(),
                    is_conditional: !effective_guards.is_empty(),
                    is_substitution: resolved.substitution.is_some(),
                });
            }
        }
    }

    fn resolve_dependency_targets(
        &mut self,
        build: &BuildState,
        owner_path: &str,
        owner_id: &ModuleId,
        dep: &GradleDependencySite,
        evidence_file: &RepoPath,
    ) -> Vec<ResolvedTargetInfo> {
        match &dep.target_kind {
            GradleRawTargetKind::ProjectPath {
                path,
                configuration,
            } => {
                let resolved_path = resolve_relative_project_path(owner_path, path);
                let is_relative = !path.starts_with(':');
                if let Some(target_state) = build.modules.get(&resolved_path) {
                    let mid = ModuleId::new(&build.id, &resolved_path);
                    let (knowledge, reason_code, reason_detail, target_module) =
                        if target_state.identity_uncertain {
                            (
                                Knowledge::Unresolved,
                                Some(ReasonCode::DynamicContextMutation),
                                Some("uncertain_module_identity".to_string()),
                                None,
                            )
                        } else if configuration.is_some() {
                            (
                                Knowledge::Heuristic,
                                Some(ReasonCode::VariantApplicabilityUnknown),
                                Some("custom_target_configuration".to_string()),
                                Some(mid.clone()),
                            )
                        } else if is_relative {
                            (Knowledge::Derived, None, None, Some(mid.clone()))
                        } else {
                            (Knowledge::Declared, None, None, Some(mid.clone()))
                        };
                    vec![ResolvedTargetInfo {
                        node_id: mid.as_node_id(),
                        target_module,
                        knowledge,
                        reason_code,
                        reason_detail,
                        substitution: None,
                        subst_guards: Vec::new(),
                        candidate_rule_ids: Vec::new(),
                        version_spec: DepVersionSpec::NotApplicable,
                        version_constraint_kind: VersionConstraintKind::None,
                        extra_evidence: Vec::new(),
                    }]
                } else {
                    let hash_key = format!(
                        "{resolved_path}|{}|{}",
                        dep.configuration,
                        dep.target_request.as_str()
                    );
                    let Some(uref) = self.make_unresolved_node(
                        owner_id.as_str(),
                        "missing_module",
                        &hash_key,
                        "missing_module",
                        evidence_file,
                        dep.span,
                        ReasonCode::UnresolvedSymbol,
                        Some("missing_module".to_string()),
                    ) else {
                        return Vec::new();
                    };
                    self.emit_source_diag(
                        evidence_file,
                        dep.span,
                        DiagnosticSeverity::Warning,
                        ReasonCode::UnresolvedSymbol,
                        "unresolved_target_module",
                        Some(uref.clone()),
                    );
                    vec![ResolvedTargetInfo {
                        node_id: uref,
                        target_module: None,
                        knowledge: Knowledge::Unresolved,
                        reason_code: Some(ReasonCode::UnresolvedSymbol),
                        reason_detail: Some("missing_module".to_string()),
                        substitution: None,
                        subst_guards: Vec::new(),
                        candidate_rule_ids: Vec::new(),
                        version_spec: DepVersionSpec::NotApplicable,
                        version_constraint_kind: VersionConstraintKind::None,
                        extra_evidence: Vec::new(),
                    }]
                }
            }
            GradleRawTargetKind::TypeSafeAccessor { accessor } => {
                match classify_accessor_lookup(build, accessor) {
                    Ok(path) => {
                        let mid = ModuleId::new(&build.id, path);
                        vec![ResolvedTargetInfo {
                            node_id: mid.as_node_id(),
                            target_module: Some(mid),
                            knowledge: Knowledge::Derived,
                            reason_code: None,
                            reason_detail: None,
                            substitution: None,
                            subst_guards: Vec::new(),
                            candidate_rule_ids: Vec::new(),
                            version_spec: DepVersionSpec::NotApplicable,
                            version_constraint_kind: VersionConstraintKind::None,
                            extra_evidence: Vec::new(),
                        }]
                    }
                    Err((reason, detail, diag_key)) => {
                        let hash_key = format!(
                            "{accessor}|{}|{}",
                            dep.configuration,
                            dep.target_request.as_str()
                        );
                        let Some(uref) = self.make_unresolved_node(
                            owner_id.as_str(),
                            detail,
                            &hash_key,
                            detail,
                            evidence_file,
                            dep.span,
                            reason,
                            Some(detail.to_string()),
                        ) else {
                            return Vec::new();
                        };
                        self.emit_source_diag(
                            evidence_file,
                            dep.span,
                            DiagnosticSeverity::Warning,
                            reason,
                            diag_key,
                            Some(uref.clone()),
                        );
                        vec![ResolvedTargetInfo {
                            node_id: uref,
                            target_module: None,
                            knowledge: Knowledge::Unresolved,
                            reason_code: Some(reason),
                            reason_detail: Some(detail.to_string()),
                            substitution: None,
                            subst_guards: Vec::new(),
                            candidate_rule_ids: Vec::new(),
                            version_spec: DepVersionSpec::NotApplicable,
                            version_constraint_kind: VersionConstraintKind::None,
                            extra_evidence: Vec::new(),
                        }]
                    }
                }
            }
            GradleRawTargetKind::CatalogLibrary { catalog, alias } => {
                if build.uncertain_catalogs.contains(catalog) {
                    self.emit_source_diag(
                        evidence_file,
                        dep.span,
                        DiagnosticSeverity::Warning,
                        ReasonCode::MissingCatalogEntry,
                        "catalog_uncertain",
                        Some(owner_id.as_node_id()),
                    );
                    return Vec::new();
                }
                let norm = normalize_catalog_alias(alias);
                let Some((cat_path, cat)) = build.catalogs.get(catalog) else {
                    self.emit_source_diag(
                        evidence_file,
                        dep.span,
                        DiagnosticSeverity::Info,
                        ReasonCode::MissingCatalogEntry,
                        "catalog_unavailable",
                        Some(owner_id.as_node_id()),
                    );
                    return Vec::new();
                };
                let Some(entry) = cat.libraries.get(&norm) else {
                    self.emit_source_diag(
                        evidence_file,
                        dep.span,
                        DiagnosticSeverity::Info,
                        ReasonCode::MissingCatalogEntry,
                        "catalog_alias_absent",
                        Some(owner_id.as_node_id()),
                    );
                    return Vec::new();
                };
                let (Some(g), Some(a)) = (&entry.group, &entry.artifact) else {
                    return Vec::new();
                };
                let coord = format!("{g}:{a}");
                let (ver, vkind) = resolve_catalog_entry_version(entry, cat);
                let vspec = DepVersionSpec::CatalogEntry { version: ver };
                let cat_ev = Evidence {
                    path: cat_path.clone(),
                    span: entry.span,
                    snippet_role: "catalog_entry".to_string(),
                };
                self.match_substitution_rules(
                    build,
                    owner_id,
                    &coord,
                    Some(format!("{catalog}.{norm}")),
                    None,
                    None,
                    vspec,
                    vkind,
                    vec![cat_ev],
                    evidence_file,
                    dep.span,
                )
            }
            GradleRawTargetKind::CatalogBundle { catalog, alias } => {
                if build.uncertain_catalogs.contains(catalog) {
                    self.emit_source_diag(
                        evidence_file,
                        dep.span,
                        DiagnosticSeverity::Warning,
                        ReasonCode::MissingCatalogEntry,
                        "catalog_uncertain",
                        Some(owner_id.as_node_id()),
                    );
                    return Vec::new();
                }
                let norm_bundle = normalize_catalog_alias(alias);
                let Some((cat_path, cat)) = build.catalogs.get(catalog) else {
                    self.emit_source_diag(
                        evidence_file,
                        dep.span,
                        DiagnosticSeverity::Info,
                        ReasonCode::MissingCatalogEntry,
                        "catalog_unavailable",
                        Some(owner_id.as_node_id()),
                    );
                    return Vec::new();
                };
                let Some(members) = cat.bundles.get(&norm_bundle) else {
                    self.emit_source_diag(
                        evidence_file,
                        dep.span,
                        DiagnosticSeverity::Info,
                        ReasonCode::MissingCatalogEntry,
                        "bundle_alias_absent",
                        Some(owner_id.as_node_id()),
                    );
                    return Vec::new();
                };
                // Collect only matched member specs (never clone the full catalog!).
                struct BundleMemberSpec {
                    alias: String,
                    resolved: Option<(String, Option<String>, VersionConstraintKind, Span)>,
                }
                let member_specs: Vec<BundleMemberSpec> = members
                    .iter()
                    .map(|ma| {
                        let resolved = cat.libraries.get(ma).and_then(|e| {
                            let (Some(g), Some(a)) = (&e.group, &e.artifact) else {
                                return None;
                            };
                            let (ver, vkind) = resolve_catalog_entry_version(e, cat);
                            Some((format!("{g}:{a}"), ver, vkind, e.span))
                        });
                        BundleMemberSpec {
                            alias: ma.clone(),
                            resolved,
                        }
                    })
                    .collect();
                let cat_path_owned = cat_path.clone();

                let mut out = Vec::new();
                for spec in member_specs {
                    if let Some((coord, ver, vkind, espan)) = spec.resolved {
                        let vspec = DepVersionSpec::CatalogEntry { version: ver };
                        let cat_ev = Evidence {
                            path: cat_path_owned.clone(),
                            span: espan,
                            snippet_role: "catalog_entry".to_string(),
                        };
                        out.extend(self.match_substitution_rules(
                            build,
                            owner_id,
                            &coord,
                            None,
                            Some(format!("{catalog}.bundles.{norm_bundle}")),
                            Some(spec.alias),
                            vspec,
                            vkind,
                            vec![cat_ev],
                            evidence_file,
                            dep.span,
                        ));
                    } else {
                        self.emit_source_diag(
                            evidence_file,
                            dep.span,
                            DiagnosticSeverity::Info,
                            ReasonCode::MissingCatalogEntry,
                            "bundle_member_unresolved",
                            Some(owner_id.as_node_id()),
                        );
                    }
                }
                out
            }
            GradleRawTargetKind::ExternalCoord {
                group,
                artifact,
                version,
            } => {
                let coord = format!("{group}:{artifact}");
                let (vspec, vkind) = match version {
                    Some(v) => (
                        DepVersionSpec::InlineLiteral { version: v.clone() },
                        classify_version_constraint(v),
                    ),
                    None => (DepVersionSpec::Omitted, VersionConstraintKind::None),
                };
                self.match_substitution_rules(
                    build,
                    owner_id,
                    &coord,
                    None,
                    None,
                    None,
                    vspec,
                    vkind,
                    Vec::new(),
                    evidence_file,
                    dep.span,
                )
            }
            GradleRawTargetKind::Unresolved { reason, callee } => {
                if let Some(name) = callee.as_deref()
                    && self
                        .opts
                        .gradle_dependencies
                        .external_helpers
                        .contains(name)
                {
                    return Vec::new();
                }
                if !self.opts.include_unresolved_placeholders {
                    return Vec::new();
                }
                let sanitized = sanitize_reason_detail(reason);
                let hash_key = format!(
                    "{sanitized}|{}|{}",
                    dep.configuration,
                    dep.target_request.as_str()
                );
                let Some(uref) = self.make_unresolved_node(
                    owner_id.as_str(),
                    "unresolved_target",
                    &hash_key,
                    &sanitized,
                    evidence_file,
                    dep.span,
                    ReasonCode::UnsupportedExpression,
                    Some(sanitized.clone()),
                ) else {
                    return Vec::new();
                };
                self.emit_source_diag(
                    evidence_file,
                    dep.span,
                    DiagnosticSeverity::Warning,
                    ReasonCode::UnsupportedExpression,
                    "unresolved_target_expr",
                    Some(uref.clone()),
                );
                vec![ResolvedTargetInfo {
                    node_id: uref,
                    target_module: None,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::UnsupportedExpression),
                    reason_detail: Some(sanitized),
                    substitution: None,
                    subst_guards: Vec::new(),
                    candidate_rule_ids: Vec::new(),
                    version_spec: DepVersionSpec::UnresolvedExpr,
                    version_constraint_kind: VersionConstraintKind::Unresolved,
                    extra_evidence: Vec::new(),
                }]
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn match_substitution_rules(
        &mut self,
        build: &BuildState,
        owner_id: &ModuleId,
        coord: &str,
        catalog_alias: Option<String>,
        bundle_alias: Option<String>,
        member_alias: Option<String>,
        version_spec: DepVersionSpec,
        version_constraint_kind: VersionConstraintKind,
        mut extra_evidence: Vec<Evidence>,
        evidence_file: &RepoPath,
        span: Span,
    ) -> Vec<ResolvedTargetInfo> {
        let Some(matches) = build.subst_rules_by_coord.get(coord) else {
            return Vec::new();
        };
        match matches.len() {
            0 => Vec::new(),
            1 => {
                let rule = &matches[0];
                let mut subst_guards = rule.inclusion_guards.clone();
                subst_guards.extend(rule.guards.iter().cloned());
                let prov = SubstitutionProvenance {
                    rule: rule.id.clone(),
                    coord: coord.to_string(),
                    catalog_alias,
                    bundle_alias,
                    member_alias,
                };
                if build.subst_inventory_incomplete {
                    let Some(uref) = self.make_unresolved_node(
                        owner_id.as_str(),
                        "incomplete_substitution_inventory",
                        rule.id.as_str(),
                        "incomplete_substitution_inventory",
                        evidence_file,
                        span,
                        ReasonCode::AmbiguousBinding,
                        Some("incomplete_substitution_inventory".to_string()),
                    ) else {
                        return Vec::new();
                    };
                    return vec![ResolvedTargetInfo {
                        node_id: uref,
                        target_module: None,
                        knowledge: Knowledge::Unresolved,
                        reason_code: Some(ReasonCode::AmbiguousBinding),
                        reason_detail: Some("incomplete_substitution_inventory".to_string()),
                        substitution: Some(prov),
                        subst_guards,
                        candidate_rule_ids: vec![rule.id.as_str().to_string()],
                        version_spec,
                        version_constraint_kind,
                        extra_evidence,
                    }];
                }
                let Some(ref target_proj_path) = rule.target_project_path else {
                    let Some(uref) = self.make_unresolved_node(
                        owner_id.as_str(),
                        "unresolved_substitution_target",
                        rule.id.as_str(),
                        "dynamic_substitution_target",
                        evidence_file,
                        span,
                        ReasonCode::UnsupportedExpression,
                        Some("dynamic_substitution_target".to_string()),
                    ) else {
                        return Vec::new();
                    };
                    return vec![ResolvedTargetInfo {
                        node_id: uref,
                        target_module: None,
                        knowledge: Knowledge::Unresolved,
                        reason_code: Some(ReasonCode::UnsupportedExpression),
                        reason_detail: Some("dynamic_substitution_target".to_string()),
                        substitution: Some(prov),
                        subst_guards,
                        candidate_rule_ids: vec![rule.id.as_str().to_string()],
                        version_spec,
                        version_constraint_kind,
                        extra_evidence,
                    }];
                };
                if let Some(ref tbid) = rule.target_build
                    && let Some(tbuild) = self.builds.get(tbid)
                {
                    if let Some(target_state) = tbuild.modules.get(target_proj_path) {
                        let mid = ModuleId::new(tbid, target_proj_path);
                        extra_evidence.push(Evidence {
                            path: build.settings_path.clone(),
                            span: rule.span,
                            snippet_role: "substitution".to_string(),
                        });
                        if target_state.identity_uncertain {
                            return vec![ResolvedTargetInfo {
                                node_id: mid.as_node_id(),
                                target_module: None,
                                knowledge: Knowledge::Unresolved,
                                reason_code: Some(ReasonCode::DynamicContextMutation),
                                reason_detail: Some("uncertain_substitution_target".to_string()),
                                substitution: Some(prov),
                                subst_guards,
                                candidate_rule_ids: vec![rule.id.as_str().to_string()],
                                version_spec,
                                version_constraint_kind,
                                extra_evidence,
                            }];
                        }
                        return vec![ResolvedTargetInfo {
                            node_id: mid.as_node_id(),
                            target_module: Some(mid),
                            knowledge: if subst_guards.is_empty() {
                                Knowledge::Derived
                            } else {
                                Knowledge::Unresolved
                            },
                            reason_code: (!subst_guards.is_empty())
                                .then_some(ReasonCode::ConditionalSubstitution),
                            reason_detail: None,
                            substitution: Some(prov),
                            subst_guards,
                            candidate_rule_ids: vec![rule.id.as_str().to_string()],
                            version_spec,
                            version_constraint_kind,
                            extra_evidence,
                        }];
                    }
                    // Included build exists, target module missing -> UnresolvedSymbol (NOT ExternalBuildUnavailable!).
                    let Some(uref) = self.make_unresolved_node(
                        owner_id.as_str(),
                        "missing_substitution_module",
                        rule.id.as_str(),
                        "missing_substitution_module",
                        evidence_file,
                        span,
                        ReasonCode::UnresolvedSymbol,
                        Some("missing_substitution_module".to_string()),
                    ) else {
                        return Vec::new();
                    };
                    return vec![ResolvedTargetInfo {
                        node_id: uref,
                        target_module: None,
                        knowledge: Knowledge::Unresolved,
                        reason_code: Some(ReasonCode::UnresolvedSymbol),
                        reason_detail: Some("missing_substitution_module".to_string()),
                        substitution: Some(prov),
                        subst_guards,
                        candidate_rule_ids: vec![rule.id.as_str().to_string()],
                        version_spec,
                        version_constraint_kind,
                        extra_evidence,
                    }];
                }
                let Some(uref) = self.make_unresolved_node(
                    owner_id.as_str(),
                    "unresolved_substitution_build",
                    rule.id.as_str(),
                    "external_build_unavailable",
                    evidence_file,
                    span,
                    ReasonCode::ExternalBuildUnavailable,
                    Some("external_build_unavailable".to_string()),
                ) else {
                    return Vec::new();
                };
                vec![ResolvedTargetInfo {
                    node_id: uref,
                    target_module: None,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::ExternalBuildUnavailable),
                    reason_detail: Some("external_build_unavailable".to_string()),
                    substitution: Some(prov),
                    subst_guards,
                    candidate_rule_ids: vec![rule.id.as_str().to_string()],
                    version_spec,
                    version_constraint_kind,
                    extra_evidence,
                }]
            }
            _ => {
                let candidate_ids: Vec<String> =
                    matches.iter().map(|r| r.id.as_str().to_string()).collect();
                let Some(uref) = self.make_unresolved_node(
                    owner_id.as_str(),
                    "ambiguous_substitution",
                    &candidate_ids.join(","),
                    "ambiguous_substitution",
                    evidence_file,
                    span,
                    ReasonCode::AmbiguousBinding,
                    Some("ambiguous_substitution".to_string()),
                ) else {
                    return Vec::new();
                };
                self.emit_source_diag(
                    evidence_file,
                    span,
                    DiagnosticSeverity::Warning,
                    ReasonCode::AmbiguousBinding,
                    "ambiguous_substitution",
                    Some(uref.clone()),
                );
                vec![ResolvedTargetInfo {
                    node_id: uref,
                    target_module: None,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::AmbiguousBinding),
                    reason_detail: Some("ambiguous_substitution".to_string()),
                    substitution: None,
                    subst_guards: Vec::new(),
                    candidate_rule_ids: candidate_ids,
                    version_spec,
                    version_constraint_kind,
                    extra_evidence,
                }]
            }
        }
    }

    fn emit_project_relation(
        &mut self,
        build: &BuildState,
        mstate: &ResolvedModuleState,
        module_id: &ModuleId,
        rel: &crate::model::gradle::GradleProjectRelationSite,
        bs_path: &RepoPath,
        ordinal: usize,
    ) {
        let kind_str = match rel.kind {
            ProjectRelationKind::ProfileProducer => "profile_producer",
            ProjectRelationKind::TestTarget => "test_target",
        };
        let mut target_uncertain =
            mstate.identity_uncertain || rel.qualifier.as_deref() == Some("?unresolved");
        let mut unresolved_reason: Option<ReasonCode> = None;
        let to_node_opt = if let Some(ref raw_target) = rel.target_path {
            if rel.target_expr == "projects_accessor" {
                let acc = raw_target.strip_prefix("projects.").unwrap_or(raw_target);
                match classify_accessor_lookup(build, acc) {
                    Ok(p) => {
                        if build.modules.get(p).is_some_and(|ms| ms.identity_uncertain) {
                            target_uncertain = true;
                        }
                        Some(ModuleId::new(&build.id, p).as_node_id())
                    }
                    Err((reason, detail, _diag_key)) => {
                        unresolved_reason = Some(reason);
                        self.make_unresolved_node(
                            module_id.as_str(),
                            kind_str,
                            "accessor",
                            detail,
                            bs_path,
                            rel.span,
                            reason,
                            Some(detail.to_string()),
                        )
                    }
                }
            } else if !is_valid_gradle_project_path(raw_target, true) {
                unresolved_reason = Some(ReasonCode::UnsupportedExpression);
                self.make_unresolved_node(
                    module_id.as_str(),
                    kind_str,
                    "invalid_path",
                    "unresolved_relation_target",
                    bs_path,
                    rel.span,
                    ReasonCode::UnsupportedExpression,
                    Some("invalid_relation_target".to_string()),
                )
            } else {
                let norm = resolve_relative_project_path(&mstate.effective_path, raw_target);
                if let Some(ms) = build.modules.get(&norm) {
                    if ms.identity_uncertain {
                        target_uncertain = true;
                    }
                    Some(ModuleId::new(&build.id, &norm).as_node_id())
                } else {
                    unresolved_reason = Some(ReasonCode::UnresolvedSymbol);
                    self.make_unresolved_node(
                        module_id.as_str(),
                        kind_str,
                        "missing_module",
                        "unresolved_relation_target",
                        bs_path,
                        rel.span,
                        ReasonCode::UnresolvedSymbol,
                        Some("unresolved_relation_target".to_string()),
                    )
                }
            }
        } else {
            unresolved_reason = Some(ReasonCode::UnsupportedExpression);
            self.make_unresolved_node(
                module_id.as_str(),
                kind_str,
                "dynamic",
                "dynamic_relation_target",
                bs_path,
                rel.span,
                ReasonCode::UnsupportedExpression,
                Some("dynamic_relation_target".to_string()),
            )
        };
        let Some(to_node) = to_node_opt else {
            return;
        };
        let is_unresolved = to_node.as_str().starts_with("unresolved.") || target_uncertain;
        let knowledge = if is_unresolved {
            Knowledge::Unresolved
        } else if !rel.guards.is_empty() {
            Knowledge::Heuristic
        } else {
            Knowledge::Declared
        };
        let reason = match knowledge {
            Knowledge::Unresolved if target_uncertain => Some(ReasonCode::DynamicContextMutation),
            Knowledge::Unresolved => unresolved_reason.or(Some(ReasonCode::UnresolvedSymbol)),
            Knowledge::Heuristic => Some(ReasonCode::ConditionalBranch),
            _ => None,
        };
        let mut sem = BTreeMap::new();
        if let Some(ref q) = rel.qualifier
            && q != "?unresolved"
        {
            sem.insert("qualifier".to_string(), q.clone());
        }
        let eid = EdgeId::new(kind_str, &module_id.as_node_id(), &to_node, &ordinal.to_string());
        let ev = Evidence {
            path: bs_path.clone(),
            span: rel.span,
            snippet_role: "relation".to_string(),
        };
        if let Ok(rec) = EdgeRecord::new_source_backed(
            eid,
            DomainKind::Gradle,
            kind_str,
            module_id.as_node_id(),
            to_node,
            knowledge,
            reason,
            None,
            &sem,
            vec![ev],
        ) {
            self.edges.insert(rec.id().clone(), rec);
        }
    }

    /// Creates an unresolved node with a clean-room SHA-256 ID payload (NEVER embeds raw source text!).
    #[allow(clippy::too_many_arguments)]
    fn make_unresolved_node(
        &mut self,
        owner: &str,
        kind: &str,
        hash_input: &str,
        safe_label: &str,
        file: &RepoPath,
        span: Span,
        reason: ReasonCode,
        detail: Option<String>,
    ) -> Option<NodeId> {
        let mut h = Sha256::new();
        h.update(owner.as_bytes());
        h.update([0]);
        h.update(kind.as_bytes());
        h.update([0]);
        h.update(hash_input.as_bytes());
        let digest_hex = format_hex_lower(&h.finalize());
        let ord = self.next_diag_ord(&format!("uref:{kind}:{owner}:{digest_hex}"));
        let uref = UnresolvedRefId::new(owner, kind, &digest_hex, ord);
        let nid = uref.as_node_id();
        let mut sem = BTreeMap::new();
        sem.insert("owner".to_string(), owner.to_string());
        sem.insert("ref_kind".to_string(), kind.to_string());
        let ev = Evidence {
            path: file.clone(),
            span,
            snippet_role: "unresolved".to_string(),
        };
        match NodeRecord::new_source_backed(
            nid.clone(),
            DomainKind::Gradle,
            "unresolved_ref",
            sanitize_reason_detail(safe_label),
            Knowledge::Unresolved,
            Some(reason),
            detail,
            &sem,
            vec![ev],
        ) {
            Ok(rec) => {
                self.nodes.insert(nid.clone(), rec);
                Some(nid)
            }
            Err(_) => {
                self.emit_global_diag(
                    GlobalDiagnosticKind::IncompleteDomainCoverage,
                    DiagnosticSeverity::Error,
                    ReasonCode::MalformedInput,
                    "internal_unresolved_node_rejected",
                );
                None
            }
        }
    }

    fn into_output(self, input_digest: [u8; 32]) -> (DomainOutput, GradleContextFacts) {
        let mut modules_ctx = BTreeMap::new();
        for build in self.builds.values() {
            for m in build.modules.values() {
                let mid = ModuleId::new(&build.id, &m.effective_path);
                let dir_uncertain = m.identity_uncertain || m.project_dir_unresolved;
                let script_uncertain = dir_uncertain || m.build_file_name_unresolved;
                modules_ctx.insert(
                    mid.clone(),
                    GradleModuleContext {
                        module_id: mid,
                        build_id: build.id.clone(),
                        gradle_path: m.effective_path.clone(),
                        project_dir: if dir_uncertain {
                            None
                        } else {
                            m.project_dir.clone()
                        },
                        build_script: if script_uncertain {
                            None
                        } else {
                            m.build_script.clone()
                        },
                        applied_plugins: if script_uncertain {
                            Vec::new()
                        } else {
                            m.applied_plugins.clone()
                        },
                    },
                );
            }
        }
        let plugin_build_roots: Vec<RepoPath> = self
            .plugin_builds
            .iter()
            .filter_map(|bid| self.builds.get(bid).map(|b| b.dir.clone()))
            .collect();

        let mut diagnostics = self.diagnostics;
        diagnostics.sort();
        diagnostics.dedup_by(|a, b| a.id == b.id);

        let mut deps_proj = self.deps_proj;
        deps_proj.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));

        let output = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest,
            nodes: self.nodes.into_values().collect(),
            edges: self.edges.into_values().collect(),
            diagnostics,
            projections: DomainProjections::Gradle(GradleProjections {
                deps: deps_proj,
                inclusions: self.inclusions_proj,
                declarations: self.declarations_proj,
            }),
        };

        let ctx = GradleContextFacts {
            root_project_name: self.root_project_name,
            settings_path: self.root_settings_path,
            modules: modules_ctx,
            dep_edges: self.dep_edges_ctx,
            source_set_registrations: self.source_set_regs,
            room_schema_dirs: self.room_schema_dirs.into_iter().collect(),
            plugin_build_roots,
        };

        (output, ctx)
    }
}

enum SettingsOp<'a> {
    Include(&'a crate::model::gradle::GradleIncludeSite),
    ProjectDir(&'a str, Option<&'a DeclaredLiteral>, bool),
    Rename(&'a str, Option<&'a str>, bool),
    BuildFileName(&'a str, Option<&'a DeclaredLiteral>, bool),
}

enum DirResolveOutcome {
    Resolved(RepoPath),
    Unresolved(ReasonCode),
}

fn insert_class_source(
    class_sources: &mut BTreeMap<String, (RepoPath, GradlePluginSourceFacts)>,
    ambiguous_classes: &mut BTreeSet<String>,
    key: &str,
    path: &RepoPath,
    pf: &GradlePluginSourceFacts,
) {
    if ambiguous_classes.contains(key) {
        return;
    }
    if class_sources.contains_key(key) {
        class_sources.remove(key);
        ambiguous_classes.insert(key.to_string());
    } else {
        class_sources.insert(key.to_string(), (path.clone(), pf.clone()));
    }
}

fn classify_version_constraint(ver: &str) -> VersionConstraintKind {
    if ver.contains('+')
        || ver.contains('[')
        || ver.contains(']')
        || ver.contains('(')
        || ver.contains(')')
        || ver.contains(',')
        || ver.starts_with("strictly")
        || ver.starts_with("require")
        || ver.starts_with("prefer")
        || ver.starts_with("latest.")
    {
        VersionConstraintKind::RichConstraint
    } else {
        VersionConstraintKind::ExactLiteral
    }
}

fn resolve_catalog_entry_version(
    entry: &crate::model::gradle::GradleCatalogEntry,
    cat: &GradleCatalogFacts,
) -> (Option<String>, VersionConstraintKind) {
    if let Some(ref v) = entry.version {
        return (Some(v.clone()), classify_version_constraint(v));
    }
    if let Some(ref vref) = entry.version_ref {
        return match cat.versions.get(vref) {
            Some(v) => (Some(v.clone()), classify_version_constraint(v)),
            // Missing `version.ref` is Unresolved, NOT versionless None!
            None => (None, VersionConstraintKind::Unresolved),
        };
    }
    (None, VersionConstraintKind::None)
}

fn format_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn normalize_gradle_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == ":" {
        return ":".to_string();
    }
    let with_leading = if trimmed.starts_with(':') {
        trimmed.to_string()
    } else {
        format!(":{trimmed}")
    };
    let stripped = with_leading.trim_end_matches(':');
    if stripped.is_empty() {
        ":".to_string()
    } else {
        stripped.to_string()
    }
}

fn parent_gradle_path(path: &str) -> String {
    if path == ":" {
        return ":".to_string();
    }
    match path.rfind(':') {
        Some(0) | None => ":".to_string(),
        Some(idx) => path[..idx].to_string(),
    }
}

fn resolve_relative_project_path(owner_path: &str, raw_target: &str) -> String {
    let trimmed = raw_target.trim();
    if trimmed.starts_with(':') {
        return normalize_gradle_path(trimmed);
    }
    let clean = trimmed.trim_end_matches(':');
    if clean.is_empty() {
        return ":".to_string();
    }
    if owner_path == ":" {
        format!(":{clean}")
    } else {
        format!("{owner_path}:{clean}")
    }
}

pub fn is_valid_gradle_accessor_segment(seg: &str) -> bool {
    let mut chars = seg.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn gradle_segment_to_camel_case(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    let mut cap_next = false;
    let mut first = true;
    for ch in seg.chars() {
        if ch == '-' || ch == '_' {
            if !first {
                cap_next = true;
            }
            continue;
        }
        if cap_next {
            out.push(ch.to_ascii_uppercase());
            cap_next = false;
        } else if first {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
        first = false;
    }
    out
}

fn join_relative_repo_path(base_dir: &RepoPath, rel: &str) -> Option<RepoPath> {
    let mut segs: Vec<String> = base_dir.segments().map(str::to_string).collect();
    for part in rel.split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                segs.pop()?;
            }
            other => segs.push(other.to_string()),
        }
    }
    if segs.is_empty() {
        Some(RepoPath::root())
    } else {
        RepoPath::new_non_empty(segs.join("/")).ok()
    }
}

fn join_dir_id(build: &mut BuildState, parent_id: usize, seg: &str) -> usize {
    let key = (parent_id, seg.to_string());
    if let Some(&id) = build.dir_trie.get(&key) {
        return id;
    }
    let next = build.dir_trie.len() + 1;
    build.dir_trie.insert(key, next);
    next
}

fn intern_repo_path(build: &mut BuildState, path: &RepoPath) -> usize {
    let mut id = 0usize;
    for seg in path.as_str().split('/') {
        if seg.is_empty() {
            continue;
        }
        id = join_dir_id(build, id, seg);
    }
    id
}

fn record_rename_dest_uncertainty(build: &mut BuildState, norm: &str, new_name: &str) {
    let parent = parent_gradle_path(norm);
    let dest_path = if parent == ":" {
        format!(":{new_name}")
    } else {
        format!("{parent}:{new_name}")
    };
    build
        .possible_rename_dest_origins
        .entry(dest_path.clone())
        .or_default()
        .insert(norm.to_string());
    // Mark any pre-existing module (and descendants) at the destination path uncertain at most
    // once per subtree root (O(D + R log R), never O(R * D)).
    if dest_path != norm {
        mark_subtree_uncertain(build, &dest_path);
    }
}

fn mark_subtree_uncertain(build: &mut BuildState, root: &str) {
    // Only cache existing descriptors so a skipped/missing path can never mask a later `include`.
    if !build.modules.contains_key(root) {
        return;
    }
    if !build.uncertain_subtrees.insert(root.to_string()) {
        return;
    }
    if let Some(m) = build.modules.get_mut(root) {
        m.identity_uncertain = true;
    }
    let prefix = format!("{root}:");
    for (k, dm) in build.modules.range_mut(prefix.clone()..) {
        if !k.starts_with(&prefix) {
            break;
        }
        dm.identity_uncertain = true;
    }
}

fn is_under_possible_rename_dest(build: &BuildState, path: &str) -> bool {
    if build.possible_rename_dest_origins.is_empty() {
        return false;
    }
    if build.possible_rename_dest_origins.contains_key(path) {
        return true;
    }
    for (idx, b) in path.bytes().enumerate() {
        if b == b':' && idx > 0 && build.possible_rename_dest_origins.contains_key(&path[..idx]) {
            return true;
        }
    }
    false
}

fn gradle_path_to_accessor_key(path: &str) -> Option<String> {
    if path == ":" {
        return None;
    }
    let segs: Vec<&str> = path.trim_start_matches(':').split(':').collect();
    if segs.iter().any(|s| !is_valid_gradle_accessor_segment(s)) {
        return None;
    }
    Some(
        segs.into_iter()
            .map(gradle_segment_to_camel_case)
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn has_distinct_rename_dest_collision(
    key: &str,
    mod_path: &str,
    dest_acc_origins: &BTreeMap<String, BTreeSet<String>>,
    origin_desc_accs: &BTreeMap<String, BTreeMap<String, Option<String>>>,
) -> bool {
    if dest_acc_origins.is_empty() {
        return false;
    }
    let len = key.len();
    for (idx, b) in key.bytes().enumerate() {
        if b == b'.' || idx + 1 == len {
            let split_at = if b == b'.' { idx } else { len };
            let prefix = &key[..split_at];
            let suffix = if split_at < len {
                &key[split_at + 1..]
            } else {
                ""
            };
            if let Some(origins) = dest_acc_origins.get(prefix) {
                if origins.len() >= 2 {
                    if suffix.is_empty() {
                        return true;
                    }
                    continue;
                }
                if let Some(origin_root) = origins.first() {
                    if suffix.is_empty() {
                        if origin_root != mod_path {
                            return true;
                        }
                    } else if let Some(desc_map) = origin_desc_accs.get(origin_root)
                        && let Some(slot) = desc_map.get(suffix)
                    {
                        match slot {
                            Some(desc_path) => {
                                if desc_path != mod_path {
                                    return true;
                                }
                            }
                            None => return true,
                        }
                    }
                }
            }
        }
    }
    false
}

fn has_acc_prefix_in_map(
    accessor: &str,
    dest_acc_origins: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    if dest_acc_origins.is_empty() {
        return false;
    }
    if dest_acc_origins.contains_key(accessor) {
        return true;
    }
    for (idx, b) in accessor.bytes().enumerate() {
        if b == b'.' && dest_acc_origins.contains_key(&accessor[..idx]) {
            return true;
        }
    }
    false
}

fn classify_accessor_lookup<'b>(
    build: &'b BuildState,
    accessor: &str,
) -> Result<&'b str, (ReasonCode, &'static str, &'static str)> {
    if !build.typesafe_accessors_enabled || build.typesafe_accessors_dynamic {
        let reason = if build.typesafe_accessors_dynamic {
            ReasonCode::DynamicContextMutation
        } else {
            ReasonCode::UnsupportedDsl
        };
        return Err((reason, "accessors_unavailable", "typesafe_accessors_unavailable"));
    }
    if build.has_unresolved_dynamic_include {
        return Err((
            ReasonCode::DynamicContextMutation,
            "incomplete_module_inventory",
            "ambiguous_project_accessor",
        ));
    }
    if has_acc_prefix_in_map(accessor, &build.possible_rename_dest_acc_origins) {
        return Err((
            ReasonCode::AmbiguousBinding,
            "ambiguous_accessor",
            "ambiguous_project_accessor",
        ));
    }
    let root_acc_opt = build
        .root_project_name
        .as_deref()
        .filter(|name| is_valid_gradle_accessor_segment(name))
        .map(gradle_segment_to_camel_case);
    let root_rest_opt = root_acc_opt
        .as_deref()
        .and_then(|root_acc| accessor.strip_prefix(root_acc)?.strip_prefix('.'));

    match build.accessor_index.get(accessor) {
        Some(AccessorEntry::Unique(path)) => {
            if let Some(rest) = root_rest_opt
                && (has_acc_prefix_in_map(rest, &build.possible_rename_dest_acc_origins)
                    || build.accessor_index.contains_key(rest))
            {
                return Err((
                    ReasonCode::AmbiguousBinding,
                    "ambiguous_accessor",
                    "ambiguous_project_accessor",
                ));
            }
            if root_acc_opt.as_deref() == Some(accessor) {
                return Err((
                    ReasonCode::AmbiguousBinding,
                    "ambiguous_accessor",
                    "ambiguous_project_accessor",
                ));
            }
            Ok(path.as_str())
        }
        Some(AccessorEntry::Ambiguous) => Err((
            ReasonCode::AmbiguousBinding,
            "ambiguous_accessor",
            "ambiguous_project_accessor",
        )),
        None => {
            if root_acc_opt.as_deref() == Some(accessor) && build.modules.contains_key(":") {
                return Ok(":");
            }
            if let Some(rest) = root_rest_opt {
                if has_acc_prefix_in_map(rest, &build.possible_rename_dest_acc_origins) {
                    return Err((
                        ReasonCode::AmbiguousBinding,
                        "ambiguous_accessor",
                        "ambiguous_project_accessor",
                    ));
                }
                return match build.accessor_index.get(rest) {
                    Some(AccessorEntry::Unique(path)) => Ok(path.as_str()),
                    Some(AccessorEntry::Ambiguous) => Err((
                        ReasonCode::AmbiguousBinding,
                        "ambiguous_accessor",
                        "ambiguous_project_accessor",
                    )),
                    None => Err((
                        ReasonCode::UnresolvedSymbol,
                        "unresolved_accessor",
                        "unresolved_project_accessor",
                    )),
                };
            }
            Err((
                ReasonCode::UnresolvedSymbol,
                "unresolved_accessor",
                "unresolved_project_accessor",
            ))
        }
    }
}

fn sanitize_reason_detail(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-' | ',') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unresolved".to_string()
    } else {
        cleaned
    }
}

