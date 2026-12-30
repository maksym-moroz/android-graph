//! Gradle build topology, version catalog, convention plugin, and dependency models.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{
    BuildId, DeclarationId, EdgeId, InclusionId, ModuleId, PluginId, SubstitutionRuleId,
};
use crate::model::manifest::SourceSetRegistration;
use crate::provenance::{Evidence, Span};
use crate::source::{DeclaredLiteral, DeclaredPathRef, RepoPath};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildRole {
    CompositeBuild,
    PluginBuild,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetRequest {
    Default,
    TestFixtures,
    Platform,
    EnforcedPlatform,
}

impl TargetRequest {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::TestFixtures => "test_fixtures",
            Self::Platform => "platform",
            Self::EnforcedPlatform => "enforced_platform",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Main,
    UnitTest,
    AndroidTest,
    TestFixtures,
    ScreenshotTest,
    Lint,
    BaselineProfile,
    NonRuntime,
    Unknown,
}

impl ComponentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::UnitTest => "unit_test",
            Self::AndroidTest => "android_test",
            Self::TestFixtures => "test_fixtures",
            Self::ScreenshotTest => "screenshot_test",
            Self::Lint => "lint",
            Self::BaselineProfile => "baseline_profile",
            Self::NonRuntime => "non_runtime",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepRole {
    Api,
    Implementation,
    CompileOnlyApi,
    CompileOnly,
    RuntimeOnly,
    Processor,
    LintChecks,
    LintPublish,
    BaselineProfile,
    Desugaring,
    AndroidTestUtil,
    KtlintRuleset,
    DetektPlugins,
    NonRuntime,
    Unknown,
}

impl DepRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Implementation => "implementation",
            Self::CompileOnlyApi => "compile_only_api",
            Self::CompileOnly => "compile_only",
            Self::RuntimeOnly => "runtime_only",
            Self::Processor => "processor",
            Self::LintChecks => "lint_checks",
            Self::LintPublish => "lint_publish",
            Self::BaselineProfile => "baseline_profile",
            Self::Desugaring => "desugaring",
            Self::AndroidTestUtil => "android_test_util",
            Self::KtlintRuleset => "ktlint_ruleset",
            Self::DetektPlugins => "detekt_plugins",
            Self::NonRuntime => "non_runtime",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicabilityKind {
    Global,
    Main,
    Test,
    AndroidTest,
    TestFixtures,
    ScreenshotTest,
    VariantScoped,
    Unknown,
}

impl ApplicabilityKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Main => "main",
            Self::Test => "test",
            Self::AndroidTest => "android_test",
            Self::TestFixtures => "test_fixtures",
            Self::ScreenshotTest => "screenshot_test",
            Self::VariantScoped => "variant_scoped",
            Self::Unknown => "unknown",
        }
    }
}

/// Makes illegal `(origin_kind, plugin_id)` combinations unrepresentable (matches SQLite `gradle_deps` CHECK).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DepOrigin {
    Direct,
    ConventionPlugin { plugin_id: String },
}

impl DepOrigin {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::ConventionPlugin { .. } => "convention_plugin",
        }
    }

    pub fn plugin_id(&self) -> Option<&str> {
        match self {
            Self::Direct => None,
            Self::ConventionPlugin { plugin_id } => Some(plugin_id.as_str()),
        }
    }
}

/// Makes illegal `(version_source, requested_version)` combinations unrepresentable (matches SQLite `gradle_deps` CHECK).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum DepVersionSpec {
    NotApplicable,
    Omitted,
    UnresolvedExpr,
    InlineLiteral { version: String },
    CatalogEntry { version: Option<String> },
    PlatformBom { version: Option<String> },
    Constraint { version: Option<String> },
}

impl DepVersionSpec {
    pub const fn source_str(&self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::Omitted => "omitted",
            Self::UnresolvedExpr => "unresolved_expr",
            Self::InlineLiteral { .. } => "inline_literal",
            Self::CatalogEntry { .. } => "catalog_entry",
            Self::PlatformBom { .. } => "platform_bom",
            Self::Constraint { .. } => "constraint",
        }
    }

    pub fn requested_version(&self) -> Option<&str> {
        match self {
            Self::NotApplicable | Self::Omitted | Self::UnresolvedExpr => None,
            Self::InlineLiteral { version } => Some(version.as_str()),
            Self::CatalogEntry { version }
            | Self::PlatformBom { version }
            | Self::Constraint { version } => version.as_deref(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionConstraintKind {
    None,
    ExactLiteral,
    RichConstraint,
    Unresolved,
}

impl VersionConstraintKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ExactLiteral => "exact_literal",
            Self::RichConstraint => "rich_constraint",
            Self::Unresolved => "unresolved",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModifierKind {
    TransitiveFalse,
    Exclude,
    CapabilityOrAttribute,
    UnknownLambda,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardBranch {
    Then,
    Else,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct Guard {
    pub expr_span: Span,
    pub branch: GuardBranch,
    pub summary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PluginApplyStep {
    pub plugin_id: String,
    pub span: Span,
    pub step_guards: Vec<Guard>,
}

/// Physical declaration origin, strictly orthogonal to [`SubstitutionProvenance`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    DirectBuildFile {
        file: RepoPath,
        span: Span,
    },
    ConventionPlugin {
        plugin_id: String,
        plugin_file: RepoPath,
        decl_span: Span,
        apply_chain: Vec<PluginApplyStep>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct SubstitutionProvenance {
    pub rule: SubstitutionRuleId,
    pub coord: String,
    pub catalog_alias: Option<String>,
    pub bundle_alias: Option<String>,
    pub member_alias: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectRelationKind {
    ProfileProducer,
    TestTarget,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConfigurationInterpretation {
    pub component_kind: ComponentKind,
    pub dep_role: DepRole,
    pub target_request: TargetRequest,
    pub applicability_kind: ApplicabilityKind,
    pub variant_hint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleIncludeSite {
    pub paths: Vec<String>,
    pub conditional: bool,
    pub dynamic: bool,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleBuildInclusionSite {
    pub role: BuildRole,
    pub target_literal: Option<DeclaredLiteral>,
    pub explicit_name: Option<String>,
    pub guards: Vec<Guard>,
    pub substitutions: Vec<GradleSubstitutionSite>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleSubstitutionSite {
    pub module_coord: Option<String>,
    pub target_project_path: Option<String>,
    pub guards: Vec<Guard>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleCatalogDeclSite {
    pub alias: String,
    pub file_literal: Option<DeclaredLiteral>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleCustomSettingsCall {
    pub call_name: String,
    pub string_args: Vec<String>,
    pub has_dynamic_arg: bool,
    pub conditional: bool,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleSettingsFacts {
    pub root_project_name: Option<String>,
    pub root_project_name_dynamic: bool,
    pub typesafe_accessors_enabled: bool,
    pub typesafe_accessors_dynamic: bool,
    pub includes: Vec<GradleIncludeSite>,
    #[serde(default)]
    pub custom_include_calls: Vec<GradleCustomSettingsCall>,
    #[serde(default)]
    pub settings_plugins: Vec<GradlePluginApplySite>,
    pub project_dir_overrides: Vec<(String, Option<DeclaredLiteral>, bool, Span)>,
    pub project_renames: Vec<(String, Option<String>, bool, Span)>,
    pub build_file_name_overrides: Vec<(String, Option<DeclaredLiteral>, bool, Span)>,
    pub build_inclusions: Vec<GradleBuildInclusionSite>,
    pub catalog_decls: Vec<GradleCatalogDeclSite>,
    pub declared_refs: Vec<DeclaredPathRef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradlePluginApplySite {
    pub plugin_id: Option<String>,
    pub catalog_alias: Option<String>,
    pub constant_ref: Option<String>,
    pub apply_false: bool,
    pub guards: Vec<Guard>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleDependencySite {
    pub configuration: String,
    pub source_set: Option<String>,
    pub target_expr: String,
    pub target_kind: GradleRawTargetKind,
    pub target_request: TargetRequest,
    pub modifiers: Vec<ModifierKind>,
    pub guards: Vec<Guard>,
    pub span: Span,
    #[serde(default)]
    pub is_unverified_config_callee: bool,
    #[serde(default)]
    pub has_project_ref_arg: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GradleRawTargetKind {
    ProjectPath { path: String, configuration: Option<String> },
    TypeSafeAccessor { accessor: String },
    CatalogLibrary { catalog: String, alias: String },
    CatalogBundle { catalog: String, alias: String },
    ExternalCoord { group: String, artifact: String, version: Option<String> },
    Unresolved {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        callee: Option<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleProjectRelationSite {
    pub kind: ProjectRelationKind,
    pub target_expr: String,
    pub target_path: Option<String>,
    pub qualifier: Option<String>,
    pub guards: Vec<Guard>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleBuildFileFacts {
    pub applied_plugins: Vec<GradlePluginApplySite>,
    pub dependencies: Vec<GradleDependencySite>,
    pub relations: Vec<GradleProjectRelationSite>,
    pub room_schema_dirs: Vec<DeclaredLiteral>,
    pub declared_refs: Vec<DeclaredPathRef>,
    pub has_buildscript_deps: bool,
    pub has_constraints_project_ref: bool,
    pub has_cross_project_block: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleCatalogEntry {
    pub group: Option<String>,
    pub artifact: Option<String>,
    pub version: Option<String>,
    pub version_ref: Option<String>,
    pub plugin_id: Option<String>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleCatalogFacts {
    pub versions: BTreeMap<String, String>,
    pub libraries: BTreeMap<String, GradleCatalogEntry>,
    pub plugins: BTreeMap<String, GradleCatalogEntry>,
    pub bundles: BTreeMap<String, Vec<String>>,
    pub parse_error: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradlePropertiesFacts {
    /// Property key names only (values are intentionally excluded for clean-room secret hygiene).
    pub keys: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradlePluginSourceFacts {
    pub registered_plugin_ids: Vec<(String, Span)>,
    pub string_constants: BTreeMap<String, String>,
    pub dependencies: Vec<GradleDependencySite>,
    pub applied_plugins: Vec<GradlePluginApplySite>,
    pub has_unresolved_effect: bool,
    pub declared_refs: Vec<DeclaredPathRef>,
}

/// Intrinsic Phase A Gradle facts for a single source file.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleFileFacts {
    pub settings: Option<GradleSettingsFacts>,
    pub build_file: Option<GradleBuildFileFacts>,
    pub catalog: Option<GradleCatalogFacts>,
    pub properties: Option<GradlePropertiesFacts>,
    pub plugin_source: Option<GradlePluginSourceFacts>,
    pub declared_refs: Vec<DeclaredPathRef>,
}

/// Compact resolved Gradle dependency edge shared with downstream domain resolvers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleDepEdgeContext {
    pub build_id: BuildId,
    pub owning_project: ModuleId,
    pub target_project: ModuleId,
    pub config_name: String,
    pub interpretation: ConfigurationInterpretation,
    pub origin: DepOrigin,
    pub is_conditional: bool,
    pub is_substitution: bool,
}

/// Module metadata shared from `gradle::resolve` to downstream domain resolvers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleModuleContext {
    pub module_id: ModuleId,
    pub build_id: BuildId,
    pub gradle_path: String,
    pub project_dir: Option<RepoPath>,
    pub build_script: Option<RepoPath>,
    pub applied_plugins: Vec<PluginId>,
}

/// Resolved Gradle context facts passed from Phase B `gradle::resolve` into `room`, `manifest`, and `di`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleContextFacts {
    pub root_project_name: Option<String>,
    pub settings_path: Option<RepoPath>,
    pub modules: BTreeMap<ModuleId, GradleModuleContext>,
    pub dep_edges: Vec<GradleDepEdgeContext>,
    pub source_set_registrations: BTreeMap<RepoPath, Vec<SourceSetRegistration>>,
    pub room_schema_dirs: Vec<RepoPath>,
    pub plugin_build_roots: Vec<RepoPath>,
}

impl GradleContextFacts {
    pub fn empty() -> Self {
        Self {
            root_project_name: None,
            settings_path: None,
            modules: BTreeMap::new(),
            dep_edges: Vec::new(),
            source_set_registrations: BTreeMap::new(),
            room_schema_dirs: Vec::new(),
            plugin_build_roots: Vec::new(),
        }
    }
}

/// Projection row lowered directly into SQLite `gradle_deps`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleDepProjection {
    pub edge_id: EdgeId,
    pub config_name: String,
    pub component_kind: ComponentKind,
    pub dep_role: DepRole,
    pub target_request: TargetRequest,
    pub applicability_kind: ApplicabilityKind,
    pub variant_hint: Option<String>,
    pub applicability_json: String,
    pub source_set: Option<String>,
    pub origin: DepOrigin,
    pub substitution_rule_id: Option<SubstitutionRuleId>,
    pub modifiers: Vec<ModifierKind>,
    pub guards: Vec<Guard>,
    pub version_spec: DepVersionSpec,
    pub version_constraint_kind: VersionConstraintKind,
}

/// Complete Gradle domain projection payload emitted by `gradle::resolve`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GradleProjections {
    pub deps: Vec<GradleDepProjection>,
    pub inclusions: Vec<(InclusionId, BuildRole, Option<BuildId>)>,
    pub declarations: Vec<(DeclarationId, ModuleId, Evidence)>,
}
