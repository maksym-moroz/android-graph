//! Android Manifest declaration models and shared pure interpretation helpers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{ManifestComponentId, ManifestFileId, ModuleId};
use crate::provenance::Span;
use crate::source::{DeclaredLiteral, RepoPath};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BooleanDeclaration {
    Absent,
    Literal { value: bool },
    Resource { raw: String },
    Placeholder { raw: String },
    Invalid { raw: String },
}

impl BooleanDeclaration {
    pub const fn as_db_str(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Literal { value: true } => "true",
            Self::Literal { value: false } => "false",
            Self::Resource { .. } => "resource",
            Self::Placeholder { .. } => "placeholder",
            Self::Invalid { .. } => "invalid",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StringAttribute {
    Absent,
    Empty,
    Literal { value: String },
    Resource { raw: String },
    Placeholder { raw: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MergerNodeAction {
    Absent,
    Merge,
    MergeOnlyAttributes,
    Replace,
    Remove,
    RemoveAll,
    Strict,
    Unknown { raw: String },
}

impl MergerNodeAction {
    pub const fn as_db_str(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Merge => "merge",
            Self::MergeOnlyAttributes => "merge_only_attributes",
            Self::Replace => "replace",
            Self::Remove => "remove",
            Self::RemoveAll => "remove_all",
            Self::Strict => "strict",
            Self::Unknown { .. } => "unknown",
        }
    }

    pub const fn is_removal(&self) -> bool {
        matches!(self, Self::Remove | Self::RemoveAll)
    }
}

/// Parent `<application>` removal directives matching SQLite `manifest_components.parent_directive`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentRemovalDirective {
    Remove,
    RemoveAll,
}

impl ParentRemovalDirective {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Remove => "remove",
            Self::RemoveAll => "remove_all",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct MergerAttributeRef {
    pub raw: String,
    pub namespace_uri: Option<String>,
    pub local_name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct MergerDirectives {
    pub node: MergerNodeAction,
    pub replace: Vec<MergerAttributeRef>,
    pub remove: Vec<MergerAttributeRef>,
    pub strict: Vec<MergerAttributeRef>,
    pub selector: Option<String>,
}

impl Default for MergerDirectives {
    fn default() -> Self {
        Self {
            node: MergerNodeAction::Absent,
            replace: Vec::new(),
            remove: Vec::new(),
            strict: Vec::new(),
            selector: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ChildDirective {
    pub tag: String,
    pub name: Option<String>,
    pub merger: MergerDirectives,
}

/// Structured `<data>` element preserving host/port authority pairing.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DataElement {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub path: Option<String>,
    pub path_prefix: Option<String>,
    pub path_pattern: Option<String>,
    pub path_suffix: Option<String>,
    pub path_advanced_pattern: Option<String>,
    pub ssp: Option<String>,
    pub ssp_prefix: Option<String>,
    pub ssp_pattern: Option<String>,
    pub ssp_suffix: Option<String>,
    pub mime_type: Option<String>,
    pub extra: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct UriRelativeFilterGroup {
    pub allow: BooleanDeclaration,
    pub data: Vec<DataElement>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct IntentFilter {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub auto_verify: BooleanDeclaration,
    pub priority: StringAttribute,
    pub order: StringAttribute,
    pub data: Vec<DataElement>,
    pub relative_filter_groups: Vec<UriRelativeFilterGroup>,
    pub merger: MergerDirectives,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestComponentKind {
    Activity,
    ActivityAlias,
    Service,
    Receiver,
    Provider,
}

impl ManifestComponentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Activity => "activity",
            Self::ActivityAlias => "activity_alias",
            Self::Service => "service",
            Self::Receiver => "receiver",
            Self::Provider => "provider",
        }
    }
}

/// Shared exported-state interpretation used identically by `store::query` and `projections/manifest`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportedState {
    True,
    False,
    Resource,
    Placeholder,
    Invalid,
    /// `android:exported` omitted on a non-provider component declaring at least one `<intent-filter>`.
    /// Runtime behavior depends on `targetSdk` (error on Android 12+, exported on older SDKs).
    AbsentExplicitRequired,
    /// `android:exported` omitted on a `<provider>` (even when `<intent-filter>` elements are present).
    /// Runtime behavior depends on `targetSdk` / `minSdk` (exported pre-API 17, internal >= 17).
    AbsentProviderLegacyDefault,
    /// `android:exported` omitted on a non-provider component with no intent filters.
    AbsentInternalDefault,
    /// Component or enclosing `<application>` carries `tools:node="remove"` or `"removeAll"`.
    RemovedByMerger,
    /// Unrecognized `tools:node` merger directive prevents reliable interpretation.
    Unknown,
}

/// Pure single source of truth interpreting a component's declared `android:exported` state.
pub fn interpret_exported(
    declared: &BooleanDeclaration,
    kind: ManifestComponentKind,
    intent_filter_count: usize,
    merger_node: &MergerNodeAction,
    parent_directive: Option<ParentRemovalDirective>,
) -> ExportedState {
    if merger_node.is_removal() || parent_directive.is_some() {
        return ExportedState::RemovedByMerger;
    }
    if matches!(merger_node, MergerNodeAction::Unknown { .. }) {
        return ExportedState::Unknown;
    }
    match declared {
        BooleanDeclaration::Literal { value: true } => ExportedState::True,
        BooleanDeclaration::Literal { value: false } => ExportedState::False,
        BooleanDeclaration::Resource { .. } => ExportedState::Resource,
        BooleanDeclaration::Placeholder { .. } => ExportedState::Placeholder,
        BooleanDeclaration::Invalid { .. } => ExportedState::Invalid,
        BooleanDeclaration::Absent => {
            if kind == ManifestComponentKind::Provider {
                ExportedState::AbsentProviderLegacyDefault
            } else if intent_filter_count > 0 {
                ExportedState::AbsentExplicitRequired
            } else {
                ExportedState::AbsentInternalDefault
            }
        }
    }
}

const MAIN_ACTION: &str = "android.intent.action.MAIN";
const LAUNCHER_CATEGORY: &str = "android.intent.category.LAUNCHER";

fn attr_is_resolved_non_symbolic(attr: &StringAttribute) -> bool {
    !matches!(
        attr,
        StringAttribute::Resource { .. } | StringAttribute::Placeholder { .. }
    )
}

fn bool_is_resolved_non_symbolic(attr: &BooleanDeclaration) -> bool {
    !matches!(
        attr,
        BooleanDeclaration::Resource { .. }
            | BooleanDeclaration::Placeholder { .. }
            | BooleanDeclaration::Invalid { .. }
    )
}

/// Returns `true` iff there is at least one `<intent-filter>` and every filter exclusively
/// declares action `MAIN`, category `LAUNCHER` (duplicates tolerated), no `<data>`, no relative
/// filter groups, and no unresolved or mutating merger attributes.
pub fn is_launcher_only(filters: &[IntentFilter]) -> bool {
    if filters.is_empty() {
        return false;
    }
    filters.iter().all(|f| {
        !f.actions.is_empty()
            && f.actions.iter().all(|a| a == MAIN_ACTION)
            && !f.categories.is_empty()
            && f.categories.iter().all(|c| c == LAUNCHER_CATEGORY)
            && f.data.is_empty()
            && f.relative_filter_groups.is_empty()
            && bool_is_resolved_non_symbolic(&f.auto_verify)
            && attr_is_resolved_non_symbolic(&f.priority)
            && attr_is_resolved_non_symbolic(&f.order)
            && matches!(
                f.merger.node,
                MergerNodeAction::Absent | MergerNodeAction::Merge | MergerNodeAction::Strict
            )
            && f.merger.selector.is_none()
            && f.merger.replace.is_empty()
            && f.merger.remove.is_empty()
            && f.merger.strict.is_empty()
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceSetRegistrationOrigin {
    Conventional,
    ManifestSrcFile,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct SourceSetRegistration {
    pub owner_build_file: RepoPath,
    pub owner_module_id: Option<ModuleId>,
    pub source_set_name: String,
    pub origin: SourceSetRegistrationOrigin,
}

/// Makes illegal `(namespace_status, namespace_resolved)` states unrepresentable (matches SQLite `manifest_files` CHECK).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "status", content = "value", rename_all = "snake_case")]
pub enum NamespaceResolution {
    ResolvedGradle(String),
    ResolvedAgreed(String),
    LegacyManifestOnly(String),
    Conflict,
    AmbiguousMultiple,
    Unresolved,
}

impl NamespaceResolution {
    pub const fn status_str(&self) -> &'static str {
        match self {
            Self::ResolvedGradle(_) => "resolved_gradle",
            Self::ResolvedAgreed(_) => "resolved_agreed",
            Self::LegacyManifestOnly(_) => "legacy_manifest_only",
            Self::Conflict => "conflict",
            Self::AmbiguousMultiple => "ambiguous_multiple",
            Self::Unresolved => "unresolved",
        }
    }

    pub fn resolved_value(&self) -> Option<&str> {
        match self {
            Self::ResolvedGradle(v) | Self::ResolvedAgreed(v) | Self::LegacyManifestOnly(v) => {
                Some(v.as_str())
            }
            Self::Conflict | Self::AmbiguousMultiple | Self::Unresolved => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NamespaceEvidence {
    pub resolution: NamespaceResolution,
    pub manifest_package: Option<String>,
    pub observations: Vec<(RepoPath, String, Option<String>)>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestApplication {
    pub name: Option<String>,
    pub enabled: BooleanDeclaration,
    pub permission: StringAttribute,
    pub allow_backup: BooleanDeclaration,
    pub merger: MergerDirectives,
    pub child_directives: Vec<ChildDirective>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestUsesPermission {
    pub tag: String,
    pub name: StringAttribute,
    pub max_sdk_version: Option<String>,
    pub uses_permission_flags: Vec<String>,
    pub merger: MergerDirectives,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestComponent {
    pub component_kind: ManifestComponentKind,
    pub declared_name: String,
    /// Must be `Some(_)`/`None` only for `ActivityAlias`; enforced on lowering and validation.
    pub target_activity: Option<String>,
    pub declared_exported: BooleanDeclaration,
    pub declared_enabled: BooleanDeclaration,
    pub permission: StringAttribute,
    pub read_permission: StringAttribute,
    pub write_permission: StringAttribute,
    pub authorities: Vec<String>,
    pub grant_uri_permissions: BooleanDeclaration,
    pub intent_filters: Vec<IntentFilter>,
    pub merger: MergerDirectives,
    pub parent_directive: Option<ParentRemovalDirective>,
    pub child_directives: Vec<ChildDirective>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestNamespaceObservation {
    pub namespace: Option<String>,
    pub is_test_namespace: bool,
    pub is_dynamic_or_conditional: bool,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestSrcFileObservation {
    pub source_set_name: String,
    pub target_literal: Option<DeclaredLiteral>,
    pub is_dynamic_or_conditional: bool,
    pub span: Span,
}

/// Intrinsic Phase A Manifest facts extracted from either `AndroidManifest.xml` or Gradle build scripts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestFileFacts {
    pub manifest_package: Option<String>,
    pub application: Option<ManifestApplication>,
    pub uses_permissions: Vec<ManifestUsesPermission>,
    pub top_level_directives: Vec<ChildDirective>,
    pub components: Vec<ManifestComponent>,
    pub gradle_namespaces: Vec<ManifestNamespaceObservation>,
    pub gradle_src_files: Vec<ManifestSrcFileObservation>,
}

/// Projection row lowered into `manifest_files`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestFileProjection {
    pub node_id: ManifestFileId,
    pub path: RepoPath,
    pub physical_module_dir: Option<RepoPath>,
    pub source_directory: Option<String>,
    pub registered_source_sets: Vec<SourceSetRegistration>,
    pub has_unresolved_source_set_config: bool,
    pub namespace: NamespaceEvidence,
    pub application: Option<ManifestApplication>,
    pub uses_permissions: Vec<ManifestUsesPermission>,
    pub top_level_directives: Vec<ChildDirective>,
}

/// Projection row lowered into `manifest_components`.
///
/// Authoritative owner of `component.intent_filters`; `store::lower` derives
/// `manifest_intent_filters` rows directly from this struct (no duplicate list).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestComponentProjection {
    pub node_id: ManifestComponentId,
    pub manifest_file_id: ManifestFileId,
    pub component: ManifestComponent,
    pub resolved_fqcn: Option<String>,
}

/// Complete authoritative Manifest domain projection payload emitted by `manifest::resolve`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestProjections {
    pub files: Vec<ManifestFileProjection>,
    pub components: Vec<ManifestComponentProjection>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_with_absent_exported_ignores_intent_filters() {
        assert_eq!(
            interpret_exported(
                &BooleanDeclaration::Absent,
                ManifestComponentKind::Provider,
                1,
                &MergerNodeAction::Absent,
                None,
            ),
            ExportedState::AbsentProviderLegacyDefault
        );
        assert_eq!(
            interpret_exported(
                &BooleanDeclaration::Absent,
                ManifestComponentKind::Activity,
                1,
                &MergerNodeAction::Absent,
                None,
            ),
            ExportedState::AbsentExplicitRequired
        );
    }
}
