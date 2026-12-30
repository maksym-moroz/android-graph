//! Hilt/Dagger/JSR-330 and Koin DI declaration, resolution, and projection models.

use serde::{Deserialize, Serialize};

use crate::id::{
    BuildId, DeclarationId, DiModuleId, DiRegistrationId, DiRequestId, DiServiceId, EdgeId,
    ModuleId, NodeId, pct_enc,
};
use crate::provenance::Span;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingFamily {
    Dagger,
    Koin,
    Metro,
}

impl BindingFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dagger => "dagger",
            Self::Koin => "koin",
            Self::Metro => "metro",
        }
    }

    pub const fn is_annotation_driven(self) -> bool {
        matches!(self, Self::Dagger | Self::Metro)
    }

    pub const fn is_runtime_ordered(self) -> bool {
        matches!(self, Self::Koin)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginTag {
    Hilt,
    Dagger,
    Jsr330,
    Koin,
    Metro,
}

impl OriginTag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hilt => "hilt",
            Self::Dagger => "dagger",
            Self::Jsr330 => "jsr330",
            Self::Koin => "koin",
            Self::Metro => "metro",
        }
    }
}

/// Non-Koin origin tags (enforces SQLite `di_bindings` CHECK constraint at compile time).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaggerOriginTag {
    Hilt,
    Dagger,
    Jsr330,
}

impl DaggerOriginTag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hilt => "hilt",
            Self::Dagger => "dagger",
            Self::Jsr330 => "jsr330",
        }
    }
}

/// Koin-specific override flag (enforces SQLite `di_bindings` CHECK constraint at compile time).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KoinDeclaredOverride {
    ExplicitTrue,
    ExplicitFalse,
    Omitted,
}

impl KoinDeclaredOverride {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExplicitTrue => "explicit_true",
            Self::ExplicitFalse => "explicit_false",
            Self::Omitted => "omitted",
        }
    }
}

/// Makes illegal `(binding_family, origin_tag, koin_scope, source_order, declared_override)` combinations unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "family", rename_all = "snake_case")]
pub enum DiBindingVariant {
    Dagger {
        origin_tag: DaggerOriginTag,
    },
    Koin {
        koin_scope: KoinScope,
        source_order: Option<u32>,
        declared_override: KoinDeclaredOverride,
    },
    Metro,
}

impl DiBindingVariant {
    pub const fn binding_family(&self) -> BindingFamily {
        match self {
            Self::Dagger { .. } => BindingFamily::Dagger,
            Self::Koin { .. } => BindingFamily::Koin,
            Self::Metro => BindingFamily::Metro,
        }
    }

    pub const fn origin_tag(&self) -> OriginTag {
        match self {
            Self::Dagger {
                origin_tag: DaggerOriginTag::Hilt,
            } => OriginTag::Hilt,
            Self::Dagger {
                origin_tag: DaggerOriginTag::Dagger,
            } => OriginTag::Dagger,
            Self::Dagger {
                origin_tag: DaggerOriginTag::Jsr330,
            } => OriginTag::Jsr330,
            Self::Koin { .. } => OriginTag::Koin,
            Self::Metro => OriginTag::Metro,
        }
    }

    pub const fn source_order(&self) -> Option<u32> {
        match self {
            Self::Dagger { .. } | Self::Metro => None,
            Self::Koin { source_order, .. } => *source_order,
        }
    }

    pub const fn koin_scope_kind_str(&self) -> Option<&'static str> {
        match self {
            Self::Dagger { .. } | Self::Metro => None,
            Self::Koin { koin_scope, .. } => Some(koin_scope.kind_str()),
        }
    }

    pub const fn declared_override_str(&self) -> &'static str {
        match self {
            Self::Dagger { .. } | Self::Metro => "not_applicable",
            Self::Koin {
                declared_override, ..
            } => declared_override.as_str(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BindingOwner {
    Module { id: DiModuleId },
    Class { id: DeclarationId },
}

impl BindingOwner {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Module { .. } => "module",
            Self::Class { .. } => "class",
        }
    }

    pub fn node_id(&self) -> NodeId {
        match self {
            Self::Module { id } => id.as_node_id(),
            Self::Class { id } => id.as_node_id(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Production,
    TestSupport,
    Test,
    TestReplacement,
    Unknown,
}

impl Purpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::TestSupport => "test_support",
            Self::Test => "test",
            Self::TestReplacement => "test_replacement",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifetime {
    Singleton,
    Scoped,
    Transient,
}

impl Lifetime {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Singleton => "singleton",
            Self::Scoped => "scoped",
            Self::Transient => "transient",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QualifierRef {
    Absent,
    Known { key: String, args: Vec<String> },
    Unresolved { reg_id: DiRegistrationId },
}

impl QualifierRef {
    /// Returns a bijective, collision-free tagged canonical lookup key.
    ///
    /// - `Absent` -> `"absent"`
    /// - `Known { key, args }` -> `"known:<pct(key)>:<len>:<pct(arg0)>,<pct(arg1)>,..."`
    /// - `Unresolved { reg_id }` -> `"unresolved:<pct(reg_id)>"`
    pub fn qualifier_key(&self) -> String {
        match self {
            Self::Absent => "absent".to_string(),
            Self::Known { key, args } => {
                let enc_args: Vec<String> = args.iter().map(|a| pct_enc(a)).collect();
                format!("known:{}:{}:{}", pct_enc(key), args.len(), enc_args.join(","))
            }
            Self::Unresolved { reg_id } => format!("unresolved:{}", pct_enc(reg_id.as_str())),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KoinScope {
    Root,
    Qualified { qualifier: QualifierRef },
    Unknown,
}

impl KoinScope {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Qualified { .. } => "qualified",
            Self::Unknown => "unknown",
        }
    }
}

/// Target-specific Koin 4.x `BeanDefinitionKt.indexKey` representation (`None` on KMP `commonMain`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct KoinRegistryKey {
    pub classifier_name: String,
    pub qualifier_value: String,
    pub scope_value: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delimiter_collision: bool,
}

impl KoinRegistryKey {
    pub fn format_index_key(&self) -> String {
        format!(
            "{}:{}:{}",
            self.classifier_name, self.qualifier_value, self.scope_value
        )
    }

    pub fn has_delimiter_collision(&self) -> bool {
        self.delimiter_collision
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiModuleKind {
    DaggerModule,
    KoinModule,
    KoinModuleExtension,
    ExpectModuleRef,
    MetroGraph,
    MetroGraphExtension,
    MetroBindingContainer,
}

impl DiModuleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DaggerModule => "dagger_module",
            Self::KoinModule => "koin_module",
            Self::KoinModuleExtension => "koin_module_extension",
            Self::ExpectModuleRef => "expect_module_ref",
            Self::MetroGraph => "metro_graph",
            Self::MetroGraphExtension => "metro_graph_extension",
            Self::MetroBindingContainer => "metro_binding_container",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    Direct,
    Lazy,
    Provider,
    ProviderOfLazy,
    Optional,
}

impl RequestKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Lazy => "lazy",
            Self::Provider => "provider",
            Self::ProviderOfLazy => "provider_of_lazy",
            Self::Optional => "optional",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestContext {
    FactoryBody,
    NestedLambda,
}

impl RequestContext {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FactoryBody => "factory_body",
            Self::NestedLambda => "nested_lambda",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestOwnerKind {
    Implementation,
    MembersInjection,
    ManagedViewModel,
    AssistedTarget,
    EntryPoint,
}

impl RequestOwnerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Implementation => "implementation",
            Self::MembersInjection => "members_injection",
            Self::ManagedViewModel => "managed_view_model",
            Self::AssistedTarget => "assisted_target",
            Self::EntryPoint => "entry_point",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawImport {
    pub path: String,
    pub alias: Option<String>,
    pub is_wildcard: bool,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawAnnotation {
    pub name: String,
    pub use_site_target: Option<String>,
    pub args: Vec<String>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawModuleFact {
    pub family: BindingFamily,
    pub kind: DiModuleKind,
    pub symbol: String,
    pub is_actual: bool,
    pub installed_in: Vec<String>,
    pub replaces: Vec<String>,
    pub includes: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawExposureFact {
    pub declared_type: String,
    pub is_primary: bool,
    pub raw_qualifier: Option<String>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawBindingFact {
    pub family: BindingFamily,
    pub origin_tag: OriginTag,
    pub owner_symbol: Option<String>,
    pub decl_signature: String,
    pub binding_kind: String,
    pub lifetime: Option<Lifetime>,
    pub scope_label: Option<String>,
    pub koin_scope_raw: Option<String>,
    pub multibinding_kind: Option<String>,
    pub source_order: Option<u32>,
    pub declared_override_raw: Option<bool>,
    pub exposures: Vec<DiRawExposureFact>,
    pub alias_target: Option<String>,
    #[serde(default)]
    pub alias_qualifier_raw: Option<String>,
    #[serde(default)]
    pub contributes_to: Vec<String>,
    #[serde(default)]
    pub replaces: Vec<String>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawRequestFact {
    pub owner_symbol: String,
    pub owner_kind: RequestOwnerKind,
    pub request_kind: RequestKind,
    pub request_context: RequestContext,
    pub is_conditional: bool,
    pub is_collection: bool,
    pub is_optional_lookup: bool,
    pub requested_type: String,
    pub raw_qualifier: Option<String>,
    pub parameter_hint: Option<String>,
    pub span: Span,
}

/// Typed Phase A Kotlin `const val` declaration retaining lexical owner, visibility, and
/// optional SHA-256 digest (`None` when initializer is outside the simple string-literal subset,
/// preventing shadowing declarations from being dropped and falling back to outer decoys).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DiConstFact {
    pub name: String,
    pub value_digest: Option<String>,
    pub has_colon: bool,
    pub owner_rel: Option<String>,
    pub is_private: bool,
    pub span: Span,
}

/// Unrecognized top-level call inside a Koin module or scope body, resolved in Phase B against
/// indexed `Module`/`ScopeDSL` extensions and `[di.koin]` helper mappings.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawCustomCall {
    pub owner_module_symbol: String,
    pub callee: String,
    pub type_arg: Option<String>,
    #[serde(default)]
    pub type_args: Vec<String>,
    #[serde(default)]
    pub secondary_types: Vec<String>,
    #[serde(default)]
    pub raw_qualifier: Option<String>,
    #[serde(default)]
    pub declared_override_raw: Option<bool>,
    #[serde(default)]
    pub requests: Vec<DiRawRequestFact>,
    pub koin_scope_raw: Option<String>,
    pub source_order: u32,
    pub span: Span,
}

/// Typed Phase A diagnostic signal emitted without smuggling `__di_meta:*` strings.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawDiag {
    pub message_key: String,
    pub owner_symbol: String,
    pub detail: String,
    pub span: Span,
}

/// Intrinsic Phase A DI facts (raw symbolic syntax — relinked in Phase B).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiFileFacts {
    pub package_name: Option<String>,
    pub imports: Vec<DiRawImport>,
    pub type_aliases: Vec<(String, String, Span)>,
    pub const_strings: Vec<DiConstFact>,
    pub annotations: Vec<DiRawAnnotation>,
    pub modules: Vec<DiRawModuleFact>,
    pub bindings: Vec<DiRawBindingFact>,
    pub requests: Vec<DiRawRequestFact>,
    #[serde(default)]
    pub custom_calls: Vec<DiRawCustomCall>,
    #[serde(default)]
    pub diags: Vec<DiRawDiag>,
    pub has_java_di_signal: bool,
    pub has_koin_delegated_injection: bool,
    pub has_koin_compose_injection: bool,
}

/// Projection row lowered into `di_modules`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiModuleProjection {
    pub node_id: DiModuleId,
    pub binding_family: BindingFamily,
    pub kind: DiModuleKind,
    pub build_id: BuildId,
    pub gradle_project_id: Option<ModuleId>,
    pub source_set: String,
    pub purpose: Purpose,
    pub installed_in: Vec<String>,
    pub replaces: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    pub implements_expect_id: Option<DiModuleId>,
}

/// Projection row lowered into `di_bindings`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiBindingProjection {
    pub node_id: DiRegistrationId,
    pub variant: DiBindingVariant,
    pub owner: BindingOwner,
    pub gradle_project_id: Option<ModuleId>,
    pub build_id: BuildId,
    pub source_set: String,
    pub purpose: Purpose,
    pub binding_kind: String,
    pub lifetime: Option<Lifetime>,
    pub scope_label: Option<String>,
    pub multibinding_kind: Option<String>,
}

/// Projection row lowered into `di_exposes`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiExposeProjection {
    pub edge_id: EdgeId,
    pub service_id: DiServiceId,
    pub reg_id: DiRegistrationId,
    pub is_primary: bool,
    pub type_lookup_key: String,
    pub qualifier_key: String,
    pub registry_key: Option<KoinRegistryKey>,
    pub declared_type: String,
    pub declared_qualifier: QualifierRef,
}

/// Projection row lowered into `di_requests`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRequestProjection {
    pub node_id: DiRequestId,
    pub owner_node_id: NodeId,
    pub owner_kind: RequestOwnerKind,
    pub request_kind: RequestKind,
    pub request_context: RequestContext,
    pub is_conditional: bool,
    pub is_collection: bool,
    pub is_optional_lookup: bool,
    pub requested_type: String,
    pub type_lookup_key: String,
    pub qualifier_key: String,
    pub service_id: Option<DiServiceId>,
}

/// Complete DI domain projection payload emitted by `di::resolve`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiProjections {
    pub modules: Vec<DiModuleProjection>,
    pub bindings: Vec<DiBindingProjection>,
    pub exposes: Vec<DiExposeProjection>,
    pub requests: Vec<DiRequestProjection>,
}
