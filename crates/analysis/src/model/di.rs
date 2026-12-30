//! Hilt/Dagger/JSR-330, Metro, and Koin DI declaration, resolution, and projection models.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{
    BuildId, DeclarationId, DiModuleId, DiRegistrationId, DiRequestId, DiServiceId, EdgeId,
    ModuleId, NodeId, pct_enc,
};
use crate::provenance::{DiagnosticSeverity, ReasonCode, Span};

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

    pub const fn matches_family(self, family: BindingFamily) -> bool {
        matches!(
            (family, self),
            (BindingFamily::Dagger, Self::DaggerModule)
                | (
                    BindingFamily::Koin,
                    Self::KoinModule | Self::KoinModuleExtension | Self::ExpectModuleRef,
                )
                | (
                    BindingFamily::Metro,
                    Self::MetroGraph | Self::MetroGraphExtension | Self::MetroBindingContainer,
                )
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiBindingKind {
    Constructor,
    Provider,
    Alias,
    InstanceBinding,
    MultibindDeclaration,
    OptionalBinding,
    ContributesBinding,
    KoinSingle,
    KoinFactory,
    KoinScoped,
    #[serde(rename = "koin_viewModel")]
    KoinViewModel,
    KoinWorker,
    #[serde(rename = "koin_singleOf")]
    KoinSingleOf,
    #[serde(rename = "koin_factoryOf")]
    KoinFactoryOf,
    #[serde(rename = "koin_scopedOf")]
    KoinScopedOf,
    #[serde(rename = "koin_viewModelOf")]
    KoinViewModelOf,
    #[serde(rename = "koin_workerOf")]
    KoinWorkerOf,
}

impl DiBindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Constructor => "constructor",
            Self::Provider => "provider",
            Self::Alias => "alias",
            Self::InstanceBinding => "instance_binding",
            Self::MultibindDeclaration => "multibind_declaration",
            Self::OptionalBinding => "optional_binding",
            Self::ContributesBinding => "contributes_binding",
            Self::KoinSingle => "koin_single",
            Self::KoinFactory => "koin_factory",
            Self::KoinScoped => "koin_scoped",
            Self::KoinViewModel => "koin_viewModel",
            Self::KoinWorker => "koin_worker",
            Self::KoinSingleOf => "koin_singleOf",
            Self::KoinFactoryOf => "koin_factoryOf",
            Self::KoinScopedOf => "koin_scopedOf",
            Self::KoinViewModelOf => "koin_viewModelOf",
            Self::KoinWorkerOf => "koin_workerOf",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "constructor" => Some(Self::Constructor),
            "provider" => Some(Self::Provider),
            "alias" => Some(Self::Alias),
            "instance_binding" => Some(Self::InstanceBinding),
            "multibind_declaration" => Some(Self::MultibindDeclaration),
            "optional_binding" => Some(Self::OptionalBinding),
            "contributes_binding" => Some(Self::ContributesBinding),
            "koin_single" => Some(Self::KoinSingle),
            "koin_factory" => Some(Self::KoinFactory),
            "koin_scoped" => Some(Self::KoinScoped),
            "koin_viewModel" => Some(Self::KoinViewModel),
            "koin_worker" => Some(Self::KoinWorker),
            "koin_singleOf" => Some(Self::KoinSingleOf),
            "koin_factoryOf" => Some(Self::KoinFactoryOf),
            "koin_scopedOf" => Some(Self::KoinScopedOf),
            "koin_viewModelOf" => Some(Self::KoinViewModelOf),
            "koin_workerOf" => Some(Self::KoinWorkerOf),
            _ => None,
        }
    }

    pub fn from_koin_callee(callee: &str) -> Option<Self> {
        match callee {
            "single" => Some(Self::KoinSingle),
            "factory" => Some(Self::KoinFactory),
            "scoped" => Some(Self::KoinScoped),
            "viewModel" => Some(Self::KoinViewModel),
            "worker" => Some(Self::KoinWorker),
            "singleOf" => Some(Self::KoinSingleOf),
            "factoryOf" => Some(Self::KoinFactoryOf),
            "scopedOf" => Some(Self::KoinScopedOf),
            "viewModelOf" => Some(Self::KoinViewModelOf),
            "workerOf" => Some(Self::KoinWorkerOf),
            _ => None,
        }
    }

    pub const fn is_koin(self) -> bool {
        matches!(
            self,
            Self::KoinSingle
                | Self::KoinFactory
                | Self::KoinScoped
                | Self::KoinViewModel
                | Self::KoinWorker
                | Self::KoinSingleOf
                | Self::KoinFactoryOf
                | Self::KoinScopedOf
                | Self::KoinViewModelOf
                | Self::KoinWorkerOf
        )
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

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DiRawAnnotation {
    pub name: String,
    pub use_site_target: Option<String>,
    pub args: Vec<String>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DiNamedValue {
    Literal(String),
    Const(String),
    EnumOrNested(String),
    Dynamic(String),
}

impl DiNamedValue {
    pub fn fingerprint_part(&self) -> String {
        match self {
            Self::Literal(s) => format!("named_str:{s}"),
            Self::Const(s) => format!("named_const:{s}"),
            Self::EnumOrNested(s) => format!("named_enum:{s}"),
            Self::Dynamic(s) => format!("named_dyn:{s}"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DiRawQualifier {
    Named(DiNamedValue),
    Type(String),
    Dynamic(String),
    CandidateAnnotations {
        annotations: Vec<DiRawAnnotation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        known_named: Option<DiNamedValue>,
    },
}

impl DiRawQualifier {
    pub fn fingerprint_part(&self) -> String {
        match self {
            Self::Named(v) => v.fingerprint_part(),
            Self::Type(s) => format!("named_type:{s}"),
            Self::Dynamic(s) => format!("named_dyn:{s}"),
            Self::CandidateAnnotations {
                annotations,
                known_named,
            } => {
                let mut pairs: Vec<(String, &[String])> = annotations
                    .iter()
                    .map(|a| (a.name.clone(), a.args.as_slice()))
                    .collect();
                if let Some(nv) = known_named {
                    pairs.push((nv.fingerprint_part(), &[]));
                }
                let json = serde_json::to_string(&pairs).unwrap_or_else(|_| "[]".to_string());
                format!("cand_ann:{json}")
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DiRawKoinScope {
    Inherited,
    Unknown,
    Qualifier(DiRawQualifier),
}

impl DiRawKoinScope {
    pub fn fingerprint_part(&self) -> String {
        match self {
            Self::Inherited => "inherited".to_string(),
            Self::Unknown => "unknown".to_string(),
            Self::Qualifier(q) => q.fingerprint_part(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiTypeDeclKind {
    Class,
    Interface,
    Object,
    Enum,
    Annotation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiTypeDecl {
    pub fqcn: String,
    pub rel_name: String,
    pub kind: DiTypeDeclKind,
    pub jvm_binary_name: String,
    pub span: Span,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_only_non_di_annotations: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiTypeAliasFact {
    pub name: String,
    pub target: String,
    pub is_generic: bool,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DiMetaAnnotationKind {
    Qualifier,
    Scope,
    MapKey { unwrap_value: bool },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiMetaAnnotationDecl {
    pub kind: DiMetaAnnotationKind,
    pub fqcn: String,
    pub rel_name: String,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiEnumDeclFact {
    pub fqcn: String,
    pub rel_name: String,
    pub overrides_to_string: bool,
    pub entries: Vec<String>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawMapKey {
    pub name_or_fqcn: String,
    pub args: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawNonRegTarget {
    pub symbol: String,
    pub target_kind: RequestOwnerKind,
    pub family: BindingFamily,
    #[serde(default)]
    pub type_params: Vec<String>,
    pub span: Span,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiJavaSignals {
    pub has_binding_signal: bool,
    pub has_consumer_signal: bool,
}

impl DiJavaSignals {
    pub const fn is_any(self) -> bool {
        self.has_binding_signal || self.has_consumer_signal
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawModuleFact {
    pub family: BindingFamily,
    pub kind: DiModuleKind,
    pub symbol: String,
    pub is_actual: bool,
    pub is_test_install_in: bool,
    pub has_syntax_error: bool,
    #[serde(default)]
    pub type_params: Vec<String>,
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
    #[serde(default)]
    pub qualifier: Option<DiRawQualifier>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawBindingFact {
    pub family: BindingFamily,
    pub origin_tag: OriginTag,
    pub owner_symbol: Option<String>,
    pub decl_signature: String,
    pub binding_kind: DiBindingKind,
    pub lifetime: Option<Lifetime>,
    pub scope_label: Option<String>,
    #[serde(default)]
    pub koin_scope: Option<DiRawKoinScope>,
    pub multibinding_kind: Option<String>,
    pub source_order: Option<u32>,
    pub declared_override_raw: Option<bool>,
    pub exposures: Vec<DiRawExposureFact>,
    pub alias_target: Option<String>,
    #[serde(default)]
    pub alias_qualifier: Option<DiRawQualifier>,
    #[serde(default)]
    pub contributes_to: Vec<String>,
    #[serde(default)]
    pub replaces: Vec<String>,
    #[serde(default)]
    pub type_params: Vec<String>,
    pub has_syntax_error: bool,
    pub is_primary_heuristic: bool,
    pub is_deferred_callable: bool,
    pub is_forwarding_factory: bool,
    pub is_property_projection: bool,
    pub is_conditional: bool,
    #[serde(default)]
    pub conditional_candidates: Vec<String>,
    #[serde(default)]
    pub impl_expr_kind: Option<String>,
    #[serde(default)]
    pub map_key: Option<DiRawMapKey>,
    #[serde(default)]
    pub unresolved_annotations: Vec<DiRawAnnotation>,
    pub has_non_null_vararg: bool,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawRequestFact {
    pub family: BindingFamily,
    pub owner_symbol: String,
    pub owner_kind: RequestOwnerKind,
    pub request_kind: RequestKind,
    pub request_context: RequestContext,
    pub is_conditional: bool,
    pub is_collection: bool,
    pub is_optional_lookup: bool,
    pub is_non_null_vararg: bool,
    pub requested_type: String,
    #[serde(default)]
    pub qualifier: Option<DiRawQualifier>,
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
    pub qualifier: Option<DiRawQualifier>,
    #[serde(default)]
    pub declared_override_raw: Option<bool>,
    #[serde(default)]
    pub requests: Vec<DiRawRequestFact>,
    #[serde(default)]
    pub koin_scope: Option<DiRawKoinScope>,
    pub source_order: u32,
    pub span: Span,
}

/// Typed Phase A diagnostic signal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiRawDiag {
    pub reason_code: ReasonCode,
    pub severity: DiagnosticSeverity,
    pub message_key: String,
    pub owner_symbol: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    pub span: Span,
}

/// Intrinsic Phase A DI facts (raw symbolic syntax — relinked in Phase B).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiFileFacts {
    pub package_name: Option<String>,
    pub imports: Vec<DiRawImport>,
    #[serde(default)]
    pub type_decls: Vec<DiTypeDecl>,
    #[serde(default)]
    pub type_aliases: Vec<DiTypeAliasFact>,
    pub const_strings: Vec<DiConstFact>,
    #[serde(default)]
    pub meta_annotations: Vec<DiMetaAnnotationDecl>,
    #[serde(default)]
    pub enums: Vec<DiEnumDeclFact>,
    pub modules: Vec<DiRawModuleFact>,
    pub bindings: Vec<DiRawBindingFact>,
    pub requests: Vec<DiRawRequestFact>,
    #[serde(default)]
    pub non_reg_targets: Vec<DiRawNonRegTarget>,
    #[serde(default)]
    pub custom_calls: Vec<DiRawCustomCall>,
    #[serde(default)]
    pub diags: Vec<DiRawDiag>,
    pub java_signals: DiJavaSignals,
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
    pub binding_kind: DiBindingKind,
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
