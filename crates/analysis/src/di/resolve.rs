//! Phase B cross-file Hilt/Dagger/JSR-330 and Koin DI resolver.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::{Value, json};

use crate::contracts::{
    DomainKind, DomainOutput, DomainProjections, EdgeRecord, IntrinsicFile, NodeRecord,
    ResolutionOptions,
};
use crate::di::types::{
    META_BINDING_HEURISTIC_TYPE, META_BINDING_TYPE_PARAMS, META_BINDING_UNRESOLVED_ANN,
    META_CONDITIONAL_RETURN, META_DAGGER_BINDING_ALIAS_QUALIFIER_RAW,
    META_DAGGER_PROVIDES_BODY_RETURN, META_DECL_TYPE, META_DEFERRED_CALLABLE, META_ENUM_DECL,
    META_FORWARDING_FACTORY, META_GENERIC_TYPE_ALIAS, META_JAVA_BINDING_SIGNAL,
    META_JAVA_CONSUMER_SIGNAL, META_KOIN_BINDING_PRIMARY_HEURISTIC, META_KOIN_CUSTOM_DSL,
    META_KOIN_IMPL_EXPR_KIND, META_KOIN_SERVICE_LOCATOR, META_MAP_KEY, META_MAP_KEY_DECL,
    META_MODULE_TEST_INSTALL_IN, META_NON_REG_TARGET, META_OWNER_TYPE_PARAMS,
    META_PROPERTY_PROJECTION, META_QUALIFIER_DECL, META_SCOPE_DECL, META_SYNTAX_ERROR,
    META_VARARG_ELEM, QUAL_CAND_ANN_PREFIX, QUAL_NAMED_CONST_PREFIX, QUAL_NAMED_DYNAMIC_PREFIX,
    QUAL_NAMED_ENUM_PREFIX, QUAL_NAMED_STR_PREFIX, QUAL_NAMED_TYPE_PREFIX, decode_candidate_anns,
    extract_source_set_from_path, fallback_build_id, is_gradle_build_logic_path,
    is_test_source_set, koin_jvm_classifier_name, kotlin_default_import_fqcn, make_di_diagnostic,
    module_or_root_key, normalize_type_arg, sanitize_reason_detail, split_type_and_args,
    split_type_and_args_with_suffix, strip_balanced_generics, strip_zero_arg_fn_type,
    unwrap_di_wrapper,
};
use crate::id::{
    BuildId, DeclarationId, DiImplId, DiModuleId, DiRegistrationId, DiRequestId, DiServiceId,
    EdgeId, ModuleId, NodeId,
};
use crate::model::di::{
    BindingFamily, BindingOwner, DaggerOriginTag, DiBindingProjection, DiBindingVariant,
    DiExposeProjection, DiFileFacts, DiModuleKind, DiModuleProjection, DiProjections, DiRawImport,
    DiRequestProjection, KoinDeclaredOverride, KoinRegistryKey, KoinScope, Lifetime, OriginTag,
    Purpose, QualifierRef, RequestKind,
};
use crate::model::gradle::{ApplicabilityKind, ComponentKind, GradleContextFacts};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticSeverity, DiagnosticValue, Evidence,
    GlobalDiagnosticKind, Knowledge, ReasonCode, Span,
};
use crate::source::{RepoInventory, RepoPath};

const MAX_ALIAS_EXPANSIONS: usize = 64;

#[derive(Clone, Debug)]
struct EnumInfo {
    overrides_to_string: bool,
    entries: BTreeSet<String>,
    source_set: String,
}

#[derive(Clone, Debug)]
struct DeclEntry {
    fqcn: String,
    source_set: String,
}

struct TypeAliasEntry<'a> {
    target: String,
    is_generic: bool,
    decl_pkg: String,
    source_set: String,
    file_imports: &'a [DiRawImport],
}

struct ConstEntry {
    value: Option<String>,
    source_set: String,
    has_colon: bool,
    owner_rel: Option<String>,
    file_path: String,
    is_private: bool,
    owner_mod: Option<ModuleId>,
}

struct ConstLookupCtx<'a> {
    file_path: &'a str,
    owner_rel: Option<&'a str>,
    owner_mod: Option<&'a ModuleId>,
}

fn owner_rel_from_symbol<'a>(owner_symbol: Option<&'a str>, pkg: &str) -> Option<&'a str> {
    // Strip callable registration suffix (`app.NetworkModule#client(Repo)` -> `app.NetworkModule`)
    // so parameter requests resolve in the exact same lexical scope as their owning binding!
    let sym = owner_symbol?.split_once('#').map_or(owner_symbol?, |(o, _)| o);
    if pkg.is_empty() {
        Some(sym).filter(|s| !s.is_empty())
    } else {
        sym.strip_prefix(pkg)
            .and_then(|s| s.strip_prefix('.'))
            .filter(|s| !s.is_empty())
    }
}

#[derive(Default)]
struct SymbolIndex<'a> {
    /// FQCN -> declaring source sets.
    declared_fqcns: BTreeMap<String, BTreeSet<String>>,
    /// FQCN (dot spelling) -> JVM binary name (`$` for nested classes).
    jvm_binary_names: BTreeMap<String, String>,
    /// `(package, exact_rel_name)` -> declarations (preserves source-set visibility; no bare nested match!).
    by_pkg_and_rel: BTreeMap<(String, String), Vec<DeclEntry>>,
    /// Declared `@Qualifier` FQCNs -> declaring source sets.
    qualifier_fqcns: BTreeMap<String, BTreeSet<String>>,
    /// Declared `@Scope` FQCNs -> declaring source sets.
    scope_fqcns: BTreeMap<String, BTreeSet<String>>,
    /// Declared `@MapKey` annotations (FQCN -> `[(unwrap_value, source_set)]`).
    map_key_fqcns: BTreeMap<String, Vec<(bool, String)>>,
    /// Enum FQCN -> EnumInfos (preserving variant/source-set ownership).
    enums: BTreeMap<String, Vec<EnumInfo>>,
    /// `(package, const_name)` -> `(literal_value, source_set)`.
    consts_by_pkg: BTreeMap<(String, String), Vec<ConstEntry>>,
    /// `(package, alias_name)` -> declaring alias entries (preserving variant/source-set ownership).
    type_aliases_by_pkg: BTreeMap<(String, String), Vec<TypeAliasEntry<'a>>>,
    /// Koin `expect` module symbol -> `DiModuleId`.
    expect_modules: BTreeMap<String, DiModuleId>,
    /// Koin `Module` extension symbol -> list of `(DiModuleId, module_id, source_set)`.
    koin_extensions_by_symbol: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
    /// Koin module symbol -> list of `(DiModuleId, module_id, source_set)`.
    koin_modules_by_symbol: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
    koin_modules_by_short: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
    /// Metro graph/extension/binding-container symbol -> list of `(DiModuleId, module_id, source_set)`.
    metro_containers_by_symbol: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
    metro_containers_by_short: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
}

#[derive(Clone, Debug)]
struct FileOwnership {
    build_id: BuildId,
    module_id: Option<ModuleId>,
    source_set: String,
    is_plugin_build: bool,
}

#[derive(Clone, Debug)]
struct ResolvedType {
    lookup_key: String,
    classifier_fqcn: Option<String>,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    reason_detail: Option<String>,
}

#[derive(Clone, Debug)]
struct ResolvedQualifier {
    qualifier: QualifierRef,
    registry_value: Option<String>,
    registry_has_colon: bool,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    reason_detail: Option<String>,
}

struct PendingNode {
    id: NodeId,
    kind: String,
    label: String,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    reason_detail: Option<String>,
    semantic: Value,
    evidence_by_pk: BTreeMap<(String, u32, u32, String), Evidence>,
}

type Assessment = (Knowledge, Option<ReasonCode>, Option<String>);

struct GraphAccumulator {
    nodes: BTreeMap<String, PendingNode>,
    edges: BTreeMap<String, EdgeRecord>,
    diagnostics: BTreeMap<String, Diagnostic>,
    di_modules: BTreeMap<String, DiModuleProjection>,
    di_bindings: BTreeMap<String, DiBindingProjection>,
    di_exposes: BTreeMap<String, DiExposeProjection>,
    di_requests: BTreeMap<String, DiRequestProjection>,
}

impl GraphAccumulator {
    fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            diagnostics: BTreeMap::new(),
            di_modules: BTreeMap::new(),
            di_bindings: BTreeMap::new(),
            di_exposes: BTreeMap::new(),
            di_requests: BTreeMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_node(
        &mut self,
        id: NodeId,
        kind: &str,
        label: &str,
        knowledge: Knowledge,
        reason_code: Option<ReasonCode>,
        reason_detail: Option<String>,
        semantic: Value,
        evidence: Evidence,
    ) {
        let key = id.as_str().to_string();
        let pk = (
            evidence.path.as_str().to_string(),
            evidence.span.line(),
            evidence.span.col(),
            evidence.snippet_role.clone(),
        );
        if let Some(existing) = self.nodes.get_mut(&key) {
            existing.evidence_by_pk.entry(pk).or_insert(evidence);
            if existing.kind == "di_service" {
                // `di_service` is a shared canonical key node: unrelated test or wildcard
                // consumers must NOT downgrade an exact production service node!
                if knowledge_rank(knowledge) < knowledge_rank(existing.knowledge) {
                    existing.knowledge = knowledge;
                    existing.reason_code = reason_code;
                    existing.reason_detail = reason_detail;
                }
            } else if knowledge_rank(knowledge) > knowledge_rank(existing.knowledge) {
                // Retain the most conservative knowledge/reason across merged occurrences of a shared node.
                existing.knowledge = knowledge;
                existing.reason_code = reason_code;
                existing.reason_detail = reason_detail;
            }
            return;
        }
        let mut evidence_by_pk = BTreeMap::new();
        evidence_by_pk.insert(pk, evidence);
        self.nodes.insert(
            key,
            PendingNode {
                id,
                kind: kind.to_string(),
                label: label.to_string(),
                knowledge,
                reason_code,
                reason_detail,
                semantic,
                evidence_by_pk,
            },
        );
    }

    fn record_edge(
        &mut self,
        kind: &str,
        endpoints: (NodeId, NodeId),
        discriminator: &str,
        assessment: Assessment,
        semantic: Value,
        evidence: Evidence,
    ) -> EdgeId {
        let (from_id, to_id) = endpoints;
        let edge_id = EdgeId::new(kind, &from_id, &to_id, discriminator);
        let edge = EdgeRecord::new_source_backed(
            edge_id.clone(),
            DomainKind::Di,
            kind,
            from_id,
            to_id,
            assessment.0,
            assessment.1,
            assessment.2,
            &semantic,
            vec![evidence],
        )
        .expect("di edge invariants hold");
        self.insert_edge(edge);
        edge_id
    }

    fn record_service(
        &mut self,
        family: BindingFamily,
        declared_type: &str,
        resolved: &ResolvedType,
        qualifier_key: &str,
        assessment: Assessment,
        evidence: Evidence,
    ) -> DiServiceId {
        let service_id = DiServiceId::new(family.as_str(), &resolved.lookup_key, qualifier_key);
        self.record_node(
            service_id.as_node_id(),
            "di_service",
            declared_type,
            assessment.0,
            assessment.1,
            assessment.2,
            json!({
                "family": family.as_str(),
                "lookup_key": resolved.lookup_key,
                "declared_type": declared_type,
                "qualifier_key": qualifier_key,
                "simple_name": simple_type_name(declared_type),
            }),
            evidence,
        );
        service_id
    }

    fn insert_edge(&mut self, edge: EdgeRecord) {
        let key = edge.id().as_str().to_string();
        self.edges.entry(key).or_insert(edge);
    }

    fn insert_diag(&mut self, diag: Diagnostic) {
        self.diagnostics
            .entry(diag.id.as_str().to_string())
            .or_insert(diag);
    }

    fn finish(self, input_digest: [u8; 32]) -> DomainOutput {
        let nodes = Self::finish_nodes(self.nodes);
        let edges: Vec<EdgeRecord> = self.edges.into_values().collect();
        let diagnostics: Vec<Diagnostic> = self.diagnostics.into_values().collect();
        let modules: Vec<DiModuleProjection> = self.di_modules.into_values().collect();
        let bindings: Vec<DiBindingProjection> = self.di_bindings.into_values().collect();
        let exposes: Vec<DiExposeProjection> = self.di_exposes.into_values().collect();
        let requests: Vec<DiRequestProjection> = self.di_requests.into_values().collect();

        DomainOutput {
            domain: DomainKind::Di,
            input_digest,
            nodes,
            edges,
            diagnostics,
            projections: DomainProjections::Di(DiProjections {
                modules,
                bindings,
                exposes,
                requests,
            }),
        }
    }

    fn finish_nodes(nodes: BTreeMap<String, PendingNode>) -> Vec<NodeRecord> {
        nodes
            .into_values()
            .map(|p| {
                let ev: Vec<Evidence> = p.evidence_by_pk.into_values().collect();
                NodeRecord::new_source_backed(
                    p.id,
                    DomainKind::Di,
                    p.kind,
                    p.label,
                    p.knowledge,
                    p.reason_code,
                    p.reason_detail,
                    &p.semantic,
                    ev,
                )
                .expect("node record invariants hold")
            })
            .collect()
    }
}

fn knowledge_rank(k: Knowledge) -> u8 {
    match k {
        Knowledge::Declared => 0,
        Knowledge::Derived => 1,
        Knowledge::Heuristic => 2,
        Knowledge::Unresolved => 3,
    }
}

#[derive(Default)]
struct CoverageGaps {
    java_binding: bool,
    java_consumer: bool,
    koin_delegated: bool,
    koin_compose: bool,
}

struct RepositoryIndex<'a> {
    symbols: SymbolIndex<'a>,
    owners: BTreeMap<String, FileOwnership>,
    module_ids: BTreeMap<(String, usize), DiModuleId>,
    gaps: CoverageGaps,
}

impl<'a> RepositoryIndex<'a> {
    fn build(
        sorted_facts: &[(&IntrinsicFile, &'a DiFileFacts)],
        gradle: &GradleContextFacts,
        graph: &mut GraphAccumulator,
    ) -> Self {
        let mut symbols = SymbolIndex::default();
        let mut owners: BTreeMap<String, FileOwnership> = BTreeMap::new();
        let mut module_ids: BTreeMap<(String, usize), DiModuleId> = BTreeMap::new();
        let mut module_ordinals: BTreeMap<String, usize> = BTreeMap::new();
        let mut gaps = CoverageGaps::default();
        let mut diag_ord = 0usize;

        for (intrinsic, di) in sorted_facts {
            let owner = resolve_file_ownership(&intrinsic.path, gradle);
            owners.insert(intrinsic.path.as_str().to_string(), owner.clone());

            // Exclude Gradle plugin-build / build-logic files BEFORE accumulating DI coverage gap flags!
            if owner.is_plugin_build {
                continue;
            }

            if di.has_java_di_signal {
                let mut has_b = false;
                let mut has_c = false;
                for ann in &di.annotations {
                    if ann.name == META_JAVA_BINDING_SIGNAL {
                        has_b = true;
                    } else if ann.name == META_JAVA_CONSUMER_SIGNAL {
                        has_c = true;
                    }
                }
                if !has_b && !has_c {
                    has_b = true;
                }
                if has_b {
                    gaps.java_binding = true;
                }
                if has_c {
                    gaps.java_consumer = true;
                }
                let reason = if has_c {
                    "java_di_consumer_unsupported"
                } else {
                    "java_di_binding_unsupported"
                };
                graph.insert_diag(make_di_diagnostic(
                    ReasonCode::UnsupportedDsl,
                    DiagnosticSeverity::Warning,
                    reason,
                    intrinsic.path.as_str(),
                    diag_ord,
                    DiagnosticLocation::Source {
                        path: intrinsic.path.clone(),
                        span: crate::di::types::point_span(1, 1),
                    },
                    BTreeMap::new(),
                ));
                diag_ord += 1;
                continue;
            }

            if di.has_koin_delegated_injection {
                gaps.koin_delegated = true;
            }
            if di.has_koin_compose_injection {
                gaps.koin_compose = true;
            }

            let pkg = di.package_name.as_deref().unwrap_or("").to_string();
            let generic_aliases: BTreeSet<String> = di
                .annotations
                .iter()
                .filter(|a| a.name == META_GENERIC_TYPE_ALIAS)
                .filter_map(|a| a.args.first().cloned())
                .collect();
            for (alias, target, _) in &di.type_aliases {
                symbols
                    .type_aliases_by_pkg
                    .entry((pkg.clone(), alias.clone()))
                    .or_default()
                    .push(TypeAliasEntry {
                        target: target.clone(),
                        is_generic: generic_aliases.contains(alias),
                        decl_pkg: pkg.clone(),
                        source_set: owner.source_set.clone(),
                        file_imports: &di.imports,
                    });
            }
            for c in &di.const_strings {
                symbols
                    .consts_by_pkg
                    .entry((pkg.clone(), c.name.clone()))
                    .or_default()
                    .push(ConstEntry {
                        value: c.value_digest.clone(),
                        source_set: owner.source_set.clone(),
                        has_colon: c.has_colon,
                        owner_rel: c.owner_rel.clone(),
                        file_path: intrinsic.path.as_str().to_string(),
                        is_private: c.is_private,
                        owner_mod: owner.module_id.clone(),
                    });
            }

            for ann in &di.annotations {
                match ann.name.as_str() {
                    META_DECL_TYPE => {
                        if let (Some(fqcn), Some(rel)) = (ann.args.first(), ann.args.get(1)) {
                            symbols
                                .declared_fqcns
                                .entry(fqcn.clone())
                                .or_default()
                                .insert(owner.source_set.clone());
                            if let Some(jvm_name) = ann.args.get(3) {
                                symbols
                                    .jvm_binary_names
                                    .insert(fqcn.clone(), jvm_name.clone());
                            }
                            symbols
                                .by_pkg_and_rel
                                .entry((pkg.clone(), rel.clone()))
                                .or_default()
                                .push(DeclEntry {
                                    fqcn: fqcn.clone(),
                                    source_set: owner.source_set.clone(),
                                });
                        }
                    }
                    META_QUALIFIER_DECL => {
                        if let Some(fqcn) = ann.args.first() {
                            symbols
                                .qualifier_fqcns
                                .entry(fqcn.clone())
                                .or_default()
                                .insert(owner.source_set.clone());
                        }
                    }
                    META_SCOPE_DECL => {
                        if let Some(fqcn) = ann.args.first() {
                            symbols
                                .scope_fqcns
                                .entry(fqcn.clone())
                                .or_default()
                                .insert(owner.source_set.clone());
                        }
                    }
                    META_MAP_KEY_DECL => {
                        if let Some(fqcn) = ann.args.first() {
                            let unwrap_val = ann.args.get(2).is_none_or(|s| s != "unwrap_false");
                            symbols
                                .map_key_fqcns
                                .entry(fqcn.clone())
                                .or_default()
                                .push((unwrap_val, owner.source_set.clone()));
                        }
                    }
                    META_ENUM_DECL => {
                        if let Some(fqcn) = ann.args.first() {
                            let overrides = ann
                                .args
                                .get(2)
                                .is_some_and(|s| s == "overrides_to_string");
                            let entries = ann.args.iter().skip(3).cloned().collect();
                            symbols
                                .enums
                                .entry(fqcn.clone())
                                .or_default()
                                .push(EnumInfo {
                                    overrides_to_string: overrides,
                                    entries,
                                    source_set: owner.source_set.clone(),
                                });
                        }
                    }
                    _ => {}
                }
            }

            let proj_key = module_or_root_key(owner.module_id.as_ref(), &intrinsic.path);
            for (m_idx, m) in di.modules.iter().enumerate() {
                let fw = m.family.as_str();
                let base_key = format!(
                    "{fw}|{}|{proj_key}|{}|{}",
                    owner.build_id.as_str(),
                    owner.source_set,
                    m.symbol
                );
                let ord = *module_ordinals
                    .entry(base_key)
                    .and_modify(|v| *v += 1)
                    .or_insert(0);
                let mod_id = DiModuleId::new(
                    fw,
                    &owner.build_id,
                    &proj_key,
                    &owner.source_set,
                    &m.symbol,
                    ord,
                );
                module_ids.insert(
                    (intrinsic.path.as_str().to_string(), m_idx),
                    mod_id.clone(),
                );

                match m.kind {
                    DiModuleKind::ExpectModuleRef => {
                        symbols.expect_modules.insert(m.symbol.clone(), mod_id);
                    }
                    DiModuleKind::KoinModuleExtension => {
                        symbols
                            .koin_extensions_by_symbol
                            .entry(m.symbol.clone())
                            .or_default()
                            .push((mod_id, owner.module_id.clone(), owner.source_set.clone()));
                    }
                    DiModuleKind::KoinModule => {
                        let short = m
                            .symbol
                            .rsplit('.')
                            .next()
                            .unwrap_or(m.symbol.as_str())
                            .to_string();
                        let entry = (mod_id, owner.module_id.clone(), owner.source_set.clone());
                        symbols
                            .koin_modules_by_symbol
                            .entry(m.symbol.clone())
                            .or_default()
                            .push(entry.clone());
                        symbols
                            .koin_modules_by_short
                            .entry(short)
                            .or_default()
                            .push(entry);
                    }
                    DiModuleKind::DaggerModule => {}
                    DiModuleKind::MetroGraph
                    | DiModuleKind::MetroGraphExtension
                    | DiModuleKind::MetroBindingContainer => {
                        let short = m
                            .symbol
                            .rsplit('.')
                            .next()
                            .unwrap_or(m.symbol.as_str())
                            .to_string();
                        let entry = (mod_id, owner.module_id.clone(), owner.source_set.clone());
                        symbols
                            .metro_containers_by_symbol
                            .entry(m.symbol.clone())
                            .or_default()
                            .push(entry.clone());
                        symbols
                            .metro_containers_by_short
                            .entry(short)
                            .or_default()
                            .push(entry);
                    }
                }
            }
        }

        Self {
            symbols,
            owners,
            module_ids,
            gaps,
        }
    }
}

struct BindingExposureMeta<'a> {
    map_key_info: Option<&'a str>,
    map_key_fqcn: Option<&'a str>,
    has_unresolved_ann: bool,
    is_deferred_callable: bool,
    koin_scope_reg_val: Option<&'a str>,
    koin_scope_has_colon: bool,
}

#[derive(Clone, Debug)]
struct ResolvedScopeOption {
    key: String,
    scope: KoinScope,
    reg_val: Option<String>,
    has_colon: bool,
}

#[derive(Default)]
struct FileOwners {
    modules: BTreeMap<String, (DiModuleId, Purpose)>,
    implementations: BTreeMap<String, (NodeId, BindingFamily)>,
    binding_aliases: BTreeMap<String, Vec<String>>,
    framework_targets: BTreeMap<String, (NodeId, BindingFamily)>,
    custom_dsls: BTreeSet<String>,
    custom_call_requests: Vec<crate::model::di::DiRawRequestFact>,
}

struct FileResolver<'a, 'facts> {
    path: &'a RepoPath,
    facts: &'facts DiFileFacts,
    owner: &'a FileOwnership,
    index: &'a RepositoryIndex<'facts>,
    opts: &'a ResolutionOptions,
    meta: FileMetaIndex,
    base_purpose: Purpose,
    scope_dsl_caller_scopes: &'a BTreeMap<DiModuleId, Vec<ResolvedScopeOption>>,
    graph: &'a mut GraphAccumulator,
}

impl<'a, 'facts> FileResolver<'a, 'facts> {
    fn pkg(&self) -> &'facts str {
        self.facts.package_name.as_deref().unwrap_or("")
    }

    fn emit(mut self) {
        let mut owners = FileOwners::default();

        // Diagnostic owner keys include file path so identical symbol/reason across variants never collide.
        for (idx, (owner_key, label, span)) in self.meta.service_locators.iter().enumerate() {
            let mut params = BTreeMap::new();
            params.insert("call".to_string(), DiagnosticValue::String(label.clone()));
            self.graph.insert_diag(make_di_diagnostic(
                ReasonCode::UnsupportedDsl,
                DiagnosticSeverity::Warning,
                "koin_service_locator_unsupported",
                &format!("{}:{owner_key}", self.path.as_str()),
                idx,
                DiagnosticLocation::Source {
                    path: self.path.clone(),
                    span: *span,
                },
                params,
            ));
        }
        for (idx, (owner_key, label, span)) in self.meta.custom_dsls.iter().enumerate() {
            owners.custom_dsls.insert(owner_key.clone());
            let mut params = BTreeMap::new();
            params.insert("dsl".to_string(), DiagnosticValue::String(label.clone()));
            self.graph.insert_diag(make_di_diagnostic(
                ReasonCode::UnsupportedDsl,
                DiagnosticSeverity::Info,
                "koin_custom_dsl",
                &format!("{}:{owner_key}", self.path.as_str()),
                idx,
                DiagnosticLocation::Source {
                    path: self.path.clone(),
                    span: *span,
                },
                params,
            ));
        }

        // Emit typed Phase A diagnostics (e.g. ambiguous Metro @ContributesBinding supertypes).
        for (idx, d) in self.facts.diags.iter().enumerate() {
            let reason_code = match d.message_key.as_str() {
                "metro_ambiguous_contributed_supertype" => ReasonCode::AmbiguousBinding,
                "metro_unsupported_contribution" => ReasonCode::UnsupportedExpression,
                _ => ReasonCode::UnresolvedSymbol,
            };
            let mut params = BTreeMap::new();
            params.insert(
                "symbol".to_string(),
                DiagnosticValue::String(d.owner_symbol.clone()),
            );
            params.insert(
                "detail".to_string(),
                DiagnosticValue::String(d.detail.clone()),
            );
            self.graph.insert_diag(make_di_diagnostic(
                reason_code,
                DiagnosticSeverity::Warning,
                &d.message_key,
                &format!("{}:{}", self.path.as_str(), d.owner_symbol),
                idx,
                DiagnosticLocation::Source {
                    path: self.path.clone(),
                    span: d.span,
                },
                params,
            ));
        }

        self.emit_modules(&mut owners);

        let mut binding_ordinals: BTreeMap<String, usize> = BTreeMap::new();
        for b in &self.facts.bindings {
            self.emit_binding(b, &mut owners, &mut binding_ordinals);
        }

        self.emit_custom_calls(&mut owners, &mut binding_ordinals);

        self.emit_framework_targets(&mut owners);

        let mut req_ordinals: BTreeMap<String, usize> = BTreeMap::new();
        for req in &self.facts.requests {
            self.emit_request(req, &owners, &mut req_ordinals);
        }
        for req in &owners.custom_call_requests.clone() {
            self.emit_request(req, &owners, &mut req_ordinals);
        }
    }

    fn emit_custom_calls(
        &mut self,
        owners: &mut FileOwners,
        binding_ordinals: &mut BTreeMap<String, usize>,
    ) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        let base_dsl_count = self.meta.custom_dsls.len();
        let mut custom_diag_idx = base_dsl_count;

        for (call_idx, call) in self.facts.custom_calls.iter().enumerate() {
            // 1. If no type arg, check indexed `Module`/`ScopeDSL` extensions first (zero config!).
            if call.type_args.is_empty() && call.type_arg.is_none() {
                let targets = resolve_koin_extension_targets(
                    &call.callee,
                    pkg,
                    &self.facts.imports,
                    sym,
                    &self.owner.module_id,
                    &self.owner.source_set,
                );
                if !targets.is_empty()
                    && let Some((mod_id, _)) = owners.modules.get(&call.owner_module_symbol)
                {
                    let is_ambig = targets.len() > 1;
                    let ev = Evidence {
                        path: self.path.clone(),
                        span: call.span,
                        snippet_role: "koin_extension_call".to_string(),
                    };
                    for (t_idx, target_id) in targets.into_iter().enumerate() {
                        let assessment = if is_ambig {
                            (
                                Knowledge::Heuristic,
                                Some(ReasonCode::AmbiguousBinding),
                                sanitize_reason_detail("multiple_variant_extensions"),
                            )
                        } else {
                            (Knowledge::Derived, None, None)
                        };
                        self.graph.record_edge(
                            "includes",
                            (mod_id.as_node_id(), target_id.as_node_id()),
                            &format!("ext_call:{call_idx}:{t_idx}"),
                            assessment,
                            json!({"extension": call.callee}),
                            ev.clone(),
                        );
                    }
                    continue;
                }
            }

            // 2. Check declarative `[di.koin]` `*_type_arg_helpers` (Tier-A self-verifying!).
            let helper_match = if self
                .opts
                .di_koin
                .single_type_arg_helpers
                .contains(&call.callee)
            {
                Some(("koin_single", crate::model::di::Lifetime::Singleton))
            } else if self
                .opts
                .di_koin
                .factory_type_arg_helpers
                .contains(&call.callee)
            {
                Some(("koin_factory", crate::model::di::Lifetime::Transient))
            } else if self
                .opts
                .di_koin
                .scoped_type_arg_helpers
                .contains(&call.callee)
            {
                Some(("koin_scoped", crate::model::di::Lifetime::Scoped))
            } else {
                None
            };
            let single_type_arg = if call.type_args.len() == 1 {
                Some(call.type_args[0].as_str())
            } else if call.type_args.is_empty() {
                call.type_arg.as_deref()
            } else {
                None
            };
            if let Some((binding_kind, lifetime)) = helper_match
                && let Some(raw_ty) = single_type_arg
                && !raw_ty.trim().is_empty()
            {
                let mut sig_parts = vec![format!("{}<{}>", call.callee, raw_ty.trim())];
                if let Some(ref sc) = call.koin_scope_raw {
                    sig_parts.push(format!("sc={sc}"));
                }
                if let Some(ref q) = call.raw_qualifier {
                    sig_parts.push(format!("q={q}"));
                }
                if !call.secondary_types.is_empty() {
                    sig_parts.push(format!("sec={}", call.secondary_types.join(",")));
                }
                let decl_sig = sig_parts.join("|");
                let mut exposures = vec![crate::model::di::DiRawExposureFact {
                    declared_type: raw_ty.trim().to_string(),
                    raw_qualifier: call.raw_qualifier.clone(),
                    is_primary: true,
                    span: call.span,
                }];
                for sec in &call.secondary_types {
                    exposures.push(crate::model::di::DiRawExposureFact {
                        declared_type: sec.clone(),
                        raw_qualifier: call.raw_qualifier.clone(),
                        is_primary: false,
                        span: call.span,
                    });
                }
                let binding = crate::model::di::DiRawBindingFact {
                    family: BindingFamily::Koin,
                    origin_tag: crate::model::di::OriginTag::Koin,
                    owner_symbol: Some(call.owner_module_symbol.clone()),
                    decl_signature: decl_sig,
                    binding_kind: binding_kind.to_string(),
                    lifetime: Some(lifetime),
                    scope_label: Some(call.callee.clone()),
                    koin_scope_raw: call.koin_scope_raw.clone(),
                    multibinding_kind: None,
                    source_order: Some(call.source_order),
                    declared_override_raw: call.declared_override_raw,
                    exposures,
                    alias_target: None,
                    alias_qualifier_raw: None,
                    contributes_to: Vec::new(),
                    replaces: Vec::new(),
                    span: call.span,
                };
                let emitted_keys = self.emit_binding(&binding, owners, binding_ordinals);
                for ek in emitted_keys {
                    for req in &call.requests {
                        let mut remapped = req.clone();
                        remapped.owner_symbol = ek.clone();
                        owners.custom_call_requests.push(remapped);
                    }
                }
                continue;
            }

            // 3. Otherwise fail loud as `koin_custom_dsl` (preserving exact prior behavior).
            let fp = format!(
                "koin_dsl:{}:{}:{}",
                crate::id::pct_enc(&call.callee),
                crate::id::pct_enc(call.type_arg.as_deref().unwrap_or("*")),
                crate::id::pct_enc(call.koin_scope_raw.as_deref().unwrap_or("root"))
            );
            let owner_key = format!("{}#{fp}#{call_idx}", call.owner_module_symbol);
            owners.custom_dsls.insert(owner_key.clone());
            let mut params = BTreeMap::new();
            params.insert("dsl".to_string(), DiagnosticValue::String(call.callee.clone()));
            self.graph.insert_diag(make_di_diagnostic(
                ReasonCode::UnsupportedDsl,
                DiagnosticSeverity::Info,
                "koin_custom_dsl",
                &format!("{}:{owner_key}", self.path.as_str()),
                custom_diag_idx,
                DiagnosticLocation::Source {
                    path: self.path.clone(),
                    span: call.span,
                },
                params,
            ));
            custom_diag_idx += 1;
        }
    }

    fn emit_modules(&mut self, owners: &mut FileOwners) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        for (m_idx, m) in self.facts.modules.iter().enumerate() {
            let Some(mod_id) = self
                .index
                .module_ids
                .get(&(self.path.as_str().to_string(), m_idx))
                .cloned()
            else {
                continue;
            };

            let purpose = if self.meta.test_install_in_modules.contains(&m.symbol) {
                Purpose::TestReplacement
            } else {
                self.base_purpose
            };
            owners.modules.insert(m.symbol.clone(), (mod_id.clone(), purpose));

            let implements_expect_id = if m.is_actual && m.family == BindingFamily::Koin {
                sym.expect_modules.get(&m.symbol).cloned()
            } else {
                None
            };

            let (mod_knowledge, mod_reason, mod_detail) =
                if self.meta.syntax_errors.contains(&m.symbol) {
                    (
                        Knowledge::Heuristic,
                        Some(ReasonCode::MalformedInput),
                        sanitize_reason_detail("syntax_error_in_module"),
                    )
                } else {
                    (Knowledge::Declared, None, None)
                };

            let ev = Evidence {
                path: self.path.clone(),
                span: m.span,
                snippet_role: "module_decl".to_string(),
            };
            let sem = json!({
                "binding_family": m.family.as_str(),
                "kind": m.kind.as_str(),
                "symbol": m.symbol,
                "source_set": self.owner.source_set,
                "purpose": purpose.as_str(),
                "installed_in": m.installed_in,
                "replaces": m.replaces,
                "scopes": m.scopes,
                "excludes": m.excludes,
                "is_actual": m.is_actual,
            });
            self.graph.record_node(
                mod_id.as_node_id(),
                "di_module",
                &m.symbol,
                mod_knowledge,
                mod_reason,
                mod_detail,
                sem,
                ev.clone(),
            );

            self.graph.di_modules.insert(
                mod_id.as_str().to_string(),
                DiModuleProjection {
                    node_id: mod_id.clone(),
                    binding_family: m.family,
                    kind: m.kind,
                    build_id: self.owner.build_id.clone(),
                    gradle_project_id: self.owner.module_id.clone(),
                    source_set: self.owner.source_set.clone(),
                    purpose,
                    installed_in: m.installed_in.clone(),
                    replaces: m.replaces.clone(),
                    scopes: m.scopes.clone(),
                    excludes: m.excludes.clone(),
                    implements_expect_id: implements_expect_id.clone(),
                },
            );

            if let Some(exp_id) = implements_expect_id {
                self.graph.record_edge(
                    "implements_expect",
                    (mod_id.as_node_id(), exp_id.as_node_id()),
                    "",
                    (Knowledge::Derived, None, None),
                    json!({"source_set": self.owner.source_set}),
                    ev.clone(),
                );
            }

            for (inc_idx, inc_ref) in m.includes.iter().enumerate() {
                match m.family {
                    BindingFamily::Koin => {
                        if let Some((target_id, know, rsn)) = resolve_koin_module_target(
                            inc_ref,
                            pkg,
                            &self.facts.imports,
                            sym,
                            &self.owner.module_id,
                            &self.owner.source_set,
                        ) {
                            self.graph.record_edge(
                                "includes",
                                (mod_id.as_node_id(), target_id.as_node_id()),
                                &inc_idx.to_string(),
                                (know, rsn, rsn.and_then(|_| sanitize_reason_detail(inc_ref))),
                                json!({"ref": inc_ref}),
                                ev.clone(),
                            );
                        } else {
                            self.graph.insert_diag(make_di_diagnostic(
                                ReasonCode::UnresolvedSymbol,
                                DiagnosticSeverity::Warning,
                                "koin_unresolved_include",
                                &format!("{}:{}:include", self.path.as_str(), m.symbol),
                                inc_idx,
                                DiagnosticLocation::Source {
                                    path: self.path.clone(),
                                    span: m.span,
                                },
                                BTreeMap::from([(
                                    "target".to_string(),
                                    DiagnosticValue::String(inc_ref.clone()),
                                )]),
                            ));
                        }
                    }
                    BindingFamily::Metro => {
                        if let Some((target_id, know, rsn)) = resolve_metro_container_target(
                            inc_ref,
                            pkg,
                            &self.facts.imports,
                            sym,
                            &self.owner.module_id,
                            &self.owner.source_set,
                        ) {
                            self.graph.record_edge(
                                "includes",
                                (mod_id.as_node_id(), target_id.as_node_id()),
                                &inc_idx.to_string(),
                                (know, rsn, rsn.and_then(|_| sanitize_reason_detail(inc_ref))),
                                json!({"ref": inc_ref}),
                                ev.clone(),
                            );
                        } else {
                            self.graph.insert_diag(make_di_diagnostic(
                                ReasonCode::UnresolvedSymbol,
                                DiagnosticSeverity::Warning,
                                "metro_unresolved_include",
                                &format!("{}:{}:include", self.path.as_str(), m.symbol),
                                inc_idx,
                                DiagnosticLocation::Source {
                                    path: self.path.clone(),
                                    span: m.span,
                                },
                                BTreeMap::from([(
                                    "target".to_string(),
                                    DiagnosticValue::String(inc_ref.clone()),
                                )]),
                            ));
                        }
                    }
                    BindingFamily::Dagger => {}
                }
            }

        }
    }

    fn emit_binding(
        &mut self,
        b: &crate::model::di::DiRawBindingFact,
        owners: &mut FileOwners,
        binding_ordinals: &mut BTreeMap<String, usize>,
    ) -> Vec<String> {
        let owner_sym = b.owner_symbol.as_deref().unwrap_or("");
        let orig_req_owner_key = format!("{owner_sym}#{}", b.decl_signature);
        if b.family == BindingFamily::Koin
            && b.koin_scope_raw.as_deref() == Some("__scope_dsl_inherited__")
        {
            let resolved_scopes = owners
                .modules
                .get(owner_sym)
                .and_then(|(mod_id, _)| self.scope_dsl_caller_scopes.get(mod_id));
            if let Some(scopes) = resolved_scopes
                && !scopes.is_empty()
            {
                let mut emitted = Vec::with_capacity(scopes.len());
                for opt in scopes.clone() {
                    let eff_sig = format!("{}@scope={}", b.decl_signature, opt.key);
                    let eff_key = format!("{owner_sym}#{eff_sig}");
                    self.emit_binding_inner(
                        b,
                        &orig_req_owner_key,
                        &eff_sig,
                        Some((opt.scope, opt.reg_val, opt.has_colon)),
                        owners,
                        binding_ordinals,
                    );
                    emitted.push(eff_key);
                }
                owners
                    .binding_aliases
                    .insert(orig_req_owner_key, emitted.clone());
                return emitted;
            }
            // Uncalled `ScopeDSL` extension or unknown caller scope -> KoinScope::Unknown (never Root).
            self.emit_binding_inner(
                b,
                &orig_req_owner_key,
                &b.decl_signature,
                Some((KoinScope::Unknown, None, false)),
                owners,
                binding_ordinals,
            );
            return vec![orig_req_owner_key];
        }
        self.emit_binding_inner(
            b,
            &orig_req_owner_key,
            &b.decl_signature,
            None,
            owners,
            binding_ordinals,
        );
        vec![orig_req_owner_key]
    }

    fn emit_binding_inner(
        &mut self,
        b: &crate::model::di::DiRawBindingFact,
        meta_owner_key: &str,
        eff_decl_signature: &str,
        scope_override: Option<(KoinScope, Option<String>, bool)>,
        owners: &mut FileOwners,
        binding_ordinals: &mut BTreeMap<String, usize>,
    ) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        let owner_sym = b.owner_symbol.as_deref().unwrap_or("");
        let req_owner_key = format!("{owner_sym}#{eff_decl_signature}");

        let (binding_owner, purpose) = if let Some((mod_id, mod_purpose)) = owners.modules.get(owner_sym) {
            (BindingOwner::Module { id: mod_id.clone() }, *mod_purpose)
        } else {
            let proj_mod = self
                .owner
                .module_id
                .clone()
                .unwrap_or_else(|| ModuleId::new(&self.owner.build_id, ":root"));
            let decl_id = DeclarationId::new(&proj_mod, self.path.as_str(), owner_sym, 0);
            self.graph.record_node(
                decl_id.as_node_id(),
                "di_class_owner",
                owner_sym,
                Knowledge::Declared,
                None,
                None,
                json!({"symbol": owner_sym, "source_set": self.owner.source_set}),
                Evidence {
                    path: self.path.clone(),
                    span: b.span,
                    snippet_role: "owner_class".to_string(),
                },
            );
            (BindingOwner::Class { id: decl_id }, self.base_purpose)
        };

        let owner_node_id = binding_owner.node_id();
        let ord = *binding_ordinals
            .entry(format!("{}|{}", owner_node_id.as_str(), eff_decl_signature))
            .and_modify(|v| *v += 1)
            .or_insert(0);
        let reg_id = DiRegistrationId::new(owner_node_id.as_str(), eff_decl_signature, ord);

        let binding_type_params = self
            .meta
            .binding_type_params
            .get(meta_owner_key)
            .cloned()
            .unwrap_or_default();
        let lookup = Lookup {
            pkg,
            imports: &self.facts.imports,
            symbols: sym,
            source_set: &self.owner.source_set,
            type_params: &binding_type_params,
        };

        let ev = Evidence {
            path: self.path.clone(),
            span: b.span,
            snippet_role: "binding_decl".to_string(),
        };

        let binding_const_ctx = ConstLookupCtx {
            file_path: self.path.as_str(),
            owner_rel: owner_rel_from_symbol(b.owner_symbol.as_deref(), pkg),
            owner_mod: self.owner.module_id.as_ref(),
        };
        let (koin_scope, koin_scope_reg_val, koin_scope_has_colon) =
            if let Some((ks, sv, shc)) = scope_override {
                (Some(ks), sv, shc)
            } else if b.family == BindingFamily::Koin {
                let (ks, sv, shc) =
                    lookup.koin_scope(b.koin_scope_raw.as_deref(), &reg_id, &binding_const_ctx);
                (Some(ks), sv, shc)
            } else {
                (None, None, false)
            };

        let variant = match b.family {
            BindingFamily::Dagger => DiBindingVariant::Dagger {
                origin_tag: match b.origin_tag {
                    OriginTag::Hilt => DaggerOriginTag::Hilt,
                    OriginTag::Dagger => DaggerOriginTag::Dagger,
                    OriginTag::Jsr330 | OriginTag::Koin | OriginTag::Metro => {
                        DaggerOriginTag::Jsr330
                    }
                },
            },
            BindingFamily::Koin => DiBindingVariant::Koin {
                koin_scope: koin_scope.clone().unwrap_or(KoinScope::Root),
                source_order: b.source_order,
                declared_override: match b.declared_override_raw {
                    Some(true) => KoinDeclaredOverride::ExplicitTrue,
                    Some(false) => KoinDeclaredOverride::ExplicitFalse,
                    None => KoinDeclaredOverride::Omitted,
                },
            },
            BindingFamily::Metro => DiBindingVariant::Metro,
        };

        let is_deferred_callable = self.meta.deferred_callables.contains(meta_owner_key);
        let is_forwarding_factory = self.meta.forwarding_factories.contains(meta_owner_key);
        let is_property_projection = self.meta.property_projections.contains(meta_owner_key);
        let is_conditional_impl = self.meta.conditional_returns.contains_key(meta_owner_key);
        let cond_candidates = self
            .meta
            .conditional_returns
            .get(meta_owner_key)
            .cloned()
            .unwrap_or_default();

        let mut resolved_lifetime = b.lifetime;
        let mut resolved_scope_label = b.scope_label.clone();
        let mut map_key_info = self.meta.map_keys.get(meta_owner_key).cloned();
        let mut map_key_fqcn_opt: Option<String> = None;
        let mut has_unresolved_ann = false;
        if let Some(raw_anns) = self.meta.unresolved_anns.get(meta_owner_key) {
            for (ann_name, ann_args) in raw_anns {
                let (fq_opt, _, _, _) =
                    resolve_classifier(ann_name, pkg, &self.facts.imports, sym, &self.owner.source_set);
                let is_qual = fq_opt.as_ref().is_some_and(|fq| {
                    is_builtin_hilt_qualifier_fqcn(fq)
                        || is_visible_ann(&sym.qualifier_fqcns, fq, &self.owner.source_set)
                });
                let is_scope = fq_opt
                    .as_ref()
                    .is_some_and(|fq| is_visible_ann(&sym.scope_fqcns, fq, &self.owner.source_set));
                let is_map_key = fq_opt.as_ref().is_some_and(|fq| {
                    visible_map_key_unwrap(&sym.map_key_fqcns, fq, &self.owner.source_set).is_some()
                });
                if is_scope && resolved_lifetime == Some(Lifetime::Transient) {
                    resolved_lifetime = Some(Lifetime::Scoped);
                    resolved_scope_label = Some(
                        ann_name
                            .rsplit('.')
                            .next()
                            .unwrap_or(ann_name.as_str())
                            .to_string(),
                    );
                } else if is_map_key && let Some(ref fq) = fq_opt {
                    map_key_fqcn_opt = Some(fq.clone());
                    map_key_info = Some(format!("{fq}({})", ann_args.join(",")));
                } else if !is_qual && !is_scope && !is_map_key {
                    has_unresolved_ann = true;
                }
            }
        }
        let has_syntax_err = self.meta.syntax_errors.contains(meta_owner_key);

        let (reg_knowledge, reg_reason, reg_detail) = if has_syntax_err {
            (
                Knowledge::Heuristic,
                Some(ReasonCode::MalformedInput),
                sanitize_reason_detail("syntax_error_in_binding"),
            )
        } else if has_unresolved_ann {
            (
                Knowledge::Unresolved,
                Some(ReasonCode::UnresolvedSymbol),
                sanitize_reason_detail("unindexed_annotation_on_binding"),
            )
        } else {
            (Knowledge::Declared, None, None)
        };

        let mut reg_sem = json!({
            "binding_family": b.family.as_str(),
            "origin_tag": b.origin_tag.as_str(),
            "binding_kind": b.binding_kind,
            "lifetime": resolved_lifetime.map(|l| l.as_str()),
            "scope_label": resolved_scope_label,
            "multibinding_kind": b.multibinding_kind,
            "map_key": map_key_info,
            "source_set": self.owner.source_set,
            "purpose": purpose.as_str(),
            "deferred_callable": is_deferred_callable,
            "forwarding_factory": is_forwarding_factory,
            "property_projection": is_property_projection,
            "conditional_candidates": cond_candidates,
        });
        if !b.contributes_to.is_empty()
            && let Some(obj) = reg_sem.as_object_mut()
        {
            obj.insert("contributes_to".to_string(), json!(b.contributes_to));
        }
        if !b.replaces.is_empty()
            && let Some(obj) = reg_sem.as_object_mut()
        {
            obj.insert("replaces".to_string(), json!(b.replaces));
        }
        self.graph.record_node(
            reg_id.as_node_id(),
            "di_registration",
            eff_decl_signature,
            reg_knowledge,
            reg_reason,
            reg_detail,
            reg_sem,
            ev.clone(),
        );

        self.graph.di_bindings.insert(
            reg_id.as_str().to_string(),
            DiBindingProjection {
                node_id: reg_id.clone(),
                variant,
                owner: binding_owner.clone(),
                gradle_project_id: self.owner.module_id.clone(),
                build_id: self.owner.build_id.clone(),
                source_set: self.owner.source_set.clone(),
                purpose,
                binding_kind: b.binding_kind.clone(),
                lifetime: resolved_lifetime,
                scope_label: resolved_scope_label,
                multibinding_kind: b.multibinding_kind.clone(),
            },
        );

        self.graph.record_edge(
            "owns_reg",
            (owner_node_id, reg_id.as_node_id()),
            "",
            (Knowledge::Declared, None, None),
            json!({}),
            ev.clone(),
        );

        // Implementation node: NONE for `@Binds` (`binding_kind == "alias"`).
        if b.binding_kind != "alias" {
            let impl_id = DiImplId::new(&reg_id);
            let impl_expr_kind = self
                .meta
                .koin_impl_expr_kinds
                .get(&req_owner_key)
                .map(|s| s.as_str())
                .unwrap_or(match b.binding_kind.as_str() {
                    "constructor" => "constructor",
                    "provider" => "provider_method",
                    "multibind_declaration" => "multibind_declaration",
                    "optional_binding" => "optional_binding",
                    "instance_binding" => "instance_binding",
                    "contributes_binding" => "object_instance",
                    _ if is_deferred_callable => "callable_ref",
                    _ => "koin_lambda",
                });

            let (impl_know, impl_rsn, impl_detail) = if is_deferred_callable {
                (
                    Knowledge::Heuristic,
                    Some(ReasonCode::UnsupportedExpression),
                    sanitize_reason_detail("cross_file_callable_deferred"),
                )
            } else if is_conditional_impl {
                (
                    Knowledge::Heuristic,
                    Some(ReasonCode::ConditionalBranch),
                    sanitize_reason_detail("conditional_return_candidates"),
                )
            } else {
                (Knowledge::Declared, None, None)
            };

            self.graph.record_node(
                impl_id.as_node_id(),
                "di_impl",
                impl_expr_kind,
                impl_know,
                impl_rsn,
                impl_detail,
                json!({
                    "kind": impl_expr_kind,
                    "is_forwarding_factory": is_forwarding_factory,
                    "is_property_projection": is_property_projection,
                    "return_candidates": cond_candidates,
                    "deferred_callable": is_deferred_callable,
                }),
                ev.clone(),
            );
            self.graph.record_edge(
                "implements",
                (reg_id.as_node_id(), impl_id.as_node_id()),
                "",
                (impl_know, impl_rsn, None),
                json!({}),
                ev.clone(),
            );
            owners
                .implementations
                .insert(req_owner_key.clone(), (impl_id.as_node_id(), b.family));
        }

        self.emit_binding_exposures(
            b,
            &reg_id,
            &req_owner_key,
            &lookup,
            &binding_const_ctx,
            &BindingExposureMeta {
                map_key_info: map_key_info.as_deref(),
                map_key_fqcn: map_key_fqcn_opt.as_deref(),
                has_unresolved_ann,
                is_deferred_callable,
                koin_scope_reg_val: koin_scope_reg_val.as_deref(),
                koin_scope_has_colon,
            },
        );

        if b.binding_kind == "alias"
            && let Some(ref alias_target) = b.alias_target
        {
            let res_alias_t = lookup.resolve_type(alias_target, b.family);
            let alias_q_raw = b
                .alias_qualifier_raw
                .as_deref()
                .or_else(|| self.meta.dagger_alias_qualifiers.get(&req_owner_key).map(String::as_str));
            let res_alias_q = lookup.qualifier(alias_q_raw, &reg_id, &binding_const_ctx);
            let qk = res_alias_q.qualifier.qualifier_key();
            let alias_assessment = combine_knowledge(
                (
                    res_alias_t.knowledge,
                    res_alias_t.reason_code,
                    res_alias_t.reason_detail.clone(),
                ),
                (
                    res_alias_q.knowledge,
                    res_alias_q.reason_code,
                    res_alias_q.reason_detail.clone(),
                ),
            );
            let target_svc_id = self.graph.record_service(
                b.family,
                alias_target,
                &res_alias_t,
                &qk,
                alias_assessment.clone(),
                ev.clone(),
            );
            self.graph.record_edge(
                "aliases",
                (reg_id.as_node_id(), target_svc_id.as_node_id()),
                "",
                alias_assessment,
                json!({"alias_target": alias_target}),
                ev,
            );
        }
    }

    fn emit_binding_exposures(
        &mut self,
        b: &crate::model::di::DiRawBindingFact,
        reg_id: &DiRegistrationId,
        req_owner_key: &str,
        lookup: &Lookup<'_, 'facts>,
        binding_const_ctx: &ConstLookupCtx<'_>,
        exp_meta: &BindingExposureMeta<'_>,
    ) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        let primary_is_heuristic = self.meta.koin_primary_heuristic.contains(req_owner_key)
            || self.meta.heuristic_types.contains_key(req_owner_key);
        let is_common_main = self.owner.source_set == "commonMain";

        for (exp_idx, exp) in b.exposures.iter().enumerate() {
            let mut map_key_unresolved = false;
            let raw_type = if b.family.is_annotation_driven() {
                match b.multibinding_kind.as_deref() {
                    Some("into_set") => format!("kotlin.collections.Set<{}>", exp.declared_type),
                    Some("elements_into_set") => exp.declared_type.clone(),
                    Some("into_map") => {
                        if let Some(kt) = resolve_map_key_type(
                            exp_meta.map_key_info,
                            exp_meta.map_key_fqcn,
                            pkg,
                            &self.facts.imports,
                            sym,
                            &self.owner.source_set,
                        ) {
                            format!("kotlin.collections.Map<{kt}, {}>", exp.declared_type)
                        } else {
                            map_key_unresolved = true;
                            format!("kotlin.collections.Map<<unresolved>, {}>", exp.declared_type)
                        }
                    }
                    _ => exp.declared_type.clone(),
                }
            } else {
                exp.declared_type.clone()
            };

            let mut res_t = lookup.resolve_type(&raw_type, b.family);
            // Apply the same Phase B primitive vararg specialization to `@BindsInstance`
            // exposures as dependency requests (never specializing nullable elements!).
            if b.family.is_annotation_driven()
                && b.binding_kind == "instance_binding"
                && self
                    .meta
                    .vararg_params
                    .contains(&(req_owner_key.to_string(), String::new()))
                && !is_nullable_type_or_alias(
                    &raw_type,
                    pkg,
                    &self.facts.imports,
                    sym,
                    &self.owner.source_set,
                )
                && let Some(prim_arr) = specialize_primitive_array_lookup(&res_t.lookup_key)
            {
                res_t.lookup_key = prim_arr.to_string();
                res_t.classifier_fqcn = Some(prim_arr.to_string());
            }
            if map_key_unresolved {
                res_t.knowledge = Knowledge::Unresolved;
                res_t.reason_code = Some(ReasonCode::UnsupportedExpression);
                res_t.reason_detail = sanitize_reason_detail("map_key_unresolved");
            }
            if exp.is_primary && primary_is_heuristic && res_t.knowledge != Knowledge::Unresolved {
                res_t.knowledge = Knowledge::Heuristic;
                if res_t.reason_code.is_none() {
                    res_t.reason_code = Some(if exp_meta.is_deferred_callable {
                        ReasonCode::UnsupportedExpression
                    } else {
                        ReasonCode::AmbiguousBinding
                    });
                    res_t.reason_detail = sanitize_reason_detail(if exp_meta.is_deferred_callable {
                        "callable_ref_primary_heuristic"
                    } else {
                        "inferred_primary_type"
                    });
                }
            }

            let res_q = lookup.qualifier(exp.raw_qualifier.as_deref(), reg_id, binding_const_ctx);
            let qual_key = res_q.qualifier.qualifier_key();

            let exp_ev = Evidence {
                path: self.path.clone(),
                span: exp.span,
                snippet_role: if exp.is_primary {
                    "primary_exposure".to_string()
                } else {
                    "secondary_exposure".to_string()
                },
            };

            let exp_assessment = if exp_meta.has_unresolved_ann {
                (
                    Knowledge::Unresolved,
                    Some(ReasonCode::UnresolvedSymbol),
                    sanitize_reason_detail("unindexed_annotation_may_be_qualifier"),
                )
            } else {
                combine_knowledge(
                    (res_t.knowledge, res_t.reason_code, res_t.reason_detail.clone()),
                    (res_q.knowledge, res_q.reason_code, res_q.reason_detail.clone()),
                )
            };

            let service_id = self.graph.record_service(
                b.family,
                &raw_type,
                &res_t,
                &qual_key,
                exp_assessment.clone(),
                exp_ev.clone(),
            );

            // Derive Koin 4.x `KoinRegistryKey` (strictly `None` on KMP `commonMain`).
            let registry_key = if b.family == BindingFamily::Koin && !is_common_main {
                build_koin_registry_key(
                    res_t.classifier_fqcn.as_deref(),
                    res_q.registry_value.as_deref(),
                    res_q.registry_has_colon,
                    exp_meta.koin_scope_reg_val,
                    exp_meta.koin_scope_has_colon,
                    sym,
                )
            } else {
                None
            };

            if let Some(ref rk) = registry_key
                && rk.has_delimiter_collision()
            {
                self.graph.insert_diag(make_di_diagnostic(
                    ReasonCode::AmbiguousBinding,
                    DiagnosticSeverity::Warning,
                    "koin_registry_delimiter_collision",
                    &format!("{}:{}", self.path.as_str(), reg_id.as_str()),
                    exp_idx,
                    DiagnosticLocation::Source {
                        path: self.path.clone(),
                        span: exp.span,
                    },
                    BTreeMap::new(),
                ));
            }

            let exp_disc = if exp.is_primary {
                "primary".to_string()
            } else {
                format!("sec_{exp_idx}")
            };
            let expose_edge_id = self.graph.record_edge(
                "exposes",
                (service_id.as_node_id(), reg_id.as_node_id()),
                &exp_disc,
                exp_assessment,
                json!({
                    "is_primary": exp.is_primary,
                    "declared_type": raw_type,
                    "type_lookup_key": res_t.lookup_key,
                    "qualifier_key": qual_key,
                }),
                exp_ev,
            );
            self.graph.di_exposes.insert(
                expose_edge_id.as_str().to_string(),
                DiExposeProjection {
                    edge_id: expose_edge_id,
                    service_id,
                    reg_id: reg_id.clone(),
                    is_primary: exp.is_primary,
                    type_lookup_key: res_t.lookup_key,
                    qualifier_key: qual_key,
                    registry_key,
                    declared_type: raw_type,
                    declared_qualifier: res_q.qualifier,
                },
            );
        }
    }

    fn emit_framework_targets(&mut self, owners: &mut FileOwners) {
        for (target_sym, kind_str, family, span) in &self.meta.non_reg_targets {
            let proj_mod = self
                .owner
                .module_id
                .clone()
                .unwrap_or_else(|| ModuleId::new(&self.owner.build_id, ":root"));
            let decl_id = DeclarationId::new(&proj_mod, self.path.as_str(), target_sym, 0);
            self.graph.record_node(
                decl_id.as_node_id(),
                "di_framework_target",
                target_sym,
                Knowledge::Declared,
                None,
                None,
                json!({"symbol": target_sym, "target_kind": kind_str, "source_set": self.owner.source_set}),
                Evidence {
                    path: self.path.clone(),
                    span: *span,
                    snippet_role: "framework_target".to_string(),
                },
            );
            owners
                .framework_targets
                .insert(target_sym.clone(), (decl_id.as_node_id(), *family));
        }
    }

    fn emit_request(
        &mut self,
        req: &crate::model::di::DiRawRequestFact,
        owners: &FileOwners,
        req_ordinals: &mut BTreeMap<String, usize>,
    ) {
        if let Some(aliases) = owners.binding_aliases.get(&req.owner_symbol) {
            for alias_key in aliases {
                let mut cloned = req.clone();
                cloned.owner_symbol = alias_key.clone();
                self.emit_request_inner(&cloned, owners, req_ordinals);
            }
            return;
        }
        self.emit_request_inner(req, owners, req_ordinals);
    }

    fn emit_request_inner(
        &mut self,
        req: &crate::model::di::DiRawRequestFact,
        owners: &FileOwners,
        req_ordinals: &mut BTreeMap<String, usize>,
    ) {
        let pkg = self.pkg();
        let sym = &self.index.symbols;
        let (owner_node_id, req_family) =
            if let Some((impl_id, fam)) = owners.implementations.get(&req.owner_symbol) {
                (impl_id.clone(), *fam)
            } else if let Some((mod_id, _)) = owners.modules.get(&req.owner_symbol)
                && let Some(mod_proj) = self.graph.di_modules.get(mod_id.as_str())
            {
                (mod_id.as_node_id(), mod_proj.binding_family)
            } else if let Some((ft_id, ft_fam)) = owners.framework_targets.get(&req.owner_symbol) {
                (ft_id.clone(), *ft_fam)
            } else {
                let proj_mod = self
                    .owner
                    .module_id
                    .clone()
                    .unwrap_or_else(|| ModuleId::new(&self.owner.build_id, ":root"));
                let decl_id =
                    DeclarationId::new(&proj_mod, self.path.as_str(), &req.owner_symbol, 0);
                let fam = if owners.custom_dsls.contains(&req.owner_symbol) {
                    BindingFamily::Koin
                } else {
                    BindingFamily::Dagger
                };
                self.graph.record_node(
                    decl_id.as_node_id(),
                    "di_framework_target",
                    &req.owner_symbol,
                    Knowledge::Declared,
                    None,
                    None,
                    json!({"symbol": req.owner_symbol, "target_kind": req.owner_kind.as_str()}),
                    Evidence {
                        path: self.path.clone(),
                        span: req.span,
                        snippet_role: "request_owner".to_string(),
                    },
                );
                (decl_id.as_node_id(), fam)
            };

        let empty_params = BTreeSet::new();
        let type_params = self
            .meta
            .binding_type_params
            .get(&req.owner_symbol)
            .or_else(|| self.meta.owner_type_params.get(&req.owner_symbol))
            .unwrap_or(&empty_params);
        let lookup = Lookup {
            pkg,
            imports: &self.facts.imports,
            symbols: sym,
            source_set: &self.owner.source_set,
            type_params,
        };

        let is_metro_req = req_family == BindingFamily::Metro;
        let (mut eff_req_kind, mut eff_lookup_raw, eff_optional_lookup) =
            if req_family.is_annotation_driven() {
                if req.request_kind == RequestKind::Direct {
                    unwrap_di_wrapper(&req.requested_type, is_metro_req, is_metro_req, |short| {
                        resolve_wrapper_fqcn(short, &self.facts.imports, is_metro_req)
                    })
                } else {
                    (
                        req.request_kind,
                        req.requested_type.clone(),
                        req.is_optional_lookup,
                    )
                }
            } else {
                (
                    req.request_kind,
                    req.requested_type.clone(),
                    req.is_optional_lookup,
                )
            };
        // Preserve the top-level unwrapped request type (so `Lazy<Call.Factory>` reports
        // `Call.Factory` while `Map<String, Provider<Handler>>` stays verbatim).
        let display_requested_type = eff_lookup_raw.clone();

        // Normalize `Map<K, Provider<V>>` (and Metro `Map<K, () -> V>`) ONLY after verifying the
        // map classifier FQCN is genuinely `kotlin.collections.Map` or `java.util.Map`.
        let mut unsupported_aggregate_reason: Option<(ReasonCode, String)> = None;
        if req_family.is_annotation_driven() {
            let (base, args) = split_type_and_args(&eff_lookup_raw);
            let (base_fq, _, _, _) =
                resolve_classifier(base, pkg, &self.facts.imports, sym, &self.owner.source_set);
            let is_std_map = matches!(
                base_fq.as_deref(),
                Some("kotlin.collections.Map" | "java.util.Map")
            );
            if is_std_map && args.len() == 2 {
                let norm_val = normalize_type_arg(args[1]);
                if is_metro_req && let Some(fn_ret) = strip_zero_arg_fn_type(norm_val) {
                    eff_req_kind = RequestKind::Provider;
                    eff_lookup_raw = format!(
                        "kotlin.collections.Map<{}, {}>",
                        args[0].trim(),
                        normalize_type_arg(fn_ret)
                    );
                } else {
                    let (vb, vargs) = split_type_and_args(norm_val);
                    if vargs.len() == 1 {
                        if let Some(wfq) =
                            resolve_wrapper_fqcn(vb, &self.facts.imports, is_metro_req)
                        {
                            if matches!(
                                wfq.as_str(),
                                "javax.inject.Provider"
                                    | "jakarta.inject.Provider"
                                    | "dev.zacsweers.metro.Provider"
                            ) {
                                eff_req_kind = RequestKind::Provider;
                                eff_lookup_raw = format!(
                                    "kotlin.collections.Map<{}, {}>",
                                    args[0].trim(),
                                    normalize_type_arg(vargs[0])
                                );
                            } else {
                                unsupported_aggregate_reason = Some((
                                    ReasonCode::UnsupportedExpression,
                                    "unsupported_map_value_wrapper".to_string(),
                                ));
                            }
                        } else if vb == "Provider" || vb == "Lazy" {
                            unsupported_aggregate_reason = Some((
                                ReasonCode::UnsupportedExpression,
                                "unverified_map_value_wrapper".to_string(),
                            ));
                        }
                    }
                }
            }
        }

        let mut res_t = lookup.resolve_type(&eff_lookup_raw, req_family);
        // Specialize `vararg counts: Count` where non-null `typealias Count = Int` -> `kotlin.IntArray`.
        // NEVER specialize nullable `Int?` or `typealias MaybeInt = Int?`!
        if req_family.is_annotation_driven()
            && self.meta.vararg_params.contains(&(
                req.owner_symbol.clone(),
                req.parameter_hint.clone().unwrap_or_default(),
            ))
            && !is_nullable_type_or_alias(
                &eff_lookup_raw,
                pkg,
                &self.facts.imports,
                sym,
                &self.owner.source_set,
            )
            && let Some(prim_arr) = specialize_primitive_array_lookup(&res_t.lookup_key)
        {
            res_t.lookup_key = prim_arr.to_string();
            res_t.classifier_fqcn = Some(prim_arr.to_string());
        }
        if let Some((rc, detail)) = unsupported_aggregate_reason {
            res_t.knowledge = Knowledge::Unresolved;
            res_t.reason_code = Some(rc);
            res_t.reason_detail = sanitize_reason_detail(&detail);
        }

        let req_role = if req.is_collection {
            "get_all"
        } else if eff_optional_lookup {
            "optional"
        } else {
            eff_req_kind.as_str()
        };

        let provisional_role = format!(
            "{req_role}:{}:{}",
            crate::id::pct_enc(&res_t.lookup_key),
            crate::id::pct_enc(req.raw_qualifier.as_deref().unwrap_or(""))
        );
        let dummy_reg = DiRegistrationId::new(owner_node_id.as_str(), &provisional_role, 0);
        let req_const_ctx = ConstLookupCtx {
            file_path: self.path.as_str(),
            owner_rel: owner_rel_from_symbol(Some(req.owner_symbol.as_str()), pkg),
            owner_mod: self.owner.module_id.as_ref(),
        };
        let mut res_q =
            lookup.qualifier(req.raw_qualifier.as_deref(), &dummy_reg, &req_const_ctx);
        let req_sig = if req.requested_type == "<untyped>" {
            req_role.to_string()
        } else {
            let qk_for_id = match &res_q.qualifier {
                QualifierRef::Unresolved { .. } => req
                    .raw_qualifier
                    .as_deref()
                    .unwrap_or("unresolved")
                    .to_string(),
                _ => res_q.qualifier.qualifier_key(),
            };
            format!(
                "{req_role}:{}:{}",
                crate::id::pct_enc(&res_t.lookup_key),
                crate::id::pct_enc(&qk_for_id)
            )
        };
        let dup_idx = *req_ordinals
            .entry(format!("{}|{req_sig}", owner_node_id.as_str()))
            .and_modify(|v| *v += 1)
            .or_insert(0);
        let req_id = DiRequestId::new(owner_node_id.as_str(), &req_sig, dup_idx);
        if matches!(res_q.qualifier, QualifierRef::Unresolved { .. }) {
            res_q.qualifier = QualifierRef::Unresolved {
                reg_id: DiRegistrationId::new(owner_node_id.as_str(), req_id.as_str(), 0),
            };
        }
        let qk = res_q.qualifier.qualifier_key();

        let req_assessment = combine_knowledge(
            (res_t.knowledge, res_t.reason_code, res_t.reason_detail.clone()),
            (res_q.knowledge, res_q.reason_code, res_q.reason_detail.clone()),
        );
        let req_ev = Evidence {
            path: self.path.clone(),
            span: req.span,
            snippet_role: "dependency_request".to_string(),
        };

        self.graph.record_node(
            req_id.as_node_id(),
            "di_request",
            &req.requested_type,
            req_assessment.0,
            req_assessment.1,
            req_assessment.2.clone(),
            json!({
                "owner_kind": req.owner_kind.as_str(),
                "request_kind": eff_req_kind.as_str(),
                "request_context": req.request_context.as_str(),
                "is_conditional": req.is_conditional,
                "is_collection": req.is_collection,
                "is_optional_lookup": eff_optional_lookup,
                "requested_type": display_requested_type,
                "type_lookup_key": res_t.lookup_key,
                "qualifier_key": qk,
                "parameter_hint": req.parameter_hint,
            }),
            req_ev.clone(),
        );

        let service_id = if res_t.knowledge != Knowledge::Unresolved {
            let sid = self.graph.record_service(
                req_family,
                &eff_lookup_raw,
                &res_t,
                &qk,
                req_assessment.clone(),
                req_ev.clone(),
            );
            let edge_kind = if req_family.is_runtime_ordered() {
                "resolves"
            } else {
                "depends_on"
            };
            self.graph.record_edge(
                edge_kind,
                (req_id.as_node_id(), sid.as_node_id()),
                "",
                req_assessment,
                json!({}),
                req_ev,
            );
            Some(sid)
        } else {
            None
        };

        self.graph.di_requests.insert(
            req_id.as_str().to_string(),
            DiRequestProjection {
                node_id: req_id,
                owner_node_id,
                owner_kind: req.owner_kind,
                request_kind: eff_req_kind,
                request_context: req.request_context,
                is_conditional: req.is_conditional,
                is_collection: req.is_collection,
                is_optional_lookup: eff_optional_lookup,
                requested_type: display_requested_type,
                type_lookup_key: res_t.lookup_key,
                qualifier_key: qk,
                service_id,
            },
        );
    }
}

pub fn resolve(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &DiFileFacts)],
    _inv: &RepoInventory,
    gradle: &GradleContextFacts,
    opts: &ResolutionOptions,
) -> DomainOutput {
    let mut sorted_facts: Vec<(&IntrinsicFile, &DiFileFacts)> = facts.to_vec();
    sorted_facts.sort_by(|a, b| {
        a.0.path
            .as_str()
            .as_bytes()
            .cmp(b.0.path.as_str().as_bytes())
    });

    let mut graph = GraphAccumulator::new();
    let index = RepositoryIndex::build(&sorted_facts, gradle, &mut graph);
    let reverse_edges = build_reverse_gradle_edges(gradle);
    let scope_dsl_caller_scopes = collect_scope_dsl_caller_scopes(&sorted_facts, &index);
    let mut purpose_cache: BTreeMap<ModuleId, Purpose> = BTreeMap::new();

    for (intrinsic, di) in &sorted_facts {
        let Some(owner) = index.owners.get(intrinsic.path.as_str()) else {
            continue;
        };
        if di.has_java_di_signal || owner.is_plugin_build {
            continue;
        }
        let base_purpose = classify_base_purpose(owner, &reverse_edges, &mut purpose_cache);
        let meta = FileMetaIndex::from_annotations(&di.annotations);
        FileResolver {
            path: &intrinsic.path,
            facts: di,
            owner,
            index: &index,
            opts,
            meta,
            base_purpose,
            scope_dsl_caller_scopes: &scope_dsl_caller_scopes,
            graph: &mut graph,
        }
        .emit();
    }

    resolve_metro_aggregation(&sorted_facts, &index, &mut graph);

    // Explicit ordinals 0..=3 are preserved even when earlier gaps are absent because
    // `make_di_diagnostic` embeds the ordinal in `DiagnosticId`.
    for (present, ordinal, severity, key, global_kind) in [
        (
            index.gaps.java_binding,
            0,
            DiagnosticSeverity::Warning,
            "coverage_gap_java_di_bindings",
            GlobalDiagnosticKind::CoverageGapJavaDiBindings,
        ),
        (
            index.gaps.java_consumer,
            1,
            DiagnosticSeverity::Warning,
            "coverage_gap_java_di_consumers",
            GlobalDiagnosticKind::CoverageGapJavaDiConsumers,
        ),
        (
            index.gaps.koin_delegated,
            2,
            DiagnosticSeverity::Info,
            "coverage_gap_koin_delegated_injection",
            GlobalDiagnosticKind::CoverageGapKoinDelegatedInjection,
        ),
        (
            index.gaps.koin_compose,
            3,
            DiagnosticSeverity::Info,
            "coverage_gap_koin_compose_injection",
            GlobalDiagnosticKind::CoverageGapKoinComposeInjection,
        ),
    ] {
        if present {
            graph.insert_diag(make_di_diagnostic(
                ReasonCode::UnsupportedDsl,
                severity,
                key,
                "global",
                ordinal,
                DiagnosticLocation::Global { global_kind },
                BTreeMap::new(),
            ));
        }
    }

    graph.finish(input_digest)
}

struct FileMetaIndex {
    test_install_in_modules: BTreeSet<String>,
    syntax_errors: BTreeSet<String>,
    deferred_callables: BTreeSet<String>,
    forwarding_factories: BTreeSet<String>,
    property_projections: BTreeSet<String>,
    koin_primary_heuristic: BTreeSet<String>,
    heuristic_types: BTreeMap<String, String>,
    conditional_returns: BTreeMap<String, Vec<String>>,
    unresolved_anns: BTreeMap<String, Vec<(String, Vec<String>)>>,
    map_keys: BTreeMap<String, String>,
    dagger_alias_qualifiers: BTreeMap<String, String>,
    binding_type_params: BTreeMap<String, BTreeSet<String>>,
    owner_type_params: BTreeMap<String, BTreeSet<String>>,
    koin_impl_expr_kinds: BTreeMap<String, String>,
    vararg_params: BTreeSet<(String, String)>,
    non_reg_targets: Vec<(String, String, BindingFamily, Span)>,
    service_locators: Vec<(String, String, Span)>,
    custom_dsls: Vec<(String, String, Span)>,
}

impl FileMetaIndex {
    fn from_annotations(anns: &[crate::model::di::DiRawAnnotation]) -> Self {
        let mut idx = Self {
            test_install_in_modules: BTreeSet::new(),
            syntax_errors: BTreeSet::new(),
            deferred_callables: BTreeSet::new(),
            forwarding_factories: BTreeSet::new(),
            property_projections: BTreeSet::new(),
            koin_primary_heuristic: BTreeSet::new(),
            heuristic_types: BTreeMap::new(),
            conditional_returns: BTreeMap::new(),
            unresolved_anns: BTreeMap::new(),
            map_keys: BTreeMap::new(),
            dagger_alias_qualifiers: BTreeMap::new(),
            binding_type_params: BTreeMap::new(),
            owner_type_params: BTreeMap::new(),
            koin_impl_expr_kinds: BTreeMap::new(),
            vararg_params: BTreeSet::new(),
            non_reg_targets: Vec::new(),
            service_locators: Vec::new(),
            custom_dsls: Vec::new(),
        };
        for a in anns {
            match a.name.as_str() {
                META_MODULE_TEST_INSTALL_IN => {
                    if let Some(k) = a.args.first() {
                        idx.test_install_in_modules.insert(k.clone());
                    }
                }
                META_SYNTAX_ERROR => {
                    if let Some(k) = a.args.first() {
                        idx.syntax_errors.insert(k.clone());
                    }
                }
                META_DEFERRED_CALLABLE => {
                    if let Some(k) = a.args.first() {
                        idx.deferred_callables.insert(k.clone());
                    }
                }
                META_FORWARDING_FACTORY => {
                    if let Some(k) = a.args.first() {
                        idx.forwarding_factories.insert(k.clone());
                    }
                }
                META_PROPERTY_PROJECTION => {
                    if let Some(k) = a.args.first() {
                        idx.property_projections.insert(k.clone());
                    }
                }
                META_KOIN_BINDING_PRIMARY_HEURISTIC => {
                    if let Some(k) = a.args.first() {
                        idx.koin_primary_heuristic.insert(k.clone());
                    }
                }
                META_BINDING_HEURISTIC_TYPE | META_DAGGER_PROVIDES_BODY_RETURN => {
                    if let (Some(k), Some(v)) = (a.args.first(), a.args.get(1)) {
                        idx.heuristic_types.insert(k.clone(), v.clone());
                    }
                }
                META_CONDITIONAL_RETURN => {
                    if let Some(k) = a.args.first() {
                        let cands = a.args.iter().skip(1).cloned().collect();
                        idx.conditional_returns.insert(k.clone(), cands);
                    }
                }
                META_BINDING_UNRESOLVED_ANN => {
                    if let (Some(k), Some(name)) = (a.args.first(), a.args.get(1)) {
                        let extra_args = a.args.iter().skip(2).cloned().collect();
                        idx.unresolved_anns
                            .entry(k.clone())
                            .or_default()
                            .push((name.clone(), extra_args));
                    }
                }
                META_MAP_KEY => {
                    if let (Some(k), Some(name)) = (a.args.first(), a.args.get(1)) {
                        let rest: Vec<&str> = a.args.iter().skip(2).map(|s| s.as_str()).collect();
                        idx.map_keys
                            .insert(k.clone(), format!("{name}({})", rest.join(",")));
                    }
                }
                META_DAGGER_BINDING_ALIAS_QUALIFIER_RAW => {
                    if let (Some(k), Some(v)) = (a.args.first(), a.args.get(1)) {
                        idx.dagger_alias_qualifiers.insert(k.clone(), v.clone());
                    }
                }
                META_BINDING_TYPE_PARAMS => {
                    if let Some(k) = a.args.first() {
                        idx.binding_type_params
                            .entry(k.clone())
                            .or_default()
                            .extend(a.args.iter().skip(1).cloned());
                    }
                }
                META_OWNER_TYPE_PARAMS => {
                    if let Some(k) = a.args.first() {
                        idx.owner_type_params
                            .entry(k.clone())
                            .or_default()
                            .extend(a.args.iter().skip(1).cloned());
                    }
                }
                META_KOIN_IMPL_EXPR_KIND => {
                    if let (Some(k), Some(v)) = (a.args.first(), a.args.get(1)) {
                        idx.koin_impl_expr_kinds.insert(k.clone(), v.clone());
                    }
                }
                META_VARARG_ELEM => {
                    if let (Some(owner), Some(param)) = (a.args.first(), a.args.get(1)) {
                        idx.vararg_params.insert((owner.clone(), param.clone()));
                    }
                }
                META_NON_REG_TARGET => {
                    if let (Some(sym), Some(kind)) = (a.args.first(), a.args.get(1)) {
                        let fam = match a.args.get(2).map(String::as_str) {
                            Some("metro") => BindingFamily::Metro,
                            Some("koin") => BindingFamily::Koin,
                            _ => BindingFamily::Dagger,
                        };
                        idx.non_reg_targets
                            .push((sym.clone(), kind.clone(), fam, a.span));
                    }
                }
                META_KOIN_SERVICE_LOCATOR => {
                    if let (Some(owner), Some(label)) = (a.args.first(), a.args.get(1)) {
                        idx.service_locators
                            .push((owner.clone(), label.clone(), a.span));
                    }
                }
                META_KOIN_CUSTOM_DSL => {
                    if let (Some(owner), Some(label)) = (a.args.first(), a.args.get(1)) {
                        idx.custom_dsls.push((owner.clone(), label.clone(), a.span));
                    }
                }
                _ => {}
            }
        }
        idx
    }
}

fn resolve_file_ownership(path: &RepoPath, gradle: &GradleContextFacts) -> FileOwnership {
    let path_str = path.as_str();
    let in_plugin_build_root = gradle.plugin_build_roots.iter().any(|root| {
        let rs = root.as_str();
        path_str == rs || path_str.starts_with(&format!("{rs}/"))
    });

    let mut best_match: Option<(usize, &crate::model::gradle::GradleModuleContext)> = None;
    for ctx in gradle.modules.values() {
        if let Some(ref pdir) = ctx.project_dir {
            let dir = pdir.as_str();
            if dir.is_empty() {
                if best_match.is_none() {
                    best_match = Some((0, ctx));
                }
            } else if path_str.starts_with(&format!("{dir}/")) {
                let len = dir.len();
                if best_match.is_none_or(|(best_len, _)| len > best_len) {
                    best_match = Some((len, ctx));
                }
            }
        }
    }

    let source_set = gradle
        .source_set_registrations
        .get(path)
        .and_then(|regs| regs.first().map(|r| r.source_set_name.clone()))
        .unwrap_or_else(|| extract_source_set_from_path(path));

    if let Some((_, m)) = best_match {
        // Trust real Gradle module ownership over path-name heuristics!
        FileOwnership {
            build_id: m.build_id.clone(),
            module_id: Some(m.module_id.clone()),
            source_set,
            is_plugin_build: in_plugin_build_root,
        }
    } else {
        FileOwnership {
            build_id: fallback_build_id(),
            module_id: None,
            source_set,
            is_plugin_build: in_plugin_build_root || is_gradle_build_logic_path(path),
        }
    }
}

fn build_reverse_gradle_edges(
    gradle: &GradleContextFacts,
) -> BTreeMap<ModuleId, Vec<&crate::model::gradle::GradleDepEdgeContext>> {
    let mut rev: BTreeMap<ModuleId, Vec<&crate::model::gradle::GradleDepEdgeContext>> =
        BTreeMap::new();
    for edge in &gradle.dep_edges {
        rev.entry(edge.target_project.clone())
            .or_default()
            .push(edge);
    }
    rev
}

/// Path-sensitive positive-evidence `Purpose` classification.
///
/// - Follows ONLY production-role edges when testing whether a module is reachable from a
///   non-test-only production consumer (`:app -> :feature --testImplementation--> :testing`
///   classifies `:testing` as `TestSupport`, NOT `Production`!).
/// - `:app --testImplementation--> :testing --implementation--> :test-helper` classifies
///   `:test-helper` as `TestSupport`, NOT `Production`!
/// - Returns `Unknown` when 0 incoming edges or when the sole evidence is conditional/substitution.
fn classify_base_purpose(
    owner: &FileOwnership,
    reverse_edges: &BTreeMap<ModuleId, Vec<&crate::model::gradle::GradleDepEdgeContext>>,
    cache: &mut BTreeMap<ModuleId, Purpose>,
) -> Purpose {
    if is_test_source_set(&owner.source_set) {
        return Purpose::Test;
    }
    let Some(ref mod_id) = owner.module_id else {
        return Purpose::Unknown;
    };
    if let Some(&cached) = cache.get(mod_id) {
        return cached;
    }
    let Some(direct_incoming) = reverse_edges.get(mod_id) else {
        cache.insert(mod_id.clone(), Purpose::Unknown);
        return Purpose::Unknown;
    };
    if direct_incoming.is_empty() {
        cache.insert(mod_id.clone(), Purpose::Unknown);
        return Purpose::Unknown;
    }

    let mut queue: VecDeque<ModuleId> = VecDeque::new();
    let mut visited: BTreeSet<ModuleId> = BTreeSet::new();
    let mut saw_pure_production_path = false;
    let mut saw_test_path = false;
    let mut saw_uncertain_edge = false;

    for e in direct_incoming {
        if e.is_conditional || e.is_substitution {
            saw_uncertain_edge = true;
            continue;
        }
        match classify_edge_role(&e.interpretation) {
            EdgeRoleClass::Production => {
                if visited.insert(e.owning_project.clone()) {
                    queue.push_back(e.owning_project.clone());
                }
            }
            EdgeRoleClass::TestOnly => {
                saw_test_path = true;
            }
            EdgeRoleClass::Unknown => {
                saw_uncertain_edge = true;
            }
        }
    }

    while let Some(cur) = queue.pop_front() {
        let Some(parents) = reverse_edges.get(&cur) else {
            saw_pure_production_path = true;
            break;
        };
        if parents.is_empty() {
            saw_pure_production_path = true;
            break;
        }
        for p in parents {
            if p.is_conditional || p.is_substitution {
                saw_uncertain_edge = true;
                continue;
            }
            match classify_edge_role(&p.interpretation) {
                EdgeRoleClass::Production => {
                    if visited.insert(p.owning_project.clone()) {
                        queue.push_back(p.owning_project.clone());
                    }
                }
                EdgeRoleClass::TestOnly => {
                    saw_test_path = true;
                }
                EdgeRoleClass::Unknown => {
                    saw_uncertain_edge = true;
                }
            }
        }
    }

    let purpose = if saw_pure_production_path {
        Purpose::Production
    } else if saw_test_path && !saw_uncertain_edge {
        Purpose::TestSupport
    } else {
        Purpose::Unknown
    };
    cache.insert(mod_id.clone(), purpose);
    purpose
}

enum EdgeRoleClass {
    Production,
    TestOnly,
    Unknown,
}

fn classify_edge_role(interp: &crate::model::gradle::ConfigurationInterpretation) -> EdgeRoleClass {
    match interp.component_kind {
        ComponentKind::Main => match interp.applicability_kind {
            ApplicabilityKind::Main | ApplicabilityKind::Global | ApplicabilityKind::VariantScoped => {
                EdgeRoleClass::Production
            }
            ApplicabilityKind::Test
            | ApplicabilityKind::AndroidTest
            | ApplicabilityKind::TestFixtures
            | ApplicabilityKind::ScreenshotTest => EdgeRoleClass::TestOnly,
            ApplicabilityKind::Unknown => EdgeRoleClass::Unknown,
        },
        ComponentKind::UnitTest
        | ComponentKind::AndroidTest
        | ComponentKind::TestFixtures
        | ComponentKind::ScreenshotTest => EdgeRoleClass::TestOnly,
        ComponentKind::Lint
        | ComponentKind::BaselineProfile
        | ComponentKind::NonRuntime
        | ComponentKind::Unknown => {
            EdgeRoleClass::Unknown
        }
    }
}

fn resolve_wrapper_fqcn(
    short: &str,
    imports: &[DiRawImport],
    allow_kotlin_lazy: bool,
) -> Option<String> {
    if matches!(
        short,
        "dagger.Lazy"
            | "javax.inject.Provider"
            | "jakarta.inject.Provider"
            | "dev.zacsweers.metro.Provider"
            | "java.util.Optional"
            | "com.google.common.base.Optional"
    ) || (allow_kotlin_lazy && short == "kotlin.Lazy")
    {
        return Some(short.to_string());
    }
    let mut explicitly_imported = false;
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == short {
            explicitly_imported = true;
            if matches!(
                imp.path.as_str(),
                "dagger.Lazy"
                    | "javax.inject.Provider"
                    | "jakarta.inject.Provider"
                    | "dev.zacsweers.metro.Provider"
                    | "java.util.Optional"
                    | "com.google.common.base.Optional"
            ) || (allow_kotlin_lazy && imp.path == "kotlin.Lazy")
            {
                return Some(imp.path.clone());
            }
        }
    }
    if allow_kotlin_lazy && !explicitly_imported && short == "Lazy" {
        return Some("kotlin.Lazy".to_string());
    }
    if allow_kotlin_lazy
        && !explicitly_imported
        && short == "Provider"
        && imports
            .iter()
            .any(|i| i.is_wildcard && i.path.trim_end_matches(".*") == "dev.zacsweers.metro")
    {
        return Some("dev.zacsweers.metro.Provider".to_string());
    }
    None
}

struct Lookup<'a, 'facts> {
    pkg: &'a str,
    imports: &'a [DiRawImport],
    symbols: &'a SymbolIndex<'facts>,
    source_set: &'a str,
    type_params: &'a BTreeSet<String>,
}

struct AliasExpansion {
    visiting: BTreeSet<String>,
    remaining: usize,
}

impl AliasExpansion {
    fn new() -> Self {
        Self {
            visiting: BTreeSet::new(),
            remaining: MAX_ALIAS_EXPANSIONS,
        }
    }
}

impl<'a, 'facts> Lookup<'a, 'facts> {
    fn resolve_type(&self, raw_type: &str, family: BindingFamily) -> ResolvedType {
        let mut expansion = AliasExpansion::new();
        self.expand_type(raw_type, family, &mut expansion)
    }

    fn expand_type(
        &self,
        raw_type: &str,
        family: BindingFamily,
        expansion: &mut AliasExpansion,
    ) -> ResolvedType {
        let pkg = self.pkg;
        let imports = self.imports;
        let sym = self.symbols;
        let caller_ss = self.source_set;
        let type_params = self.type_params;
        let cleaned = normalize_type_arg(raw_type);
    if cleaned.is_empty()
        || cleaned == "<unresolved>"
        || cleaned == "<untyped>"
        || cleaned.starts_with("<unverified:")
        || cleaned == "*"
    {
        return ResolvedType {
            lookup_key: cleaned.to_string(),
            classifier_fqcn: None,
            knowledge: Knowledge::Unresolved,
            reason_code: Some(ReasonCode::UnresolvedSymbol),
            reason_detail: sanitize_reason_detail("untyped_or_unresolved_type"),
        };
    }

    let (base, args, suffix) = split_type_and_args_with_suffix(cleaned);
    let suffix_clean = if suffix.is_empty() {
        String::new()
    } else {
        strip_balanced_generics(suffix)
    };

    if type_params.contains(base) {
        return ResolvedType {
            lookup_key: format!("typeparam:{base}"),
            classifier_fqcn: None,
            knowledge: Knowledge::Unresolved,
            reason_code: Some(ReasonCode::UnresolvedSymbol),
            reason_detail: sanitize_reason_detail("type_parameter_shadow"),
        };
    }

    // Typealias lookup: check explicit import first, then same-package, filtered by source-set visibility.
    if let Some((alias_key, entry)) = find_visible_type_alias(base, pkg, imports, sym, caller_ss) {
        let cycle_id = format!("{}.{}", alias_key.0, alias_key.1);
        if expansion.remaining == 0 {
            return ResolvedType {
                lookup_key: format!("alias_budget:{cycle_id}"),
                classifier_fqcn: None,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnsupportedExpression),
                reason_detail: sanitize_reason_detail("typealias_expansion_limit_exceeded"),
            };
        }
        if !expansion.visiting.insert(cycle_id.clone()) {
            return ResolvedType {
                lookup_key: format!("alias_cycle:{cycle_id}"),
                classifier_fqcn: None,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("cyclic_typealias"),
            };
        }
        if entry.is_generic || !args.is_empty() {
            expansion.visiting.remove(&cycle_id);
            return ResolvedType {
                lookup_key: format!("alias_generic:{cycle_id}"),
                classifier_fqcn: None,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnsupportedExpression),
                reason_detail: sanitize_reason_detail("generic_typealias_unsupported"),
            };
        }
        expansion.remaining = expansion.remaining.saturating_sub(1);
        // Non-generic alias RHS switches to declaring package/imports and MUST NOT inherit
        // the consumer's generic type parameters, while preserving caller source-set visibility
        // and the shared expansion budget.
        let empty_params = BTreeSet::new();
        let rhs_lookup = Lookup {
            pkg: &entry.decl_pkg,
            imports: entry.file_imports,
            symbols: sym,
            source_set: caller_ss,
            type_params: &empty_params,
        };
        let mut inner_res = rhs_lookup.expand_type(&entry.target, family, expansion);
        expansion.visiting.remove(&cycle_id);
        if inner_res.knowledge == Knowledge::Unresolved {
            if matches!(
                inner_res.reason_detail.as_deref(),
                Some(
                    "typealias_expansion_limit_exceeded"
                        | "cyclic_typealias"
                        | "generic_typealias_unsupported"
                )
            ) {
                return inner_res;
            }
            return ResolvedType {
                lookup_key: format!("alias:{cycle_id}"),
                classifier_fqcn: None,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("unresolved_typealias"),
            };
        }
        if inner_res.knowledge == Knowledge::Declared {
            inner_res.knowledge = Knowledge::Derived;
        }
        return inner_res;
    }

    let (base_fqcn, mut knowledge, mut reason_code, mut reason_detail) =
        resolve_classifier(base, pkg, imports, sym, caller_ss);

    // Preserve nested classifier suffixes after parameterized outer types (e.g. `Outer<T>.Inner`).
    let full_fqcn = if suffix_clean.is_empty() {
        base_fqcn.clone()
    } else {
        base_fqcn.as_ref().map(|fq| format!("{fq}{suffix_clean}"))
    };

    if family.is_runtime_ordered() {
        let lookup_key = full_fqcn
            .clone()
            .unwrap_or_else(|| format!("{base}{suffix_clean}"));
        return ResolvedType {
            lookup_key,
            classifier_fqcn: full_fqcn,
            knowledge,
            reason_code,
            reason_detail,
        };
    }

    let head = base_fqcn.clone().unwrap_or_else(|| base.to_string());
    if args.is_empty() {
        return ResolvedType {
            lookup_key: format!("{head}{suffix_clean}"),
            classifier_fqcn: full_fqcn,
            knowledge,
            reason_code,
            reason_detail,
        };
    }

    let mut resolved_args = Vec::with_capacity(args.len());
    for arg in args {
        let trimmed_arg = normalize_type_arg(arg);
        // Support verified `java.lang.Class<*>` and Kotlin `kotlin.reflect.KClass<*>`
        // (used by Dagger/Metro `@ClassKey`) without bypassing classifier identity or Koin erasure!
        if trimmed_arg == "*"
            && matches!(
                base_fqcn.as_deref(),
                Some("java.lang.Class" | "kotlin.reflect.KClass")
            )
        {
            resolved_args.push("*".to_string());
            continue;
        }
        let ar = self.expand_type(arg, family, expansion);
        let (k, r, d) = combine_knowledge(
            (knowledge, reason_code, reason_detail),
            (ar.knowledge, ar.reason_code, ar.reason_detail),
        );
        knowledge = k;
        reason_code = r;
        reason_detail = d;
        resolved_args.push(ar.lookup_key);
    }
    let mut lookup_key = format!("{head}<{}>", resolved_args.join(","));
    // Recursively resolve generic arguments on every trailing nested classifier segment
    // (e.g., `Outer<User>.Inner<String>` -> `app.Outer<app.User>.Inner<kotlin.String>`)
    // and propagate their knowledge consistently.
    let mut rem_suffix = suffix;
    while !rem_suffix.is_empty() {
        let Some(after_dot) = rem_suffix.strip_prefix('.') else {
            lookup_key.push_str(rem_suffix);
            break;
        };
        let (seg_base, seg_args, next_suffix) = split_type_and_args_with_suffix(after_dot);
        lookup_key.push('.');
        lookup_key.push_str(seg_base);
        if !seg_args.is_empty() {
            let mut seg_resolved = Vec::with_capacity(seg_args.len());
            for arg in seg_args {
                let ar = self.expand_type(arg, family, expansion);
                let (k, r, d) = combine_knowledge(
                    (knowledge, reason_code, reason_detail),
                    (ar.knowledge, ar.reason_code, ar.reason_detail),
                );
                knowledge = k;
                reason_code = r;
                reason_detail = d;
                seg_resolved.push(ar.lookup_key);
            }
            lookup_key.push('<');
            lookup_key.push_str(&seg_resolved.join(","));
            lookup_key.push('>');
        }
        rem_suffix = next_suffix;
    }
    ResolvedType {
        lookup_key,
        classifier_fqcn: full_fqcn,
        knowledge,
        reason_code,
        reason_detail,
    }
    }
}

fn find_visible_type_alias<'a>(
    base: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &'a SymbolIndex<'a>,
    caller_ss: &str,
) -> Option<((String, String), &'a TypeAliasEntry<'a>)> {
    let pick_visible = |entries: &'a [TypeAliasEntry<'a>]| -> Option<&'a TypeAliasEntry<'a>> {
        if let Some(exact) = entries.iter().find(|e| e.source_set == caller_ss) {
            return Some(exact);
        }
        let visible: Vec<&'a TypeAliasEntry<'a>> = entries
            .iter()
            .filter(|e| is_source_set_visible(&e.source_set, caller_ss))
            .collect();
        if visible.len() == 1 {
            Some(visible[0])
        } else {
            None
        }
    };
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == base
            && let Some((ipkg, iname)) = imp.path.rsplit_once('.')
        {
            let k = (ipkg.to_string(), iname.to_string());
            if let Some(entries) = sym.type_aliases_by_pkg.get(&k)
                && let Some(chosen) = pick_visible(entries)
            {
                return Some((k, chosen));
            }
        }
    }
    let same = (pkg.to_string(), base.to_string());
    if let Some(entries) = sym.type_aliases_by_pkg.get(&same)
        && let Some(chosen) = pick_visible(entries)
    {
        return Some((same, chosen));
    }
    None
}

fn is_source_set_visible(decl_ss: &str, caller_ss: &str) -> bool {
    if decl_ss == caller_ss {
        return true;
    }
    // Non-test callers never see test-only declarations.
    if is_test_source_set(decl_ss) && !is_test_source_set(caller_ss) {
        return false;
    }
    // `main` and `commonMain` are shared base source sets visible to variant/platform source sets.
    if matches!(decl_ss, "main" | "commonMain") {
        return true;
    }
    // Distinct non-base flavor/platform source sets (e.g., `demo` vs `prod`, `debug` vs `release`,
    // `androidMain` vs `jvmMain`) are NOT visible to each other!
    false
}

fn resolve_classifier(
    base: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
) -> (Option<String>, Knowledge, Option<ReasonCode>, Option<String>) {
    if base.contains('.')
        && base
            .split('.')
            .next()
            .is_some_and(|first| first.chars().next().is_some_and(|c| c.is_ascii_lowercase()))
    {
        return (Some(base.to_string()), Knowledge::Declared, None, None);
    }

    let (head, tail) = match base.split_once('.') {
        Some((h, t)) => (h, Some(t)),
        None => (base, None),
    };

    // 1. Explicit non-wildcard import or alias.
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == head {
            let fq = match tail {
                Some(t) => format!("{}.{t}", imp.path),
                None => imp.path.clone(),
            };
            return (Some(fq), Knowledge::Derived, None, None);
        }
    }

    // 2. Same-package declaration (exact relative name + source-set visibility check; NO bare nested match!).
    if let Some(entries) = sym.by_pkg_and_rel.get(&(pkg.to_string(), base.to_string())) {
        let visible: BTreeSet<String> = entries
            .iter()
            .filter(|e| is_source_set_visible(&e.source_set, caller_ss))
            .map(|e| e.fqcn.clone())
            .collect();
        if visible.len() == 1 {
            return (visible.into_iter().next(), Knowledge::Derived, None, None);
        }
        if visible.len() > 1 {
            return (
                None,
                Knowledge::Heuristic,
                Some(ReasonCode::AmbiguousBinding),
                sanitize_reason_detail("ambiguous_same_package_type"),
            );
        }
    }

    // 3. Kotlin spec default imports (`String`, `Int`, `List`, `Map`, `Set`, etc.).
    if tail.is_none()
        && let Some(default_fq) = kotlin_default_import_fqcn(base)
    {
        return (Some(default_fq.to_string()), Knowledge::Derived, None, None);
    }

    // 4. Wildcard imports (strictly Heuristic; respects source-set visibility).
    let wildcard_matches: BTreeSet<String> = imports
        .iter()
        .filter(|i| i.is_wildcard)
        .filter_map(|i| {
            let wp = i.path.trim_end_matches(".*");
            let candidate = format!("{wp}.{base}");
            let ssets = sym.declared_fqcns.get(&candidate)?;
            if ssets.iter().any(|ss| is_source_set_visible(ss, caller_ss)) {
                Some(candidate)
            } else {
                None
            }
        })
        .collect();
    if wildcard_matches.len() == 1 {
        return (
            wildcard_matches.into_iter().next(),
            Knowledge::Heuristic,
            Some(ReasonCode::AmbiguousBinding),
            sanitize_reason_detail("wildcard_import_resolution"),
        );
    }
    if wildcard_matches.len() > 1 {
        return (
            None,
            Knowledge::Heuristic,
            Some(ReasonCode::AmbiguousBinding),
            sanitize_reason_detail("multiple_wildcard_matches"),
        );
    }

    (
        None,
        Knowledge::Unresolved,
        Some(ReasonCode::UnresolvedSymbol),
        sanitize_reason_detail(base),
    )
}

fn resolve_named_const_qualifier(
    cname: &str,
    reg_id: &DiRegistrationId,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
    ctx: &ConstLookupCtx<'_>,
) -> ResolvedQualifier {
    let pick_filtered =
        |entries: &[ConstEntry], predicate: &dyn Fn(&ConstEntry) -> bool| -> Option<(String, bool)> {
            let mut visible: BTreeMap<String, bool> = BTreeMap::new();
            for entry in entries {
                if is_source_set_visible(&entry.source_set, caller_ss) && predicate(entry) {
                    // Any matching declaration whose value could not be evaluated terminates lookup
                    // as unresolved rather than allowing a different candidate to win!
                    let val = entry.value.as_ref()?;
                    visible
                        .entry(val.clone())
                        .and_modify(|hc| *hc |= entry.has_colon)
                        .or_insert(entry.has_colon);
                }
            }
            if visible.len() == 1 {
                visible.into_iter().next()
            } else {
                None
            }
        };
    let is_accessible_top_level = |entry: &ConstEntry| -> bool {
        entry.owner_rel.is_none() && (!entry.is_private || entry.file_path == ctx.file_path)
    };

    // 1. Same-file enclosing scopes (innermost outward) shadow imports and package-level consts.
    if let (Some(owner_rel), Some(entries)) =
        (ctx.owner_rel, sym.consts_by_pkg.get(&(pkg.to_string(), cname.to_string())))
    {
        let mut cur = Some(owner_rel);
        while let Some(scope_rel) = cur {
            let matched: Vec<&ConstEntry> = entries
                .iter()
                .filter(|e| {
                    e.file_path == ctx.file_path && e.owner_rel.as_deref() == Some(scope_rel)
                })
                .collect();
            if !matched.is_empty() {
                if matched.iter().any(|e| e.value.is_none()) {
                    return ResolvedQualifier {
                        qualifier: QualifierRef::Unresolved {
                            reg_id: reg_id.clone(),
                        },
                        registry_value: None,
                        registry_has_colon: false,
                        knowledge: Knowledge::Unresolved,
                        reason_code: Some(ReasonCode::UnsupportedExpression),
                        reason_detail: sanitize_reason_detail("unevaluable_enclosing_const_qualifier"),
                    };
                }
                let mut distinct: BTreeMap<String, bool> = BTreeMap::new();
                for e in matched {
                    let v = e.value.as_ref().expect("checked non-None");
                    distinct
                        .entry(v.clone())
                        .and_modify(|hc| *hc |= e.has_colon)
                        .or_insert(e.has_colon);
                }
                if distinct.len() == 1 {
                    let (v, has_colon) = distinct.into_iter().next().unwrap();
                    return ResolvedQualifier {
                        qualifier: QualifierRef::Known {
                            key: "Named".to_string(),
                            args: vec![v.clone()],
                        },
                        registry_value: Some(v),
                        registry_has_colon: has_colon,
                        knowledge: Knowledge::Heuristic,
                        reason_code: Some(ReasonCode::UnresolvedSymbol),
                        reason_detail: sanitize_reason_detail("const_val_qualifier_enclosing"),
                    };
                }
                return ResolvedQualifier {
                    qualifier: QualifierRef::Unresolved {
                        reg_id: reg_id.clone(),
                    },
                    registry_value: None,
                    registry_has_colon: false,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::AmbiguousBinding),
                    reason_detail: sanitize_reason_detail("ambiguous_enclosing_const_qualifier"),
                };
            }
            cur = scope_rel.rsplit_once('.').map(|(parent, _)| parent);
        }
    }

    // 2. Explicit import takes precedence over same-package constant per Kotlin spec and is FINAL:
    // if an explicit import matches `cname`, never fall through to a same-package decoy!
    let matching_imports: Vec<&DiRawImport> = imports
        .iter()
        .filter(|imp| {
            !imp.is_wildcard
                && imp
                    .alias
                    .as_deref()
                    .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()))
                    == cname
        })
        .collect();
    if !matching_imports.is_empty() {
        if matching_imports.len() > 1 {
            return ResolvedQualifier {
                qualifier: QualifierRef::Unresolved {
                    reg_id: reg_id.clone(),
                },
                registry_value: None,
                registry_has_colon: false,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::AmbiguousBinding),
                reason_detail: sanitize_reason_detail("ambiguous_const_import"),
            };
        }
        let imp = matching_imports[0];
        if let Some((imp_pkg, imp_name)) = imp.path.rsplit_once('.')
            && let Some(entries) = sym
                .consts_by_pkg
                .get(&(imp_pkg.to_string(), imp_name.to_string()))
            && let Some((v, has_colon)) = pick_filtered(entries, &is_accessible_top_level)
        {
            return ResolvedQualifier {
                qualifier: QualifierRef::Known {
                    key: "Named".to_string(),
                    args: vec![v.clone()],
                },
                registry_value: Some(v),
                registry_has_colon: has_colon,
                knowledge: Knowledge::Heuristic,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("const_val_qualifier_imported"),
            };
        }
        return ResolvedQualifier {
            qualifier: QualifierRef::Unresolved {
                reg_id: reg_id.clone(),
            },
            registry_value: None,
            registry_has_colon: false,
            knowledge: Knowledge::Unresolved,
            reason_code: Some(ReasonCode::UnresolvedSymbol),
            reason_detail: sanitize_reason_detail("unresolved_imported_const_qualifier"),
        };
    }

    // 3. Same-package top-level accessible constant within matching module ownership (when known).
    if let Some((owner_part, const_part)) = cname.rsplit_once('.') {
        let (owner_fq, _, _, _) =
            resolve_classifier(owner_part, pkg, imports, sym, caller_ss);
        let target_pkg_and_rel = owner_fq
            .as_deref()
            .and_then(|fq| {
                if !pkg.is_empty() && fq.starts_with(pkg) {
                    fq.strip_prefix(pkg)
                        .and_then(|r| r.strip_prefix('.'))
                        .map(|rel| (pkg.to_string(), rel.to_string()))
                } else {
                    fq.rsplit_once('.')
                        .map(|(p, r)| (p.to_string(), r.to_string()))
                }
            });
        if let Some((opkg, orel)) = target_pkg_and_rel
            && let Some(entries) = sym.consts_by_pkg.get(&(opkg, const_part.to_string()))
            && let Some((v, has_colon)) = pick_filtered(entries, &|entry| {
                entry.owner_rel.as_deref() == Some(orel.as_str())
                    && (!entry.is_private || entry.file_path == ctx.file_path)
            })
        {
            return ResolvedQualifier {
                qualifier: QualifierRef::Known {
                    key: "Named".to_string(),
                    args: vec![v.clone()],
                },
                registry_value: Some(v),
                registry_has_colon: has_colon,
                knowledge: Knowledge::Heuristic,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("const_val_qualifier_nested"),
            };
        }
    }
    if let Some(entries) = sym.consts_by_pkg.get(&(pkg.to_string(), cname.to_string()))
        && let Some((v, has_colon)) = pick_filtered(entries, &|entry| {
            is_accessible_top_level(entry)
                && match (entry.owner_mod.as_ref(), ctx.owner_mod) {
                    (Some(em), Some(cm)) => em == cm,
                    _ => true,
                }
        })
    {
        return ResolvedQualifier {
            qualifier: QualifierRef::Known {
                key: "Named".to_string(),
                args: vec![v.clone()],
            },
            registry_value: Some(v),
            registry_has_colon: has_colon,
            knowledge: Knowledge::Heuristic,
            reason_code: Some(ReasonCode::UnresolvedSymbol),
            reason_detail: sanitize_reason_detail("const_val_qualifier_syntactic"),
        };
    }
    ResolvedQualifier {
        qualifier: QualifierRef::Unresolved {
            reg_id: reg_id.clone(),
        },
        registry_value: None,
        registry_has_colon: false,
        knowledge: Knowledge::Unresolved,
        reason_code: Some(ReasonCode::UnresolvedSymbol),
        reason_detail: sanitize_reason_detail("unresolved_const_qualifier"),
    }
}

impl Lookup<'_, '_> {
    fn qualifier(
        &self,
        raw: Option<&str>,
        reg_id: &DiRegistrationId,
        const_ctx: &ConstLookupCtx<'_>,
    ) -> ResolvedQualifier {
        let pkg = self.pkg;
        let imports = self.imports;
        let sym = self.symbols;
        let caller_ss = self.source_set;
        let Some(raw) = raw else {
        return ResolvedQualifier {
            qualifier: QualifierRef::Absent,
            registry_value: Some(String::new()),
            registry_has_colon: false,
            knowledge: Knowledge::Declared,
            reason_code: None,
            reason_detail: None,
        };
    };

    if let Some(s) = raw.strip_prefix(QUAL_NAMED_STR_PREFIX) {
        return ResolvedQualifier {
            qualifier: QualifierRef::Known {
                key: "Named".to_string(),
                args: vec![s.to_string()],
            },
            registry_value: Some(s.to_string()),
            registry_has_colon: s.contains(':'),
            knowledge: Knowledge::Declared,
            reason_code: None,
            reason_detail: None,
        };
    }

    if let Some(cname) = raw.strip_prefix(QUAL_NAMED_CONST_PREFIX) {
        return resolve_named_const_qualifier(
            cname, reg_id, pkg, imports, sym, caller_ss, const_ctx,
        );
    }

    if let Some(enum_expr) = raw.strip_prefix(QUAL_NAMED_ENUM_PREFIX)
        && let Some((enum_type, entry)) = enum_expr.rsplit_once('.')
    {
        let (enum_fqcn, cls_know, cls_rsn, cls_detail) =
            resolve_classifier(enum_type, pkg, imports, sym, caller_ss);
        let mut enum_entry_verified = false;
        let mut enum_overrides_to_string = false;
        let enum_reg_val = enum_fqcn.as_ref().and_then(|fq| {
            let infos = sym.enums.get(fq)?;
            let visible: Vec<&EnumInfo> = infos
                .iter()
                .filter(|i| is_source_set_visible(&i.source_set, caller_ss))
                .collect();
            if visible.len() != 1 {
                return None;
            }
            let info = visible[0];
            if info.entries.contains(entry) {
                enum_entry_verified = true;
                if !info.overrides_to_string {
                    // Full Unicode lowercase matching JVM `Locale.ROOT`.
                    Some(entry.to_lowercase())
                } else {
                    enum_overrides_to_string = true;
                    None
                }
            } else {
                None
            }
        });
        if enum_entry_verified {
            let reg_has_colon = enum_reg_val.as_deref().is_some_and(|v| v.contains(':'));
            let key = enum_fqcn.unwrap_or_else(|| enum_type.to_string());
            let (know, rsn, detail) = if enum_overrides_to_string {
                (
                    Knowledge::Heuristic,
                    Some(ReasonCode::UnresolvedSymbol),
                    sanitize_reason_detail("enum_qualifier_unverified_to_string"),
                )
            } else {
                (cls_know, cls_rsn, cls_detail)
            };
            return ResolvedQualifier {
                qualifier: QualifierRef::Known {
                    key,
                    args: vec![entry.to_string()],
                },
                registry_value: enum_reg_val,
                registry_has_colon: reg_has_colon,
                knowledge: know,
                reason_code: rsn,
                reason_detail: detail,
            };
        }
        let const_match = enum_fqcn.as_ref().and_then(|fq| {
            let (cpkgs, crel) = if !pkg.is_empty() && fq.starts_with(pkg) {
                fq.strip_prefix(pkg)
                    .and_then(|r| r.strip_prefix('.'))
                    .map(|rel| (pkg.to_string(), rel.to_string()))?
            } else {
                fq.rsplit_once('.')
                    .map(|(p, r)| (p.to_string(), r.to_string()))?
            };
            let entries = sym.consts_by_pkg.get(&(cpkgs, entry.to_string()))?;
            let matched: Vec<_> = entries
                .iter()
                .filter(|e| {
                    e.owner_rel.as_deref() == Some(crel.as_str())
                        && is_source_set_visible(&e.source_set, caller_ss)
                        && (!e.is_private || e.file_path == const_ctx.file_path)
                })
                .collect();
            if matched.len() == 1 {
                matched[0]
                    .value
                    .clone()
                    .map(|v| (v, matched[0].has_colon))
            } else {
                None
            }
        });
        if let Some((v, has_colon)) = const_match {
            return ResolvedQualifier {
                qualifier: QualifierRef::Known {
                    key: "Named".to_string(),
                    args: vec![v.clone()],
                },
                registry_value: Some(v),
                registry_has_colon: has_colon,
                knowledge: Knowledge::Heuristic,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("const_val_qualifier_nested"),
            };
        }
        return ResolvedQualifier {
            qualifier: QualifierRef::Unresolved {
                reg_id: reg_id.clone(),
            },
            registry_value: None,
            registry_has_colon: false,
            knowledge: Knowledge::Unresolved,
            reason_code: cls_rsn.or(Some(ReasonCode::UnresolvedSymbol)),
            reason_detail: cls_detail
                .or_else(|| sanitize_reason_detail("enum_or_const_qualifier_unverified")),
        };
    }

    if let Some(ty) = raw.strip_prefix(QUAL_NAMED_TYPE_PREFIX) {
        let rt = self.resolve_type(ty, BindingFamily::Koin);
        let rv = resolve_jvm_classifier_name(rt.classifier_fqcn.as_deref(), sym);
        let reg_has_colon = rv.as_deref().is_some_and(|v| v.contains(':'));
        return ResolvedQualifier {
            qualifier: QualifierRef::Known {
                key: "TypeQualifier".to_string(),
                args: vec![rt.lookup_key],
            },
            registry_value: rv,
            registry_has_colon: reg_has_colon,
            knowledge: rt.knowledge,
            reason_code: rt.reason_code,
            reason_detail: rt.reason_detail,
        };
    }

    if let Some(encoded) = raw.strip_prefix(QUAL_CAND_ANN_PREFIX) {
        let cands = decode_candidate_anns(encoded);
        let mut matched_qual: Option<ResolvedQualifier> = None;
        let mut has_unknown = false;
        for (ann_name, ann_args) in cands {
            // Self-contained `@Named("...")` preserved alongside cross-file `@Scope`/`@MapKey`!
            if let Some(val) = ann_name.strip_prefix(QUAL_NAMED_STR_PREFIX) {
                matched_qual = Some(ResolvedQualifier {
                    qualifier: QualifierRef::Known {
                        key: "Named".to_string(),
                        args: vec![val.to_string()],
                    },
                    registry_value: Some(val.to_string()),
                    registry_has_colon: val.contains(':'),
                    knowledge: Knowledge::Declared,
                    reason_code: None,
                    reason_detail: None,
                });
                continue;
            }
            if let Some(cname) = ann_name.strip_prefix(QUAL_NAMED_CONST_PREFIX) {
                matched_qual = Some(resolve_named_const_qualifier(
                    cname, reg_id, pkg, imports, sym, caller_ss, const_ctx,
                ));
                continue;
            }
            if ann_name.starts_with(QUAL_NAMED_DYNAMIC_PREFIX) {
                has_unknown = true;
                continue;
            }
            let (ann_fqcn, cls_know, cls_rsn, cls_detail) =
                resolve_classifier(&ann_name, pkg, imports, sym, caller_ss);
            if let Some(ref fq) = ann_fqcn {
                if is_builtin_hilt_qualifier_fqcn(fq)
                    || is_visible_ann(&sym.qualifier_fqcns, fq, caller_ss)
                {
                    let args: Vec<String> = ann_args
                        .into_iter()
                        .map(|a| resolve_ann_arg_token(&a, imports))
                        .collect();
                    let (qk, qr, qd) = if cls_know == Knowledge::Derived {
                        (Knowledge::Declared, None, None)
                    } else {
                        (cls_know, cls_rsn, cls_detail)
                    };
                    matched_qual = Some(ResolvedQualifier {
                        qualifier: QualifierRef::Known {
                            key: fq.clone(),
                            args,
                        },
                        registry_value: None,
                        registry_has_colon: false,
                        knowledge: qk,
                        reason_code: qr,
                        reason_detail: qd,
                    });
                    continue;
                }
                if is_visible_ann(&sym.scope_fqcns, fq, caller_ss)
                    || visible_map_key_unwrap(&sym.map_key_fqcns, fq, caller_ss).is_some()
                {
                    continue;
                }
            }
            has_unknown = true;
        }
        // NEVER collapse an unindexed candidate annotation into `QualifierRef::Absent`!
        if let Some(q) = matched_qual {
            if has_unknown {
                return ResolvedQualifier {
                    qualifier: QualifierRef::Unresolved {
                        reg_id: reg_id.clone(),
                    },
                    registry_value: None,
                    registry_has_colon: false,
                    knowledge: Knowledge::Unresolved,
                    reason_code: Some(ReasonCode::UnresolvedSymbol),
                    reason_detail: sanitize_reason_detail("unindexed_annotation_may_be_qualifier"),
                };
            }
            return q;
        }
        if has_unknown {
            return ResolvedQualifier {
                qualifier: QualifierRef::Unresolved {
                    reg_id: reg_id.clone(),
                },
                registry_value: None,
                registry_has_colon: false,
                knowledge: Knowledge::Unresolved,
                reason_code: Some(ReasonCode::UnresolvedSymbol),
                reason_detail: sanitize_reason_detail("unindexed_annotation_may_be_qualifier"),
            };
        }
        // All candidate annotations were verified cross-file `@Scope`/`@MapKey` (no qualifier).
        return ResolvedQualifier {
            qualifier: QualifierRef::Absent,
            registry_value: Some(String::new()),
            registry_has_colon: false,
            knowledge: Knowledge::Declared,
            reason_code: None,
            reason_detail: None,
        };
    }

    if raw.starts_with(QUAL_NAMED_DYNAMIC_PREFIX) {
        return ResolvedQualifier {
            qualifier: QualifierRef::Unresolved {
                reg_id: reg_id.clone(),
            },
            registry_value: None,
            registry_has_colon: false,
            knowledge: Knowledge::Unresolved,
            reason_code: Some(ReasonCode::UnsupportedExpression),
            reason_detail: sanitize_reason_detail("dynamic_qualifier_expression"),
        };
    }

    ResolvedQualifier {
        qualifier: QualifierRef::Unresolved {
            reg_id: reg_id.clone(),
        },
        registry_value: None,
        registry_has_colon: false,
        knowledge: Knowledge::Unresolved,
        reason_code: Some(ReasonCode::UnresolvedSymbol),
        reason_detail: sanitize_reason_detail("unknown_qualifier_encoding"),
    }
}

    /// Returns `(KoinScope, independently_derived_scope_registry_value, has_colon_collision)`.
    fn koin_scope(
        &self,
        raw: Option<&str>,
        reg_id: &DiRegistrationId,
        const_ctx: &ConstLookupCtx<'_>,
    ) -> (KoinScope, Option<String>, bool) {
        let Some(raw) = raw else {
            return (KoinScope::Root, Some("_root_".to_string()), false);
        };
        if raw == "unknown" {
            return (KoinScope::Unknown, None, false);
        }
        let rq = self.qualifier(Some(raw), reg_id, const_ctx);
        match rq.qualifier {
            QualifierRef::Absent => (KoinScope::Root, Some("_root_".to_string()), false),
            q => (
                KoinScope::Qualified { qualifier: q },
                rq.registry_value,
                rq.registry_has_colon,
            ),
        }
    }
}

fn resolve_ann_arg_token(token: &str, imports: &[DiRawImport]) -> String {
    let t = token.trim();
    for imp in imports {
        if !imp.is_wildcard {
            let eff = imp
                .alias
                .as_deref()
                .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
            if eff == t {
                return imp.path.clone();
            }
        }
    }
    if let Some((head, tail)) = t.split_once('.') {
        for imp in imports {
            if !imp.is_wildcard {
                let eff = imp
                    .alias
                    .as_deref()
                    .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
                if eff == head {
                    return format!("{}.{tail}", imp.path);
                }
            }
        }
    }
    t.to_string()
}

fn collect_scope_dsl_caller_scopes(
    sorted_facts: &[(&IntrinsicFile, &DiFileFacts)],
    index: &RepositoryIndex<'_>,
) -> BTreeMap<DiModuleId, Vec<ResolvedScopeOption>> {
    let mut scopes: BTreeMap<DiModuleId, Vec<ResolvedScopeOption>> = BTreeMap::new();
    let mut edges: Vec<(DiModuleId, DiModuleId)> = Vec::new();
    let empty_tps: BTreeSet<String> = BTreeSet::new();

    for (intrinsic, di) in sorted_facts {
        let Some(owner) = index.owners.get(intrinsic.path.as_str()) else {
            continue;
        };
        if di.has_java_di_signal || owner.is_plugin_build {
            continue;
        }
        let pkg = di.package_name.as_deref().unwrap_or("");
        let mod_id_by_sym: BTreeMap<&str, DiModuleId> = di
            .modules
            .iter()
            .enumerate()
            .filter_map(|(m_idx, m)| {
                index
                    .module_ids
                    .get(&(intrinsic.path.as_str().to_string(), m_idx))
                    .cloned()
                    .map(|id| (m.symbol.as_str(), id))
            })
            .collect();
        let lookup = Lookup {
            pkg,
            imports: &di.imports,
            symbols: &index.symbols,
            source_set: &owner.source_set,
            type_params: &empty_tps,
        };
        for (call_idx, call) in di.custom_calls.iter().enumerate() {
            if !call.type_args.is_empty() || call.type_arg.is_some() {
                continue;
            }
            let targets = resolve_koin_extension_targets(
                &call.callee,
                pkg,
                &di.imports,
                &index.symbols,
                &owner.module_id,
                &owner.source_set,
            );
            if targets.is_empty() {
                continue;
            }
            match call.koin_scope_raw.as_deref() {
                Some("__scope_dsl_inherited__") => {
                    if let Some(caller_id) = mod_id_by_sym.get(call.owner_module_symbol.as_str()) {
                        for target_id in targets {
                            edges.push((caller_id.clone(), target_id));
                        }
                    }
                }
                Some(raw) => {
                    let fake_owner = format!("{}:ext_scope", intrinsic.path.as_str());
                    let fake_reg = DiRegistrationId::new(&fake_owner, &call.callee, call_idx);
                    let const_ctx = ConstLookupCtx {
                        file_path: intrinsic.path.as_str(),
                        owner_rel: owner_rel_from_symbol(Some(&call.owner_module_symbol), pkg),
                        owner_mod: owner.module_id.as_ref(),
                    };
                    let (ks, reg_val, has_colon) =
                        lookup.koin_scope(Some(raw), &fake_reg, &const_ctx);
                    let key = match &ks {
                        KoinScope::Root => "root".to_string(),
                        KoinScope::Unknown => "unknown".to_string(),
                        KoinScope::Qualified { qualifier } => {
                            let qk = qualifier.qualifier_key();
                            if qk.contains("unresolved") {
                                format!("raw:{raw}")
                            } else {
                                qk
                            }
                        }
                    };
                    let opt = ResolvedScopeOption {
                        key,
                        scope: ks,
                        reg_val,
                        has_colon,
                    };
                    for target_id in targets {
                        let list = scopes.entry(target_id).or_default();
                        if !list.iter().any(|e| e.key == opt.key) {
                            list.push(opt.clone());
                        }
                    }
                }
                None => {}
            }
        }
    }

    for _ in 0..=edges.len() {
        let mut changed = false;
        for (parent, child) in &edges {
            let Some(parent_scopes) = scopes.get(parent).cloned() else {
                continue;
            };
            let child_list = scopes.entry(child.clone()).or_default();
            for opt in parent_scopes {
                if !child_list.iter().any(|e| e.key == opt.key) {
                    child_list.push(opt);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    for list in scopes.values_mut() {
        list.sort_by(|a, b| a.key.cmp(&b.key));
    }
    scopes
}

/// Maps a Kotlin FQCN to its JVM binary name (`Outer$Inner`), returning `None` if nesting
/// cannot be verified from the declaration index or Kotlin stdlib mappings.
fn resolve_jvm_classifier_name(fqcn: Option<&str>, sym: &SymbolIndex<'_>) -> Option<String> {
    let fq = fqcn?;
    if fq.starts_with("kotlin.") {
        return Some(koin_jvm_classifier_name(fq));
    }
    if let Some(jvm) = sym.jvm_binary_names.get(fq) {
        return Some(jvm.clone());
    }
    // Check if the FQCN contains multiple uppercase segments (indicating an unindexed nested class).
    let upper_segments = fq
        .split('.')
        .filter(|seg| seg.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .count();
    if upper_segments > 1 {
        // Cannot fabricate JVM `$` nesting without indexed declaration ownership.
        return None;
    }
    Some(fq.to_string())
}

fn build_koin_registry_key(
    classifier_fqcn: Option<&str>,
    qualifier_value: Option<&str>,
    qualifier_has_colon: bool,
    scope_registry_value: Option<&str>,
    scope_has_colon: bool,
    sym: &SymbolIndex<'_>,
) -> Option<KoinRegistryKey> {
    let classifier_name = resolve_jvm_classifier_name(classifier_fqcn, sym)?;
    let qual_val = qualifier_value?;
    let scope_val = scope_registry_value?;
    Some(KoinRegistryKey {
        classifier_name,
        qualifier_value: qual_val.to_string(),
        scope_value: scope_val.to_string(),
        delimiter_collision: qualifier_has_colon || scope_has_colon,
    })
}

fn resolve_koin_module_target(
    inc_ref: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    owner_mod: &Option<ModuleId>,
    owner_ss: &str,
) -> Option<(DiModuleId, Knowledge, Option<ReasonCode>)> {
    let cleaned = inc_ref.trim();
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == cleaned {
            if let Some(exp_id) = sym.expect_modules.get(&imp.path) {
                return Some((exp_id.clone(), Knowledge::Derived, None));
            }
            if let Some(cands) = sym.koin_modules_by_symbol.get(&imp.path) {
                return pick_best_module_candidate(cands, owner_mod, owner_ss);
            }
        }
    }

    if let Some((head, tail)) = cleaned.split_once('.') {
        for imp in imports {
            if imp.is_wildcard {
                continue;
            }
            let eff = imp
                .alias
                .as_deref()
                .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
            if eff == head {
                let qualified = format!("{}.{tail}", imp.path);
                if let Some(exp_id) = sym.expect_modules.get(&qualified) {
                    return Some((exp_id.clone(), Knowledge::Derived, None));
                }
                if let Some(cands) = sym.koin_modules_by_symbol.get(&qualified) {
                    return pick_best_module_candidate(cands, owner_mod, owner_ss);
                }
            }
        }
    }

    let same_pkg = if pkg.is_empty() {
        cleaned.to_string()
    } else {
        format!("{pkg}.{cleaned}")
    };
    if let Some(exp_id) = sym.expect_modules.get(&same_pkg) {
        return Some((exp_id.clone(), Knowledge::Derived, None));
    }
    if let Some(cands) = sym.koin_modules_by_symbol.get(&same_pkg) {
        return pick_best_module_candidate(cands, owner_mod, owner_ss);
    }

    if let Some(cands) = sym.koin_modules_by_short.get(cleaned) {
        let same_mod: Vec<_> = cands
            .iter()
            .filter(|(_, m, ss)| {
                m == owner_mod && owner_mod.is_some() && is_source_set_visible(ss, owner_ss)
            })
            .cloned()
            .collect();
        if !same_mod.is_empty()
            && let Some((id, _, _)) = pick_best_module_candidate(&same_mod, owner_mod, owner_ss)
        {
            return Some((id, Knowledge::Heuristic, Some(ReasonCode::AmbiguousBinding)));
        }
    }
    None
}

fn resolve_koin_extension_targets(
    ext_ref: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    owner_mod: &Option<ModuleId>,
    owner_ss: &str,
) -> Vec<DiModuleId> {
    let cleaned = ext_ref.trim();
    let mut fq_candidates = Vec::new();
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == cleaned {
            fq_candidates.push(imp.path.clone());
        }
    }
    if fq_candidates.is_empty() {
        if pkg.is_empty() {
            fq_candidates.push(cleaned.to_string());
        } else {
            fq_candidates.push(format!("{pkg}.{cleaned}"));
        }
    }

    let mut matched = Vec::new();
    for fq in &fq_candidates {
        if let Some(cands) = sym.koin_extensions_by_symbol.get(fq) {
            let visible: Vec<_> = cands
                .iter()
                .filter(|(_, _, ss)| !is_test_source_set(ss) || is_test_source_set(owner_ss))
                .collect();
            let same_mod: Vec<DiModuleId> = visible
                .iter()
                .filter(|(_, m, _)| m == owner_mod && owner_mod.is_some())
                .map(|(id, _, _)| id.clone())
                .collect();
            if !same_mod.is_empty() {
                matched.extend(same_mod);
            } else {
                let same_ss: Vec<DiModuleId> = visible
                    .iter()
                    .filter(|(_, _, ss)| ss == owner_ss)
                    .map(|(id, _, _)| id.clone())
                    .collect();
                if !same_ss.is_empty() {
                    matched.extend(same_ss);
                } else {
                    matched.extend(visible.iter().map(|(id, _, _)| id.clone()));
                }
            }
        }
    }
    matched.sort();
    matched.dedup();
    matched
}

fn pick_best_module_candidate(
    cands: &[(DiModuleId, Option<ModuleId>, String)],
    owner_mod: &Option<ModuleId>,
    owner_ss: &str,
) -> Option<(DiModuleId, Knowledge, Option<ReasonCode>)> {
    let mut visible: Vec<_> = cands
        .iter()
        .filter(|(_, _, ss)| is_source_set_visible(ss, owner_ss))
        .collect();
    visible.sort_by(|a, b| a.0.cmp(&b.0));
    if visible.is_empty() {
        return None;
    }
    if visible.len() == 1 {
        return Some((visible[0].0.clone(), Knowledge::Derived, None));
    }
    let same_mod_ss: Vec<_> = visible
        .iter()
        .copied()
        .filter(|(_, m, ss)| m == owner_mod && ss == owner_ss)
        .collect();
    if same_mod_ss.len() == 1 {
        return Some((same_mod_ss[0].0.clone(), Knowledge::Derived, None));
    }
    if !same_mod_ss.is_empty() {
        return Some((
            same_mod_ss[0].0.clone(),
            Knowledge::Heuristic,
            Some(ReasonCode::AmbiguousBinding),
        ));
    }
    if let Some((id, _, _)) = visible.iter().find(|(_, _, ss)| ss == owner_ss) {
        return Some((
            id.clone(),
            Knowledge::Heuristic,
            Some(ReasonCode::AmbiguousBinding),
        ));
    }
    Some((
        visible[0].0.clone(),
        Knowledge::Heuristic,
        Some(ReasonCode::AmbiguousBinding),
    ))
}

/// Resolves the aggregate map key type for a Dagger `@IntoMap` binding.
/// Never fabricates `Any` when the map key annotation is unknown or unverified!
fn resolve_metro_container_target(
    inc_ref: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    owner_mod: &Option<ModuleId>,
    owner_ss: &str,
) -> Option<(DiModuleId, Knowledge, Option<ReasonCode>)> {
    let cleaned = inc_ref.trim();
    if let Some(cands) = sym.metro_containers_by_symbol.get(cleaned) {
        return pick_best_module_candidate(cands, owner_mod, owner_ss);
    }
    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == cleaned {
            if let Some(cands) = sym.metro_containers_by_symbol.get(&imp.path) {
                return pick_best_module_candidate(cands, owner_mod, owner_ss);
            }
        }
        if let Some((head, tail)) = cleaned.split_once('.')
            && eff == head
        {
            let qualified = format!("{}.{tail}", imp.path);
            if let Some(cands) = sym.metro_containers_by_symbol.get(&qualified) {
                return pick_best_module_candidate(cands, owner_mod, owner_ss);
            }
        }
    }
    let same_pkg = if pkg.is_empty() {
        cleaned.to_string()
    } else {
        format!("{pkg}.{cleaned}")
    };
    if let Some(cands) = sym.metro_containers_by_symbol.get(&same_pkg) {
        return pick_best_module_candidate(cands, owner_mod, owner_ss);
    }
    if let Some(cands) = sym.metro_containers_by_short.get(cleaned) {
        let same_mod: Vec<_> = cands
            .iter()
            .filter(|(_, m, ss)| {
                m == owner_mod && owner_mod.is_some() && is_source_set_visible(ss, owner_ss)
            })
            .cloned()
            .collect();
        if !same_mod.is_empty() {
            return pick_best_module_candidate(&same_mod, owner_mod, owner_ss);
        }
    }
    None
}

/// Resolves Metro scope aggregation (`@ContributesTo`, `@ContributesBinding`,
/// `@ContributesIntoSet`, `@ContributesIntoMap`, `@ContributesGraphExtension.Factory`)
/// into explicit `contributes_to` and `replaces` edges, honoring `excludes` and test isolation.
fn resolve_metro_aggregation(
    sorted_facts: &[(&IntrinsicFile, &DiFileFacts)],
    index: &RepositoryIndex<'_>,
    graph: &mut GraphAccumulator,
) {
    struct GraphTarget {
        node_id: NodeId,
        scopes: BTreeSet<String>,
        excludes: BTreeSet<String>,
        purpose: Purpose,
    }
    struct FileCtx<'a> {
        pkg: &'a str,
        imports: &'a [DiRawImport],
        source_set: &'a str,
    }

    let resolve_sym_fqcn = |raw: &str, fctx: &FileCtx<'_>| -> String {
        let (fq_opt, _, _, _) =
            resolve_classifier(raw, fctx.pkg, fctx.imports, &index.symbols, fctx.source_set);
        fq_opt.unwrap_or_else(|| {
            if raw.contains('.') || fctx.pkg.is_empty() {
                raw.to_string()
            } else {
                format!("{}.{}", fctx.pkg, raw)
            }
        })
    };

    // Map each file's symbol/import resolution context by path.
    let mut file_ctx_by_path: BTreeMap<&str, FileCtx<'_>> = BTreeMap::new();
    for (intrinsic, di) in sorted_facts {
        let Some(owner) = index.owners.get(intrinsic.path.as_str()) else {
            continue;
        };
        if di.has_java_di_signal || owner.is_plugin_build {
            continue;
        }
        file_ctx_by_path.insert(
            intrinsic.path.as_str(),
            FileCtx {
                pkg: di.package_name.as_deref().unwrap_or(""),
                imports: &di.imports,
                source_set: &owner.source_set,
            },
        );
    }

    // Build lookup tables from emitted `di_module` and `di_registration` nodes.
    let mut graphs: Vec<GraphTarget> = Vec::new();
    let mut containers_by_fqcn: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();
    let mut regs_by_class_fqcn: BTreeMap<String, Vec<NodeId>> = BTreeMap::new();

    for m in graph.di_modules.values() {
        if m.binding_family != BindingFamily::Metro {
            continue;
        }
        let Some(node) = graph.nodes.get(m.node_id.as_str()) else {
            continue;
        };
        let Some(ev) = node.evidence_by_pk.values().next() else {
            continue;
        };
        let Some(fctx) = file_ctx_by_path.get(ev.path.as_str()) else {
            continue;
        };
        let sym_fqcn = resolve_sym_fqcn(&node.label, fctx);
        containers_by_fqcn
            .entry(sym_fqcn)
            .or_default()
            .push(m.node_id.as_node_id());
        if matches!(
            m.kind,
            DiModuleKind::MetroGraph | DiModuleKind::MetroGraphExtension
        ) && !m.scopes.is_empty()
        {
            let scopes = m.scopes.iter().map(|s| resolve_sym_fqcn(s, fctx)).collect();
            let excludes = m
                .excludes
                .iter()
                .map(|e| resolve_sym_fqcn(e, fctx))
                .collect();
            graphs.push(GraphTarget {
                node_id: m.node_id.as_node_id(),
                scopes,
                excludes,
                purpose: m.purpose,
            });
        }
    }

    for b in graph.di_bindings.values() {
        if b.variant.binding_family() != BindingFamily::Metro {
            continue;
        }
        if let BindingOwner::Class { ref id } = b.owner
            && let Some(owner_node) = graph.nodes.get(id.as_str())
        {
            regs_by_class_fqcn
                .entry(owner_node.label.clone())
                .or_default()
                .push(b.node_id.as_node_id());
        }
    }

    let is_test_purpose = |p: Purpose| {
        matches!(
            p,
            Purpose::Test | Purpose::TestSupport | Purpose::TestReplacement
        )
    };

    let mut pending_edges: Vec<(
        &'static str,
        NodeId,
        NodeId,
        String,
        serde_json::Value,
        Evidence,
    )> = Vec::new();

    // 1. Contributed Metro containers (`@ContributesTo`, `@ContributesGraphExtension.Factory`).
    for m in graph.di_modules.values() {
        if m.binding_family != BindingFamily::Metro {
            continue;
        }
        let Some(node) = graph.nodes.get(m.node_id.as_str()) else {
            continue;
        };
        let Some(ev) = node.evidence_by_pk.values().next().cloned() else {
            continue;
        };
        let Some(fctx) = file_ctx_by_path.get(ev.path.as_str()) else {
            continue;
        };
        let contrib_fqcn = resolve_sym_fqcn(&node.label, fctx);
        for sc in &m.installed_in {
            let sc_fq = resolve_sym_fqcn(sc, fctx);
            for g in &graphs {
                if g.node_id == m.node_id.as_node_id() || !g.scopes.contains(&sc_fq) {
                    continue;
                }
                if is_test_purpose(m.purpose) && !is_test_purpose(g.purpose) {
                    continue;
                }
                if g.excludes.contains(&contrib_fqcn) {
                    continue;
                }
                pending_edges.push((
                    "contributes_to",
                    m.node_id.as_node_id(),
                    g.node_id.clone(),
                    sc_fq.clone(),
                    json!({"scope": sc_fq}),
                    ev.clone(),
                ));
            }
        }
        for (r_idx, rep) in m.replaces.iter().enumerate() {
            let rep_fq = resolve_sym_fqcn(rep, fctx);
            if let Some(targets) = containers_by_fqcn.get(&rep_fq) {
                for t in targets {
                    if *t != m.node_id.as_node_id() {
                        pending_edges.push((
                            "replaces",
                            m.node_id.as_node_id(),
                            t.clone(),
                            r_idx.to_string(),
                            json!({"target": rep_fq}),
                            ev.clone(),
                        ));
                    }
                }
            }
        }
    }

    // 2. Contributed Metro bindings (`@ContributesBinding`, `@ContributesIntoSet`, `@ContributesIntoMap`).
    for b in graph.di_bindings.values() {
        if b.variant.binding_family() != BindingFamily::Metro {
            continue;
        }
        let Some(node) = graph.nodes.get(b.node_id.as_str()) else {
            continue;
        };
        let Some(ev) = node.evidence_by_pk.values().next().cloned() else {
            continue;
        };
        let Some(fctx) = file_ctx_by_path.get(ev.path.as_str()) else {
            continue;
        };
        let contribs: Vec<String> = node
            .semantic
            .get("contributes_to")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let replaces: Vec<String> = node
            .semantic
            .get("replaces")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if contribs.is_empty() && replaces.is_empty() {
            continue;
        }
        let owner_fqcn = graph
            .nodes
            .get(b.owner.node_id().as_str())
            .map(|on| on.label.clone())
            .unwrap_or_default();

        for sc in &contribs {
            let sc_fq = resolve_sym_fqcn(sc, fctx);
            for g in &graphs {
                if !g.scopes.contains(&sc_fq) {
                    continue;
                }
                if is_test_purpose(b.purpose) && !is_test_purpose(g.purpose) {
                    continue;
                }
                if g.excludes.contains(&owner_fqcn) {
                    continue;
                }
                pending_edges.push((
                    "contributes_to",
                    b.node_id.as_node_id(),
                    g.node_id.clone(),
                    sc_fq.clone(),
                    json!({"scope": sc_fq}),
                    ev.clone(),
                ));
            }
        }
        for (r_idx, rep) in replaces.iter().enumerate() {
            let rep_fq = resolve_sym_fqcn(rep, fctx);
            if let Some(targets) = containers_by_fqcn.get(&rep_fq) {
                for t in targets {
                    pending_edges.push((
                        "replaces",
                        b.node_id.as_node_id(),
                        t.clone(),
                        r_idx.to_string(),
                        json!({"target": rep_fq}),
                        ev.clone(),
                    ));
                }
            }
            if let Some(targets) = regs_by_class_fqcn.get(&rep_fq) {
                for t in targets {
                    if *t != b.node_id.as_node_id() {
                        pending_edges.push((
                            "replaces",
                            b.node_id.as_node_id(),
                            t.clone(),
                            r_idx.to_string(),
                            json!({"target": rep_fq}),
                            ev.clone(),
                        ));
                    }
                }
            }
        }
    }

    for (kind, from, to, disc, sem, ev) in pending_edges {
        graph.record_edge(kind, (from, to), &disc, (Knowledge::Derived, None, None), sem, ev);
    }
}

fn resolve_map_key_type(
    map_key_info: Option<&str>,
    cross_file_fqcn: Option<&str>,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
) -> Option<String> {
    let mk_raw = cross_file_fqcn.or(map_key_info)?;
    let head = mk_raw.split('(').next().unwrap_or(mk_raw);
    let fq = if let Some(f) = cross_file_fqcn {
        f.to_string()
    } else if head.starts_with("dagger.multibindings.") || head.starts_with("dev.zacsweers.metro.") {
        head.to_string()
    } else {
        resolve_classifier(head, pkg, imports, sym, caller_ss).0?
    };
    // Consult indexed `@MapKey(unwrapValue = false)` BEFORE built-in names so a custom
    // `com.example.StringKey` is never misclassified as Dagger's/Metro's `StringKey`!
    if visible_map_key_unwrap(&sym.map_key_fqcns, &fq, caller_ss) == Some(false) {
        return Some(fq);
    }
    match fq.as_str() {
        "dagger.multibindings.StringKey" | "dev.zacsweers.metro.StringKey" => {
            Some("kotlin.String".to_string())
        }
        "dagger.multibindings.IntKey" | "dev.zacsweers.metro.IntKey" => {
            Some("kotlin.Int".to_string())
        }
        "dagger.multibindings.LongKey" | "dev.zacsweers.metro.LongKey" => {
            Some("kotlin.Long".to_string())
        }
        "dagger.multibindings.ClassKey" => Some("java.lang.Class<*>".to_string()),
        "dev.zacsweers.metro.ClassKey" => Some("kotlin.reflect.KClass<*>".to_string()),
        _ => None,
    }
}

/// Checks whether `kotlin.Array<T>`'s element type `T` is nullable directly or via a
/// visible non-generic `typealias` chain (e.g., `typealias MaybeInt = Int?`).
fn is_nullable_type_or_alias(
    raw_array_type: &str,
    pkg: &str,
    imports: &[DiRawImport],
    sym: &SymbolIndex<'_>,
    caller_ss: &str,
) -> bool {
    let Some(elem) = raw_array_type
        .strip_prefix("kotlin.Array<")
        .and_then(|s| s.strip_suffix('>'))
    else {
        return false;
    };
    let mut cur = elem.trim().to_string();
    let mut cur_pkg = pkg.to_string();
    let mut cur_imports = imports;
    let mut visited = BTreeSet::new();
    for _ in 0..MAX_ALIAS_EXPANSIONS {
        if cur.ends_with('?') {
            return true;
        }
        let Some((key, entry)) =
            find_visible_type_alias(&cur, &cur_pkg, cur_imports, sym, caller_ss)
        else {
            return false;
        };
        let cycle_id = format!("{}.{}", key.0, key.1);
        if !visited.insert(cycle_id) || entry.is_generic {
            return false;
        }
        cur = entry.target.trim().to_string();
        cur_pkg = entry.decl_pkg.clone();
        cur_imports = entry.file_imports;
    }
    false
}

fn specialize_primitive_array_lookup(lookup_key: &str) -> Option<&'static str> {
    let inner = lookup_key
        .strip_prefix("kotlin.Array<")
        .and_then(|s| s.strip_suffix('>'))?;
    match inner {
        "kotlin.Boolean" => Some("kotlin.BooleanArray"),
        "kotlin.Byte" => Some("kotlin.ByteArray"),
        "kotlin.Short" => Some("kotlin.ShortArray"),
        "kotlin.Int" => Some("kotlin.IntArray"),
        "kotlin.Long" => Some("kotlin.LongArray"),
        "kotlin.Float" => Some("kotlin.FloatArray"),
        "kotlin.Double" => Some("kotlin.DoubleArray"),
        "kotlin.Char" => Some("kotlin.CharArray"),
        _ => None,
    }
}

fn is_builtin_hilt_qualifier_fqcn(fqcn: &str) -> bool {
    matches!(
        fqcn,
        "dagger.hilt.android.qualifiers.ApplicationContext"
            | "dagger.hilt.android.qualifiers.ActivityContext"
    )
}

fn is_visible_ann(
    map: &BTreeMap<String, BTreeSet<String>>,
    fqcn: &str,
    caller_ss: &str,
) -> bool {
    map.get(fqcn)
        .is_some_and(|ssets| ssets.iter().any(|ss| is_source_set_visible(ss, caller_ss)))
}

fn visible_map_key_unwrap(
    map: &BTreeMap<String, Vec<(bool, String)>>,
    fqcn: &str,
    caller_ss: &str,
) -> Option<bool> {
    let entries = map.get(fqcn)?;
    if let Some((u, _)) = entries.iter().find(|(_, ss)| ss == caller_ss) {
        return Some(*u);
    }
    let visible: BTreeSet<bool> = entries
        .iter()
        .filter(|(_, ss)| is_source_set_visible(ss, caller_ss))
        .map(|(u, _)| *u)
        .collect();
    if visible.len() == 1 {
        visible.into_iter().next()
    } else {
        None
    }
}

fn simple_type_name(raw: &str) -> String {
    let cleaned = strip_balanced_generics(raw);
    let cleaned = cleaned.strip_suffix('?').unwrap_or(&cleaned).trim();
    cleaned.rsplit('.').next().unwrap_or(cleaned).to_string()
}

fn combine_knowledge(
    a: (Knowledge, Option<ReasonCode>, Option<String>),
    b: (Knowledge, Option<ReasonCode>, Option<String>),
) -> (Knowledge, Option<ReasonCode>, Option<String>) {
    if knowledge_rank(b.0) > knowledge_rank(a.0) {
        b
    } else {
        a
    }
}
