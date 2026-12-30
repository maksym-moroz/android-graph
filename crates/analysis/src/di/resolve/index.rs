//! Cross-file symbol/module index, file ownership, and Gradle purpose BFS.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::GraphAccumulator;
use crate::contracts::{IntrinsicFile, ParseStatus};
use crate::di::types::{
    extract_source_set_from_path, fallback_build_id, is_gradle_build_logic_path,
    is_test_source_set, make_di_diagnostic, module_or_root_key, point_span,
};
use crate::id::{BuildId, DiModuleId, ModuleId};
use crate::model::di::{
    DiFileFacts, DiMetaAnnotationKind, DiModuleKind, DiRawImport, DiTypeDeclKind, Purpose,
};
use crate::model::gradle::{ApplicabilityKind, ComponentKind, GradleContextFacts};
use crate::provenance::{DiagnosticLocation, DiagnosticSeverity, ReasonCode};
use crate::source::RepoPath;

#[derive(Clone, Debug)]
pub(super) struct EnumInfo {
    pub overrides_to_string: bool,
    pub entries: BTreeSet<String>,
    pub source_set: String,
}

#[derive(Clone, Debug)]
pub(super) struct DeclEntry {
    pub fqcn: String,
    pub source_set: String,
}

pub(super) struct TypeAliasEntry<'a> {
    pub target: String,
    pub is_generic: bool,
    pub decl_pkg: String,
    pub source_set: String,
    pub file_imports: &'a [DiRawImport],
}

pub(super) struct ConstEntry {
    pub value: Option<String>,
    pub source_set: String,
    pub has_colon: bool,
    pub owner_rel: Option<String>,
    pub file_path: String,
    pub is_private: bool,
    pub owner_mod: Option<ModuleId>,
}

pub(super) struct ConstLookupCtx<'a> {
    pub file_path: &'a str,
    pub owner_rel: Option<&'a str>,
    pub owner_mod: Option<&'a ModuleId>,
}

pub(super) fn owner_rel_from_symbol<'a>(owner_symbol: Option<&'a str>, pkg: &str) -> Option<&'a str> {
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
pub(super) struct SymbolIndex<'a> {
    /// FQCN -> declaring source sets.
    pub declared_fqcns: BTreeMap<String, BTreeSet<String>>,
    /// FQCN (dot spelling) -> JVM binary name (`$` for nested classes).
    pub jvm_binary_names: BTreeMap<String, String>,
    /// `(package, exact_rel_name)` -> declarations (preserves source-set visibility; no bare nested match!).
    pub by_pkg_and_rel: BTreeMap<(String, String), Vec<DeclEntry>>,
    /// Declared `@Qualifier` FQCNs -> declaring source sets.
    pub qualifier_fqcns: BTreeMap<String, BTreeSet<String>>,
    /// Declared `@Scope` FQCNs -> declaring source sets.
    pub scope_fqcns: BTreeMap<String, BTreeSet<String>>,
    /// Declared `@MapKey` annotations (FQCN -> `[(unwrap_value, source_set)]`).
    pub map_key_fqcns: BTreeMap<String, Vec<(bool, String)>>,
    /// Annotation classes declared in fully parsed (`ParseStatus::Ok`) in-repo files carrying
    /// only known non-DI annotations -> source sets.
    pub declared_annotations: BTreeMap<String, BTreeSet<String>>,
    /// Annotation FQCNs declared in any partially parsed file or carrying unverified annotations.
    pub unsafe_annotation_fqcns: BTreeSet<String>,
    /// Enum FQCN -> EnumInfos (preserving variant/source-set ownership).
    pub enums: BTreeMap<String, Vec<EnumInfo>>,
    /// `(package, const_name)` -> `(literal_value, source_set)`.
    pub consts_by_pkg: BTreeMap<(String, String), Vec<ConstEntry>>,
    /// `(package, alias_name)` -> declaring alias entries (preserving variant/source-set ownership).
    pub type_aliases_by_pkg: BTreeMap<(String, String), Vec<TypeAliasEntry<'a>>>,
    /// Koin `expect` module symbol -> `DiModuleId`.
    pub expect_modules: BTreeMap<String, DiModuleId>,
    /// Koin `Module` extension symbol -> list of `(DiModuleId, module_id, source_set)`.
    pub koin_extensions_by_symbol: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
    /// Koin module symbol -> list of `(DiModuleId, module_id, source_set)`.
    pub koin_modules_by_symbol: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
    pub koin_modules_by_short: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
    /// Metro graph/extension/binding-container symbol -> list of `(DiModuleId, module_id, source_set)`.
    pub metro_containers_by_symbol: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
    pub metro_containers_by_short: BTreeMap<String, Vec<(DiModuleId, Option<ModuleId>, String)>>,
}

#[derive(Clone, Debug)]
pub(super) struct FileOwnership {
    pub build_id: BuildId,
    pub module_id: Option<ModuleId>,
    pub source_set: String,
    pub is_plugin_build: bool,
}

#[derive(Default)]
pub(super) struct CoverageGaps {
    pub java_binding: bool,
    pub java_consumer: bool,
    pub koin_delegated: bool,
    pub koin_compose: bool,
}

pub(super) struct RepositoryIndex<'a> {
    pub symbols: SymbolIndex<'a>,
    pub owners: BTreeMap<String, FileOwnership>,
    pub module_ids: BTreeMap<(String, usize), DiModuleId>,
    pub gaps: CoverageGaps,
}

impl<'a> RepositoryIndex<'a> {
    pub(super) fn build(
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

            if di.java_signals.is_any() {
                if di.java_signals.has_binding_signal {
                    gaps.java_binding = true;
                }
                if di.java_signals.has_consumer_signal {
                    gaps.java_consumer = true;
                }
                let reason = if di.java_signals.has_consumer_signal {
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
                        span: point_span(1, 1),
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
            for ta in &di.type_aliases {
                symbols
                    .type_aliases_by_pkg
                    .entry((pkg.clone(), ta.name.clone()))
                    .or_default()
                    .push(TypeAliasEntry {
                        target: ta.target.clone(),
                        is_generic: ta.is_generic,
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
            for td in &di.type_decls {
                symbols
                    .declared_fqcns
                    .entry(td.fqcn.clone())
                    .or_default()
                    .insert(owner.source_set.clone());
                symbols
                    .jvm_binary_names
                    .insert(td.fqcn.clone(), td.jvm_binary_name.clone());
                symbols
                    .by_pkg_and_rel
                    .entry((pkg.clone(), td.rel_name.clone()))
                    .or_default()
                    .push(DeclEntry {
                        fqcn: td.fqcn.clone(),
                        source_set: owner.source_set.clone(),
                    });
                if td.kind == DiTypeDeclKind::Annotation {
                    if intrinsic.parse_status == ParseStatus::Ok
                        && td.has_only_non_di_annotations
                    {
                        symbols
                            .declared_annotations
                            .entry(td.fqcn.clone())
                            .or_default()
                            .insert(owner.source_set.clone());
                    } else {
                        symbols.unsafe_annotation_fqcns.insert(td.fqcn.clone());
                    }
                }
            }
            for ma in &di.meta_annotations {
                match ma.kind {
                    DiMetaAnnotationKind::Qualifier => {
                        symbols
                            .qualifier_fqcns
                            .entry(ma.fqcn.clone())
                            .or_default()
                            .insert(owner.source_set.clone());
                    }
                    DiMetaAnnotationKind::Scope => {
                        symbols
                            .scope_fqcns
                            .entry(ma.fqcn.clone())
                            .or_default()
                            .insert(owner.source_set.clone());
                    }
                    DiMetaAnnotationKind::MapKey { unwrap_value } => {
                        symbols
                            .map_key_fqcns
                            .entry(ma.fqcn.clone())
                            .or_default()
                            .push((unwrap_value, owner.source_set.clone()));
                    }
                }
            }
            for en in &di.enums {
                symbols
                    .enums
                    .entry(en.fqcn.clone())
                    .or_default()
                    .push(EnumInfo {
                        overrides_to_string: en.overrides_to_string,
                        entries: en.entries.iter().cloned().collect(),
                        source_set: owner.source_set.clone(),
                    });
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

pub(super) fn build_reverse_gradle_edges(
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
pub(super) fn classify_base_purpose(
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
            ApplicabilityKind::Main
            | ApplicabilityKind::Global
            | ApplicabilityKind::VariantScoped => EdgeRoleClass::Production,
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
        | ComponentKind::Unknown => EdgeRoleClass::Unknown,
    }
}
