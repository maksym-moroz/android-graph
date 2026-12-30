//! Koin `ScopeDSL` / module / extension target resolution and Metro scope aggregation.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;

use super::GraphAccumulator;
use super::index::{ConstLookupCtx, RepositoryIndex, SymbolIndex, owner_rel_from_symbol};
use super::lookup::{Lookup, is_source_set_visible, resolve_classifier};
use crate::contracts::IntrinsicFile;
use crate::di::types::is_test_source_set;
use crate::id::{DiModuleId, DiRegistrationId, ModuleId, NodeId};
use crate::model::di::{
    BindingFamily, BindingOwner, DiFileFacts, DiModuleKind, DiRawImport, DiRawKoinScope,
    KoinScope, Purpose,
};
use crate::provenance::{Evidence, Knowledge, ReasonCode};

#[derive(Clone, Debug)]
pub(super) struct ResolvedScopeOption {
    pub key: String,
    pub scope: KoinScope,
    pub reg_val: Option<String>,
    pub has_colon: bool,
}

pub(super) fn collect_scope_dsl_caller_scopes(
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
        if di.java_signals.is_any() || owner.is_plugin_build {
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
            match &call.koin_scope {
                Some(DiRawKoinScope::Inherited) => {
                    if let Some(caller_id) = mod_id_by_sym.get(call.owner_module_symbol.as_str()) {
                        for target_id in targets {
                            edges.push((caller_id.clone(), target_id));
                        }
                    }
                }
                Some(scope) => {
                    let fake_owner = format!("{}:ext_scope", intrinsic.path.as_str());
                    let fake_reg = DiRegistrationId::new(&fake_owner, &call.callee, call_idx);
                    let const_ctx = ConstLookupCtx {
                        file_path: intrinsic.path.as_str(),
                        owner_rel: owner_rel_from_symbol(Some(&call.owner_module_symbol), pkg),
                        owner_mod: owner.module_id.as_ref(),
                    };
                    let (ks, reg_val, has_colon) =
                        lookup.koin_scope(Some(scope), &fake_reg, &const_ctx);
                    let key = match &ks {
                        KoinScope::Root => "root".to_string(),
                        KoinScope::Unknown => "unknown".to_string(),
                        KoinScope::Qualified { qualifier } => {
                            let qk = qualifier.qualifier_key();
                            if qk.starts_with("unresolved:") {
                                format!("raw:{}", scope.fingerprint_part())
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

pub(super) fn resolve_koin_module_target(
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

pub(super) fn resolve_koin_extension_targets(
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

pub(super) fn resolve_metro_container_target(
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
        if eff == cleaned
            && let Some(cands) = sym.metro_containers_by_symbol.get(&imp.path)
        {
            return pick_best_module_candidate(cands, owner_mod, owner_ss);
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
pub(super) fn resolve_metro_aggregation(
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
        if di.java_signals.is_any() || owner.is_plugin_build {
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
