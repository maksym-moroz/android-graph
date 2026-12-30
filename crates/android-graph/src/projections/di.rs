//! `android-di` (`--view di`, `architecture/v0` + `dependency-injection/v0`) and
//! `android-di-discovery` (`--view graph`, `graph/v0`) extractor frontend.

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::{DomainOutput, DomainProjections, IntrinsicFile, ParserKind};
use analysis::id::pct_enc;
use analysis::model::di::{
    BindingFamily, BindingOwner, DiBindingVariant, DiModuleKind, DiModuleProjection, KoinScope,
    Lifetime, Purpose, RequestOwnerKind,
};
use analysis::provenance::{DiagnosticSeverity, Knowledge};
use serde_json::{Map, Value};

use crate::projections::protocol::{
    ExtractedRepo, Presence, ProjectionsContext, WireDiagnostic, WireEntity, WireEvidence,
    WireExtraction, WireFailure, WireRelationship, diag_to_unresolved_entry,
};
use crate::types::ExtractorView;

pub const SCHEMA_DI: &str = "architecture/v0";
pub const VOCAB_DI: &str = "dependency-injection/v0";
pub const SCHEMA_GRAPH: &str = "graph/v0";

pub fn emit(
    ctx: &ProjectionsContext,
    repo: &ExtractedRepo,
    view: ExtractorView,
) -> Result<WireExtraction, WireFailure> {
    let intrinsic_errors = ctx.collect_intrinsic_issues(repo, true, |f| {
        matches!(f.parser_kind, ParserKind::Kotlin | ParserKind::Java)
    });

    let (_gradle_out, gradle_ctx) = ctx.resolve_gradle(repo);
    let pairs: Vec<(&IntrinsicFile, &analysis::model::di::DiFileFacts)> = repo
        .intrinsics
        .iter()
        .filter_map(|f| f.facts.di.as_ref().map(|d| (f, d)))
        .collect();
    let domain_out = analysis::di::resolve(
        [0u8; 32],
        &pairs,
        &repo.inventory,
        &gradle_ctx,
        &ctx.resolution_opts,
    );

    match view {
        ExtractorView::Di => emit_di_vocabulary(ctx, &domain_out, intrinsic_errors),
        ExtractorView::Graph => emit_discovery_graph(ctx, &domain_out, intrinsic_errors),
    }
}

/// Emits strict single-card `architecture/v0` + `dependency-injection/v0` output.
///
/// Fails loudly (`exit 1`) in BOTH `strict` and `exploration` modes on any construct that
/// the upstream `dependency-injection` renderer cannot represent faithfully:
/// - Kotlin/Java parse errors or DI domain coverage-gap diagnostics (e.g. Java bindings)
/// - shared-implementation multi-service exposure (e.g. Koin `bind`/`binds`)
/// - duplicate/ambiguous registrations exposing the same service key
/// - uninstalled or multi-component Hilt/Dagger modules (with bindings)
/// - `@Inject` constructors without established owning component
/// - Koin bindings with unknown scope or unsupported binding kinds (multibindings, optional)
/// - unestablished `getAll<T>()`, conditional, unresolved, or non-implementation request graphs
/// - unresolved `@Binds` alias targets
fn emit_di_vocabulary(
    ctx: &ProjectionsContext,
    domain_out: &DomainOutput,
    intrinsic_errors: Vec<WireDiagnostic>,
) -> Result<WireExtraction, WireFailure> {
    if let Some(first) = intrinsic_errors.into_iter().next() {
        return Err(WireFailure::with_first(
            "android-di rejected repository with Kotlin/Java parse errors; use android-di-discovery (--view graph)",
            first,
        ));
    }

    let DomainProjections::Di(ref dp) = domain_out.projections else {
        return Err(WireFailure::summary_only(
            "internal error: DI resolver did not emit DiProjections",
        ));
    };

    // Fail loudly on analyzer diagnostics (e.g. Java DI binding coverage gap).
    for diag in &domain_out.diagnostics {
        if matches!(
            diag.severity,
            DiagnosticSeverity::Error | DiagnosticSeverity::Warning
        ) {
            return Err(WireFailure::with_first(
                "android-di rejected incomplete DI graph with analyzer diagnostics; use android-di-discovery (--view graph)",
                WireDiagnostic::from_analysis_diag(diag, ctx),
            ));
        }
    }

    // Honest empty present (never fabricate missing anchor `"src"`).
    if dp.modules.is_empty() && dp.bindings.is_empty() && dp.exposes.is_empty() {
        if !dp.requests.is_empty() {
            return Err(WireFailure::summary_only(
                "android-di rejected request-only DI graph without representable registrations; use android-di-discovery (--view graph)",
            ));
        }
        let mut metadata = Map::new();
        metadata.insert("view".to_string(), Value::String("di".to_string()));
        metadata.insert("unresolved".to_string(), Value::Array(Vec::new()));
        ctx.attach_config_assumptions(&mut metadata);
        return Ok(WireExtraction::empty_present(
            SCHEMA_DI,
            vec![VOCAB_DI],
            metadata,
        ));
    }

    let node_by_id: BTreeMap<&str, &analysis::contracts::NodeRecord> = domain_out
        .nodes
        .iter()
        .map(|n| (n.id().as_str(), n))
        .collect();
    let module_by_id: BTreeMap<&str, &DiModuleProjection> = dp
        .modules
        .iter()
        .map(|m| (m.node_id.as_str(), m))
        .collect();

    // Build Metro graph-membership map from `includes` (graph -> container) and
    // `contributes_to` (container/binding -> graph) edges, propagating transitively across
    // nested `@BindingContainer(includes = [...])`.
    let metro_graph_ids: BTreeSet<&str> = dp
        .modules
        .iter()
        .filter(|m| {
            matches!(
                m.kind,
                DiModuleKind::MetroGraph | DiModuleKind::MetroGraphExtension
            )
        })
        .map(|m| m.node_id.as_str())
        .collect();
    let mut metro_graphs_for_node: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for gid in &metro_graph_ids {
        metro_graphs_for_node.entry(*gid).or_default().insert(*gid);
    }
    let mut metro_parent_links: Vec<(&str, &str)> = Vec::new();
    for edge in &domain_out.edges {
        match edge.kind() {
            "contributes_to" => {
                if metro_graph_ids.contains(edge.to_id().as_str()) {
                    metro_graphs_for_node
                        .entry(edge.from_id().as_str())
                        .or_default()
                        .insert(edge.to_id().as_str());
                }
            }
            "includes" => {
                // `from` includes `to`: `to` inherits all owning graphs of `from`.
                metro_parent_links.push((edge.from_id().as_str(), edge.to_id().as_str()));
            }
            _ => {}
        }
    }
    for _ in 0..=metro_parent_links.len() {
        let mut changed = false;
        for &(parent, child) in &metro_parent_links {
            let Some(parent_graphs) = metro_graphs_for_node.get(parent).cloned() else {
                continue;
            };
            let entry = metro_graphs_for_node.entry(child).or_default();
            for g in parent_graphs {
                if entry.insert(g) {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    // Map Metro alias target service IDs -> union of owning graphs so class-level `@Inject`
    // constructors referenced by `@ContributesBinding` or `@Binds` inherit graph ownership.
    let mut alias_targets_by_reg: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in &domain_out.edges {
        if edge.kind() == "aliases" {
            alias_targets_by_reg
                .entry(edge.from_id().as_str())
                .or_default()
                .push(edge.to_id().as_str());
        }
    }
    let mut metro_graphs_for_service: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for b in &dp.bindings {
        if b.variant.binding_family() != BindingFamily::Metro || b.binding_kind != "alias" {
            continue;
        }
        let owner_graphs: BTreeSet<&str> = match &b.owner {
            BindingOwner::Module { id } => metro_graphs_for_node
                .get(id.as_str())
                .cloned()
                .unwrap_or_default(),
            BindingOwner::Class { .. } => metro_graphs_for_node
                .get(b.node_id.as_str())
                .cloned()
                .unwrap_or_default(),
        };
        if owner_graphs.is_empty() {
            continue;
        }
        if let Some(targets) = alias_targets_by_reg.get(b.node_id.as_str()) {
            for svc in targets {
                let entry = metro_graphs_for_service.entry(*svc).or_default();
                for g in &owner_graphs {
                    entry.insert(*g);
                }
            }
        }
    }

    // 1. Validate Dagger/Hilt module & Metro binding-container installations
    //    (uninstalled OR multi-component both rejected!).
    let mut modules_with_bindings: BTreeSet<&str> = BTreeSet::new();
    for b in &dp.bindings {
        if let BindingOwner::Module { ref id } = b.owner {
            modules_with_bindings.insert(id.as_str());
        }
    }
    for m in &dp.modules {
        if m.binding_family == BindingFamily::Dagger
            && modules_with_bindings.contains(m.node_id.as_str())
        {
            if m.installed_in.is_empty() {
                return Err(fail_at_node(
                    ctx,
                    node_by_id.get(m.node_id.as_str()).copied(),
                    "android-di rejected uninstalled Hilt/Dagger module; use android-di-discovery (--view graph)",
                    "UNINSTALLED_MODULE",
                ));
            }
            if m.installed_in.len() > 1 {
                return Err(fail_at_node(
                    ctx,
                    node_by_id.get(m.node_id.as_str()).copied(),
                    format!(
                        "android-di rejected multi-component Hilt/Dagger module installed in {} components; use android-di-discovery (--view graph)",
                        m.installed_in.len()
                    ),
                    "MULTI_COMPONENT_MODULE",
                ));
            }
        } else if m.kind == DiModuleKind::MetroBindingContainer
            && modules_with_bindings.contains(m.node_id.as_str())
        {
            let owner_count = metro_graphs_for_node
                .get(m.node_id.as_str())
                .map_or(0, BTreeSet::len);
            if owner_count == 0 {
                return Err(fail_at_node(
                    ctx,
                    node_by_id.get(m.node_id.as_str()).copied(),
                    "android-di rejected uninstalled Metro @BindingContainer; use android-di-discovery (--view graph)",
                    "UNINSTALLED_MODULE",
                ));
            }
            if owner_count > 1 {
                return Err(fail_at_node(
                    ctx,
                    node_by_id.get(m.node_id.as_str()).copied(),
                    format!(
                        "android-di rejected multi-graph Metro @BindingContainer attached to {owner_count} graphs; use android-di-discovery (--view graph)"
                    ),
                    "MULTI_COMPONENT_MODULE",
                ));
            }
        }
    }

    // 2. Reject shared-implementation multi-service exposures (e.g. Koin `bind`/`binds`).
    let mut exposures_by_reg: BTreeMap<&str, Vec<&analysis::model::di::DiExposeProjection>> =
        BTreeMap::new();
    let mut exposures_by_service: BTreeMap<&str, Vec<&analysis::model::di::DiExposeProjection>> =
        BTreeMap::new();
    for exp in &dp.exposes {
        exposures_by_reg
            .entry(exp.reg_id.as_str())
            .or_default()
            .push(exp);
        exposures_by_service
            .entry(exp.service_id.as_str())
            .or_default()
            .push(exp);
    }
    for (reg_id, exps) in &exposures_by_reg {
        if exps.len() > 1 {
            return Err(fail_at_node(
                ctx,
                node_by_id.get(reg_id).copied(),
                format!(
                    "android-di rejected shared-implementation multi-service exposure ({} services on one registration); dependency-injection renderer cannot represent multi-exposure faithfully — use android-di-discovery (--view graph)",
                    exps.len()
                ),
                "MULTI_SERVICE_EXPOSURE",
            ));
        }
    }

    // 3. Reject duplicate/ambiguous registrations exposing the same service key.
    for (svc_id, exps) in &exposures_by_service {
        let distinct_regs: BTreeSet<&str> = exps.iter().map(|e| e.reg_id.as_str()).collect();
        if distinct_regs.len() > 1 {
            return Err(fail_at_node(
                ctx,
                node_by_id.get(svc_id).copied(),
                format!(
                    "android-di rejected ambiguous duplicate binding ({} registrations expose same service); refusing silent last-registration-wins — use android-di-discovery (--view graph)",
                    distinct_regs.len()
                ),
                "AMBIGUOUS_BINDING",
            ));
        }
    }

    // 4. Reject unsupported binding kinds, multibindings, unknown component ownership,
    //    unknown Koin scope, or unresolved bindings.
    let mut resolved_metro_component_by_reg: BTreeMap<&str, String> = BTreeMap::new();
    for b in &dp.bindings {
        if b.variant.binding_family() == BindingFamily::Metro {
            let owning_graphs: BTreeSet<&str> = match &b.owner {
                BindingOwner::Module { id } => metro_graphs_for_node
                    .get(id.as_str())
                    .cloned()
                    .unwrap_or_default(),
                BindingOwner::Class { .. } => {
                    let direct = metro_graphs_for_node
                        .get(b.node_id.as_str())
                        .cloned()
                        .unwrap_or_default();
                    if !direct.is_empty() {
                        direct
                    } else if b.binding_kind == "constructor" {
                        let mut via_alias = BTreeSet::new();
                        if let Some(exps) = exposures_by_reg.get(b.node_id.as_str()) {
                            for exp in exps {
                                if let Some(gs) =
                                    metro_graphs_for_service.get(exp.service_id.as_str())
                                {
                                    via_alias.extend(gs.iter().copied());
                                }
                            }
                        }
                        via_alias
                    } else {
                        BTreeSet::new()
                    }
                }
            };
            if owning_graphs.is_empty() {
                return Err(fail_at_node(
                    ctx,
                    node_by_id.get(b.node_id.as_str()).copied(),
                    "android-di rejected Metro binding without established owning graph; use android-di-discovery (--view graph)",
                    "UNKNOWN_COMPONENT_OWNERSHIP",
                ));
            }
            if owning_graphs.len() > 1 {
                return Err(fail_at_node(
                    ctx,
                    node_by_id.get(b.node_id.as_str()).copied(),
                    format!(
                        "android-di rejected Metro binding attached to {} graphs; use android-di-discovery (--view graph)",
                        owning_graphs.len()
                    ),
                    "MULTI_COMPONENT_MODULE",
                ));
            }
            if let Some(&gid) = owning_graphs.iter().next() {
                let comp_label = module_by_id
                    .get(gid)
                    .and_then(|m| m.scopes.first().map(String::as_str))
                    .or_else(|| node_by_id.get(gid).map(|n| n.label()))
                    .unwrap_or(gid)
                    .to_string();
                resolved_metro_component_by_reg.insert(b.node_id.as_str(), comp_label);
            }
        } else if matches!(b.owner, BindingOwner::Class { .. }) && b.binding_kind == "constructor" {
            return Err(fail_at_node(
                ctx,
                node_by_id.get(b.node_id.as_str()).copied(),
                "android-di rejected @Inject constructor binding without established owning Hilt component; use android-di-discovery (--view graph)",
                "UNKNOWN_COMPONENT_OWNERSHIP",
            ));
        }
        if let DiBindingVariant::Koin {
            koin_scope: KoinScope::Unknown,
            ..
        } = b.variant
        {
            return Err(fail_at_node(
                ctx,
                node_by_id.get(b.node_id.as_str()).copied(),
                "android-di rejected Koin binding with unknown scope; use android-di-discovery (--view graph)",
                "UNKNOWN_KOIN_SCOPE",
            ));
        }
        if b.multibinding_kind.is_some()
            || !matches!(
                b.binding_kind.as_str(),
                "provider"
                    | "provides"
                    | "factory"
                    | "koin_factory"
                    | "alias"
                    | "instance_binding"
                    | "contributes_binding"
                    | "constructor"
            )
        {
            return Err(fail_at_node(
                ctx,
                node_by_id.get(b.node_id.as_str()).copied(),
                format!(
                    "android-di rejected unsupported binding kind '{}' (or multibinding); use android-di-discovery (--view graph)",
                    b.binding_kind
                ),
                "UNSUPPORTED_BINDING_KIND",
            ));
        }
        if let Some(n) = node_by_id.get(b.node_id.as_str())
            && matches!(n.knowledge(), Knowledge::Unresolved | Knowledge::Heuristic)
        {
            return Err(fail_at_node(
                ctx,
                Some(n),
                "android-di rejected non-exact (unresolved or heuristic/syntax-damaged) DI binding; use android-di-discovery (--view graph)",
                "UNRESOLVED_BINDING",
            ));
        }
    }

    // 4b. Reject unresolved or heuristic exposed services / `exposes` edges!
    //     Exposure resolution is computed independently of registration declaration knowledge.
    for edge in &domain_out.edges {
        if edge.kind() == "exposes"
            && matches!(edge.knowledge(), Knowledge::Unresolved | Knowledge::Heuristic)
        {
            let mut wd = WireDiagnostic::message("unresolved or heuristic exposed DI service type/qualifier");
            wd.code = Some("UNRESOLVED_EXPOSED_SERVICE".to_string());
            if let Some(ev) = edge.evidence().first() {
                wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
                wd.line = Some(ev.span.line());
                wd.column = Some(ev.span.col());
            }
            return Err(WireFailure::with_first(
                "android-di rejected unresolved or heuristic exposed service; use android-di-discovery (--view graph)",
                wd,
            ));
        }
    }
    for exp in &dp.exposes {
        if let Some(svc_node) = node_by_id.get(exp.service_id.as_str())
            && matches!(svc_node.knowledge(), Knowledge::Unresolved | Knowledge::Heuristic)
        {
            return Err(fail_at_node(
                ctx,
                Some(svc_node),
                "android-di rejected unresolved or heuristic exposed service node; use android-di-discovery (--view graph)",
                "UNRESOLVED_EXPOSED_SERVICE",
            ));
        }
    }

    // 5. Reject unestablished `getAll<T>()`, conditional, or unresolved implementation requests.
    for req in &dp.requests {
        if req.is_collection {
            return Err(fail_at_node(
                ctx,
                node_by_id.get(req.node_id.as_str()).copied(),
                "android-di rejected unestablished getAll<T>() / collection dependency request; use android-di-discovery (--view graph)",
                "UNESTABLISHED_COLLECTION_REQUEST",
            ));
        }
        if req.owner_kind == RequestOwnerKind::Implementation {
            if req.service_id.is_none() {
                return Err(fail_at_node(
                    ctx,
                    node_by_id.get(req.node_id.as_str()).copied(),
                    "android-di rejected unresolved implementation dependency request; use android-di-discovery (--view graph)",
                    "UNRESOLVED_REQUEST",
                ));
            }
            if req.is_conditional {
                return Err(fail_at_node(
                    ctx,
                    node_by_id.get(req.node_id.as_str()).copied(),
                    "android-di rejected conditional implementation dependency request; use android-di-discovery (--view graph)",
                    "CONDITIONAL_REQUEST",
                ));
            }
            if let Some(n) = node_by_id.get(req.node_id.as_str())
                && n.knowledge() == Knowledge::Unresolved
            {
                return Err(fail_at_node(
                    ctx,
                    Some(n),
                    "android-di rejected unresolved-qualifier dependency request; use android-di-discovery (--view graph)",
                    "UNRESOLVED_REQUEST_QUALIFIER",
                ));
            }
        }
    }

    // 6. Index exposure, implements, and alias edges preserving exact analyzer knowledge.
    let mut alias_target_by_reg: BTreeMap<&str, (&str, Vec<WireEvidence>, Knowledge)> =
        BTreeMap::new();
    let mut impl_by_reg: BTreeMap<&str, (&str, Knowledge)> = BTreeMap::new();
    let mut edge_knowledge_by_id: BTreeMap<&str, Knowledge> = BTreeMap::new();

    for edge in &domain_out.edges {
        edge_knowledge_by_id.insert(edge.id().as_str(), edge.knowledge());
        match edge.kind() {
            "aliases" => {
                if edge.knowledge() == Knowledge::Unresolved {
                    let mut wd = WireDiagnostic::message("unresolved @Binds alias target");
                    wd.code = Some("UNRESOLVED_ALIAS_TARGET".to_string());
                    if let Some(ev) = edge.evidence().first() {
                        wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
                        wd.line = Some(ev.span.line());
                        wd.column = Some(ev.span.col());
                    }
                    return Err(WireFailure::with_first(
                        "android-di rejected unresolved @Binds alias target; use android-di-discovery (--view graph)",
                        wd,
                    ));
                }
                let ev: Vec<WireEvidence> = edge
                    .evidence()
                    .iter()
                    .map(|e| WireEvidence::from_analysis(e, ctx))
                    .collect();
                alias_target_by_reg.insert(
                    edge.from_id().as_str(),
                    (edge.to_id().as_str(), ev, edge.knowledge()),
                );
            }
            "implements" => {
                impl_by_reg.insert(
                    edge.from_id().as_str(),
                    (edge.to_id().as_str(), edge.knowledge()),
                );
            }
            _ => {}
        }
    }

    let mut entities: BTreeMap<String, WireEntity> = BTreeMap::new();
    let mut relationships: BTreeMap<String, WireRelationship> = BTreeMap::new();

    let ensure_service = |entities: &mut BTreeMap<String, WireEntity>,
                          svc_id: &str,
                          fallback_type: &str|
     -> Result<(), WireFailure> {
        if entities.contains_key(svc_id) {
            return Ok(());
        }
        let (label, mut data, ev, conf) = if let Some(n) = node_by_id.get(svc_id) {
            let sem: Map<String, Value> = serde_json::from_str(n.semantic_json()).map_err(|_| {
                WireFailure::summary_only("internal error: malformed di_service semantic payload")
            })?;
            let mut d = Map::new();
            let ty = sem
                .get("declared_type")
                .and_then(Value::as_str)
                .unwrap_or_else(|| n.label());
            d.insert("type".to_string(), Value::String(ty.to_string()));
            if let Some(q) = sem.get("qualifier_key").and_then(Value::as_str)
                && q != "absent"
            {
                d.insert("key".to_string(), Value::String(q.to_string()));
            }
            let e = n
                .evidence()
                .iter()
                .map(|x| WireEvidence::from_analysis(x, ctx))
                .collect();
            (
                n.label().to_string(),
                d,
                e,
                ProjectionsContext::confidence_for(n.knowledge()),
            )
        } else {
            let mut d = Map::new();
            d.insert("type".to_string(), Value::String(fallback_type.to_string()));
            (fallback_type.to_string(), d, Vec::new(), "derived")
        };
        data.entry("type".to_string())
            .or_insert_with(|| Value::String(label.clone()));
        entities.insert(
            svc_id.to_string(),
            WireEntity {
                id: svc_id.to_string(),
                kind: "service".to_string(),
                label,
                label_format: Some("code"),
                data,
                evidence: ev,
                confidence: Some(conf),
            },
        );
        Ok(())
    };

    for b in &dp.bindings {
        let reg_id = b.node_id.as_str();
        let reg_node = node_by_id.get(reg_id).copied();
        let reg_ev: Vec<WireEvidence> = reg_node
            .map(|n| n.evidence().iter().map(|e| WireEvidence::from_analysis(e, ctx)).collect())
            .unwrap_or_default();

        let owner_mod = match &b.owner {
            BindingOwner::Module { id } => module_by_id.get(id.as_str()).copied(),
            BindingOwner::Class { .. } => None,
        };
        let component_name = owner_mod
            .and_then(|m| m.installed_in.first())
            .map(String::as_str)
            .or_else(|| {
                resolved_metro_component_by_reg
                    .get(reg_id)
                    .map(String::as_str)
            });

        let mut reg_data = Map::new();
        // `@Reusable` omits `lifetime` and preserves `scope: "Reusable"`.
        let is_reusable = b.scope_label.as_deref() == Some("Reusable");
        if !is_reusable
            && let Some(life) = b.lifetime
        {
            reg_data.insert("lifetime".to_string(), Value::String(life.as_str().to_string()));
        }
        let scope_value = if is_reusable {
            "Reusable"
        } else if let Some(ref s) = b.scope_label {
            s.as_str()
        } else if b.lifetime == Some(Lifetime::Transient) {
            "Unscoped"
        } else {
            "Unknown"
        };
        reg_data.insert("scope".to_string(), Value::String(scope_value.to_string()));
        if let Some(comp) = component_name {
            reg_data.insert("component".to_string(), Value::String(comp.to_string()));
        }
        if let Some(m) = owner_mod {
            reg_data.insert("module".to_string(), Value::String(m.node_id.as_str().to_string()));
        }

        let reg_kind = match b.binding_kind.as_str() {
            "alias" => "alias",
            "provider" | "provides" | "factory" | "koin_factory" => "factory",
            "instance_binding" | "contributes_binding" => "instance",
            "constructor" => "type",
            _ => unreachable!("checked above"),
        };
        reg_data.insert("registrationKind".to_string(), Value::String(reg_kind.to_string()));

        let reg_label = reg_node.map_or(reg_id, |n| n.label()).to_string();
        if reg_kind == "factory" {
            reg_data.insert("factory".to_string(), Value::String(reg_label.clone()));
        }

        entities.insert(
            reg_id.to_string(),
            WireEntity {
                id: reg_id.to_string(),
                kind: "registration".to_string(),
                label: reg_label,
                label_format: Some("code"),
                data: reg_data,
                evidence: reg_ev.clone(),
                confidence: Some(
                    reg_node.map_or("derived", |n| ProjectionsContext::confidence_for(n.knowledge())),
                ),
            },
        );

        if let Some(exps) = exposures_by_reg.get(reg_id) {
            for exp in exps {
                ensure_service(&mut entities, exp.service_id.as_str(), &exp.declared_type)?;
                let exp_conf = edge_knowledge_by_id
                    .get(exp.edge_id.as_str())
                    .copied()
                    .map_or("derived", ProjectionsContext::confidence_for);
                let rel_id = format!(
                    "registration:{}/{}",
                    pct_enc(exp.service_id.as_str()),
                    pct_enc(reg_id)
                );
                relationships.insert(
                    rel_id.clone(),
                    WireRelationship::simple(
                        rel_id,
                        "registration",
                        exp.service_id.as_str().to_string(),
                        reg_id.to_string(),
                        reg_ev.clone(),
                        exp_conf,
                    ),
                );
            }
        }

        if let Some((target_svc_id, alias_ev, alias_k)) = alias_target_by_reg.get(reg_id) {
            ensure_service(&mut entities, target_svc_id, target_svc_id)?;
            let rel_id = format!("aliases:{}/{}", pct_enc(reg_id), pct_enc(target_svc_id));
            relationships.insert(
                rel_id.clone(),
                WireRelationship::simple(
                    rel_id,
                    "aliases",
                    reg_id.to_string(),
                    (*target_svc_id).to_string(),
                    alias_ev.clone(),
                    ProjectionsContext::confidence_for(*alias_k),
                ),
            );
            continue;
        }

        if let Some(&(impl_id, impl_edge_k)) = impl_by_reg.get(reg_id) {
            let impl_node = node_by_id.get(impl_id).copied();
            let impl_label = impl_node.map_or(impl_id, |n| n.label()).to_string();
            let impl_ev: Vec<WireEvidence> = impl_node
                .map(|n| n.evidence().iter().map(|e| WireEvidence::from_analysis(e, ctx)).collect())
                .unwrap_or_else(|| reg_ev.clone());
            // Do NOT fabricate expression categories (`provider_method`, `koin_lambda`) as `data.type`.
            let mut impl_data = Map::new();
            if let Some(n) = impl_node {
                let sem: Map<String, Value> =
                    serde_json::from_str(n.semantic_json()).map_err(|_| {
                        WireFailure::summary_only(
                            "internal error: malformed di_impl semantic payload",
                        )
                    })?;
                if let Some(kind) = sem.get("kind").and_then(Value::as_str) {
                    impl_data.insert("kind".to_string(), Value::String(kind.to_string()));
                }
            }

            entities.insert(
                impl_id.to_string(),
                WireEntity {
                    id: impl_id.to_string(),
                    kind: "implementation".to_string(),
                    label: impl_label,
                    label_format: Some("code"),
                    data: impl_data,
                    evidence: impl_ev.clone(),
                    confidence: Some(
                        impl_node.map_or("derived", |n| ProjectionsContext::confidence_for(n.knowledge())),
                    ),
                },
            );

            let implements_rel_id = format!("implements:{}/{}", pct_enc(reg_id), pct_enc(impl_id));
            relationships.insert(
                implements_rel_id.clone(),
                WireRelationship::simple(
                    implements_rel_id,
                    "implements",
                    reg_id.to_string(),
                    impl_id.to_string(),
                    impl_ev,
                    ProjectionsContext::confidence_for(impl_edge_k),
                ),
            );
        }
    }

    // Emit `dependsOn` edges strictly from `implementation -> service` (NEVER `registration -> service`).
    let mut skipped_non_impl_requests = 0usize;
    for req in &dp.requests {
        if req.owner_kind != RequestOwnerKind::Implementation {
            skipped_non_impl_requests += 1;
            continue;
        }
        let owner_id = req.owner_node_id.as_str();
        if !entities
            .get(owner_id)
            .is_some_and(|e| e.kind == "implementation")
        {
            return Err(fail_at_node(
                ctx,
                node_by_id.get(req.node_id.as_str()).copied(),
                "android-di implementation request owner is missing from emitted implementation entities",
                "MISSING_IMPL_OWNER",
            ));
        }
        let target_svc = req
            .service_id
            .as_ref()
            .expect("unresolved implementation requests already rejected");
        ensure_service(&mut entities, target_svc.as_str(), &req.requested_type)?;

        let mut d = Map::new();
        if req.is_optional_lookup {
            d.insert("optional".to_string(), Value::Bool(true));
        }
        let wrapper = match req.request_kind {
            analysis::model::di::RequestKind::Provider => "provider",
            analysis::model::di::RequestKind::Lazy => "lazy",
            analysis::model::di::RequestKind::ProviderOfLazy => "provider-of-lazy",
            analysis::model::di::RequestKind::Optional => "optional",
            analysis::model::di::RequestKind::Direct => "none",
        };
        d.insert("injectionWrapper".to_string(), Value::String(wrapper.to_string()));
        if matches!(
            req.request_kind,
            analysis::model::di::RequestKind::Lazy
                | analysis::model::di::RequestKind::ProviderOfLazy
        ) {
            d.insert("lazy".to_string(), Value::Bool(true));
        }

        let req_node = node_by_id.get(req.node_id.as_str()).copied();
        let req_ev: Vec<WireEvidence> = req_node
            .map(|n| n.evidence().iter().map(|e| WireEvidence::from_analysis(e, ctx)).collect())
            .unwrap_or_default();
        let req_conf = req_node.map_or("derived", |n| ProjectionsContext::confidence_for(n.knowledge()));

        let rel_id = format!(
            "dependsOn:{}/{}/{}",
            pct_enc(owner_id),
            pct_enc(target_svc.as_str()),
            pct_enc(req.node_id.as_str())
        );
        relationships.insert(
            rel_id.clone(),
            WireRelationship {
                id: rel_id,
                kind: "dependsOn".to_string(),
                from: owner_id.to_string(),
                to: target_svc.as_str().to_string(),
                label: None,
                label_format: None,
                data: d,
                evidence: req_ev,
                confidence: Some(req_conf),
            },
        );
    }

    let mut metadata = Map::new();
    metadata.insert("view".to_string(), Value::String("di".to_string()));
    metadata.insert("unresolved".to_string(), Value::Array(Vec::new()));
    ctx.attach_config_assumptions(&mut metadata);
    if skipped_non_impl_requests > 0 {
        metadata.insert(
            "limitations".to_string(),
            Value::Array(vec![Value::String(format!(
                "{skipped_non_impl_requests} non-implementation consumer requests (entry points, ViewModels, assisted targets, members injection) are omitted from dependency-injection/v0; use android-di-discovery (--view graph)"
            ))]),
        );
    }

    Ok(WireExtraction {
        protocol_version: crate::projections::protocol::PROTOCOL_VERSION,
        schema: SCHEMA_DI,
        vocabularies: vec![VOCAB_DI],
        entities: entities.into_values().collect(),
        relationships: relationships.into_values().collect(),
        missing_inputs: Vec::new(),
        presence: Presence::Present,
        metadata,
    })
}

/// Emits lossless unified Hilt/Dagger/JSR-330 + Koin graph (`graph/v0`).
///
/// Preserves exact internal `knowledge`, `reasonCode`, `reasonDetail`, diagnostics-only graphs,
/// and rejects corrupt internal JSON or missing edge endpoints loudly.
fn emit_discovery_graph(
    ctx: &ProjectionsContext,
    domain_out: &DomainOutput,
    intrinsic_errors: Vec<WireDiagnostic>,
) -> Result<WireExtraction, WireFailure> {
    let mut unresolved: Vec<Value> = intrinsic_errors
        .into_iter()
        .map(|wd| {
            let mut obj = Map::new();
            obj.insert(
                "code".to_string(),
                Value::String(wd.code.unwrap_or_else(|| "MALFORMED_INPUT".to_string())),
            );
            obj.insert("reason".to_string(), Value::String(wd.message));
            if let Some(p) = wd.path {
                obj.insert("source".to_string(), Value::String(p));
            }
            if let Some(l) = wd.line {
                obj.insert("line".to_string(), Value::from(l));
            }
            if let Some(c) = wd.column {
                obj.insert("column".to_string(), Value::from(c));
            }
            Value::Object(obj)
        })
        .collect();
    for d in &domain_out.diagnostics {
        unresolved.push(diag_to_unresolved_entry(d, ctx));
    }

    if domain_out.nodes.is_empty() && domain_out.edges.is_empty() {
        if ctx.completeness == crate::projections::protocol::Completeness::Strict
            && !unresolved.is_empty()
        {
            return Err(WireFailure::summary_only(
                "strict DI discovery extraction failed: unresolved DI diagnostics or parse errors present; use completeness=exploration",
            ));
        }
        let mut metadata = Map::new();
        metadata.insert("view".to_string(), Value::String("graph".to_string()));
        metadata.insert("unresolved".to_string(), Value::Array(unresolved));
        ctx.attach_config_assumptions(&mut metadata);
        return Ok(WireExtraction::empty_present(
            SCHEMA_GRAPH,
            Vec::new(),
            metadata,
        ));
    }

    // Collect excluded `Purpose::Test` nodes, omitted untyped `di_request` nodes, and
    // surviving Koin metadata in deterministic order.
    let mut excluded_node_ids: BTreeSet<&str> = BTreeSet::new();
    let mut omitted_untyped_requests: BTreeSet<&str> = BTreeSet::new();
    let mut untyped_request_counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut colliding_reg_ids: BTreeSet<&str> = BTreeSet::new();

    // Index FULL structured Koin projection fields so the discovery graph is genuinely lossless
    // (preserving `KoinScope::Qualified { qualifier }` and structured `KoinRegistryKey` components).
    let mut koin_binding_meta: BTreeMap<
        &str,
        (&analysis::model::di::KoinScope, &'static str, Option<u32>),
    > = BTreeMap::new();
    let mut expose_registry_keys: BTreeMap<&str, &analysis::model::di::KoinRegistryKey> =
        BTreeMap::new();
    if let DomainProjections::Di(ref dp) = domain_out.projections {
        for m in &dp.modules {
            if m.purpose == Purpose::Test {
                excluded_node_ids.insert(m.node_id.as_str());
            }
        }
        for b in &dp.bindings {
            if b.purpose == Purpose::Test {
                excluded_node_ids.insert(b.node_id.as_str());
            }
        }
        for edge in &domain_out.edges {
            if edge.kind() == "implements"
                && excluded_node_ids.contains(edge.from_id().as_str())
            {
                excluded_node_ids.insert(edge.to_id().as_str());
            }
        }
        for r in &dp.requests {
            if excluded_node_ids.contains(r.owner_node_id.as_str()) {
                excluded_node_ids.insert(r.node_id.as_str());
            } else if r.requested_type == "<untyped>" && r.service_id.is_none() {
                omitted_untyped_requests.insert(r.node_id.as_str());
                *untyped_request_counts
                    .entry(r.owner_node_id.as_str())
                    .or_insert(0) += 1;
            }
        }

        for b in &dp.bindings {
            if excluded_node_ids.contains(b.node_id.as_str()) {
                continue;
            }
            if let DiBindingVariant::Koin {
                ref koin_scope,
                source_order,
                declared_override,
            } = b.variant
            {
                koin_binding_meta.insert(
                    b.node_id.as_str(),
                    (koin_scope, declared_override.as_str(), source_order),
                );
            }
        }

        let mut registry_key_counts: BTreeMap<String, usize> = BTreeMap::new();
        for exp in &dp.exposes {
            if excluded_node_ids.contains(exp.reg_id.as_str()) {
                continue;
            }
            if let Some(ref rk) = exp.registry_key {
                expose_registry_keys.insert(exp.edge_id.as_str(), rk);
                *registry_key_counts
                    .entry(rk.format_index_key())
                    .or_insert(0) += 1;
            }
        }
        for exp in &dp.exposes {
            if excluded_node_ids.contains(exp.reg_id.as_str()) {
                continue;
            }
            if let Some(ref rk) = exp.registry_key
                && registry_key_counts
                    .get(&rk.format_index_key())
                    .copied()
                    .unwrap_or(0)
                    > 1
            {
                colliding_reg_ids.insert(exp.reg_id.as_str());
            }
        }
    }

    let is_omitted = |id: &str| {
        excluded_node_ids.contains(id) || omitted_untyped_requests.contains(id)
    };
    let di_service_ids: BTreeSet<&str> = domain_out
        .nodes
        .iter()
        .filter(|n| n.kind() == "di_service")
        .map(|n| n.id().as_str())
        .collect();
    let surviving_edges: Vec<&analysis::contracts::EdgeRecord> = domain_out
        .edges
        .iter()
        .filter(|edge| !is_omitted(edge.from_id().as_str()) && !is_omitted(edge.to_id().as_str()))
        .collect();
    let mut referenced_services: BTreeSet<&str> = BTreeSet::new();
    for edge in &surviving_edges {
        if di_service_ids.contains(edge.from_id().as_str()) {
            referenced_services.insert(edge.from_id().as_str());
        }
        if di_service_ids.contains(edge.to_id().as_str()) {
            referenced_services.insert(edge.to_id().as_str());
        }
    }

    let mut entities: Vec<WireEntity> = Vec::with_capacity(domain_out.nodes.len());
    let mut node_ids: BTreeSet<String> = BTreeSet::new();

    for node in &domain_out.nodes {
        let id = node.id().as_str();
        if is_omitted(id) {
            continue;
        }
        if node.kind() == "di_service" && !referenced_services.contains(id) {
            continue;
        }
        let mut data: Map<String, Value> =
            serde_json::from_str(node.semantic_json()).map_err(|_| {
                WireFailure::summary_only("internal error: malformed DI node semantic payload")
            })?;
        // Preserve lossless analyzer certainty beyond the 3-state envelope confidence.
        data.insert(
            "knowledge".to_string(),
            Value::String(node.knowledge().as_str().to_string()),
        );
        if let Some(rc) = node.reason_code() {
            data.insert("reasonCode".to_string(), Value::String(rc.as_str().to_string()));
        }
        if let Some(rd) = node.reason_detail() {
            data.insert("reasonDetail".to_string(), Value::String(rd.to_string()));
        }
        if let Some(&(koin_scope, override_kind, source_order)) = koin_binding_meta.get(id) {
            data.insert(
                "koinScope".to_string(),
                serde_json::to_value(koin_scope).expect("KoinScope serializes"),
            );
            data.insert(
                "declaredOverride".to_string(),
                Value::String(override_kind.to_string()),
            );
            if colliding_reg_ids.contains(id)
                && let Some(ord) = source_order
            {
                data.insert("sourceOrder".to_string(), Value::from(ord));
            }
        }
        if let Some(&count) = untyped_request_counts.get(id) {
            data.insert("untypedRequestCount".to_string(), Value::from(count));
        }
        let evidence: Vec<WireEvidence> = node
            .evidence()
            .iter()
            .map(|e| WireEvidence::from_analysis(e, ctx))
            .collect();
        node_ids.insert(id.to_string());
        entities.push(WireEntity {
            id: id.to_string(),
            kind: node.kind().to_string(),
            label: node.label().to_string(),
            label_format: Some("code"),
            data,
            evidence,
            confidence: Some(ProjectionsContext::confidence_for(node.knowledge())),
        });
    }

    let mut relationships: Vec<WireRelationship> = Vec::with_capacity(surviving_edges.len());
    for edge in surviving_edges {
        if !node_ids.contains(edge.from_id().as_str())
            || !node_ids.contains(edge.to_id().as_str())
        {
            return Err(WireFailure::summary_only(format!(
                "internal error: DI edge '{}' references missing endpoint node",
                edge.id()
            )));
        }
        let mut data: Map<String, Value> =
            serde_json::from_str(edge.semantic_json()).map_err(|_| {
                WireFailure::summary_only("internal error: malformed DI edge semantic payload")
            })?;
        data.insert(
            "knowledge".to_string(),
            Value::String(edge.knowledge().as_str().to_string()),
        );
        if let Some(rc) = edge.reason_code() {
            data.insert("reasonCode".to_string(), Value::String(rc.as_str().to_string()));
        }
        if let Some(rd) = edge.reason_detail() {
            data.insert("reasonDetail".to_string(), Value::String(rd.to_string()));
        }
        if let Some(&rk) = expose_registry_keys.get(edge.id().as_str()) {
            data.insert(
                "registryKey".to_string(),
                serde_json::to_value(rk).expect("KoinRegistryKey serializes"),
            );
            data.insert(
                "registryIndexKey".to_string(),
                Value::String(rk.format_index_key()),
            );
            if rk.has_delimiter_collision() {
                data.insert("registryKeyDelimiterCollision".to_string(), Value::Bool(true));
            }
        }
        let evidence: Vec<WireEvidence> = edge
            .evidence()
            .iter()
            .map(|e| WireEvidence::from_analysis(e, ctx))
            .collect();
        relationships.push(WireRelationship {
            id: edge.id().as_str().to_string(),
            kind: edge.kind().to_string(),
            from: edge.from_id().as_str().to_string(),
            to: edge.to_id().as_str().to_string(),
            label: None,
            label_format: None,
            data,
            evidence,
            confidence: Some(ProjectionsContext::confidence_for(edge.knowledge())),
        });
    }

    entities.sort_by(|a, b| a.id.cmp(&b.id));
    relationships.sort_by(|a, b| a.id.cmp(&b.id));

    if ctx.completeness == crate::projections::protocol::Completeness::Strict
        && !unresolved.is_empty()
    {
        return Err(WireFailure::summary_only(
            "strict DI discovery extraction failed: unresolved DI diagnostics or parse errors present; use completeness=exploration",
        ));
    }

    let mut metadata = Map::new();
    metadata.insert("view".to_string(), Value::String("graph".to_string()));
    metadata.insert("unresolved".to_string(), Value::Array(unresolved));
    ctx.attach_config_assumptions(&mut metadata);

    Ok(WireExtraction {
        protocol_version: crate::projections::protocol::PROTOCOL_VERSION,
        schema: SCHEMA_GRAPH,
        vocabularies: Vec::new(),
        entities,
        relationships,
        missing_inputs: Vec::new(),
        presence: Presence::Present,
        metadata,
    })
}

fn fail_at_node(
    ctx: &ProjectionsContext,
    node: Option<&analysis::contracts::NodeRecord>,
    summary: impl Into<String>,
    code: &str,
) -> WireFailure {
    let summary_str = summary.into();
    let mut wd = WireDiagnostic::message(&summary_str);
    wd.code = Some(code.to_string());
    if let Some(n) = node
        && let Some(ev) = n.evidence().first()
    {
        wd.path = Some(ctx.analysis_to_project_rel(&ev.path));
        wd.line = Some(ev.span.line());
        wd.column = Some(ev.span.col());
    }
    WireFailure::with_first(summary_str, wd)
}
