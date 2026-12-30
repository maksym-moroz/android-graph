//! Lossless `android-di-discovery` (`--view graph`, `graph/v0`) renderer.

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::{DomainOutput, DomainProjections};
use analysis::model::di::{DiBindingVariant, Purpose};
use serde_json::{Map, Value};

use crate::projections::protocol::{
    Presence, ProjectionsContext, WireDiagnostic, WireEntity, WireEvidence, WireExtraction,
    WireFailure, WireRelationship, diag_to_unresolved_entry,
};

use super::SCHEMA_GRAPH;

/// Emits lossless unified Hilt/Dagger/JSR-330, Metro, and Koin graph (`graph/v0`).
///
/// Preserves exact internal `knowledge`, `reasonCode`, `reasonDetail`, diagnostics-only graphs,
/// and rejects corrupt internal JSON or missing edge endpoints loudly.
pub(super) fn emit_discovery_graph(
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
            return Err(WireFailure::from_unresolved_or_summary(
                "strict DI discovery extraction failed: unresolved DI diagnostics or parse errors present; use completeness=exploration",
                &unresolved,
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
            data.insert(
                "reasonCode".to_string(),
                Value::String(rc.as_str().to_string()),
            );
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
            data.insert(
                "reasonCode".to_string(),
                Value::String(rc.as_str().to_string()),
            );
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
        return Err(WireFailure::from_unresolved_or_summary(
            "strict DI discovery extraction failed: unresolved DI diagnostics or parse errors present; use completeness=exploration",
            &unresolved,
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
