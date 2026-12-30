//! Phase B cross-file Hilt/Dagger/JSR-330, Metro, and Koin DI resolver.

mod aggregation;
mod emit;
mod index;
mod lookup;

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::contracts::{
    DomainKind, DomainOutput, DomainProjections, EdgeRecord, IntrinsicFile, NodeRecord,
    ResolutionOptions,
};
use crate::di::types::make_di_diagnostic;
use crate::id::{DiServiceId, EdgeId, ModuleId, NodeId};
use crate::model::di::{
    BindingFamily, DiBindingProjection, DiExposeProjection, DiFileFacts, DiModuleProjection,
    DiProjections, DiRequestProjection, Purpose,
};
use crate::model::gradle::GradleContextFacts;
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticSeverity, Evidence, GlobalDiagnosticKind, Knowledge,
    ReasonCode,
};
use crate::source::RepoInventory;

use aggregation::{collect_scope_dsl_caller_scopes, resolve_metro_aggregation};
use emit::FileResolver;
use index::{RepositoryIndex, build_reverse_gradle_edges, classify_base_purpose};
use lookup::{ResolvedType, simple_type_name};

pub(super) type Assessment = (Knowledge, Option<ReasonCode>, Option<String>);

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

pub(super) struct GraphAccumulator {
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
    pub(self) fn record_node(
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

    pub(self) fn record_edge(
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

    pub(self) fn record_service(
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

    pub(self) fn insert_diag(&mut self, diag: Diagnostic) {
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

pub(super) fn knowledge_rank(k: Knowledge) -> u8 {
    match k {
        Knowledge::Declared => 0,
        Knowledge::Derived => 1,
        Knowledge::Heuristic => 2,
        Knowledge::Unresolved => 3,
    }
}

pub(super) fn combine_knowledge(a: Assessment, b: Assessment) -> Assessment {
    if knowledge_rank(b.0) > knowledge_rank(a.0) {
        b
    } else {
        a
    }
}

pub(super) fn resolve(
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
        if di.java_signals.is_any() || owner.is_plugin_build {
            continue;
        }
        let base_purpose = classify_base_purpose(owner, &reverse_edges, &mut purpose_cache);
        FileResolver {
            path: &intrinsic.path,
            facts: di,
            owner,
            index: &index,
            opts,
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
