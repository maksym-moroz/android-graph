//! Two-pass Gradle dependency path tracer (`trace_dependency_path`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use analysis::provenance::Knowledge;
use serde::{Deserialize, Serialize};

use super::blast::is_test_component_kind;
use super::{
    Completeness, EdgeApplicability, LimitationCount, MAX_TRACE_EDGES, MAX_TRACE_HOPS,
    MAX_TRACE_NODES, QueryEngine, QueryError, VariantMerge, combine_variant_dims_detailed,
    interpret_gradle_edge_applicability, parse_knowledge, resolve_module_target,
    resolve_trace_target,
};
use crate::PublicSnapshotMeta;
use crate::schema::map_sqlite_error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TracePathRequest {
    pub from: String,
    pub to: String,
    pub to_kind: String,
    pub max_hops: u32,
    pub include_tests: bool,
    pub include_unresolved: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TracePathHop {
    pub edge_id: String,
    pub from_id: String,
    pub to_id: String,
    pub kind: String,
    pub knowledge: Knowledge,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TracePathResponse {
    pub meta: PublicSnapshotMeta,
    pub completeness: Completeness,
    pub found: bool,
    pub shortest_length: Option<u32>,
    pub stop_reason: String,
    pub hops: Vec<TracePathHop>,
    pub coverage: String,
    pub truncated: bool,
}

// --- 6. graph_status DTOs ---

impl QueryEngine {
    /// 5. `trace_dependency_path` — O49 two-pass cycle-safe dominance traversal.
    ///
    /// - Pass 1: independent BFS over compatible `exact_verified` (`declared | derived`) edges.
    /// - Pass 2: independent visited set over compatible `exact_verified ∪ heuristic_or_unverified`
    ///   edges when Pass 1 finds no path.
    pub fn trace_dependency_path(
        &self,
        req: &TracePathRequest,
    ) -> Result<TracePathResponse, QueryError> {
        if !matches!(req.to_kind.as_str(), "auto" | "module" | "external") {
            return Err(QueryError::InvalidInput(format!(
                "unsupported to_kind '{}'",
                req.to_kind
            )));
        }
        if req.max_hops > MAX_TRACE_HOPS {
            return Err(QueryError::InvalidInput(format!(
                "max_hops {} exceeds maximum {MAX_TRACE_HOPS}",
                req.max_hops
            )));
        }

        self.with_read_tx(|conn, meta| {
            let from_id = resolve_module_target(conn, &req.from, "module")?;
            let to_id = resolve_trace_target(conn, &req.to, &req.to_kind)?;

            if from_id == to_id {
                return Ok(TracePathResponse {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: "complete".to_string(),
                        search: "complete".to_string(),
                        delivery: "complete".to_string(),
                        limitations: Vec::new(),
                    },
                    found: true,
                    shortest_length: Some(0),
                    stop_reason: "FOUND".to_string(),
                    hops: Vec::new(),
                    coverage: "complete".to_string(),
                    truncated: false,
                });
            }

            // Load forward adjacency list strictly from relationship-kind allowlist.
            let mut adj: BTreeMap<String, Vec<TraceEdge>> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT e.id, e.from_id, e.to_id, e.kind, e.knowledge,
                                gd.component_kind, gd.applicability_kind,
                                gd.applicability_json, gd.guards_json, gd.variant_hint
                         FROM edges e
                         LEFT JOIN gradle_deps gd ON gd.edge_id = e.id
                         WHERE e.domain = 'gradle'
                         ORDER BY e.from_id COLLATE BINARY ASC, e.id COLLATE BINARY ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let edge_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let e_from: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let e_to: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let kind: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let kn_str: String = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let comp_kind: Option<String> = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let app_kind: Option<String> = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let app_json: Option<String> = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let guards_json: Option<String> = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let variant_hint: Option<String> = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    // Relationship-kind allowlist applies unconditionally (even if gradle_deps exists).
                    if !is_allowed_trace_edge_kind(&kind) {
                        continue;
                    }
                    if !req.include_tests
                        && comp_kind
                            .as_deref()
                            .is_some_and(|k| is_test_component_kind(k) || k == "non_runtime")
                    {
                        continue;
                    }
                    let knowledge = parse_knowledge(&kn_str)?;
                    let applicability = interpret_gradle_edge_applicability(
                        app_kind.as_deref(),
                        app_json.as_deref(),
                        guards_json.as_deref(),
                        variant_hint.as_deref(),
                    )?;
                    adj.entry(e_from.clone()).or_default().push(TraceEdge {
                        edge_id,
                        from_id: e_from,
                        to_id: e_to,
                        kind,
                        knowledge,
                        applicability,
                    });
                }
            }

            // O49 Pass 1: exact_verified edges only.
            let p1 = bfs_trace(&adj, &from_id, &to_id, req.max_hops, TracePass::ExactOnly);
            if let Some(hops) = p1.hops {
                let len = hops.len() as u32;
                return Ok(TracePathResponse {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: "complete".to_string(),
                        search: "complete".to_string(),
                        delivery: "complete".to_string(),
                        limitations: Vec::new(),
                    },
                    found: true,
                    shortest_length: Some(len),
                    stop_reason: "FOUND".to_string(),
                    hops,
                    coverage: "complete".to_string(),
                    truncated: false,
                });
            }

            // O49 Pass 2: exact_verified ∪ heuristic (never let an equal-length Unresolved path
            // beat a Heuristic path on alphabetical edge_id).
            let p2 = bfs_trace(
                &adj,
                &from_id,
                &to_id,
                req.max_hops,
                TracePass::ExactAndHeuristic,
            );
            let p_fallback = if p2.hops.is_some() || !req.include_unresolved {
                p2
            } else {
                // O49 Pass 3: allow Unresolved edges only when no Heuristic path exists.
                bfs_trace(&adj, &from_id, &to_id, req.max_hops, TracePass::AllCompatible)
            };
            let p2 = p_fallback;
            if let Some(hops) = p2.hops {
                let len = hops.len() as u32;
                let has_non_exact = hops.iter().any(|h| {
                    matches!(h.knowledge, Knowledge::Heuristic | Knowledge::Unresolved)
                }) || p2.used_guarded_or_unknown;
                let mut limitations = Vec::new();
                if has_non_exact {
                    limitations.push(LimitationCount {
                        code: "UNVERIFIED_DECLARATION_PATH".to_string(),
                        count: 1,
                    });
                }
                return Ok(TracePathResponse {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: if has_non_exact { "partial" } else { "complete" }.to_string(),
                        search: if p1.truncated || p2.truncated {
                            "budget_limited"
                        } else {
                            "complete"
                        }
                        .to_string(),
                        delivery: "complete".to_string(),
                        limitations,
                    },
                    found: true,
                    shortest_length: Some(len),
                    stop_reason: "FOUND".to_string(),
                    hops,
                    coverage: if has_non_exact || p1.truncated {
                        "partial"
                    } else {
                        "complete"
                    }
                    .to_string(),
                    truncated: p1.truncated || p2.truncated,
                });
            }

            let truncated = p1.truncated || p2.truncated;
            let unresolved_frontier_count = p1
                .unresolved_frontier_edges
                .union(&p2.unresolved_frontier_edges)
                .count();
            let analysis_incomplete = truncated || unresolved_frontier_count > 0;
            let mut limitations = Vec::new();
            if unresolved_frontier_count > 0 {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_FRONTIER".to_string(),
                    count: unresolved_frontier_count,
                });
            }
            let stop_reason = if truncated {
                p2.stop_reason
            } else if p1.hit_max_hops || p2.hit_max_hops {
                "MAX_HOPS".to_string()
            } else {
                "EXHAUSTED".to_string()
            };
            Ok(TracePathResponse {
                meta: meta.to_public(),
                completeness: Completeness {
                    analysis: if analysis_incomplete {
                        "partial"
                    } else {
                        "complete"
                    }
                    .to_string(),
                    search: if truncated {
                        "budget_limited"
                    } else if stop_reason == "MAX_HOPS" {
                        "depth_limited"
                    } else {
                        "complete"
                    }
                    .to_string(),
                    delivery: "complete".to_string(),
                    limitations,
                },
                found: false,
                shortest_length: None,
                stop_reason,
                hops: Vec::new(),
                coverage: if analysis_incomplete {
                    "partial"
                } else {
                    "complete"
                }
                .to_string(),
                truncated,
            })
        })
    }

}

pub(super) struct TraceEdge {
    pub(super) edge_id: String,
    pub(super) from_id: String,
    pub(super) to_id: String,
    pub(super) kind: String,
    pub(super) knowledge: Knowledge,
    pub(super) applicability: EdgeApplicability,
}

#[derive(Clone, Copy)]
pub(super) enum TracePass {
    ExactOnly,
    ExactAndHeuristic,
    AllCompatible,
}

pub(super) struct TraceOutcome {
    pub(super) hops: Option<Vec<TracePathHop>>,
    pub(super) truncated: bool,
    pub(super) hit_max_hops: bool,
    pub(super) used_guarded_or_unknown: bool,
    pub(super) unresolved_frontier_edges: BTreeSet<String>,
    pub(super) stop_reason: String,
}

fn is_allowed_trace_edge_kind(kind: &str) -> bool {
    matches!(
        kind,
        "dep" | "depends_on" | "gradle_dep" | "project_dependency" | "external_dependency"
    )
}


struct TraceArenaNode {
    parent: Option<usize>,
    hop: Option<TracePathHop>,
    guarded_or_unknown: bool,
}

pub(super) fn bfs_trace(
    adj: &BTreeMap<String, Vec<TraceEdge>>,
    start: &str,
    target: &str,
    max_hops: u32,
    pass: TracePass,
) -> TraceOutcome {
    let mut visited: BTreeSet<(String, BTreeMap<String, String>)> = BTreeSet::new();
    let mut arena: Vec<TraceArenaNode> = vec![TraceArenaNode {
        parent: None,
        hop: None,
        guarded_or_unknown: false,
    }];
    let mut queue: VecDeque<(String, BTreeMap<String, String>, u32, usize)> = VecDeque::new();
    let empty_dims = BTreeMap::new();
    visited.insert((start.to_string(), empty_dims.clone()));
    queue.push_back((start.to_string(), empty_dims, 0, 0));

    let mut nodes_expanded: usize = 0;
    let mut edges_examined: usize = 0;
    let mut hit_max_hops = false;
    let mut unresolved_frontier_edges: BTreeSet<String> = BTreeSet::new();

    while let Some((node, var_dims, depth, arena_idx)) = queue.pop_front() {
        nodes_expanded += 1;
        if nodes_expanded > MAX_TRACE_NODES {
            return TraceOutcome {
                hops: None,
                truncated: true,
                hit_max_hops,
                used_guarded_or_unknown: false,
                unresolved_frontier_edges,
                stop_reason: "NODE_BUDGET".to_string(),
            };
        }
        if depth >= max_hops {
            if adj.get(&node).is_some_and(|e| !e.is_empty()) {
                hit_max_hops = true;
            }
            continue;
        }
        let Some(edges) = adj.get(&node) else {
            continue;
        };
        for edge in edges {
            edges_examined += 1;
            if edges_examined > MAX_TRACE_EDGES {
                return TraceOutcome {
                    hops: None,
                    truncated: true,
                    hit_max_hops,
                    used_guarded_or_unknown: false,
                    unresolved_frontier_edges,
                    stop_reason: "EDGE_BUDGET".to_string(),
                };
            }
            // Enforce accumulated variant compatibility BEFORE recording any unresolved frontier
            // sentinel edge so strictly incompatible branches never cause false partial-analysis
            // results, AND before `allowed` so `include_unresolved: false` still counts
            // compatible sentinels. Undifferentiated `"variant"` transitions are rejected in
            // Pass 1 (exact_verified) and explored in Pass 2 with explicit unverified tagging.
            let (next_dims, step_unverified) =
                match combine_variant_dims_detailed(&var_dims, &edge.applicability.variant_dims) {
                    VariantMerge::Compatible(merged) => (merged, false),
                    VariantMerge::Unverified(merged) => {
                        if matches!(pass, TracePass::ExactOnly) {
                            continue;
                        }
                        (merged, true)
                    }
                    VariantMerge::Incompatible => continue,
                };
            // Never traverse synthetic destination-less unresolved.ref: sentinel nodes,
            // but record compatible ones so negative results report partial analysis honestly.
            if edge.to_id.starts_with("unresolved.ref:") {
                unresolved_frontier_edges.insert(edge.edge_id.clone());
                continue;
            }
            let edge_is_exact_verified = matches!(
                edge.knowledge,
                Knowledge::Declared | Knowledge::Derived
            ) && !edge.applicability.has_guards
                && !edge.applicability.unknown_applicability;
            let allowed = match pass {
                TracePass::ExactOnly => edge_is_exact_verified,
                TracePass::ExactAndHeuristic => {
                    matches!(
                        edge.knowledge,
                        Knowledge::Declared | Knowledge::Derived | Knowledge::Heuristic
                    )
                }
                TracePass::AllCompatible => true,
            };
            if !allowed {
                continue;
            }
            let hop = TracePathHop {
                edge_id: edge.edge_id.clone(),
                from_id: edge.from_id.clone(),
                to_id: edge.to_id.clone(),
                kind: edge.kind.clone(),
                knowledge: edge.knowledge,
            };
            let edge_gu = edge.applicability.has_guards
                || edge.applicability.unknown_applicability
                || step_unverified;
            if edge.to_id == target {
                let mut hops = vec![hop];
                let mut used_gu = edge_gu;
                let mut cur = Some(arena_idx);
                while let Some(ci) = cur {
                    let entry = &arena[ci];
                    used_gu |= entry.guarded_or_unknown;
                    if let Some(ref h) = entry.hop {
                        hops.push(h.clone());
                    }
                    cur = entry.parent;
                }
                hops.reverse();
                return TraceOutcome {
                    hops: Some(hops),
                    truncated: false,
                    hit_max_hops,
                    used_guarded_or_unknown: used_gu,
                    unresolved_frontier_edges,
                    stop_reason: "FOUND".to_string(),
                };
            }
            let state_key = (edge.to_id.clone(), next_dims.clone());
            if visited.insert(state_key) {
                let next_idx = arena.len();
                arena.push(TraceArenaNode {
                    parent: Some(arena_idx),
                    hop: Some(hop),
                    guarded_or_unknown: edge_gu,
                });
                queue.push_back((edge.to_id.clone(), next_dims, depth + 1, next_idx));
            }
        }
    }

    TraceOutcome {
        hops: None,
        truncated: false,
        hit_max_hops,
        used_guarded_or_unknown: false,
        unresolved_frontier_edges,
        stop_reason: if hit_max_hops {
            "MAX_HOPS".to_string()
        } else {
            "EXHAUSTED".to_string()
        },
    }
}

// --- DI helpers ---

