//! Reverse-dependency blast-radius query engine (`module_blast_radius`).

use std::collections::{BTreeMap, BTreeSet};

use analysis::provenance::Knowledge;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use super::{
    Completeness, CursorKind, CursorValue, EdgeApplicability, IndexedPage, KeyedItem,
    LimitationCount, MAX_BLAST_RELAXATIONS, QueryEngine, QueryError, VariantMerge,
    cmp_cursor_tuples, combine_variant_dims_detailed, decode_cursor, format_variant_dims,
    hash_params, interpret_gradle_edge_applicability, paginate_keyed, parse_knowledge,
    resolve_module_target, validate_cursor_binding, validate_limit,
};
use crate::schema::map_sqlite_error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusRequest {
    pub target: String,
    pub target_kind: String,
    pub max_depth: Option<u32>,
    pub section: String,
    pub include_tests: bool,
    pub include_unresolved: bool,
    pub limit: usize,
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChannelImpact {
    pub owner_compile: u64,
    pub owner_runtime: u64,
    pub export_compile: u64,
    pub export_runtime: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnresolvedConeSummary {
    pub on_blast_cone: u64,
    pub candidate_incoming: u64,
    pub unattributed_global: u64,
    pub reasons: Vec<LimitationCount>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusSummary {
    pub truth_boundary: String,
    pub distinct_affected_modules: u64,
    pub channels: ChannelImpact,
    pub compile_abi_impact: u64,
    pub runtime_impact: u64,
    pub test_codegen_impact: BTreeMap<String, u64>,
    pub unresolved_cone: UnresolvedConeSummary,
    pub count_is_lower_bound: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusItem {
    pub module_id: String,
    pub module_path: Option<String>,
    pub component_kind: String,
    pub variant_scope: String,
    pub bucket: String,
    pub depth: u32,
    pub knowledge: Knowledge,
    pub truth_boundary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusResponse {
    pub summary: BlastRadiusSummary,
    pub page: IndexedPage<BlastRadiusItem>,
}

// --- 2. find_di_binding DTOs ---

/// Returns the canonical budget key bound into `module_blast_radius` cursors.
pub fn blast_budget_key() -> String {
    format!("relax:{MAX_BLAST_RELAXATIONS}")
}

impl BlastRadiusRequest {
    /// Computes the canonical `effective_params_hash` bound into `module_blast_radius` cursors.
    pub fn cursor_params_hash(&self) -> Result<[u8; 32], QueryError> {
        hash_params(&serde_json::json!({
            "target": self.target,
            "target_kind": self.target_kind,
            "max_depth": self.max_depth,
            "section": self.section,
            "include_tests": self.include_tests,
            "include_unresolved": self.include_unresolved,
        }))
    }
}

impl QueryEngine {
    /// 1. `module_blast_radius` — 4-channel lattice, cycle-safe depth-layered propagation,
    ///    3 top-level buckets, 3-category unresolved cone, and cursor pagination.
    pub fn module_blast_radius(
        &self,
        req: &BlastRadiusRequest,
    ) -> Result<BlastRadiusResponse, QueryError> {
        let limit = validate_limit(req.limit)?;
        if !matches!(req.target_kind.as_str(), "auto" | "module" | "file") {
            return Err(QueryError::InvalidInput(format!(
                "unsupported target_kind '{}'",
                req.target_kind
            )));
        }
        let valid_sections = [
            "summary",
            "compile_abi_impact",
            "runtime_impact",
            "compile_classpath",
            "runtime_classpath",
            "unit_test",
            "android_test",
            "test_fixtures",
            "screenshot_test",
            "processor",
            "lint",
            "baseline_profile",
            "test_codegen_impact",
            "unresolved",
        ];
        if !valid_sections.contains(&req.section.as_str()) {
            return Err(QueryError::InvalidInput(format!(
                "unsupported section '{}'",
                req.section
            )));
        }

        let params_hash = req.cursor_params_hash()?;
        let budget_key = blast_budget_key();

        self.with_read_tx(|conn, meta| {
            let incoming_cursor = if let Some(ref raw) = req.cursor {
                let decoded = decode_cursor(raw)?;
                validate_cursor_binding(
                    &decoded,
                    &meta.identity,
                    "module_blast_radius",
                    params_hash,
                    Some(&budget_key),
                    &[
                        CursorKind::NonNullMarker,
                        CursorKind::Text,
                        CursorKind::Text,
                        CursorKind::Text,
                        CursorKind::Text,
                        CursorKind::Text,
                    ],
                )?;
                Some(decoded.sort_tuple)
            } else {
                None
            };

            let target_id = resolve_module_target(conn, &req.target, &req.target_kind)?;

            let (rev_adj, unresolved_edges) = load_blast_adjacency(conn, req.include_tests)?;

            let prop = propagate_blast(&rev_adj, &target_id, req.max_depth);
            let BlastPropagation {
                states,
                min_depth_by_mod,
                compile_abi_mods,
                runtime_mods,
                test_codegen_buckets,
                budget_limited,
                depth_limited,
                has_variant_unverified,
                has_unknown_dep_role,
                has_unknown_applicability,
            } = prop;

            // Compute distinct affected modules (excluding target itself).
            let mut distinct_mods: BTreeSet<String> = BTreeSet::new();
            let mut ch_oc = BTreeSet::new();
            let mut ch_or = BTreeSet::new();
            let mut ch_ec = BTreeSet::new();
            let mut ch_er = BTreeSet::new();
            for (st, rk) in &states {
                if st.module_id == target_id {
                    continue;
                }
                if rk.max_rank() > 0 {
                    distinct_mods.insert(st.module_id.clone());
                }
                if rk.owner_compile > 0 {
                    ch_oc.insert(st.module_id.clone());
                }
                if rk.owner_runtime > 0 {
                    ch_or.insert(st.module_id.clone());
                }
                if rk.export_compile > 0 {
                    ch_ec.insert(st.module_id.clone());
                }
                if rk.export_runtime > 0 {
                    ch_er.insert(st.module_id.clone());
                }
            }
            for mods in test_codegen_buckets.values() {
                for m in mods.keys() {
                    distinct_mods.insert(m.clone());
                }
            }

            // 3-category unresolved cone classification.
            let module_labels = load_module_labels(conn)?;
            let mut cone_modules = distinct_mods.clone();
            cone_modules.insert(target_id.clone());
            let mut on_blast_cone: u64 = 0;
            let mut candidate_incoming: u64 = 0;
            let mut unattributed_global: u64 = 0;
            let mut reason_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut unresolved_items: Vec<(String, BlastRadiusItem)> = Vec::new();
            for ue in &unresolved_edges {
                *reason_counts.entry(ue.reason_code.clone()).or_default() += 1;
                if ue.to_id == target_id {
                    candidate_incoming += 1;
                    if req.include_unresolved {
                        unresolved_items.push((
                            ue.edge_id.clone(),
                            BlastRadiusItem {
                                module_id: ue.from_id.clone(),
                                module_path: module_labels.get(&ue.from_id).cloned(),
                                component_kind: "unresolved".to_string(),
                                variant_scope: "unknown".to_string(),
                                bucket: "candidate_incoming".to_string(),
                                depth: 1,
                                knowledge: Knowledge::Unresolved,
                                truth_boundary: "static_declarations_only".to_string(),
                            },
                        ));
                    }
                } else if cone_modules.contains(&ue.from_id) {
                    on_blast_cone += 1;
                    if req.include_unresolved {
                        let reach_depth = min_depth_by_mod.get(&ue.from_id).copied().unwrap_or(0);
                        unresolved_items.push((
                            ue.edge_id.clone(),
                            BlastRadiusItem {
                                module_id: ue.from_id.clone(),
                                module_path: module_labels.get(&ue.from_id).cloned(),
                                component_kind: "unresolved".to_string(),
                                variant_scope: "unknown".to_string(),
                                bucket: "on_blast_cone".to_string(),
                                depth: reach_depth,
                                knowledge: Knowledge::Unresolved,
                                truth_boundary: "static_declarations_only".to_string(),
                            },
                        ));
                    }
                } else {
                    unattributed_global += 1;
                }
            }
            let reasons: Vec<LimitationCount> = reason_counts
                .into_iter()
                .map(|(code, count)| LimitationCount { code, count })
                .collect();

            let test_codegen_counts: BTreeMap<String, u64> = test_codegen_buckets
                .iter()
                .map(|(k, v)| (k.clone(), v.len() as u64))
                .collect();

            let mut limitations = reasons.clone();
            if has_variant_unverified {
                limitations.push(LimitationCount {
                    code: "UNVERIFIED_VARIANT_TRANSITION".to_string(),
                    count: 1,
                });
            }
            if has_unknown_dep_role {
                limitations.push(LimitationCount {
                    code: "UNKNOWN_CONFIGURATION".to_string(),
                    count: 1,
                });
            }
            if has_unknown_applicability {
                limitations.push(LimitationCount {
                    code: "UNKNOWN_APPLICABILITY".to_string(),
                    count: 1,
                });
            }
            if candidate_incoming + unattributed_global > 0 {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_INCOMING_TARGETS".to_string(),
                    count: (candidate_incoming + unattributed_global) as usize,
                });
            }
            limitations.sort_by(|a, b| a.code.as_bytes().cmp(b.code.as_bytes()));

            // Build requested section items with exact collision-free keyset tuples.
            let mut keyed_all: Vec<KeyedItem<BlastRadiusItem>> = materialize_blast_items(
                &req.section,
                &compile_abi_mods,
                &runtime_mods,
                &test_codegen_buckets,
                unresolved_items,
                &module_labels,
            );

            // Sort strictly by the EXACT cursor_key tuple (zero ordering/seek mismatch!).
            keyed_all.sort_by(|a, b| cmp_cursor_tuples(&a.cursor_key, &b.cursor_key));

            let (page_items, has_more) =
                paginate_keyed(keyed_all, incoming_cursor.as_deref(), limit);

            let analysis_status = if !unresolved_edges.is_empty()
                || has_variant_unverified
                || has_unknown_dep_role
                || has_unknown_applicability
            {
                "partial"
            } else {
                "complete"
            };
            let search_status = if budget_limited {
                "budget_limited"
            } else if depth_limited {
                "depth_limited"
            } else {
                "complete"
            };

            let summary = BlastRadiusSummary {
                truth_boundary: "static_declarations_only".to_string(),
                distinct_affected_modules: distinct_mods.len() as u64,
                channels: ChannelImpact {
                    owner_compile: ch_oc.len() as u64,
                    owner_runtime: ch_or.len() as u64,
                    export_compile: ch_ec.len() as u64,
                    export_runtime: ch_er.len() as u64,
                },
                compile_abi_impact: compile_abi_mods.len() as u64,
                runtime_impact: runtime_mods.len() as u64,
                test_codegen_impact: test_codegen_counts,
                unresolved_cone: UnresolvedConeSummary {
                    on_blast_cone,
                    candidate_incoming,
                    unattributed_global,
                    reasons,
                },
                count_is_lower_bound: budget_limited || depth_limited,
            };

            Ok(BlastRadiusResponse {
                summary,
                page: IndexedPage {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: analysis_status.to_string(),
                        search: search_status.to_string(),
                        delivery: if has_more { "has_more" } else { "complete" }.to_string(),
                        limitations,
                    },
                    items: page_items,
                    has_more_in_store: has_more,
                },
            })
        })
    }

}

struct BlastPropagation {
    states: BTreeMap<BlastState, ChannelRank>,
    min_depth_by_mod: BTreeMap<String, u32>,
    compile_abi_mods: BTreeMap<String, (u8, u32, BlastState)>,
    runtime_mods: BTreeMap<String, (u8, u32, BlastState)>,
    test_codegen_buckets: BTreeMap<String, BTreeMap<String, (u8, u32, BlastState)>>,
    budget_limited: bool,
    depth_limited: bool,
    has_variant_unverified: bool,
    has_unknown_dep_role: bool,
    has_unknown_applicability: bool,
}

type BlastAdjacency = (BTreeMap<String, Vec<BlastEdge>>, Vec<UnresolvedEdgeInfo>);

fn load_blast_adjacency(
    conn: &Connection,
    include_tests: bool,
) -> Result<BlastAdjacency, QueryError> {
    let mut rev_adj: BTreeMap<String, Vec<BlastEdge>> = BTreeMap::new();
    let mut unresolved_edges: Vec<UnresolvedEdgeInfo> = Vec::new();
    let mut stmt = conn
        .prepare(
            "SELECT e.id, e.from_id, e.to_id, e.knowledge, e.reason_code,
                    gd.component_kind, gd.dep_role, gd.applicability_kind,
                    gd.applicability_json, gd.guards_json, gd.variant_hint
             FROM edges e
             LEFT JOIN gradle_deps gd ON gd.edge_id = e.id
             WHERE e.domain = 'gradle'
             ORDER BY e.id COLLATE BINARY ASC",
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
        let from_id: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let to_id: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let kn_str: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let reason_code: Option<String> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let comp_kind: Option<String> = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let dep_role: Option<String> = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let app_kind: Option<String> = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let app_json: Option<String> = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let guards_json: Option<String> = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let variant_hint: Option<String> = r.get(10).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

        let knowledge = parse_knowledge(&kn_str)?;
        if !include_tests && comp_kind.as_deref().is_some_and(is_test_component_kind) {
            continue;
        }
        if knowledge == Knowledge::Unresolved {
            unresolved_edges.push(UnresolvedEdgeInfo {
                edge_id,
                from_id: from_id.clone(),
                to_id: to_id.clone(),
                reason_code: reason_code.unwrap_or_else(|| "UNRESOLVED_SYMBOL".to_string()),
            });
        }
        let Some(dep_role) = dep_role else {
            continue;
        };
        let comp_kind = comp_kind.unwrap_or_else(|| "unknown".to_string());
        let applicability = interpret_gradle_edge_applicability(
            app_kind.as_deref(),
            app_json.as_deref(),
            guards_json.as_deref(),
            variant_hint.as_deref(),
        )?;
        rev_adj.entry(to_id).or_default().push(BlastEdge {
            consumer_module: from_id,
            component_kind: comp_kind,
            dep_role,
            applicability,
            knowledge,
        });
    }
    Ok((rev_adj, unresolved_edges))
}

fn propagate_blast(
    rev_adj: &BTreeMap<String, Vec<BlastEdge>>,
    target_id: &str,
    max_depth: Option<u32>,
) -> BlastPropagation {
        // 4-channel lattice propagation: absent(0) < heuristic(1) < exact(2).
        // State key: (module_id, component_kind, variant_dims).
        let seed_state = BlastState {
            module_id: target_id.to_string(),
            component_kind: "main".to_string(),
            variant_dims: BTreeMap::new(),
        };
        let mut states: BTreeMap<BlastState, ChannelRank> = BTreeMap::new();
        let mut min_depth_by_mod: BTreeMap<String, u32> = BTreeMap::new();
        let seed_rank = ChannelRank {
            owner_compile: 2,
            owner_runtime: 2,
            export_compile: 2,
            export_runtime: 2,
        };
        states.insert(seed_state.clone(), seed_rank);
        min_depth_by_mod.insert(target_id.to_string(), 0);

            let mut relaxations: usize = 0;
        let mut budget_limited = false;
        let mut depth_limited = false;
        let mut has_variant_unverified = false;
        let mut has_unknown_dep_role = false;
        let mut has_unknown_applicability = false;

        // Independent monotonic effect sets mapping module_id -> (best_rank, min_depth, state).
        let mut compile_abi_mods: BTreeMap<String, (u8, u32, BlastState)> = BTreeMap::new();
        let mut runtime_mods: BTreeMap<String, (u8, u32, BlastState)> = BTreeMap::new();
        let mut test_codegen_buckets: BTreeMap<String, BTreeMap<String, (u8, u32, BlastState)>> =
            BTreeMap::new();

        // Depth-layered frontier propagation (freezing layer d while deriving d + 1).
        let mut frontier: BTreeMap<BlastState, ChannelRank> = BTreeMap::new();
        frontier.insert(seed_state, seed_rank);
        let mut depth: u32 = 0;

        while !frontier.is_empty() {
            if let Some(max_d) = max_depth
                && depth >= max_d
            {
                // Check whether any further outgoing reverse edges exist.
                let can_expand = frontier
                    .keys()
                    .any(|st| rev_adj.get(&st.module_id).is_some_and(|e| !e.is_empty()));
                if can_expand {
                    depth_limited = true;
                }
                break;
            }

            let mut next_frontier: BTreeMap<BlastState, ChannelRank> = BTreeMap::new();
            for (cur_state, cur_rank) in &frontier {
                let Some(edges) = rev_adj.get(&cur_state.module_id) else {
                    continue;
                };
                for edge in edges {
                    relaxations += 1;
                    if relaxations > MAX_BLAST_RELAXATIONS {
                        budget_limited = true;
                        break;
                    }
                    // Enforce accumulated variant compatibility BEFORE mutating applicability
                    // or configuration limitations so proven-incompatible branches never turn
                    // an otherwise complete blast-radius result partial.
                    let (combined_dims, entered_unverified) =
                        match combine_variant_dims_detailed(
                            &cur_state.variant_dims,
                            &edge.applicability.variant_dims,
                        ) {
                            VariantMerge::Compatible(merged) => (merged, false),
                            VariantMerge::Unverified(merged) => {
                                has_variant_unverified = true;
                                (merged, true)
                            }
                            VariantMerge::Incompatible => continue,
                        };
                    // Shared applicability interpretation: unknown or guarded declarations
                    // CANNOT yield unconditional exact impact in blast radius either!
                    let mut edge_strength = knowledge_rank(edge.knowledge);
                    if edge.applicability.has_guards || edge.applicability.unknown_applicability {
                        edge_strength = edge_strength.min(1);
                        has_unknown_applicability = true;
                    }
                    if entered_unverified {
                        edge_strength = edge_strength.min(1);
                    }
                    let matrix = dep_transfer_matrix(&edge.component_kind, &edge.dep_role);
                    if edge.dep_role == "unknown" {
                        has_unknown_dep_role = true;
                    }
                    let next_state = BlastState {
                        module_id: edge.consumer_module.clone(),
                        component_kind: edge.component_kind.clone(),
                        variant_dims: combined_dims,
                    };
                    let next_depth = depth.saturating_add(1);

                    // Derive channel strengths via lattice meet (min) along path.
                    let dc = if matrix.owner_compile {
                        cur_rank.export_compile.min(edge_strength)
                    } else {
                        0
                    };
                    let dr = if matrix.owner_runtime {
                        cur_rank.export_runtime.min(edge_strength)
                    } else {
                        0
                    };
                    let ec = if matrix.export_compile {
                        cur_rank.export_compile.min(edge_strength)
                    } else {
                        0
                    };
                    let er = if matrix.export_runtime {
                        cur_rank.export_runtime.min(edge_strength)
                    } else {
                        0
                    };

                    // Record independent monotonic effect buckets.
                    if next_state.module_id != target_id {
                        if let Some(tc_bucket) =
                            test_codegen_bucket(&edge.component_kind, &edge.dep_role)
                        {
                            // Never upgrade heuristic upstream via exact final edge; require
                            // non-zero applicable incoming export channel.
                            let incoming = match edge.dep_role.as_str() {
                                "compile_only" | "compile_only_api" => cur_rank.export_compile,
                                "runtime_only" | "android_test_util" | "processor"
                                | "lint_checks" | "lint_publish" | "ktlint_ruleset"
                                | "detekt_plugins" => cur_rank.export_runtime,
                                _ => cur_rank.export_compile.max(cur_rank.export_runtime),
                            };
                            let r = incoming.min(edge_strength);
                            if r > 0 {
                                min_depth_by_mod
                                    .entry(next_state.module_id.clone())
                                    .and_modify(|d| *d = (*d).min(next_depth))
                                    .or_insert(next_depth);
                                record_best(
                                    test_codegen_buckets
                                        .entry(tc_bucket.to_string())
                                        .or_default(),
                                    &next_state.module_id,
                                    r,
                                    next_depth,
                                    &next_state,
                                );
                            }
                        } else {
                            if dc > 0 {
                                record_best(
                                    &mut compile_abi_mods,
                                    &next_state.module_id,
                                    dc,
                                    next_depth,
                                    &next_state,
                                );
                            }
                            if dr > 0 {
                                record_best(
                                    &mut runtime_mods,
                                    &next_state.module_id,
                                    dr,
                                    next_depth,
                                    &next_state,
                                );
                            }
                        }
                    }

                    // Propagate downstream ONLY on production export channels (non-main
                    // component kinds have export_compile = export_runtime = false).
                    let derived = ChannelRank {
                        owner_compile: dc,
                        owner_runtime: dr,
                        export_compile: ec,
                        export_runtime: er,
                    };
                    let entry = states.entry(next_state.clone()).or_default();
                    let improved = entry.join_from(&derived);
                    if derived.max_rank() > 0 {
                        min_depth_by_mod
                            .entry(next_state.module_id.clone())
                            .and_modify(|d| *d = (*d).min(next_depth))
                            .or_insert(next_depth);
                    }
                    if improved && (derived.export_compile > 0 || derived.export_runtime > 0) {
                        let nf = next_frontier.entry(next_state).or_default();
                        nf.join_from(&derived);
                    }
                }
                if budget_limited {
                    break;
                }
            }
            if budget_limited {
                break;
            }
            frontier = next_frontier;
            depth = depth.saturating_add(1);
        }

    BlastPropagation {
        states,
        min_depth_by_mod,
        compile_abi_mods,
        runtime_mods,
        test_codegen_buckets,
        budget_limited,
        depth_limited,
        has_variant_unverified,
        has_unknown_dep_role,
        has_unknown_applicability,
    }
}

fn load_module_labels(tx: &Connection) -> Result<BTreeMap<String, String>, QueryError> {
    let mut stmt = tx
        .prepare("SELECT id, label FROM nodes WHERE kind = 'module'")
        .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
        .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
    let mut labels = BTreeMap::new();
    for r in rows {
        let (id, label) = r.map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
        labels.insert(id, label);
    }
    Ok(labels)
}

fn resolved_blast_item(
    module_id: &str,
    bucket: &str,
    rk: u8,
    depth: u32,
    st: &BlastState,
    module_labels: &BTreeMap<String, String>,
) -> KeyedItem<BlastRadiusItem> {
    blast_keyed_item(
        BlastRadiusItem {
            module_id: module_id.to_string(),
            module_path: module_labels.get(module_id).cloned(),
            component_kind: st.component_kind.clone(),
            variant_scope: st.variant_scope_string(),
            bucket: bucket.to_string(),
            depth,
            knowledge: rank_to_knowledge(rk),
            truth_boundary: "static_declarations_only".to_string(),
        },
        String::new(),
    )
}

fn materialize_blast_items(
    section: &str,
    compile_abi_mods: &BTreeMap<String, (u8, u32, BlastState)>,
    runtime_mods: &BTreeMap<String, (u8, u32, BlastState)>,
    test_codegen_buckets: &BTreeMap<String, BTreeMap<String, (u8, u32, BlastState)>>,
    unresolved_items: Vec<(String, BlastRadiusItem)>,
    module_labels: &BTreeMap<String, String>,
) -> Vec<KeyedItem<BlastRadiusItem>> {
    match section {
        "summary" => Vec::new(),
        "compile_abi_impact" | "compile_classpath" => compile_abi_mods
            .iter()
            .map(|(m, (rk, d, st))| resolved_blast_item(m, "compile_abi_impact", *rk, *d, st, module_labels))
            .collect(),
        "runtime_impact" | "runtime_classpath" => runtime_mods
            .iter()
            .map(|(m, (rk, d, st))| resolved_blast_item(m, "runtime_impact", *rk, *d, st, module_labels))
            .collect(),
        "test_codegen_impact" => test_codegen_buckets
            .iter()
            .flat_map(|(bucket, mods)| {
                mods.iter().map(move |(m, (rk, d, st))| resolved_blast_item(m, bucket, *rk, *d, st, module_labels))
            })
            .collect(),
        "unresolved" => unresolved_items
            .into_iter()
            .map(|(edge_id, item)| blast_keyed_item(item, edge_id))
            .collect(),
        specific => test_codegen_buckets
            .get(specific)
            .map(|mods| {
                mods.iter()
                    .map(|(m, (rk, d, st))| resolved_blast_item(m, specific, *rk, *d, st, module_labels))
                    .collect()
            })
            .unwrap_or_default(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct BlastState {
    module_id: String,
    component_kind: String,
    variant_dims: BTreeMap<String, String>,
}

impl BlastState {
    fn unverified_variant(&self) -> bool {
        self.variant_dims.contains_key("__unverified__")
    }

    fn variant_scope_string(&self) -> String {
        if self.unverified_variant() {
            "variant_unverified".to_string()
        } else {
            format_variant_dims(&self.variant_dims)
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ChannelRank {
    owner_compile: u8,
    owner_runtime: u8,
    export_compile: u8,
    export_runtime: u8,
}

impl ChannelRank {
    fn max_rank(&self) -> u8 {
        self.owner_compile
            .max(self.owner_runtime)
            .max(self.export_compile)
            .max(self.export_runtime)
    }

    fn join_from(&mut self, other: &Self) -> bool {
        let mut changed = false;
        if other.owner_compile > self.owner_compile {
            self.owner_compile = other.owner_compile;
            changed = true;
        }
        if other.owner_runtime > self.owner_runtime {
            self.owner_runtime = other.owner_runtime;
            changed = true;
        }
        if other.export_compile > self.export_compile {
            self.export_compile = other.export_compile;
            changed = true;
        }
        if other.export_runtime > self.export_runtime {
            self.export_runtime = other.export_runtime;
            changed = true;
        }
        changed
    }
}

struct BlastEdge {
    consumer_module: String,
    component_kind: String,
    dep_role: String,
    applicability: EdgeApplicability,
    knowledge: Knowledge,
}

struct UnresolvedEdgeInfo {
    edge_id: String,
    from_id: String,
    to_id: String,
    reason_code: String,
}

struct RoleMatrix {
    owner_compile: bool,
    owner_runtime: bool,
    export_compile: bool,
    export_runtime: bool,
}

fn blast_keyed_item(item: BlastRadiusItem, tie_id: String) -> KeyedItem<BlastRadiusItem> {
    let cursor_key = vec![
        CursorValue::Int(0),
        CursorValue::Text(item.bucket.clone()),
        CursorValue::Text(item.module_id.clone()),
        CursorValue::Text(item.component_kind.clone()),
        CursorValue::Text(item.variant_scope.clone()),
        CursorValue::Text(tie_id),
    ];
    KeyedItem { item, cursor_key }
}

/// Transfer matrix jointly accounting for `component_kind` and `dep_role`.
/// Non-`main` component kinds NEVER export onto production `export_compile`/`export_runtime` channels!
fn dep_transfer_matrix(component_kind: &str, role: &str) -> RoleMatrix {
    if component_kind != "main" {
        return RoleMatrix {
            owner_compile: false,
            owner_runtime: false,
            export_compile: false,
            export_runtime: false,
        };
    }
    match role {
        "api" => RoleMatrix {
            owner_compile: true,
            owner_runtime: true,
            export_compile: true,
            export_runtime: true,
        },
        "implementation" => RoleMatrix {
            owner_compile: true,
            owner_runtime: true,
            export_compile: false,
            export_runtime: true,
        },
        "compile_only_api" => RoleMatrix {
            owner_compile: true,
            owner_runtime: false,
            export_compile: true,
            export_runtime: false,
        },
        "compile_only" => RoleMatrix {
            owner_compile: true,
            owner_runtime: false,
            export_compile: false,
            export_runtime: false,
        },
        "runtime_only" => RoleMatrix {
            owner_compile: false,
            owner_runtime: true,
            export_compile: false,
            export_runtime: true,
        },
        _ => RoleMatrix {
            owner_compile: false,
            owner_runtime: false,
            export_compile: false,
            export_runtime: false,
        },
    }
}

fn test_codegen_bucket(component_kind: &str, dep_role: &str) -> Option<&'static str> {
    match dep_role {
        "processor" => return Some("processor"),
        "lint_checks" | "lint_publish" | "ktlint_ruleset" | "detekt_plugins" => {
            return Some("lint");
        }
        "baseline_profile" => return Some("baseline_profile"),
        "android_test_util" => return Some("android_test"),
        _ => {}
    }
    match component_kind {
        "unit_test" => Some("unit_test"),
        "android_test" => Some("android_test"),
        "test_fixtures" => Some("test_fixtures"),
        "screenshot_test" => Some("screenshot_test"),
        "lint" => Some("lint"),
        "baseline_profile" => Some("baseline_profile"),
        _ => None,
    }
}

pub(super) fn is_test_component_kind(kind: &str) -> bool {
    matches!(
        kind,
        "unit_test" | "android_test" | "test_fixtures" | "screenshot_test" | "baseline_profile"
    )
}

fn knowledge_rank(k: Knowledge) -> u8 {
    match k {
        Knowledge::Declared | Knowledge::Derived => 2,
        Knowledge::Heuristic | Knowledge::Unresolved => 1,
    }
}

fn rank_to_knowledge(rank: u8) -> Knowledge {
    if rank >= 2 {
        Knowledge::Derived
    } else {
        Knowledge::Heuristic
    }
}

fn record_best(
    map: &mut BTreeMap<String, (u8, u32, BlastState)>,
    module_id: &str,
    rank: u8,
    depth: u32,
    state: &BlastState,
) {
    match map.get_mut(module_id) {
        Some(existing) => {
            let better = rank > existing.0
                || (rank == existing.0 && depth < existing.1)
                || (rank == existing.0
                    && depth == existing.1
                    && (
                        state.unverified_variant(),
                        state.variant_dims.len(),
                        state,
                    ) < (
                        existing.2.unverified_variant(),
                        existing.2.variant_dims.len(),
                        &existing.2,
                    ));
            if better {
                *existing = (rank, depth, state.clone());
            }
        }
        None => {
            map.insert(module_id.to_string(), (rank, depth, state.clone()));
        }
    }
}

// --- Trace BFS helpers (O49 two-pass) ---

