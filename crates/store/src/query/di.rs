//! Dependency-injection binding lookup query engine (`find_di_binding`).

use std::collections::{BTreeMap, BTreeSet};

use analysis::contracts::parse_json_no_dup_keys;
use analysis::model::di::{BindingFamily, DiBindingKind, Purpose};
use analysis::provenance::{Knowledge, Span};
use analysis::source::RepoPath;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use super::{
    Completeness, CursorKind, CursorValue, IndexedPage, KeyedItem, LimitationCount, QueryEngine,
    QueryError, cmp_cursor_tuples, decode_cursor, hash_params, matches_module_ref, paginate_keyed,
    parse_binding_family, parse_knowledge, parse_purpose, validate_cursor_binding, validate_limit,
};
use crate::schema::map_sqlite_error;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupOutcome {
    Unique,
    Multiple,
    Missing,
    Indeterminate,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiCoverage {
    pub kotlin_bindings: String,
    pub java_bindings: String,
    pub java_consumers: String,
    pub koin_delegated_injection: String,
    pub koin_compose_injection: String,
    pub koin_service_locators: String,
    pub single_of_deps: String,
    pub variant_selection: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FindDiBindingRequest {
    pub type_query: String,
    pub match_mode: String,
    pub qualifier_filter: Option<String>,
    pub build_id: Option<String>,
    pub gradle_project: Option<String>,
    pub source_set: Option<String>,
    pub family: Option<BindingFamily>,
    pub include_tests: bool,
    pub include_multibindings: bool,
    pub include_unresolved: bool,
    pub limit: usize,
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiBindingItem {
    pub reg_id: String,
    pub family: BindingFamily,
    pub binding_kind: String,
    pub declared_type: String,
    pub qualifier_key: String,
    pub purpose: Purpose,
    pub source_set: String,
    pub knowledge: Knowledge,
    pub path: RepoPath,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FindDiBindingResponse {
    pub lookup_outcome: LookupOutcome,
    pub distinct_match_count: usize,
    pub possible_match_count: usize,
    pub blocker_count: usize,
    pub excluded_test_count: usize,
    pub coverage: DiCoverage,
    pub page: IndexedPage<DiBindingItem>,
}

// --- 3. room_schema_diff DTOs ---

impl FindDiBindingRequest {
    /// Computes the canonical `effective_params_hash` bound into `find_di_binding` cursors.
    pub fn cursor_params_hash(&self) -> Result<[u8; 32], QueryError> {
        let effective_mode = validate_di_type_query(&self.type_query, &self.match_mode)
            .map_err(|msg| QueryError::InvalidInput(msg.to_string()))?;
        self.cursor_params_hash_with_mode(effective_mode)
    }

    fn cursor_params_hash_with_mode(&self, effective_mode: &str) -> Result<[u8; 32], QueryError> {
        hash_params(&serde_json::json!({
            "type_query": self.type_query,
            "match_mode": effective_mode,
            "qualifier_filter": self.qualifier_filter,
            "build_id": self.build_id,
            "gradle_project": self.gradle_project,
            "source_set": self.source_set,
            "family": self.family,
            "include_tests": self.include_tests,
            "include_multibindings": self.include_multibindings,
            "include_unresolved": self.include_unresolved,
        }))
    }
}

impl QueryEngine {
    /// 2. `find_di_binding` — Hilt/Dagger/JSR-330 + Metro + Koin lookup with `COUNT(DISTINCT reg_id)`
    ///    cardinality, `include_tests: false` default, and `COLLATE BINARY` keyset pagination.
    pub fn find_di_binding(
        &self,
        req: &FindDiBindingRequest,
    ) -> Result<FindDiBindingResponse, QueryError> {
        let limit = validate_limit(req.limit)?;
        let effective_mode = validate_di_type_query(&req.type_query, &req.match_mode)
            .map_err(|msg| QueryError::InvalidInput(msg.to_string()))?;
        let params_hash = req.cursor_params_hash_with_mode(effective_mode)?;

        self.with_read_tx(|conn, meta| {
            let incoming_cursor = if let Some(ref raw) = req.cursor {
                let decoded = decode_cursor(raw)?;
                validate_cursor_binding(
                    &decoded,
                    &meta.identity,
                    "find_di_binding",
                    params_hash,
                    None,
                    &[CursorKind::Text, CursorKind::Text],
                )?;
                Some(decoded.sort_tuple)
            } else {
                None
            };

            // Count distinct registrations and test exclusions across all matching exposures.
            let mut stmt = conn
                .prepare(
                    "SELECT b.node_id, b.binding_family, b.binding_kind, b.purpose, b.source_set,
                            b.build_id, b.gradle_project_id, b.multibinding_kind,
                            x.type_lookup_key, x.declared_type, x.qualifier_key,
                            x.declared_qualifier_json, x.is_primary,
                            n.knowledge, e.knowledge, sn.knowledge,
                            (SELECT f.path FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.line FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.col FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.end_line FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.end_col FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1)
                     FROM di_exposes x
                     JOIN di_bindings b ON b.node_id = x.reg_id
                     JOIN nodes n ON n.id = b.node_id
                     JOIN edges e ON e.id = x.edge_id
                     JOIN nodes sn ON sn.id = x.service_id
                     ORDER BY b.source_set COLLATE BINARY ASC,
                              b.node_id COLLATE BINARY ASC,
                              x.is_primary DESC,
                              x.edge_id COLLATE BINARY ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;

            let mut matched_by_reg: BTreeMap<String, DiBindingItem> = BTreeMap::new();
            let mut excluded_test_regs: BTreeSet<String> = BTreeSet::new();
            let mut unknown_purpose_regs: BTreeSet<String> = BTreeSet::new();

            let mut rows = stmt
                .query([])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let reg_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let family_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let binding_kind_str: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let binding_kind = DiBindingKind::from_db_str(&binding_kind_str).ok_or_else(|| {
                    QueryError::CorruptIndex(format!("unknown binding_kind '{binding_kind_str}'"))
                })?;
                let purpose_str: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let source_set: String = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let build_id: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let gradle_project_id: Option<String> = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let multibinding_kind: Option<String> = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let type_lookup_key: String = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let declared_type: String = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let qualifier_key: String = r.get(10).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let declared_qualifier_json: String = r.get(11).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let _is_primary: i64 = r.get(12).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let binding_kn_str: String = r.get(13).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let edge_kn_str: String = r.get(14).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let svc_kn_str: String = r.get(15).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let path_opt: Option<String> = r.get(16).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let line_opt: Option<i64> = r.get(17).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let col_opt: Option<i64> = r.get(18).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let end_line_opt: Option<i64> = r.get(19).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let end_col_opt: Option<i64> = r.get(20).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                let is_unresolved_type = type_lookup_key == "<unresolved>"
                    || type_lookup_key.starts_with("alias:")
                    || type_lookup_key.starts_with("alias_generic:")
                    || type_lookup_key.starts_with("alias_cycle:")
                    || type_lookup_key.starts_with("alias_budget:")
                    || type_lookup_key.starts_with("typeparam:");
                if !is_unresolved_type
                    && !matches_di_type(&req.type_query, effective_mode, &type_lookup_key, &declared_type)
                {
                    continue;
                }
                // Preserve unresolved qualifiers through qualifier_filter as blocker candidates
                // so qualified lookups NEVER falsely return Missing!
                let is_unresolved_qualifier = qualifier_key.starts_with("unresolved:");
                if let Some(ref qf) = req.qualifier_filter
                    && !is_unresolved_qualifier
                    && !matches_di_qualifier_exact(&qualifier_key, &declared_qualifier_json, qf)?
                {
                    continue;
                }
                if let Some(ref bid) = req.build_id
                    && build_id != *bid
                {
                    continue;
                }
                if let Some(ref gp) = req.gradle_project
                    && !gradle_project_id
                        .as_deref()
                        .is_some_and(|id| matches_module_ref(id, gp))
                {
                    continue;
                }
                if let Some(ref ss) = req.source_set
                    && source_set != *ss
                {
                    continue;
                }
                let family = parse_binding_family(&family_str)?;
                if let Some(req_fam) = req.family
                    && family != req_fam
                {
                    continue;
                }
                if !req.include_multibindings && multibinding_kind.is_some() {
                    continue;
                }

                let purpose = parse_purpose(&purpose_str)?;
                let is_test = matches!(
                    purpose,
                    Purpose::Test | Purpose::TestSupport | Purpose::TestReplacement
                );
                if is_test && !req.include_tests {
                    excluded_test_regs.insert(reg_id);
                    continue;
                }
                if purpose == Purpose::Unknown {
                    unknown_purpose_regs.insert(reg_id.clone());
                }

                let binding_kn = parse_knowledge(&binding_kn_str)?;
                let edge_kn = parse_knowledge(&edge_kn_str)?;
                let svc_kn = parse_knowledge(&svc_kn_str)?;
                // `di/resolve.rs` retains best-case knowledge on shared `di_service` key nodes,
                // so unrelated test/wildcard consumers cannot poison exact production bindings,
                // while exact `Derived` vs `Declared` semantics stay intact.
                let exposure_kn = weakest_knowledge(weakest_knowledge(binding_kn, edge_kn), svc_kn);
                let effective_kn = if is_unresolved_qualifier || is_unresolved_type {
                    Knowledge::Unresolved
                } else {
                    exposure_kn
                };

                let path = match path_opt {
                    Some(p) => RepoPath::new_non_empty(p)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid DI path: {e}")))?,
                    None => {
                        return Err(QueryError::CorruptIndex(format!(
                            "DI binding '{reg_id}' missing node_evidence row"
                        )));
                    }
                };
                let span = Span::new(
                    u32::try_from(line_opt.ok_or_else(|| {
                        QueryError::CorruptIndex(format!("DI binding '{reg_id}' missing line"))
                    })?)
                    .map_err(|_| QueryError::CorruptIndex("DI line out of range".to_string()))?,
                    u32::try_from(col_opt.ok_or_else(|| {
                        QueryError::CorruptIndex(format!("DI binding '{reg_id}' missing col"))
                    })?)
                    .map_err(|_| QueryError::CorruptIndex("DI col out of range".to_string()))?,
                    end_line_opt
                        .map(u32::try_from)
                        .transpose()
                        .map_err(|_| {
                            QueryError::CorruptIndex("DI end_line out of range".to_string())
                        })?,
                    end_col_opt
                        .map(u32::try_from)
                        .transpose()
                        .map_err(|_| {
                            QueryError::CorruptIndex("DI end_col out of range".to_string())
                        })?,
                )
                .map_err(|e| QueryError::CorruptIndex(format!("invalid DI span: {e}")))?;

                matched_by_reg
                    .entry(reg_id.clone())
                    .and_modify(|existing| {
                        existing.knowledge = weakest_knowledge(existing.knowledge, effective_kn);
                    })
                    .or_insert(DiBindingItem {
                        reg_id,
                        family,
                        binding_kind: binding_kind.as_str().to_string(),
                        declared_type,
                        qualifier_key,
                        purpose,
                        source_set,
                        knowledge: effective_kn,
                        path,
                        span,
                    });
            }

            // Derive complete registration-level certainty counts directly from `matched_by_reg`
            // BEFORE applying the presentation filter so an earlier exact exposure can never stay
            // visible after a later exposure downgrades the registration to unresolved!
            let (mut distinct_match_count, mut heuristic_count, mut blocker_count) = (0usize, 0usize, 0usize);
            for item in matched_by_reg.values() {
                match item.knowledge {
                    Knowledge::Declared | Knowledge::Derived => distinct_match_count += 1,
                    Knowledge::Heuristic => heuristic_count += 1,
                    Knowledge::Unresolved => blocker_count += 1,
                }
            }
            if !req.include_unresolved {
                matched_by_reg.retain(|_, item| item.knowledge != Knowledge::Unresolved);
            }

            let mut keyed: Vec<KeyedItem<DiBindingItem>> = matched_by_reg
                .into_values()
                .map(|item| {
                    let cursor_key = vec![
                        CursorValue::Text(item.source_set.clone()),
                        CursorValue::Text(item.reg_id.clone()),
                    ];
                    KeyedItem { item, cursor_key }
                })
                .collect();
            keyed.sort_by(|a, b| cmp_cursor_tuples(&a.cursor_key, &b.cursor_key));

            let (page_items, has_more) =
                paginate_keyed(keyed, incoming_cursor.as_deref(), limit);

            // Inspect DI diagnostics BEFORE finalizing lookup_outcome so query-relevant
            // unresolved extraction failures prevent false Missing answers.
            let mut di_diag_count: usize = 0;
            let mut has_relevant_di_diag_blocker = false;
            {
                let mut dstmt = conn
                    .prepare(
                        "SELECT message_key, params_json, related_node_id, file_id
                         FROM diagnostics
                         WHERE domain = 'di'
                           AND reason_code IN ('AMBIGUOUS_BINDING','UNRESOLVED_SYMBOL','UNSUPPORTED_DSL','UNSUPPORTED_EXPRESSION')",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut drows = dstmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(dr) = drows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    di_diag_count += 1;
                    let message_key: String = dr.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let params_json: String = dr.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let related: Option<String> = dr.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let file_id: Option<i64> = dr.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    if is_di_diag_relevant(
                        conn,
                        &message_key,
                        &params_json,
                        related.as_deref(),
                        file_id,
                        req,
                        effective_mode,
                    )? {
                        has_relevant_di_diag_blocker = true;
                    }
                }
            }

            let possible_match_count = heuristic_count + blocker_count;
            let excluded_test_count = excluded_test_regs.len();

            // Decision order: proven Multiple > Indeterminate (blocker, heuristic-only, or
            // relevant unresolved DI diagnostic) > Unique > Missing.
            let lookup_outcome = if distinct_match_count >= 2 {
                LookupOutcome::Multiple
            } else if blocker_count > 0 || heuristic_count > 0 || has_relevant_di_diag_blocker {
                LookupOutcome::Indeterminate
            } else if distinct_match_count == 1 {
                LookupOutcome::Unique
            } else {
                LookupOutcome::Missing
            };

            let mut limitations = Vec::new();
            if excluded_test_count > 0 {
                limitations.push(LimitationCount {
                    code: "EXCLUDED_TEST_BINDINGS".to_string(),
                    count: excluded_test_count,
                });
            }
            if blocker_count > 0 {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_DI_BINDINGS".to_string(),
                    count: blocker_count,
                });
            }
            if !unknown_purpose_regs.is_empty() {
                limitations.push(LimitationCount {
                    code: "UNKNOWN_PURPOSE_BINDINGS".to_string(),
                    count: unknown_purpose_regs.len(),
                });
            }
            if di_diag_count > 0 {
                limitations.push(LimitationCount {
                    code: "DI_DOMAIN_DIAGNOSTICS".to_string(),
                    count: di_diag_count,
                });
            }

            let coverage = DiCoverage {
                kotlin_bindings: "supported".to_string(),
                java_bindings: "unsupported".to_string(),
                java_consumers: "unsupported_known_gaps".to_string(),
                koin_delegated_injection: "unsupported".to_string(),
                koin_compose_injection: "unsupported".to_string(),
                koin_service_locators: "partial".to_string(),
                single_of_deps: "partial".to_string(),
                variant_selection: "declaration_only".to_string(),
            };

            Ok(FindDiBindingResponse {
                lookup_outcome,
                distinct_match_count,
                possible_match_count,
                blocker_count,
                excluded_test_count,
                coverage,
                page: IndexedPage {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: "partial".to_string(),
                        search: "complete".to_string(),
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

pub(super) fn raw_classifier(type_name: &str) -> String {
    analysis::di::normalize_di_classifier(type_name)
}

pub(super) fn matches_di_type(query: &str, mode: &str, type_lookup_key: &str, declared_type: &str) -> bool {
    let raw_lookup = raw_classifier(type_lookup_key);
    if mode == "exact_fqn" {
        // Match strictly against the resolved nominal classifier identity so unqualified
        // declared spellings (e.g. `Repository<User>` for `example.Repository<app.User>`)
        // never falsely match an explicit `exact_fqn` query, while genuine default-package
        // bindings (`type_lookup_key = "Repo"`) still match.
        raw_lookup == query
    } else {
        let raw_decl = raw_classifier(declared_type);
        let simple_lookup = raw_lookup.rsplit('.').next().unwrap_or(raw_lookup.as_str());
        let simple_decl = raw_decl.rsplit('.').next().unwrap_or(raw_decl.as_str());
        simple_lookup == query || simple_decl == query
    }
}

fn weakest_knowledge(a: Knowledge, b: Knowledge) -> Knowledge {
    let rank = |k: Knowledge| match k {
        Knowledge::Unresolved => 0u8,
        Knowledge::Heuristic => 1,
        Knowledge::Derived => 2,
        Knowledge::Declared => 3,
    };
    if rank(a) <= rank(b) { a } else { b }
}

/// Exact bijective qualifier matching (never substring matching against encoded keys/args/reg_id!).
fn matches_di_qualifier_exact(
    qualifier_key: &str,
    declared_qualifier_json: &str,
    filter: &str,
) -> Result<bool, QueryError> {
    if qualifier_key == filter {
        return Ok(true);
    }
    if filter.starts_with("known:")
        || filter.starts_with("unresolved:")
        || filter == "absent"
    {
        return Ok(false);
    }
    let val = parse_json_no_dup_keys(declared_qualifier_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid declared_qualifier_json: {e}")))?;
    Ok(val.get("kind").and_then(|v| v.as_str()) == Some("known")
        && val.get("key").and_then(|v| v.as_str()) == Some(filter))
}

// --- Room reload helpers ---


fn is_di_diag_relevant(
    conn: &Connection,
    message_key: &str,
    params_json: &str,
    related_node_id: Option<&str>,
    file_id: Option<i64>,
    req: &FindDiBindingRequest,
    match_mode: &str,
) -> Result<bool, QueryError> {
    // Recognise real resolver blind-spot diagnostics that can hide bindings of the queried type.
    if matches!(
        message_key,
        "java_di_binding_unsupported" | "coverage_gap_java_di_bindings"
    ) {
        return Ok(matches!(req.family, None | Some(BindingFamily::Dagger)));
    }
    if matches!(
        message_key,
        "koin_custom_dsl" | "koin_unresolved_include" | "koin_unresolved_extension"
    ) {
        return Ok(matches!(req.family, None | Some(BindingFamily::Koin)));
    }
    if matches!(
        message_key,
        "metro_ambiguous_contributed_supertype"
            | "metro_unresolved_include"
            | "metro_unsupported_contribution"
    ) {
        return Ok(matches!(req.family, None | Some(BindingFamily::Metro)));
    }
    // 1. Check explicit classifier in params_json FIRST.
    //    - Explicit mismatch rejects immediately (prevents global unrelated poisoning).
    //    - Explicit match records `classifier_matched = true` and MUST STILL pass all
    //      known ownership/purpose/filter checks below!
    let mut classifier_matched = false;
    let val = parse_json_no_dup_keys(params_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid DI diagnostic params_json: {e}")))?;
    if let Some(obj) = val.as_object() {
        let mut saw_classifier = false;
        for key in ["type", "declared_type", "type_lookup_key", "symbol"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                saw_classifier = true;
                if matches_di_type(&req.type_query, match_mode, s, s) {
                    if !req.include_tests
                        && matches!(
                            obj.get("purpose").and_then(|v| v.as_str()),
                            Some("test" | "test_support" | "test_replacement")
                        )
                    {
                        return Ok(false);
                    }
                    if let Some(ref ss) = req.source_set
                        && let Some(dss) = obj.get("source_set").and_then(|v| v.as_str())
                        && dss != ss
                    {
                        return Ok(false);
                    }
                    classifier_matched = true;
                }
            }
        }
        if saw_classifier && !classifier_matched {
            return Ok(false);
        }
    }

    // 2. If related_node_id references a DI binding, enforce ALL ownership & exposure filters.
    if let Some(nid) = related_node_id {
        let binding_row: Option<(String, String, String, Option<String>, String)> = conn
            .query_row(
                "SELECT binding_family, purpose, build_id, gradle_project_id, source_set
                 FROM di_bindings WHERE node_id = ?1",
                [nid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        if let Some((fam_str, purpose_str, build_id, gp_id, source_set)) = binding_row {
            let purpose = parse_purpose(&purpose_str)?;
            if !req.include_tests
                && matches!(
                    purpose,
                    Purpose::Test | Purpose::TestSupport | Purpose::TestReplacement
                )
            {
                return Ok(false);
            }
            if let Some(ref bid) = req.build_id
                && build_id != *bid
            {
                return Ok(false);
            }
            if let Some(ref gp) = req.gradle_project
                && !gp_id.as_deref().is_some_and(|id| matches_module_ref(id, gp))
            {
                return Ok(false);
            }
            if let Some(ref ss) = req.source_set
                && source_set != *ss
            {
                return Ok(false);
            }
            let fam = parse_binding_family(&fam_str)?;
            if let Some(req_fam) = req.family
                && fam != req_fam
            {
                return Ok(false);
            }
            if classifier_matched {
                return Ok(true);
            }
            let mut stmt = conn
                .prepare("SELECT type_lookup_key, declared_type FROM di_exposes WHERE reg_id = ?1")
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let rows = stmt
                .query_map([nid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut had_exposure = false;
            for row in rows {
                had_exposure = true;
                let (tlk, dt) = row.map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                if matches_di_type(&req.type_query, match_mode, &tlk, &dt) {
                    return Ok(true);
                }
            }
            return Ok(!had_exposure);
        }
    }

    if classifier_matched {
        return Ok(true);
    }

    // 3. Truly unscoped global diagnostic (no classifier, no file, no binding node).
    Ok(related_node_id.is_none() && file_id.is_none())
}

fn is_valid_nominal_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

/// Validates a nominal DI type query and resolves the effective match mode (`exact_fqn` or
/// `simple_name`). Shared identically by `store::query`, CLI validation, and MCP validation.
pub fn validate_di_type_query(query: &str, match_mode: &str) -> Result<&'static str, &'static str> {
    let effective_mode = match match_mode {
        "auto" => {
            if query.contains('.') {
                "exact_fqn"
            } else {
                "simple_name"
            }
        }
        "exact_fqn" => "exact_fqn",
        "simple_name" => "simple_name",
        _ => return Err("unsupported match_mode"),
    };
    if query.is_empty() || query.trim() != query {
        return Err("type must be non-empty without leading or trailing whitespace");
    }
    if query.contains('<') || query.contains('>') {
        return Err("generic type syntax is not supported; pass a nominal type name");
    }
    if !query.split('.').all(is_valid_nominal_segment) {
        return Err("type must be a literal unescaped nominal identifier or dot-qualified name");
    }
    if match_mode == "simple_name" && query.contains('.') {
        return Err("simple_name match_mode does not accept qualified names containing '.'");
    }
    Ok(effective_mode)
}
