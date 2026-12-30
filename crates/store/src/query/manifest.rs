//! Pre-merger `AndroidManifest.xml` entrypoint query engine (`manifest_entrypoints`).

use std::collections::{BTreeMap, BTreeSet};

use analysis::id::{ManifestComponentId, ManifestIntentFilterId};
use analysis::model::manifest::{
    DataElement, ExportedState, IntentFilter, ManifestComponentKind, MergerDirectives,
    SourceSetRegistration, UriRelativeFilterGroup, interpret_exported, is_launcher_only,
};
use analysis::provenance::Span;
use analysis::source::RepoPath;
use serde::{Deserialize, Serialize};

use super::{
    Completeness, CursorKind, CursorValue, IndexedPage, KeyedItem, LimitationCount, QueryEngine,
    QueryError, cmp_cursor_tuples, decode_cursor, hash_params, matches_module_ref,
    opt_str_to_attr, paginate_keyed, parse_bool_decl, parse_component_kind, parse_merger_action,
    parse_parent_directive, validate_cursor_binding, validate_limit,
};
use crate::schema::map_sqlite_error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestEntrypointsRequest {
    pub view: String,
    pub component_id: Option<ManifestComponentId>,
    pub module: Option<String>,
    pub source_set: Option<String>,
    pub component_kind: Option<ManifestComponentKind>,
    pub exported_only: bool,
    pub action: Option<String>,
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub mime_type: Option<String>,
    pub path_prefix: Option<String>,
    pub permission: Option<String>,
    pub include_unresolved: bool,
    pub limit: usize,
    pub cursor: Option<String>,
}

/// Tagged row distinguishing `view: "components"` from `view: "intent_filters"`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "row_kind", rename_all = "snake_case")]
pub enum ManifestEntrypointItem {
    Component {
        component_id: ManifestComponentId,
        manifest_path: RepoPath,
        component_kind: ManifestComponentKind,
        declared_name: String,
        resolved_fqcn: Option<String>,
        exported_state: ExportedState,
        launcher_only: bool,
        intent_filter_count: usize,
        span: Span,
    },
    IntentFilter {
        filter_id: ManifestIntentFilterId,
        component_id: ManifestComponentId,
        ordinal: u32,
        manifest_path: RepoPath,
        filter: Box<IntentFilter>,
        span: Span,
    },
}

// --- 5. trace_dependency_path DTOs ---

impl ManifestEntrypointsRequest {
    /// Computes the canonical `effective_params_hash` bound into `manifest_entrypoints` cursors.
    pub fn cursor_params_hash(&self) -> Result<[u8; 32], QueryError> {
        hash_params(&serde_json::json!({
            "view": self.view,
            "component_id": self.component_id,
            "module": self.module,
            "source_set": self.source_set,
            "component_kind": self.component_kind,
            "exported_only": self.exported_only,
            "action": self.action,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "mime_type": self.mime_type,
            "path_prefix": self.path_prefix,
            "permission": self.permission,
            "include_unresolved": self.include_unresolved,
        }))
    }
}

impl QueryEngine {
    /// 4. `manifest_entrypoints` — paired `(module, source_set)` matching, same-filter multi-`<data>`
    ///    authority-preserving matching, query-time `interpret_exported`, and keyset cursor pagination.
    pub fn manifest_entrypoints(
        &self,
        req: &ManifestEntrypointsRequest,
    ) -> Result<IndexedPage<ManifestEntrypointItem>, QueryError> {
        let limit = validate_limit(req.limit)?;
        if !matches!(req.view.as_str(), "components" | "intent_filters") {
            return Err(QueryError::InvalidInput(format!(
                "unsupported view '{}'; expected 'components' or 'intent_filters'",
                req.view
            )));
        }

        let params_hash = req.cursor_params_hash()?;

        let expected_kinds: &[CursorKind] = if req.view == "components" {
            &[CursorKind::NonNullMarker, CursorKind::Text, CursorKind::Text]
        } else {
            &[
                CursorKind::NonNullMarker,
                CursorKind::Text,
                CursorKind::Int,
                CursorKind::Text,
            ]
        };

        self.with_read_tx(|conn, meta| {
            let incoming_cursor = if let Some(ref raw) = req.cursor {
                let decoded = decode_cursor(raw)?;
                validate_cursor_binding(
                    &decoded,
                    &meta.identity,
                    "manifest_entrypoints",
                    params_hash,
                    None,
                    expected_kinds,
                )?;
                Some(decoded.sort_tuple)
            } else {
                None
            };

            let has_filter_criteria = req.action.is_some()
                || req.scheme.is_some()
                || req.host.is_some()
                || req.port.is_some()
                || req.mime_type.is_some()
                || req.path_prefix.is_some();

            // Load manifest files & paired source-set registrations.
            let mut manifest_files: BTreeMap<String, ManifestFileInfo> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT node_id, path, registered_source_sets_json, has_unresolved_source_set_config
                         FROM manifest_files",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let nid: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let path_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let regs_json: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let has_unresolved_ss: i64 = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let regs: Vec<SourceSetRegistration> = serde_json::from_str(&regs_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid registered_source_sets_json: {e}")))?;
                    let path = RepoPath::new_non_empty(path_str)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid manifest path: {e}")))?;
                    manifest_files.insert(
                        nid,
                        ManifestFileInfo {
                            path,
                            registered_source_sets: regs,
                            has_unresolved_source_set_config: has_unresolved_ss != 0,
                        },
                    );
                }
            }

            // Load intent filters keyed by component_id.
            let mut filters_by_comp: BTreeMap<String, Vec<LoadedFilter>> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT f.node_id, f.component_id, f.ordinal, f.auto_verify,
                                f.priority_raw, f.order_raw, f.actions_json, f.categories_json,
                                f.data_json, f.relative_filter_groups_json, f.merger_json,
                                n.semantic_json,
                                (SELECT ne.line FROM node_evidence ne WHERE ne.node_id = f.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                                (SELECT ne.col FROM node_evidence ne WHERE ne.node_id = f.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                                (SELECT ne.end_line FROM node_evidence ne WHERE ne.node_id = f.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                                (SELECT ne.end_col FROM node_evidence ne WHERE ne.node_id = f.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1)
                         FROM manifest_intent_filters f
                         JOIN nodes n ON n.id = f.node_id
                         ORDER BY f.component_id COLLATE BINARY ASC, f.ordinal ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let fid_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let comp_id: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let ordinal_i64: i64 = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let auto_verify_str: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let priority_raw: Option<String> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let order_raw: Option<String> = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let actions_json: String = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let categories_json: String = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let data_json: String = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let rfg_json: String = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let merger_json: String = r.get(10).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let sem_json: String = r.get(11).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let line: Option<i64> = r.get(12).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let col: Option<i64> = r.get(13).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let end_line: Option<i64> = r.get(14).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let end_col: Option<i64> = r.get(15).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    let actions: Vec<String> = serde_json::from_str(&actions_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid actions_json: {e}")))?;
                    let categories: Vec<String> = serde_json::from_str(&categories_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid categories_json: {e}")))?;
                    let data: Vec<DataElement> = serde_json::from_str(&data_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid data_json: {e}")))?;
                    let relative_filter_groups: Vec<UriRelativeFilterGroup> =
                        serde_json::from_str(&rfg_json).map_err(|e| {
                            QueryError::CorruptIndex(format!("invalid relative_filter_groups_json: {e}"))
                        })?;
                    let merger: MergerDirectives = serde_json::from_str(&merger_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid merger_json: {e}")))?;
                    let span = Span::new(
                        u32::try_from(line.ok_or_else(|| {
                            QueryError::CorruptIndex(format!(
                                "intent filter '{fid_str}' missing node_evidence row"
                            ))
                        })?)
                        .map_err(|_| QueryError::CorruptIndex("filter line out of range".to_string()))?,
                        u32::try_from(col.ok_or_else(|| {
                            QueryError::CorruptIndex(format!(
                                "intent filter '{fid_str}' missing node_evidence col"
                            ))
                        })?)
                        .map_err(|_| QueryError::CorruptIndex("filter col out of range".to_string()))?,
                        end_line
                            .map(u32::try_from)
                            .transpose()
                            .map_err(|_| {
                                QueryError::CorruptIndex(
                                    "filter end_line out of range".to_string(),
                                )
                            })?,
                        end_col
                            .map(u32::try_from)
                            .transpose()
                            .map_err(|_| {
                                QueryError::CorruptIndex("filter end_col out of range".to_string())
                            })?,
                    )
                    .map_err(|e| QueryError::CorruptIndex(format!("invalid filter span: {e}")))?;

                    let lossless_filter = serde_json::from_str::<serde_json::Value>(&sem_json)
                        .ok()
                        .and_then(|v| v.get("filter").cloned())
                        .and_then(|fv| serde_json::from_value::<IntentFilter>(fv).ok());
                    let filter = lossless_filter.unwrap_or(IntentFilter {
                        actions,
                        categories,
                        auto_verify: parse_bool_decl(&auto_verify_str)?,
                        priority: opt_str_to_attr(priority_raw),
                        order: opt_str_to_attr(order_raw),
                        data,
                        relative_filter_groups,
                        merger,
                    });
                    let filter_id = ManifestIntentFilterId::from_raw(fid_str)
                        .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
                    let ordinal = u32::try_from(ordinal_i64)
                        .map_err(|_| QueryError::CorruptIndex("intent filter ordinal overflow".to_string()))?;
                    filters_by_comp.entry(comp_id).or_default().push(LoadedFilter {
                        filter_id,
                        ordinal,
                        filter,
                        span,
                    });
                }
            }

            let mut excluded_unresolved_exposure: usize = 0;
            let mut included_unresolved_exposure: usize = 0;
            let mut unresolved_source_set_manifests: BTreeSet<String> = BTreeSet::new();
            let mut keyed_items: Vec<KeyedItem<ManifestEntrypointItem>> = Vec::new();

            let mut comp_stmt = conn
                .prepare(
                    "SELECT c.node_id, c.manifest_file_id, c.component_kind, c.declared_name,
                            c.resolved_fqcn, c.declared_exported, c.merge_directive,
                            c.parent_directive, c.permission,
                            (SELECT ne.line FROM node_evidence ne WHERE ne.node_id = c.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.col FROM node_evidence ne WHERE ne.node_id = c.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.end_line FROM node_evidence ne WHERE ne.node_id = c.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.end_col FROM node_evidence ne WHERE ne.node_id = c.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1)
                     FROM manifest_components c
                     ORDER BY (c.component_kind IS NULL) ASC,
                              COALESCE(c.component_kind, '') COLLATE BINARY ASC,
                              c.node_id COLLATE BINARY ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut rows = comp_stmt
                .query([])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let comp_id_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mf_id: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let kind_str: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let declared_name: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let resolved_fqcn: Option<String> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let exported_str: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let merge_str: String = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let parent_str: Option<String> = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let permission: Option<String> = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let line: Option<i64> = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let col: Option<i64> = r.get(10).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let end_line: Option<i64> = r.get(11).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let end_col: Option<i64> = r.get(12).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                if let Some(ref req_cid) = req.component_id
                    && req_cid.as_str() != comp_id_str
                {
                    continue;
                }
                let kind = parse_component_kind(&kind_str)?;
                if let Some(req_kind) = req.component_kind
                    && kind != req_kind
                {
                    continue;
                }
                let mf = manifest_files.get(&mf_id).ok_or_else(|| {
                    QueryError::CorruptIndex("manifest_component references missing manifest_file".to_string())
                })?;

                // Paired (module, source_set) tuple matching against registered_source_sets_json!
                if req.module.is_some() || req.source_set.is_some() {
                    if mf.has_unresolved_source_set_config {
                        unresolved_source_set_manifests.insert(mf_id.clone());
                    }
                    if !matches_paired_source_set(
                        &mf.registered_source_sets,
                        req.module.as_deref(),
                        req.source_set.as_deref(),
                    ) {
                        continue;
                    }
                }
                if let Some(ref req_perm) = req.permission
                    && permission.as_deref() != Some(req_perm.as_str())
                {
                    continue;
                }

                let comp_filters = filters_by_comp.get(&comp_id_str).map(Vec::as_slice).unwrap_or(&[]);
                let matching_filters: Vec<&LoadedFilter> = if has_filter_criteria {
                    comp_filters
                        .iter()
                        .filter(|lf| filter_matches(&lf.filter, req))
                        .collect()
                } else {
                    comp_filters.iter().collect()
                };
                // Apply action/data/view filter matching BEFORE counting unresolved exposure
                // exclusions so unrelated or 0-filter components never pollute completeness!
                if (has_filter_criteria || req.view == "intent_filters")
                    && matching_filters.is_empty()
                {
                    continue;
                }

                let raw_filters: Vec<IntentFilter> =
                    comp_filters.iter().map(|lf| lf.filter.clone()).collect();
                let exported_decl = parse_bool_decl(&exported_str)?;
                let merge_action = parse_merger_action(&merge_str)?;
                let parent_dir = parent_str
                    .as_deref()
                    .map(parse_parent_directive)
                    .transpose()?;
                let exported_state = interpret_exported(
                    &exported_decl,
                    kind,
                    comp_filters.len(),
                    &merge_action,
                    parent_dir,
                );

                let is_unresolved_exposure = matches!(
                    exported_state,
                    ExportedState::Resource
                        | ExportedState::Placeholder
                        | ExportedState::Invalid
                        | ExportedState::AbsentExplicitRequired
                        | ExportedState::AbsentProviderLegacyDefault
                        | ExportedState::Unknown
                );
                if req.exported_only {
                    match exported_state {
                        ExportedState::True => {}
                        _ if is_unresolved_exposure => {
                            excluded_unresolved_exposure += 1;
                            continue;
                        }
                        _ => continue,
                    }
                }
                if !req.include_unresolved && is_unresolved_exposure {
                    excluded_unresolved_exposure += 1;
                    continue;
                }
                if is_unresolved_exposure {
                    included_unresolved_exposure += 1;
                }

                let comp_id = ManifestComponentId::from_raw(comp_id_str.clone())
                    .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
                let comp_span = Span::new(
                    u32::try_from(line.ok_or_else(|| {
                        QueryError::CorruptIndex(format!(
                            "manifest component '{comp_id_str}' missing node_evidence row"
                        ))
                    })?)
                    .map_err(|_| QueryError::CorruptIndex("component line out of range".to_string()))?,
                    u32::try_from(col.ok_or_else(|| {
                        QueryError::CorruptIndex(format!(
                            "manifest component '{comp_id_str}' missing node_evidence col"
                        ))
                    })?)
                    .map_err(|_| QueryError::CorruptIndex("component col out of range".to_string()))?,
                    end_line
                        .map(u32::try_from)
                        .transpose()
                        .map_err(|_| {
                            QueryError::CorruptIndex("component end_line out of range".to_string())
                        })?,
                    end_col
                        .map(u32::try_from)
                        .transpose()
                        .map_err(|_| {
                            QueryError::CorruptIndex("component end_col out of range".to_string())
                        })?,
                )
                .map_err(|e| QueryError::CorruptIndex(format!("invalid component span: {e}")))?;

                if req.view == "components" {
                    let launcher_only = is_launcher_only(&raw_filters);
                    let cursor_key = vec![
                        CursorValue::Int(0),
                        CursorValue::Text(kind.as_str().to_string()),
                        CursorValue::Text(comp_id_str),
                    ];
                    keyed_items.push(KeyedItem {
                        item: ManifestEntrypointItem::Component {
                            component_id: comp_id,
                            manifest_path: mf.path.clone(),
                            component_kind: kind,
                            declared_name,
                            resolved_fqcn,
                            exported_state,
                            launcher_only,
                            intent_filter_count: comp_filters.len(),
                            span: comp_span,
                        },
                        cursor_key,
                    });
                } else {
                    for lf in matching_filters {
                        let cursor_key = vec![
                            CursorValue::Int(0),
                            CursorValue::Text(comp_id_str.clone()),
                            CursorValue::Int(i64::from(lf.ordinal)),
                            CursorValue::Text(lf.filter_id.as_str().to_string()),
                        ];
                        keyed_items.push(KeyedItem {
                            item: ManifestEntrypointItem::IntentFilter {
                                filter_id: lf.filter_id.clone(),
                                component_id: comp_id.clone(),
                                ordinal: lf.ordinal,
                                manifest_path: mf.path.clone(),
                                filter: Box::new(lf.filter.clone()),
                                span: lf.span,
                            },
                            cursor_key,
                        });
                    }
                }
            }

            keyed_items.sort_by(|a, b| cmp_cursor_tuples(&a.cursor_key, &b.cursor_key));
            let (page_items, has_more) =
                paginate_keyed(keyed_items, incoming_cursor.as_deref(), limit);

            let mut limitations = Vec::new();
            if excluded_unresolved_exposure > 0 {
                limitations.push(LimitationCount {
                    code: "EXCLUDED_UNRESOLVED_EXPOSURE".to_string(),
                    count: excluded_unresolved_exposure,
                });
            }
            if included_unresolved_exposure > 0 {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_EXPOSURE_INCLUDED".to_string(),
                    count: included_unresolved_exposure,
                });
            }
            if !unresolved_source_set_manifests.is_empty() {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_SOURCE_SET_CONFIG".to_string(),
                    count: unresolved_source_set_manifests.len(),
                });
            }
            limitations.sort_by(|a, b| a.code.as_bytes().cmp(b.code.as_bytes()));

            let analysis_partial = excluded_unresolved_exposure > 0
                || included_unresolved_exposure > 0
                || !unresolved_source_set_manifests.is_empty();

            Ok(IndexedPage {
                meta: meta.to_public(),
                completeness: Completeness {
                    analysis: if analysis_partial {
                        "partial"
                    } else {
                        "complete"
                    }
                    .to_string(),
                    search: "complete".to_string(),
                    delivery: if has_more { "has_more" } else { "complete" }.to_string(),
                    limitations,
                },
                items: page_items,
                has_more_in_store: has_more,
            })
        })
    }

}

struct ManifestFileInfo {
    path: RepoPath,
    registered_source_sets: Vec<SourceSetRegistration>,
    has_unresolved_source_set_config: bool,
}

struct LoadedFilter {
    filter_id: ManifestIntentFilterId,
    ordinal: u32,
    filter: IntentFilter,
    span: Span,
}

fn matches_paired_source_set(
    regs: &[SourceSetRegistration],
    req_module: Option<&str>,
    req_source_set: Option<&str>,
) -> bool {
    regs.iter().any(|reg| {
        let mod_ok = match req_module {
            Some(m) => reg
                .owner_module_id
                .as_ref()
                .is_some_and(|id| matches_module_ref(id.as_str(), m)),
            None => true,
        };
        let ss_ok = match req_source_set {
            Some(ss) => reg.source_set_name == ss,
            None => true,
        };
        mod_ok && ss_ok
    })
}

/// Same-filter multi-`<data>` matching preserving host+port pairing and requiring an authority
/// for `path_prefix` checks. Never matches across sibling `<intent-filter>` elements.
fn filter_matches(filter: &IntentFilter, req: &ManifestEntrypointsRequest) -> bool {
    if let Some(ref action) = req.action
        && !filter.actions.iter().any(|a| a == action)
    {
        return false;
    }
    if let Some(ref scheme) = req.scheme
        && !filter
            .data
            .iter()
            .any(|d| d.scheme.as_deref() == Some(scheme.as_str()))
    {
        return false;
    }
    if req.host.is_some() || req.port.is_some() {
        let authority_match = filter.data.iter().any(|d| {
            let host_ok = match req.host.as_deref() {
                Some(h) => d.host.as_deref() == Some(h),
                None => true,
            };
            let port_ok = match req.port.as_deref() {
                Some(p) => d.port.as_deref() == Some(p),
                None => true,
            };
            host_ok && port_ok
        });
        if !authority_match {
            return false;
        }
    }
    if let Some(ref mime) = req.mime_type
        && !filter
            .data
            .iter()
            .any(|d| d.mime_type.as_deref() == Some(mime.as_str()))
    {
        return false;
    }
    if let Some(ref pp) = req.path_prefix {
        let has_authority = filter.data.iter().any(|d| d.host.is_some());
        if !has_authority {
            return false;
        }
        let data_matches = |d: &DataElement| {
            d.path_prefix
                .as_deref()
                .is_some_and(|p| p.starts_with(pp.as_str()) || pp.starts_with(p))
                || d.path
                    .as_deref()
                    .is_some_and(|p| p.starts_with(pp.as_str()))
        };
        let path_ok = filter.data.iter().any(data_matches)
            || filter.relative_filter_groups.iter().any(|g| {
                !matches!(
                    g.allow,
                    analysis::model::manifest::BooleanDeclaration::Literal { value: false }
                ) && g.data.iter().any(data_matches)
            });
        if !path_ok {
            return false;
        }
    }
    true
}

// --- Enum parse helpers ---

