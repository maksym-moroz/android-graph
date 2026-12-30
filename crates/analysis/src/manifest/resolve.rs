//! Phase B Manifest resolver: source-set attribution, namespace resolution, and canonical graph emission.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::contracts::{
    DomainKind, DomainOutput, DomainProjections, EdgeRecord, IntrinsicFile, NodeRecord,
    ParserKind, ResolutionOptions,
};
use crate::id::{
    DiagnosticId, EdgeId, ManifestComponentId, ManifestFileId, ManifestIntentFilterId,
    ManifestMergeDirectiveId, ModuleId, NodeId, PermissionId,
};
use crate::model::gradle::GradleContextFacts;
use crate::model::manifest::{
    BooleanDeclaration, ChildDirective, DataElement, IntentFilter, ManifestApplication,
    ManifestComponent, ManifestComponentKind, ManifestComponentProjection, ManifestFileFacts,
    ManifestFileProjection, ManifestNamespaceObservation, ManifestProjections,
    ManifestSrcFileObservation, ManifestUsesPermission, MergerDirectives, NamespaceEvidence,
    NamespaceResolution, ParentRemovalDirective, SourceSetRegistration,
    SourceSetRegistrationOrigin, StringAttribute,
};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, DiagnosticValue, Evidence,
    Knowledge, ReasonCode, Span,
};
use crate::source::{
    DeclaredPathKind, DeclaredResolutionOutcome, RepoInventory, RepoPath, ResolutionOutcome,
};

use super::xml::{contains_placeholder, has_merger_directives};

const MAX_GRAPH_EXPANSION_BYTES: usize = 16 * 1024 * 1024;

const KNOWN_CONVENTIONAL_SOURCE_SETS: &[&str] = &[
    "main",
    "androidMain",
    "debug",
    "release",
    "test",
    "androidTest",
    "androidUnitTest",
    "androidInstrumentedTest",
    "androidDeviceTest",
];

#[derive(Serialize)]
struct ManifestNodeSemantic<'a> {
    path: &'a str,
    physical_module_dir: Option<&'a str>,
    source_directory: Option<&'a str>,
    registered_source_sets: &'a [SourceSetRegistration],
    has_unresolved_source_set_config: bool,
    namespace: &'a NamespaceEvidence,
    application: Option<&'a ManifestApplication>,
    uses_permissions: &'a [ManifestUsesPermission],
    top_level_directives: &'a [ChildDirective],
}

#[derive(Serialize)]
struct ComponentNodeSemantic<'a> {
    manifest_path: &'a str,
    component_kind: &'a str,
    declared_name: &'a str,
    resolved_fqcn: Option<&'a str>,
    target_activity: Option<&'a str>,
    declared_exported: &'a BooleanDeclaration,
    declared_enabled: &'a BooleanDeclaration,
    permission: &'a StringAttribute,
    read_permission: &'a StringAttribute,
    write_permission: &'a StringAttribute,
    authorities: &'a [String],
    grant_uri_permissions: &'a BooleanDeclaration,
    merger: &'a MergerDirectives,
    parent_directive: Option<ParentRemovalDirective>,
    child_directives: &'a [ChildDirective],
}

#[derive(Serialize)]
struct IntentFilterNodeSemantic<'a> {
    ordinal: usize,
    filter: &'a IntentFilter,
}

#[derive(Serialize)]
struct PermissionNodeSemantic<'a> {
    name: &'a str,
    is_placeholder: bool,
    is_resource: bool,
    declaration_kinds: Vec<&'static str>,
}

#[derive(Serialize)]
struct MergeDirectiveNodeSemantic<'a> {
    element_kind: &'a str,
    element_name: Option<&'a str>,
    merger: &'a MergerDirectives,
}

#[derive(Serialize)]
struct DeclaresComponentEdgeSemantic {
    component_kind: &'static str,
}

#[derive(Serialize)]
struct AliasesActivityEdgeSemantic {
    match_basis: &'static str,
}

#[derive(Default)]
struct NormalizedNsContext {
    literals: BTreeSet<String>,
    any_dynamic_or_invalid: bool,
    has_any_obs: bool,
}

struct BuildScriptEntry<'a> {
    path: &'a RepoPath,
    src_files: &'a [ManifestSrcFileObservation],
    main_ns: NormalizedNsContext,
    test_ns: NormalizedNsContext,
}

impl<'a> BuildScriptEntry<'a> {
    fn from_facts(
        path: &'a RepoPath,
        namespaces: &[ManifestNamespaceObservation],
        src_files: &'a [ManifestSrcFileObservation],
    ) -> Self {
        let mut main_ns = NormalizedNsContext::default();
        let mut test_ns = NormalizedNsContext::default();
        for obs in namespaces {
            let slot = if obs.is_test_namespace {
                &mut test_ns
            } else {
                &mut main_ns
            };
            slot.has_any_obs = true;
            if obs.is_dynamic_or_conditional || obs.namespace.is_none() {
                slot.any_dynamic_or_invalid = true;
            } else if let Some(ns) = &obs.namespace {
                if is_valid_non_symbolic_package_name(ns) {
                    slot.literals.insert(ns.clone());
                } else {
                    slot.any_dynamic_or_invalid = true;
                }
            }
        }
        Self {
            path,
            src_files,
            main_ns,
            test_ns,
        }
    }
}

struct PendingPermission {
    label: String,
    declaration_kinds: BTreeSet<&'static str>,
    is_placeholder: bool,
    is_resource: bool,
    knowledge: Knowledge,
    reason_code: Option<ReasonCode>,
    evidence: Vec<Evidence>,
}

struct IndexedComponent<'a> {
    comp: &'a ManifestComponent,
    node_id: ManifestComponentId,
    doc_index: usize,
    has_duplicate_sibling: bool,
}

struct ManifestOutput {
    nodes: Vec<NodeRecord>,
    edges: Vec<EdgeRecord>,
    files: Vec<ManifestFileProjection>,
    components: Vec<ManifestComponentProjection>,
    permissions: BTreeMap<PermissionId, PendingPermission>,
    diagnostics: Vec<Diagnostic>,
    // Ordinal allocation is keyed independently by `(reason_code, path)`.
    diag_ords: BTreeMap<(ReasonCode, String), usize>,
    // Placeholder deduplication is keyed independently by `(path, related_node_id, field)`
    // so repeated children lacking distinct locations cannot multiply component-ID strings.
    seen_placeholders: BTreeSet<(String, Option<String>, &'static str)>,
}

impl ManifestOutput {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            files: Vec::new(),
            components: Vec::new(),
            permissions: BTreeMap::new(),
            diagnostics: Vec::new(),
            diag_ords: BTreeMap::new(),
            seen_placeholders: BTreeSet::new(),
        }
    }

    fn next_diag_id(&mut self, reason_code: ReasonCode, path: &RepoPath) -> DiagnosticId {
        let ord_key = (reason_code, path.as_str().to_string());
        let entry = self.diag_ords.entry(ord_key).or_insert(0);
        let ordinal = *entry;
        *entry += 1;
        DiagnosticId::new("manifest", reason_code.as_str(), path.as_str(), ordinal)
    }

    fn push_diag(
        &mut self,
        path: RepoPath,
        span: Span,
        reason_code: ReasonCode,
        severity: DiagnosticSeverity,
        message_key: &str,
        related_node_id: Option<NodeId>,
    ) {
        let id = self.next_diag_id(reason_code, &path);
        self.diagnostics.push(Diagnostic {
            id,
            domain: DiagnosticScope::Manifest,
            severity,
            reason_code,
            message_key: message_key.to_string(),
            params: BTreeMap::new(),
            location: DiagnosticLocation::Source { path, span },
            related_node_id,
        });
    }

    fn push_placeholder(
        &mut self,
        path: &RepoPath,
        span: Span,
        related: Option<&NodeId>,
        field: &'static str,
    ) {
        let dedup_key = (
            path.as_str().to_string(),
            related.map(|r| r.as_str().to_string()),
            field,
        );
        if !self.seen_placeholders.insert(dedup_key) {
            return;
        }
        let id = self.next_diag_id(ReasonCode::PlaceholderUnresolved, path);
        let mut params = BTreeMap::new();
        params.insert(
            "field".to_string(),
            DiagnosticValue::String(field.to_string()),
        );
        self.diagnostics.push(Diagnostic {
            id,
            domain: DiagnosticScope::Manifest,
            severity: DiagnosticSeverity::Warning,
            reason_code: ReasonCode::PlaceholderUnresolved,
            message_key: "manifest_placeholder_unresolved".to_string(),
            params,
            location: DiagnosticLocation::Source {
                path: path.clone(),
                span,
            },
            related_node_id: related.cloned(),
        });
    }

    fn finalize_permissions(&mut self) {
        let permissions = std::mem::take(&mut self.permissions);
        for (perm_id, pending) in permissions {
            let mut ev = pending.evidence;
            ev.sort();
            ev.dedup();
            let declaration_kinds: Vec<&'static str> =
                pending.declaration_kinds.into_iter().collect();
            if let Ok(node) = NodeRecord::new_source_backed(
                perm_id.as_node_id(),
                DomainKind::Manifest,
                "android-permission",
                pending.label.as_str(),
                pending.knowledge,
                pending.reason_code,
                None,
                &PermissionNodeSemantic {
                    name: pending.label.as_str(),
                    is_placeholder: pending.is_placeholder,
                    is_resource: pending.is_resource,
                    declaration_kinds,
                },
                ev,
            ) {
                self.nodes.push(node);
            }
        }
    }

    fn finish(mut self, input_digest: [u8; 32]) -> DomainOutput {
        self.nodes
            .sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
        self.edges
            .sort_by(|a, b| a.id().as_str().cmp(b.id().as_str()));
        self.diagnostics.sort();
        self.diagnostics.dedup();
        self.files
            .sort_by(|a, b| a.path.as_str().as_bytes().cmp(b.path.as_str().as_bytes()));
        self.components
            .sort_by(|a, b| a.node_id.as_str().cmp(b.node_id.as_str()));

        let out = DomainOutput {
            domain: DomainKind::Manifest,
            input_digest,
            nodes: self.nodes,
            edges: self.edges,
            diagnostics: self.diagnostics,
            projections: DomainProjections::Manifest(ManifestProjections {
                files: self.files,
                components: self.components,
            }),
        };
        debug_assert!(
            out.validate().is_ok(),
            "manifest DomainOutput failed validation: {:?}",
            out.validate().err()
        );
        out
    }
}

struct ManifestFileEmitter<'a> {
    out: &'a mut ManifestOutput,
    path: &'a RepoPath,
    id: ManifestFileId,
    directive_ordinal: usize,
}

impl<'a> ManifestFileEmitter<'a> {
    fn new(out: &'a mut ManifestOutput, path: &'a RepoPath, id: ManifestFileId) -> Self {
        Self {
            out,
            path,
            id,
            directive_ordinal: 0,
        }
    }

    fn emit_placeholders(
        &mut self,
        span: Span,
        related: Option<&NodeId>,
        checks: &[(bool, &'static str)],
    ) {
        for &(present, field) in checks {
            if present {
                self.out.push_placeholder(self.path, span, related, field);
            }
        }
    }

    fn record_permission_attr(&mut self, span: Span, attr: &StringAttribute, decl_kind: &'static str) {
        let (id_input, label, is_placeholder, is_resource, knowledge, reason_code) = match attr {
            StringAttribute::Literal { value } if !value.is_empty() => (
                value.clone(),
                value.clone(),
                false,
                false,
                Knowledge::Declared,
                None,
            ),
            StringAttribute::Placeholder { raw } => {
                self.out
                    .push_placeholder(self.path, span, None, "permission_name");
                (
                    format!("{}#{raw}", self.path.as_str()),
                    raw.clone(),
                    true,
                    false,
                    Knowledge::Unresolved,
                    Some(ReasonCode::PlaceholderUnresolved),
                )
            }
            StringAttribute::Resource { raw } => (
                format!("{}#{raw}", self.path.as_str()),
                raw.clone(),
                false,
                true,
                Knowledge::Unresolved,
                Some(ReasonCode::UnresolvedSymbol),
            ),
            _ => return,
        };

        let Ok(perm_id) = PermissionId::try_new(&id_input) else {
            return;
        };
        let ev = Evidence {
            path: self.path.clone(),
            span,
            snippet_role: "permission".to_string(),
        };
        self.out
            .permissions
            .entry(perm_id)
            .and_modify(|p| {
                p.declaration_kinds.insert(decl_kind);
                p.evidence.push(ev.clone());
            })
            .or_insert_with(|| {
                let mut declaration_kinds = BTreeSet::new();
                declaration_kinds.insert(decl_kind);
                PendingPermission {
                    label,
                    declaration_kinds,
                    is_placeholder,
                    is_resource,
                    knowledge,
                    reason_code,
                    evidence: vec![ev],
                }
            });
    }

    fn emit_merge_directive(
        &mut self,
        span: Span,
        element_kind: &str,
        element_name: Option<&str>,
        merger: &MergerDirectives,
    ) {
        if !has_merger_directives(merger) {
            return;
        }
        let directive = merger.node.as_db_str();
        let dir_id = ManifestMergeDirectiveId::new(
            &self.id,
            element_kind,
            directive,
            self.directive_ordinal,
        );
        self.directive_ordinal += 1;
        let label = match element_name {
            Some(n) => format!("{element_kind}:{n}:{directive}"),
            None => format!("{element_kind}:{directive}"),
        };
        if let Ok(node) = NodeRecord::new_source_backed(
            dir_id.as_node_id(),
            DomainKind::Manifest,
            "android-merge-directive",
            label,
            Knowledge::Declared,
            None,
            None,
            &MergeDirectiveNodeSemantic {
                element_kind,
                element_name,
                merger,
            },
            vec![Evidence {
                path: self.path.clone(),
                span,
                snippet_role: "merge-directive".to_string(),
            }],
        ) {
            self.out.nodes.push(node);
        }
    }

    fn emit_child_directive(&mut self, span: Span, cd: &ChildDirective) {
        self.emit_merge_directive(span, cd.tag.as_str(), cd.name.as_deref(), &cd.merger);
    }

    fn check_merger(&mut self, merger: &MergerDirectives, span: Span, related: Option<&NodeId>) {
        self.emit_placeholders(
            span,
            related,
            &[
                (
                    merger.selector.as_deref().is_some_and(contains_placeholder),
                    "merger_selector",
                ),
                (
                    merger
                        .replace
                        .iter()
                        .chain(merger.remove.iter())
                        .chain(merger.strict.iter())
                        .any(|r| contains_placeholder(&r.raw)),
                    "merger_attr_ref",
                ),
            ],
        );
    }

    fn check_application(&mut self, app: &ManifestApplication, span: Span, related: &NodeId) {
        self.emit_placeholders(
            span,
            Some(related),
            &[
                (
                    app.name.as_deref().is_some_and(contains_placeholder),
                    "application_name",
                ),
                (
                    matches!(app.enabled, BooleanDeclaration::Placeholder { .. }),
                    "application_enabled",
                ),
                (
                    matches!(app.allow_backup, BooleanDeclaration::Placeholder { .. }),
                    "application_allow_backup",
                ),
                (
                    matches!(app.permission, StringAttribute::Placeholder { .. }),
                    "application_permission",
                ),
            ],
        );
        self.check_merger(&app.merger, span, Some(related));
    }

    fn check_component(&mut self, comp: &ManifestComponent, related: &NodeId) {
        let span = comp.span;
        self.emit_placeholders(
            span,
            Some(related),
            &[
                (contains_placeholder(&comp.declared_name), "component_name"),
                (
                    comp.target_activity
                        .as_deref()
                        .is_some_and(contains_placeholder),
                    "target_activity",
                ),
                (
                    matches!(comp.declared_exported, BooleanDeclaration::Placeholder { .. }),
                    "exported",
                ),
                (
                    matches!(comp.declared_enabled, BooleanDeclaration::Placeholder { .. }),
                    "enabled",
                ),
                (
                    matches!(comp.permission, StringAttribute::Placeholder { .. }),
                    "permission",
                ),
                (
                    matches!(comp.read_permission, StringAttribute::Placeholder { .. }),
                    "read_permission",
                ),
                (
                    matches!(comp.write_permission, StringAttribute::Placeholder { .. }),
                    "write_permission",
                ),
                (
                    comp.authorities.iter().any(|a| contains_placeholder(a)),
                    "authorities",
                ),
                (
                    matches!(
                        comp.grant_uri_permissions,
                        BooleanDeclaration::Placeholder { .. }
                    ),
                    "grant_uri_permissions",
                ),
            ],
        );
        self.check_merger(&comp.merger, span, Some(related));
        for cd in &comp.child_directives {
            self.emit_placeholders(
                span,
                Some(related),
                &[(
                    cd.name.as_deref().is_some_and(contains_placeholder),
                    "child_directive_name",
                )],
            );
            self.check_merger(&cd.merger, span, Some(related));
        }
        for f in &comp.intent_filters {
            self.check_filter(f, span, related);
        }
    }

    fn check_filter(&mut self, filter: &IntentFilter, span: Span, related: &NodeId) {
        self.emit_placeholders(
            span,
            Some(related),
            &[
                (
                    filter.actions.iter().any(|a| contains_placeholder(a)),
                    "intent_filter_action",
                ),
                (
                    filter.categories.iter().any(|c| contains_placeholder(c)),
                    "intent_filter_category",
                ),
                (
                    matches!(filter.auto_verify, BooleanDeclaration::Placeholder { .. }),
                    "auto_verify",
                ),
                (
                    matches!(filter.priority, StringAttribute::Placeholder { .. }),
                    "priority",
                ),
                (
                    matches!(filter.order, StringAttribute::Placeholder { .. }),
                    "order",
                ),
                (
                    filter.data.iter().any(data_has_placeholder),
                    "intent_filter_data",
                ),
            ],
        );
        for group in &filter.relative_filter_groups {
            if matches!(group.allow, BooleanDeclaration::Placeholder { .. })
                || group.data.iter().any(data_has_placeholder)
            {
                self.out
                    .push_placeholder(self.path, span, Some(related), "relative_filter_group");
            }
        }
        self.check_merger(&filter.merger, span, Some(related));
    }

    fn emit_declarations(&mut self, mf: &ManifestFileFacts, file_point: Span) {
        let manifest_node_id = self.id.as_node_id();
        for up in &mf.uses_permissions {
            let decl_kind = match up.tag.as_str() {
                "uses-permission-sdk-23" => "uses-permission-sdk-23",
                _ => "uses-permission",
            };
            self.record_permission_attr(file_point, &up.name, decl_kind);
            self.emit_placeholders(
                file_point,
                Some(&manifest_node_id),
                &[
                    (
                        up.max_sdk_version.as_deref().is_some_and(contains_placeholder),
                        "uses_permission_max_sdk",
                    ),
                    (
                        up.uses_permission_flags
                            .iter()
                            .any(|f| contains_placeholder(f)),
                        "uses_permission_flags",
                    ),
                ],
            );
            self.check_merger(&up.merger, file_point, Some(&manifest_node_id));
            self.emit_merge_directive(
                file_point,
                &up.tag,
                string_attr_display(&up.name),
                &up.merger,
            );
        }

        for dir in &mf.top_level_directives {
            if (dir.tag == "permission" || dir.tag == "permission-group")
                && let Some(name) = &dir.name
            {
                let attr = super::xml::classify_string(Some(name.as_str()));
                let decl_kind = if dir.tag == "permission" {
                    "permission"
                } else {
                    "permission-group"
                };
                self.record_permission_attr(file_point, &attr, decl_kind);
            } else if dir.name.as_deref().is_some_and(contains_placeholder) {
                self.out.push_placeholder(
                    self.path,
                    file_point,
                    Some(&manifest_node_id),
                    "directive_name",
                );
            }
            self.check_merger(&dir.merger, file_point, Some(&manifest_node_id));
            self.emit_merge_directive(file_point, &dir.tag, dir.name.as_deref(), &dir.merger);
        }

        if let Some(app) = &mf.application {
            self.check_application(app, file_point, &manifest_node_id);
            self.emit_merge_directive(file_point, "application", app.name.as_deref(), &app.merger);
            for cd in &app.child_directives {
                self.emit_placeholders(
                    file_point,
                    Some(&manifest_node_id),
                    &[(
                        cd.name.as_deref().is_some_and(contains_placeholder),
                        "child_directive_name",
                    )],
                );
                self.check_merger(&cd.merger, file_point, Some(&manifest_node_id));
                self.emit_child_directive(file_point, cd);
            }
        }
    }

    fn emit_components(
        &mut self,
        mf: &ManifestFileFacts,
        namespace: &NamespaceEvidence,
    ) {
        let mut sibling_totals: BTreeMap<(ManifestComponentKind, &str), usize> = BTreeMap::new();
        for comp in &mf.components {
            *sibling_totals
                .entry((comp.component_kind, comp.declared_name.as_str()))
                .or_insert(0) += 1;
        }

        let mut sibling_seen: BTreeMap<(ManifestComponentKind, &str), usize> = BTreeMap::new();
        let mut indexed_components: Vec<IndexedComponent<'_>> =
            Vec::with_capacity(mf.components.len());

        for (doc_index, comp) in mf.components.iter().enumerate() {
            let key = (comp.component_kind, comp.declared_name.as_str());
            let ord = sibling_seen.entry(key).or_insert(0);
            let sibling_ordinal = *ord;
            *ord += 1;
            let has_duplicate_sibling = sibling_totals.get(&key).copied().unwrap_or(0) > 1;

            let comp_id = ManifestComponentId::new(
                &self.id,
                comp.component_kind.as_str(),
                &comp.declared_name,
                sibling_ordinal,
            );

            if has_duplicate_sibling && sibling_ordinal == 0 {
                self.out.push_diag(
                    self.path.clone(),
                    comp.span,
                    ReasonCode::DuplicateDeclaration,
                    DiagnosticSeverity::Warning,
                    "manifest_duplicate_component",
                    Some(comp_id.as_node_id()),
                );
            }

            let resolved_fqcn = resolve_component_fqcn(&comp.declared_name, &namespace.resolution);

            if let Ok(node) = NodeRecord::new_source_backed(
                comp_id.as_node_id(),
                DomainKind::Manifest,
                "android-component",
                comp.declared_name.as_str(),
                Knowledge::Declared,
                None,
                None,
                &ComponentNodeSemantic {
                    manifest_path: self.path.as_str(),
                    component_kind: comp.component_kind.as_str(),
                    declared_name: comp.declared_name.as_str(),
                    resolved_fqcn: resolved_fqcn.as_deref(),
                    target_activity: comp.target_activity.as_deref(),
                    declared_exported: &comp.declared_exported,
                    declared_enabled: &comp.declared_enabled,
                    permission: &comp.permission,
                    read_permission: &comp.read_permission,
                    write_permission: &comp.write_permission,
                    authorities: &comp.authorities,
                    grant_uri_permissions: &comp.grant_uri_permissions,
                    merger: &comp.merger,
                    parent_directive: comp.parent_directive,
                    child_directives: &comp.child_directives,
                },
                vec![Evidence {
                    path: self.path.clone(),
                    span: comp.span,
                    snippet_role: "component".to_string(),
                }],
            ) {
                self.out.nodes.push(node);
            }

            let declares_edge_id = EdgeId::new(
                "declares-component",
                &self.id.as_node_id(),
                &comp_id.as_node_id(),
                "",
            );
            if let Ok(edge) = EdgeRecord::new_source_backed(
                declares_edge_id,
                DomainKind::Manifest,
                "declares-component",
                self.id.as_node_id(),
                comp_id.as_node_id(),
                Knowledge::Declared,
                None,
                None,
                &DeclaresComponentEdgeSemantic {
                    component_kind: comp.component_kind.as_str(),
                },
                vec![Evidence {
                    path: self.path.clone(),
                    span: comp.span,
                    snippet_role: "declares-component".to_string(),
                }],
            ) {
                self.out.edges.push(edge);
            }

            // Emit intent-filter nodes carrying the FULL `IntentFilter` semantic record
            // so `canonical_digest` captures every `<data>`, authority pair, action, category,
            // `relative_filter_groups` order, and merger directive.
            for (if_ord, filter) in comp.intent_filters.iter().enumerate() {
                let if_id = ManifestIntentFilterId::new(&comp_id, if_ord);
                if let Ok(node) = NodeRecord::new_source_backed(
                    if_id.as_node_id(),
                    DomainKind::Manifest,
                    "android-intent-filter",
                    format!("{}:if#{if_ord}", comp.declared_name),
                    Knowledge::Declared,
                    None,
                    None,
                    &IntentFilterNodeSemantic {
                        ordinal: if_ord,
                        filter,
                    },
                    vec![Evidence {
                        path: self.path.clone(),
                        span: comp.span,
                        snippet_role: "intent-filter".to_string(),
                    }],
                ) {
                    self.out.nodes.push(node);
                }
                self.emit_merge_directive(
                    comp.span,
                    "intent-filter",
                    Some(comp.declared_name.as_str()),
                    &filter.merger,
                );
            }

            self.emit_merge_directive(
                comp.span,
                comp.component_kind.as_str(),
                Some(comp.declared_name.as_str()),
                &comp.merger,
            );
            for cd in &comp.child_directives {
                self.emit_child_directive(comp.span, cd);
            }

            self.check_component(comp, &comp_id.as_node_id());

            self.out.components.push(ManifestComponentProjection {
                node_id: comp_id.clone(),
                manifest_file_id: self.id.clone(),
                component: comp.clone(),
                resolved_fqcn,
            });

            indexed_components.push(IndexedComponent {
                comp,
                node_id: comp_id,
                doc_index,
                has_duplicate_sibling,
            });
        }

        emit_alias_edges(&indexed_components, namespace, self.path, &mut self.out.edges);
    }
}

struct ResolutionIndex<'a> {
    script_to_module: BTreeMap<RepoPath, ModuleId>,
    dir_to_module: BTreeMap<RepoPath, ModuleId>,
    build_dir_to_script: BTreeMap<RepoPath, RepoPath>,
    build_scripts: BTreeMap<RepoPath, BuildScriptEntry<'a>>,
    explicit_regs_by_path: BTreeMap<RepoPath, Vec<SourceSetRegistration>>,
    imported_conventional_by_path: BTreeMap<RepoPath, Vec<SourceSetRegistration>>,
    explicit_or_dynamic_overrides: BTreeSet<(RepoPath, String)>,
    unresolved_src_file_owners: BTreeSet<(RepoPath, String)>,
    unresolved_src_file_build_files: BTreeSet<RepoPath>,
}

impl<'a> ResolutionIndex<'a> {
    fn build(
        facts: &'a [(&'a IntrinsicFile, &'a ManifestFileFacts)],
        inv: &RepoInventory,
        gradle: &GradleContextFacts,
    ) -> Self {
        // Explicit `gradle.modules` `build_script` mappings ALWAYS take precedence over
        // conventional `build.gradle.kts` / `build.gradle` discovery in the same directory.
        let mut script_to_module: BTreeMap<RepoPath, ModuleId> = BTreeMap::new();
        let mut dir_to_module: BTreeMap<RepoPath, ModuleId> = BTreeMap::new();
        let mut explicit_module_dirs: BTreeSet<RepoPath> = BTreeSet::new();
        let mut build_dir_to_script: BTreeMap<RepoPath, RepoPath> = BTreeMap::new();

        for (mod_id, mctx) in &gradle.modules {
            if let Some(bs) = &mctx.build_script {
                script_to_module.insert(bs.clone(), mod_id.clone());
            }
            if let Some(pd) = &mctx.project_dir {
                dir_to_module.insert(pd.clone(), mod_id.clone());
                if let Some(bs) = &mctx.build_script {
                    explicit_module_dirs.insert(pd.clone());
                    build_dir_to_script.insert(pd.clone(), bs.clone());
                }
            }
        }

        // Pass 1: discover conventional scripts ONLY for directories without an explicit module script.
        let candidates = facts
            .iter()
            .map(|(file, _)| (file.parser_kind, &file.path))
            .chain(inv.files.iter().map(|df| (df.parser_kind, &df.path)));
        for (parser_kind, path) in candidates {
            if matches!(parser_kind, ParserKind::GradleKts | ParserKind::GradleGroovy)
                && is_module_build_script(path)
            {
                let dir = path.parent().unwrap_or_else(RepoPath::root);
                if !explicit_module_dirs.contains(&dir) {
                    register_preferred_build_script(
                        &mut build_dir_to_script,
                        dir,
                        path.clone(),
                    );
                }
            }
        }

        // Pass 2: accept ONLY selected module build scripts or explicit Gradle-mapped scripts.
        let selected_scripts: BTreeSet<RepoPath> = build_dir_to_script
            .values()
            .cloned()
            .chain(script_to_module.keys().cloned())
            .collect();

        let mut build_scripts: BTreeMap<RepoPath, BuildScriptEntry<'a>> = BTreeMap::new();
        for (file, mf) in facts {
            if !matches!(
                file.parser_kind,
                ParserKind::GradleKts | ParserKind::GradleGroovy
            ) || !selected_scripts.contains(&file.path)
            {
                continue;
            }
            build_scripts.insert(
                file.path.clone(),
                BuildScriptEntry::from_facts(
                    &file.path,
                    &mf.gradle_namespaces,
                    &mf.gradle_src_files,
                ),
            );
        }

        // Index declared `manifest.srcFile(...)` resolutions strictly from `inv.declared_resolutions`.
        let mut declared_lookup: BTreeMap<(RepoPath, [u8; 32]), Vec<RepoPath>> = BTreeMap::new();
        for dr in &inv.declared_resolutions {
            if dr.kind == DeclaredPathKind::ManifestSrcFile
                && matches!(
                    dr.outcome,
                    DeclaredResolutionOutcome::Resolved(
                        ResolutionOutcome::RegularFile | ResolutionOutcome::SymlinkInRepo
                    )
                )
                && let Some(resolved) = &dr.resolved_path
            {
                declared_lookup
                    .entry((dr.base.clone(), dr.literal_sha256))
                    .or_default()
                    .push(resolved.clone());
            }
        }

        let mut explicit_regs_by_path: BTreeMap<RepoPath, Vec<SourceSetRegistration>> =
            BTreeMap::new();
        let mut explicit_or_dynamic_overrides: BTreeSet<(RepoPath, String)> = BTreeSet::new();
        let mut unresolved_src_file_owners: BTreeSet<(RepoPath, String)> = BTreeSet::new();
        let mut unresolved_src_file_build_files: BTreeSet<RepoPath> = BTreeSet::new();

        for entry in build_scripts.values() {
            let owner_module_id =
                lookup_owner_module(entry.path, &script_to_module, &dir_to_module);
            for obs in entry.src_files {
                if obs.source_set_name.is_empty() {
                    unresolved_src_file_build_files.insert(entry.path.clone());
                    continue;
                }

                explicit_or_dynamic_overrides
                    .insert((entry.path.clone(), obs.source_set_name.clone()));

                if obs.is_dynamic_or_conditional || obs.target_literal.is_none() {
                    unresolved_src_file_owners
                        .insert((entry.path.clone(), obs.source_set_name.clone()));
                    continue;
                }

                if let Some(lit) = &obs.target_literal {
                    let key = (entry.path.clone(), lit.literal_sha256());
                    match declared_lookup.get(&key) {
                        Some(targets) if !targets.is_empty() => {
                            for target in targets {
                                explicit_regs_by_path.entry(target.clone()).or_default().push(
                                    SourceSetRegistration {
                                        owner_build_file: entry.path.clone(),
                                        owner_module_id: owner_module_id.clone(),
                                        source_set_name: obs.source_set_name.clone(),
                                        origin: SourceSetRegistrationOrigin::ManifestSrcFile,
                                    },
                                );
                            }
                        }
                        _ => {
                            unresolved_src_file_owners
                                .insert((entry.path.clone(), obs.source_set_name.clone()));
                        }
                    }
                }
            }
        }

        // Merge registrations synthesized by `gradle::resolve`.
        // Imported `Conventional` entries are treated as candidates subject to the exact same
        // override suppression rule as locally derived conventional registrations.
        let mut imported_conventional_by_path: BTreeMap<RepoPath, Vec<SourceSetRegistration>> =
            BTreeMap::new();
        for (target_path, regs) in &gradle.source_set_registrations {
            for reg in regs {
                match reg.origin {
                    SourceSetRegistrationOrigin::ManifestSrcFile => {
                        explicit_or_dynamic_overrides
                            .insert((reg.owner_build_file.clone(), reg.source_set_name.clone()));
                        explicit_regs_by_path
                            .entry(target_path.clone())
                            .or_default()
                            .push(reg.clone());
                    }
                    SourceSetRegistrationOrigin::Conventional => {
                        imported_conventional_by_path
                            .entry(target_path.clone())
                            .or_default()
                            .push(reg.clone());
                    }
                }
            }
        }

        for regs in explicit_regs_by_path.values_mut() {
            regs.sort();
            regs.dedup();
        }

        Self {
            script_to_module,
            dir_to_module,
            build_dir_to_script,
            build_scripts,
            explicit_regs_by_path,
            imported_conventional_by_path,
            explicit_or_dynamic_overrides,
            unresolved_src_file_owners,
            unresolved_src_file_build_files,
        }
    }

    fn resolve_file_context(&self, file: &IntrinsicFile, mf: &ManifestFileFacts) -> FileContext {
        let physical_module_dir =
            find_physical_module_dir(&file.path, &self.build_dir_to_script, &self.dir_to_module);
        let owner_build_file = physical_module_dir
            .as_ref()
            .and_then(|pd| self.build_dir_to_script.get(pd))
            .cloned();
        let source_directory = physical_module_dir
            .as_ref()
            .and_then(|pd| extract_source_directory(&file.path, pd));

        let mut registered_source_sets = self
            .explicit_regs_by_path
            .get(&file.path)
            .cloned()
            .unwrap_or_default();

        let has_explicit_for_path = registered_source_sets
            .iter()
            .any(|r| r.origin == SourceSetRegistrationOrigin::ManifestSrcFile);

        let has_override = match (&owner_build_file, &source_directory) {
            (Some(bf), Some(sd)) => self
                .explicit_or_dynamic_overrides
                .contains(&(bf.clone(), sd.clone())),
            _ => false,
        };

        let allow_conventional = match (&owner_build_file, &source_directory) {
            (Some(_), Some(sd)) => {
                !has_override
                    && (KNOWN_CONVENTIONAL_SOURCE_SETS.contains(&sd.as_str())
                        || !has_explicit_for_path)
            }
            _ => false,
        };

        if allow_conventional
            && let (Some(bf), Some(sd)) = (&owner_build_file, &source_directory)
        {
            let owner_mod = lookup_owner_module(bf, &self.script_to_module, &self.dir_to_module);
            registered_source_sets.push(SourceSetRegistration {
                owner_build_file: bf.clone(),
                owner_module_id: owner_mod,
                source_set_name: sd.clone(),
                origin: SourceSetRegistrationOrigin::Conventional,
            });
        }

        if let Some(candidates) = self.imported_conventional_by_path.get(&file.path) {
            for cand in candidates {
                let overridden = self
                    .explicit_or_dynamic_overrides
                    .contains(&(cand.owner_build_file.clone(), cand.source_set_name.clone()));
                let allowed = !overridden
                    && (KNOWN_CONVENTIONAL_SOURCE_SETS.contains(&cand.source_set_name.as_str())
                        || !has_explicit_for_path);
                if allowed {
                    registered_source_sets.push(cand.clone());
                }
            }
        }

        registered_source_sets.sort();
        registered_source_sets.dedup();

        // Scope BOTH physical-owner unresolved fallbacks strictly to actual registrations
        // (or to the physical owner ONLY when no registrations exist).
        let mut has_unresolved_source_set_config = registered_source_sets.iter().any(|r| {
            self.unresolved_src_file_owners
                .contains(&(r.owner_build_file.clone(), r.source_set_name.clone()))
                || self
                    .unresolved_src_file_build_files
                    .contains(&r.owner_build_file)
        });
        if !has_unresolved_source_set_config
            && registered_source_sets.is_empty()
            && let Some(bf) = &owner_build_file
        {
            if self.unresolved_src_file_build_files.contains(bf) {
                has_unresolved_source_set_config = true;
            } else if let Some(sd) = &source_directory
                && self
                    .unresolved_src_file_owners
                    .contains(&(bf.clone(), sd.clone()))
            {
                has_unresolved_source_set_config = true;
            }
        }

        let (namespace, obs_bytes_est) = resolve_namespace_bounded(
            &registered_source_sets,
            owner_build_file.as_ref(),
            source_directory.as_deref(),
            mf.manifest_package.as_deref(),
            &self.build_scripts,
            MAX_GRAPH_EXPANSION_BYTES,
        );

        FileContext {
            physical_module_dir,
            source_directory,
            registered_source_sets,
            has_unresolved_source_set_config,
            namespace,
            obs_bytes_est,
        }
    }
}

struct FileContext {
    physical_module_dir: Option<RepoPath>,
    source_directory: Option<String>,
    registered_source_sets: Vec<SourceSetRegistration>,
    has_unresolved_source_set_config: bool,
    namespace: NamespaceEvidence,
    obs_bytes_est: usize,
}

fn estimate_file_expansion(
    manifest_id: &ManifestFileId,
    mf: &ManifestFileFacts,
    ctx: &FileContext,
) -> usize {
    let ns_len = ctx
        .namespace
        .resolution
        .resolved_value()
        .map_or(0, str::len)
        .max(mf.manifest_package.as_ref().map_or(0, String::len));
    let has_alias = mf
        .components
        .iter()
        .any(|c| c.component_kind == ManifestComponentKind::ActivityAlias);
    mf.components.iter().fold(ctx.obs_bytes_est, |acc, comp| {
        let enc_name_est = comp.declared_name.len().saturating_mul(3);
        let comp_id_est = manifest_id.as_str().len().saturating_mul(3)
            + comp.component_kind.as_str().len()
            + enc_name_est
            + 16;
        // `resolved_fqcn` + semantic JSON copy + optional qualified alias lookup key.
        let fqcn_copies = if has_alias { 3usize } else { 2usize };
        let fqcn_est = ns_len
            .saturating_add(comp.declared_name.len())
            .saturating_add(1)
            .saturating_mul(fqcn_copies);
        let comp_bytes = comp_id_est.saturating_mul(2) + comp.declared_name.len() + fqcn_est + 64;
        // `ManifestIntentFilterId::new` percent-encodes an ALREADY encoded component ID (`%` -> `%25`).
        let filter_id_est = comp_id_est.saturating_mul(3).saturating_add(16);
        let filter_bytes = comp.intent_filters.len().saturating_mul(
            filter_id_est
                .saturating_add(comp.declared_name.len())
                .saturating_add(32),
        );
        acc.saturating_add(comp_bytes).saturating_add(filter_bytes)
    })
}

pub fn resolve_manifests(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &ManifestFileFacts)],
    inv: &RepoInventory,
    gradle: &GradleContextFacts,
    opts: &ResolutionOptions,
) -> DomainOutput {
    let mut out = ManifestOutput::new();
    let index = ResolutionIndex::build(facts, inv, gradle);

    // Include ALL `ParserKind::Xml` files (matching Phase A's contract so empty conditional
    // nonstandard manifests remain discoverable regardless of XML contents).
    let mut manifest_files: Vec<(&IntrinsicFile, &ManifestFileFacts)> = facts
        .iter()
        .copied()
        .filter(|(file, _)| file.parser_kind == ParserKind::Xml)
        .collect();
    manifest_files.sort_by(|a, b| a.0.path.as_str().as_bytes().cmp(b.0.path.as_str().as_bytes()));

    let file_point = Span::point(1, 1).expect("1:1 is valid");

    for (file, raw_mf) in manifest_files {
        let substituted_owned = (!opts.manifest.placeholders.is_empty())
            .then(|| substitute_placeholders_in_file(raw_mf, &opts.manifest.placeholders));
        let mf = substituted_owned.as_ref().unwrap_or(raw_mf);
        let Ok(manifest_id) = ManifestFileId::try_new(file.path.as_str()) else {
            continue;
        };
        let ctx = index.resolve_file_context(file, mf);

        // Strictly independent per-file expansion budget check executed BEFORE emitting any
        // node-referencing diagnostics, nodes, or projections (guarantees zero dangling FKs
        // and zero filename-order-dependent eviction).
        if estimate_file_expansion(&manifest_id, mf, &ctx) > MAX_GRAPH_EXPANSION_BYTES {
            out.push_diag(
                file.path.clone(),
                file_point,
                ReasonCode::MalformedInput,
                DiagnosticSeverity::Error,
                "manifest_graph_expansion_limit_exceeded",
                None,
            );
            continue;
        }

        if mf.manifest_package.as_deref().is_some_and(contains_placeholder) {
            out.push_placeholder(
                &file.path,
                file_point,
                Some(&manifest_id.as_node_id()),
                "manifest_package",
            );
        }

        match &ctx.namespace.resolution {
            NamespaceResolution::Conflict => {
                out.push_diag(
                    file.path.clone(),
                    file_point,
                    ReasonCode::MalformedInput,
                    DiagnosticSeverity::Warning,
                    "manifest_namespace_conflict",
                    Some(manifest_id.as_node_id()),
                );
            }
            NamespaceResolution::AmbiguousMultiple => {
                out.push_diag(
                    file.path.clone(),
                    file_point,
                    ReasonCode::AmbiguousBinding,
                    DiagnosticSeverity::Warning,
                    "manifest_namespace_ambiguous",
                    Some(manifest_id.as_node_id()),
                );
            }
            _ => {}
        }

        if let Ok(node) = NodeRecord::new_source_backed(
            manifest_id.as_node_id(),
            DomainKind::Manifest,
            "android-manifest",
            file.path.as_str(),
            Knowledge::Declared,
            None,
            None,
            &ManifestNodeSemantic {
                path: file.path.as_str(),
                physical_module_dir: ctx.physical_module_dir.as_ref().map(|p| p.as_str()),
                source_directory: ctx.source_directory.as_deref(),
                registered_source_sets: &ctx.registered_source_sets,
                has_unresolved_source_set_config: ctx.has_unresolved_source_set_config,
                namespace: &ctx.namespace,
                application: mf.application.as_ref(),
                uses_permissions: &mf.uses_permissions,
                top_level_directives: &mf.top_level_directives,
            },
            vec![Evidence {
                path: file.path.clone(),
                span: file_point,
                snippet_role: "manifest".to_string(),
            }],
        ) {
            out.nodes.push(node);
        }

        out.files.push(ManifestFileProjection {
            node_id: manifest_id.clone(),
            path: file.path.clone(),
            physical_module_dir: ctx.physical_module_dir,
            source_directory: ctx.source_directory,
            registered_source_sets: ctx.registered_source_sets,
            has_unresolved_source_set_config: ctx.has_unresolved_source_set_config,
            namespace: ctx.namespace.clone(),
            application: mf.application.clone(),
            uses_permissions: mf.uses_permissions.clone(),
            top_level_directives: mf.top_level_directives.clone(),
        });

        let mut emitter = ManifestFileEmitter::new(&mut out, &file.path, manifest_id);
        emitter.emit_declarations(mf, file_point);
        emitter.emit_components(mf, &ctx.namespace);
    }

    out.finalize_permissions();
    out.finish(input_digest)
}

fn is_module_build_script(path: &RepoPath) -> bool {
    matches!(path.file_name(), Some("build.gradle.kts" | "build.gradle"))
}

fn register_preferred_build_script(
    map: &mut BTreeMap<RepoPath, RepoPath>,
    dir: RepoPath,
    path: RepoPath,
) {
    match map.get(&dir) {
        Some(existing) if existing.file_name() == Some("build.gradle.kts") => {}
        _ => {
            map.insert(dir, path);
        }
    }
}

fn lookup_owner_module(
    build_script: &RepoPath,
    script_to_module: &BTreeMap<RepoPath, ModuleId>,
    dir_to_module: &BTreeMap<RepoPath, ModuleId>,
) -> Option<ModuleId> {
    if let Some(id) = script_to_module.get(build_script) {
        return Some(id.clone());
    }
    let dir = build_script.parent().unwrap_or_else(RepoPath::root);
    dir_to_module.get(&dir).cloned()
}

fn find_physical_module_dir(
    manifest_path: &RepoPath,
    build_dir_to_script: &BTreeMap<RepoPath, RepoPath>,
    dir_to_module: &BTreeMap<RepoPath, ModuleId>,
) -> Option<RepoPath> {
    let mut cur = manifest_path.parent();
    while let Some(dir) = cur {
        if build_dir_to_script.contains_key(&dir) || dir_to_module.contains_key(&dir) {
            return Some(dir);
        }
        cur = dir.parent();
    }
    None
}

/// Returns `<name>` iff `manifest_path` equals `<physical_module_dir>/src/<name>/AndroidManifest.xml`.
fn extract_source_directory(manifest_path: &RepoPath, module_dir: &RepoPath) -> Option<String> {
    let prefix_segs: Vec<&str> = module_dir.segments().collect();
    let path_segs: Vec<&str> = manifest_path.segments().collect();
    if path_segs.len() != prefix_segs.len() + 3 {
        return None;
    }
    if &path_segs[..prefix_segs.len()] != prefix_segs.as_slice() {
        return None;
    }
    if path_segs[prefix_segs.len()] != "src"
        || path_segs[prefix_segs.len() + 2] != "AndroidManifest.xml"
    {
        return None;
    }
    Some(path_segs[prefix_segs.len() + 1].to_string())
}

fn resolve_namespace_bounded(
    registered_source_sets: &[SourceSetRegistration],
    fallback_build_file: Option<&RepoPath>,
    fallback_source_set: Option<&str>,
    manifest_package: Option<&str>,
    build_scripts: &BTreeMap<RepoPath, BuildScriptEntry<'_>>,
    max_obs_bytes: usize,
) -> (NamespaceEvidence, usize) {
    let mut owners: BTreeSet<(RepoPath, String)> = BTreeSet::new();
    if !registered_source_sets.is_empty() {
        for r in registered_source_sets {
            owners.insert((r.owner_build_file.clone(), r.source_set_name.clone()));
        }
    } else if let Some(bf) = fallback_build_file {
        owners.insert((bf.clone(), fallback_source_set.unwrap_or("main").to_string()));
    }

    let mut obs_bytes_est = 0usize;
    let mut obs_overflow = false;
    let mut observations: Vec<(RepoPath, String, Option<String>)> = Vec::new();
    let mut literal_values: BTreeSet<String> = BTreeSet::new();
    let mut any_dynamic_or_invalid = false;
    let mut owners_with_value = 0usize;
    let mut owners_missing_value = 0usize;

    for (owner_bf, ss_name) in &owners {
        let is_test = ss_name == "androidTest";
        let Some(entry) = build_scripts.get(owner_bf) else {
            owners_missing_value += 1;
            continue;
        };
        let state = if is_test {
            &entry.test_ns
        } else {
            &entry.main_ns
        };
        if !state.has_any_obs {
            owners_missing_value += 1;
            continue;
        }
        if state.any_dynamic_or_invalid {
            any_dynamic_or_invalid = true;
            obs_bytes_est = obs_bytes_est
                .saturating_add(owner_bf.as_str().len())
                .saturating_add(ss_name.len());
            if obs_bytes_est > max_obs_bytes {
                obs_overflow = true;
                break;
            }
            observations.push((owner_bf.clone(), ss_name.clone(), None));
        }
        if !state.literals.is_empty() {
            owners_with_value += 1;
            for ns in &state.literals {
                obs_bytes_est = obs_bytes_est
                    .saturating_add(owner_bf.as_str().len())
                    .saturating_add(ss_name.len())
                    .saturating_add(ns.len());
                if obs_bytes_est > max_obs_bytes {
                    obs_overflow = true;
                    break;
                }
                literal_values.insert(ns.clone());
                observations.push((owner_bf.clone(), ss_name.clone(), Some(ns.clone())));
            }
            if obs_overflow {
                break;
            }
        }
    }

    if obs_overflow {
        return (
            NamespaceEvidence {
                resolution: NamespaceResolution::AmbiguousMultiple,
                manifest_package: manifest_package.map(str::to_string),
                observations: Vec::new(),
            },
            obs_bytes_est,
        );
    }

    observations.sort();
    observations.dedup();

    let valid_manifest_pkg = manifest_package.filter(|p| is_valid_non_symbolic_package_name(p));

    let resolution = if any_dynamic_or_invalid || literal_values.len() > 1 {
        NamespaceResolution::AmbiguousMultiple
    } else if let Some(gradle_ns) = literal_values.iter().next() {
        // Every relevant owner must provide the same literal before resolving uniquely.
        if owners_missing_value > 0 && owners_with_value > 0 {
            NamespaceResolution::AmbiguousMultiple
        } else {
            match manifest_package {
                None => NamespaceResolution::ResolvedGradle(gradle_ns.clone()),
                Some(m_pkg) if valid_manifest_pkg == Some(m_pkg) && m_pkg == gradle_ns => {
                    NamespaceResolution::ResolvedAgreed(gradle_ns.clone())
                }
                Some(_) => NamespaceResolution::Conflict,
            }
        }
    } else if observations.is_empty() {
        match valid_manifest_pkg {
            Some(m_pkg) => NamespaceResolution::LegacyManifestOnly(m_pkg.to_string()),
            None => NamespaceResolution::Unresolved,
        }
    } else {
        NamespaceResolution::Unresolved
    };

    (
        NamespaceEvidence {
            resolution,
            manifest_package: manifest_package.map(str::to_string),
            observations,
        },
        obs_bytes_est,
    )
}

fn resolve_component_fqcn(declared_name: &str, ns: &NamespaceResolution) -> Option<String> {
    if !is_valid_non_symbolic_class_name(declared_name) {
        return None;
    }
    // A name containing `.` without a leading `.` is already fully qualified per Android rules.
    if declared_name.contains('.') && !declared_name.starts_with('.') {
        return Some(declared_name.to_string());
    }
    ns.resolved_value()
        .map(|pkg| qualify_class_name(declared_name, pkg))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AliasMatchBasis {
    NamespaceIndependent,
    GradleNamespace,
    LegacyNamespace,
}

impl AliasMatchBasis {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NamespaceIndependent => "namespace_independent",
            Self::GradleNamespace => "gradle_namespace",
            Self::LegacyNamespace => "legacy_namespace",
        }
    }
}

/// O(N) indexed alias matching preserving uniqueness-before-ordering across ALL `<activity>` tags.
fn emit_alias_edges(
    components: &[IndexedComponent<'_>],
    ns: &NamespaceEvidence,
    path: &RepoPath,
    edges: &mut Vec<EdgeRecord>,
) {
    // Avoid allocating any alias lookup indexes when the file contains no `<activity-alias>`.
    if !components
        .iter()
        .any(|c| c.comp.component_kind == ManifestComponentKind::ActivityAlias)
    {
        return;
    }
    let qualified_pkg: Option<(&str, AliasMatchBasis)> = match &ns.resolution {
        NamespaceResolution::ResolvedGradle(pkg) | NamespaceResolution::ResolvedAgreed(pkg) => {
            Some((pkg.as_str(), AliasMatchBasis::GradleNamespace))
        }
        NamespaceResolution::LegacyManifestOnly(pkg) => {
            Some((pkg.as_str(), AliasMatchBasis::LegacyNamespace))
        }
        NamespaceResolution::Conflict
        | NamespaceResolution::AmbiguousMultiple
        | NamespaceResolution::Unresolved => None,
    };

    // Map key -> (count, single_matching_activity_index)
    let mut by_rel_form: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut by_qualified: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    for (idx, item) in components.iter().enumerate() {
        if item.comp.component_kind != ManifestComponentKind::Activity {
            continue;
        }
        let raw = item.comp.declared_name.as_str();
        if !is_valid_non_symbolic_class_name(raw) {
            continue;
        }
        let rf = relative_form(raw).into_owned();
        by_rel_form
            .entry(rf)
            .and_modify(|(c, _)| *c += 1)
            .or_insert((1, idx));
        if let Some((pkg, _)) = qualified_pkg {
            let q = qualify_class_name(raw, pkg);
            by_qualified
                .entry(q)
                .and_modify(|(c, _)| *c += 1)
                .or_insert((1, idx));
        }
    }

    for alias in components {
        if alias.comp.component_kind != ManifestComponentKind::ActivityAlias {
            continue;
        }
        if is_removed_component(alias.comp) || alias.has_duplicate_sibling {
            continue;
        }
        let Some(target_name) = alias.comp.target_activity.as_deref() else {
            continue;
        };
        if !is_valid_non_symbolic_class_name(&alias.comp.declared_name)
            || !is_valid_non_symbolic_class_name(target_name)
        {
            continue;
        }

        // Check qualified equivalence class first when a namespace is available so
        // `MainActivity` + `com.example.MainActivity` co-declared yields ambiguity (count == 2),
        // never a false unique relative-form match!
        let (target_idx, basis) = if let Some((pkg, q_basis)) = qualified_pkg {
            let q_key = qualify_class_name(target_name, pkg);
            match by_qualified.get(&q_key).copied() {
                Some((1, idx)) => {
                    let act = &components[idx];
                    let effective_basis = if relative_form(target_name)
                        == relative_form(act.comp.declared_name.as_str())
                    {
                        AliasMatchBasis::NamespaceIndependent
                    } else {
                        q_basis
                    };
                    (idx, effective_basis)
                }
                _ => continue,
            }
        } else {
            let rf_key = relative_form(target_name);
            match by_rel_form.get(rf_key.as_ref()).copied() {
                Some((1, idx)) => (idx, AliasMatchBasis::NamespaceIndependent),
                _ => continue,
            }
        };

        let target = &components[target_idx];
        if is_removed_component(target.comp)
            || target.has_duplicate_sibling
            || target.doc_index >= alias.doc_index
        {
            continue;
        }

        let (knowledge, reason_code, reason_detail) = match basis {
            AliasMatchBasis::NamespaceIndependent | AliasMatchBasis::GradleNamespace => {
                (Knowledge::Derived, None, None)
            }
            AliasMatchBasis::LegacyNamespace => (
                Knowledge::Heuristic,
                Some(ReasonCode::VariantApplicabilityUnknown),
                Some("legacy_manifest_package_only".to_string()),
            ),
        };

        let edge_id = EdgeId::new(
            "aliases-activity",
            &alias.node_id.as_node_id(),
            &target.node_id.as_node_id(),
            "",
        );
        if let Ok(edge) = EdgeRecord::new_source_backed(
            edge_id,
            DomainKind::Manifest,
            "aliases-activity",
            alias.node_id.as_node_id(),
            target.node_id.as_node_id(),
            knowledge,
            reason_code,
            reason_detail,
            &AliasesActivityEdgeSemantic {
                match_basis: basis.as_str(),
            },
            vec![Evidence {
                path: path.clone(),
                span: alias.comp.span,
                snippet_role: "aliases-activity".to_string(),
            }],
        ) {
            edges.push(edge);
        }
    }
}

fn is_removed_component(comp: &ManifestComponent) -> bool {
    comp.merger.node.is_removal() || comp.parent_directive.is_some()
}

fn relative_form(name: &str) -> Cow<'_, str> {
    if name.contains('.') {
        Cow::Borrowed(name)
    } else {
        Cow::Owned(format!(".{name}"))
    }
}

fn qualify_class_name(name: &str, pkg: &str) -> String {
    if name.starts_with('.') {
        format!("{pkg}{name}")
    } else if name.contains('.') {
        name.to_string()
    } else {
        format!("{pkg}.{name}")
    }
}

fn is_valid_non_symbolic_package_name(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.starts_with('.') || pkg.ends_with('.') || pkg.contains("${") {
        return false;
    }
    for seg in pkg.split('.') {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_') {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    true
}

fn is_valid_non_symbolic_class_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('@')
        || name.starts_with('?')
        || name.contains("${")
    {
        return false;
    }
    let body = name.strip_prefix('.').unwrap_or(name);
    if body.is_empty() {
        return false;
    }
    for seg in body.split('.') {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
            return false;
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
            return false;
        }
    }
    true
}

fn string_attr_display(attr: &StringAttribute) -> Option<&str> {
    match attr {
        StringAttribute::Literal { value } => Some(value.as_str()),
        StringAttribute::Placeholder { raw } | StringAttribute::Resource { raw } => {
            Some(raw.as_str())
        }
        StringAttribute::Absent | StringAttribute::Empty => None,
    }
}

fn data_has_placeholder(d: &DataElement) -> bool {
    let known = [
        d.scheme.as_deref(),
        d.host.as_deref(),
        d.port.as_deref(),
        d.path.as_deref(),
        d.path_prefix.as_deref(),
        d.path_pattern.as_deref(),
        d.path_suffix.as_deref(),
        d.path_advanced_pattern.as_deref(),
        d.ssp.as_deref(),
        d.ssp_prefix.as_deref(),
        d.ssp_pattern.as_deref(),
        d.ssp_suffix.as_deref(),
        d.mime_type.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(contains_placeholder);
    known || d.extra.values().any(|v| contains_placeholder(v))
}

/// Single-pass non-recursive substitution of `${key}` manifest placeholders using Tier-B
/// `[manifest].placeholders` assertions. Leaves unknown `${key}` placeholders intact so
/// downstream resolution still fails loud with `manifest_placeholder_unresolved`.
fn substitute_manifest_placeholders(raw: &str, placeholders: &BTreeMap<String, String>) -> String {
    if !raw.contains("${") {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let key = &after[..end];
            if let Some(val) = placeholders.get(key) {
                out.push_str(val);
            } else {
                out.push_str("${");
                out.push_str(key);
                out.push('}');
            }
            rest = &after[end + 1..];
        } else {
            out.push_str("${");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn sub_string_attr(attr: &StringAttribute, placeholders: &BTreeMap<String, String>) -> StringAttribute {
    match attr {
        StringAttribute::Placeholder { raw } => {
            let next = substitute_manifest_placeholders(raw, placeholders);
            super::xml::classify_string(Some(next.as_str()))
        }
        other => other.clone(),
    }
}

fn sub_merger_directives(
    directives: &crate::model::manifest::MergerDirectives,
    placeholders: &BTreeMap<String, String>,
) -> crate::model::manifest::MergerDirectives {
    let sub_refs = |refs: &[crate::model::manifest::MergerAttributeRef]| {
        refs.iter()
            .map(|r| crate::model::manifest::MergerAttributeRef {
                raw: substitute_manifest_placeholders(&r.raw, placeholders),
                namespace_uri: r
                    .namespace_uri
                    .as_ref()
                    .map(|s| substitute_manifest_placeholders(s, placeholders)),
                local_name: substitute_manifest_placeholders(&r.local_name, placeholders),
            })
            .collect()
    };
    crate::model::manifest::MergerDirectives {
        node: directives.node.clone(),
        replace: sub_refs(&directives.replace),
        remove: sub_refs(&directives.remove),
        strict: sub_refs(&directives.strict),
        selector: directives
            .selector
            .as_ref()
            .map(|s| substitute_manifest_placeholders(s, placeholders)),
    }
}

fn split_and_norm(items: &[String], sep: char, placeholders: &BTreeMap<String, String>) -> Vec<String> {
    let mut out: Vec<String> = items
        .iter()
        .flat_map(|s| {
            let sub = substitute_manifest_placeholders(s, placeholders);
            sub.split(sep)
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn sort_dedup_sub(items: &[String], placeholders: &BTreeMap<String, String>) -> Vec<String> {
    let mut out: Vec<String> = items
        .iter()
        .map(|s| substitute_manifest_placeholders(s, placeholders).trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn sub_bool_attr(
    attr: &BooleanDeclaration,
    placeholders: &BTreeMap<String, String>,
) -> BooleanDeclaration {
    match attr {
        BooleanDeclaration::Placeholder { raw } => {
            let next = substitute_manifest_placeholders(raw, placeholders);
            if contains_placeholder(&next) {
                BooleanDeclaration::Placeholder { raw: next }
            } else {
                super::xml::classify_boolean(Some(next.as_str()))
            }
        }
        other => other.clone(),
    }
}

fn sub_data_element(d: &DataElement, placeholders: &BTreeMap<String, String>) -> DataElement {
    let sub_opt = |o: &Option<String>| o.as_deref().map(|s| substitute_manifest_placeholders(s, placeholders));
    DataElement {
        scheme: sub_opt(&d.scheme),
        host: sub_opt(&d.host),
        port: sub_opt(&d.port),
        path: sub_opt(&d.path),
        path_prefix: sub_opt(&d.path_prefix),
        path_pattern: sub_opt(&d.path_pattern),
        path_suffix: sub_opt(&d.path_suffix),
        path_advanced_pattern: sub_opt(&d.path_advanced_pattern),
        ssp: sub_opt(&d.ssp),
        ssp_prefix: sub_opt(&d.ssp_prefix),
        ssp_pattern: sub_opt(&d.ssp_pattern),
        ssp_suffix: sub_opt(&d.ssp_suffix),
        mime_type: sub_opt(&d.mime_type),
        extra: d
            .extra
            .iter()
            .map(|(k, v)| (k.clone(), substitute_manifest_placeholders(v, placeholders)))
            .collect(),
    }
}

fn substitute_placeholders_in_file(
    mf: &ManifestFileFacts,
    placeholders: &BTreeMap<String, String>,
) -> ManifestFileFacts {
    let sub_opt = |o: &Option<String>| o.as_deref().map(|s| substitute_manifest_placeholders(s, placeholders));
    let sub_children = |items: &[ChildDirective]| -> Vec<ChildDirective> {
        items
            .iter()
            .map(|cd| ChildDirective {
                tag: cd.tag.clone(),
                name: sub_opt(&cd.name),
                merger: sub_merger_directives(&cd.merger, placeholders),
            })
            .collect()
    };
    ManifestFileFacts {
        manifest_package: sub_opt(&mf.manifest_package),
        application: mf.application.as_ref().map(|app| ManifestApplication {
            name: sub_opt(&app.name),
            enabled: sub_bool_attr(&app.enabled, placeholders),
            permission: sub_string_attr(&app.permission, placeholders),
            allow_backup: sub_bool_attr(&app.allow_backup, placeholders),
            merger: sub_merger_directives(&app.merger, placeholders),
            child_directives: sub_children(&app.child_directives),
        }),
        uses_permissions: mf
            .uses_permissions
            .iter()
            .map(|up| ManifestUsesPermission {
                tag: up.tag.clone(),
                name: sub_string_attr(&up.name, placeholders),
                max_sdk_version: sub_opt(&up.max_sdk_version),
                uses_permission_flags: split_and_norm(&up.uses_permission_flags, '|', placeholders),
                merger: sub_merger_directives(&up.merger, placeholders),
            })
            .collect(),
        top_level_directives: sub_children(&mf.top_level_directives),
        components: mf
            .components
            .iter()
            .map(|comp| {
                let mut intent_filters: Vec<IntentFilter> = comp
                    .intent_filters
                    .iter()
                    .map(|f| {
                        let mut data: Vec<DataElement> = f
                            .data
                            .iter()
                            .map(|d| sub_data_element(d, placeholders))
                            .collect();
                        data.sort();
                        data.dedup();
                        IntentFilter {
                            actions: sort_dedup_sub(&f.actions, placeholders),
                            categories: sort_dedup_sub(&f.categories, placeholders),
                            auto_verify: sub_bool_attr(&f.auto_verify, placeholders),
                            priority: sub_string_attr(&f.priority, placeholders),
                            order: sub_string_attr(&f.order, placeholders),
                            data,
                            relative_filter_groups: f
                                .relative_filter_groups
                                .iter()
                                .map(|g| {
                                    let mut gdata: Vec<DataElement> = g
                                        .data
                                        .iter()
                                        .map(|d| sub_data_element(d, placeholders))
                                        .collect();
                                    gdata.sort();
                                    gdata.dedup();
                                    crate::model::manifest::UriRelativeFilterGroup {
                                        allow: sub_bool_attr(&g.allow, placeholders),
                                        data: gdata,
                                    }
                                })
                                .collect(),
                            merger: sub_merger_directives(&f.merger, placeholders),
                        }
                    })
                    .collect();
                intent_filters.sort();
                intent_filters.dedup();
                ManifestComponent {
                    component_kind: comp.component_kind,
                    declared_name: substitute_manifest_placeholders(&comp.declared_name, placeholders),
                    target_activity: sub_opt(&comp.target_activity),
                    declared_exported: sub_bool_attr(&comp.declared_exported, placeholders),
                    declared_enabled: sub_bool_attr(&comp.declared_enabled, placeholders),
                    permission: sub_string_attr(&comp.permission, placeholders),
                    read_permission: sub_string_attr(&comp.read_permission, placeholders),
                    write_permission: sub_string_attr(&comp.write_permission, placeholders),
                    authorities: split_and_norm(&comp.authorities, ';', placeholders),
                    grant_uri_permissions: sub_bool_attr(&comp.grant_uri_permissions, placeholders),
                    intent_filters,
                    merger: sub_merger_directives(&comp.merger, placeholders),
                    parent_directive: comp.parent_directive,
                    child_directives: sub_children(&comp.child_directives),
                    span: comp.span,
                }
            })
            .collect(),
        gradle_namespaces: mf.gradle_namespaces.clone(),
        gradle_src_files: mf.gradle_src_files.clone(),
    }
}
