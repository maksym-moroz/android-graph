//! Annotation-driven DI (Hilt / Dagger / JSR-330 and Metro) Phase A Kotlin AST extraction.

mod members;
mod metadata;
mod metro;

use std::collections::BTreeSet;

use tree_sitter::Node;

use crate::di::kotlin_ast::{
    AnnotationOrigin, annotation_short_name, companion_owner_name, extract_annotations,
    extract_type_param_names, first_child_of_kind, flatten_annotated_expression, has_modifier,
    is_kotlin_comment, recover_annotated_type_decl, resolve_di_annotation, union_leading_span,
    unwrap_class_member,
};
use crate::di::types::{
    is_known_dagger_structural_annotation, is_known_metro_structural_annotation, node_span,
    node_text,
};
use crate::model::di::{
    BindingFamily, DiMetaAnnotationDecl, DiMetaAnnotationKind, DiModuleKind, DiRawAnnotation,
    DiRawBindingFact, DiRawDiag, DiRawImport, DiRawModuleFact, DiRawNonRegTarget,
    DiRawRequestFact, OriginTag, RequestOwnerKind,
};
use crate::syntax::ParsedSyntax;

use members::{
    extract_binds_instance_method, extract_class_level_zero_arg_inject,
    extract_constructor_injection, extract_entry_point_methods,
    extract_member_property_injection, extract_module_members, parse_install_in,
    parse_module_includes,
};
use metadata::{emit_dagger_param_request, extract_fn_params};
use metro::{emit_metro_binding_container, extract_metro_contributions, extract_metro_graph_members};

pub(super) struct AnnotationExtractResult {
    pub modules: Vec<DiRawModuleFact>,
    pub bindings: Vec<DiRawBindingFact>,
    pub requests: Vec<DiRawRequestFact>,
    pub non_reg_targets: Vec<DiRawNonRegTarget>,
    pub diags: Vec<DiRawDiag>,
}

pub(super) struct AnnotationFileContext<'a> {
    imports: &'a [DiRawImport],
    declared_qualifiers: BTreeSet<String>,
    declared_scopes: BTreeSet<String>,
    declared_map_keys: BTreeSet<String>,
    has_hilt_import: bool,
    has_dagger_import: bool,
    has_metro_import: bool,
    has_metro_wildcard: bool,
}

impl<'a> AnnotationFileContext<'a> {
    fn new(imports: &'a [DiRawImport], meta_decls: &[DiMetaAnnotationDecl]) -> Self {
        let mut declared_qualifiers = BTreeSet::new();
        let mut declared_scopes = BTreeSet::new();
        let mut declared_map_keys = BTreeSet::new();
        for decl in meta_decls {
            let short = decl.rel_name.rsplit('.').next();
            match decl.kind {
                DiMetaAnnotationKind::Qualifier => {
                    declared_qualifiers.insert(decl.fqcn.clone());
                    declared_qualifiers.insert(decl.rel_name.clone());
                    if let Some(s) = short {
                        declared_qualifiers.insert(s.to_string());
                    }
                }
                DiMetaAnnotationKind::Scope => {
                    declared_scopes.insert(decl.fqcn.clone());
                    declared_scopes.insert(decl.rel_name.clone());
                    if let Some(s) = short {
                        declared_scopes.insert(s.to_string());
                    }
                }
                DiMetaAnnotationKind::MapKey { .. } => {
                    declared_map_keys.insert(decl.fqcn.clone());
                    declared_map_keys.insert(decl.rel_name.clone());
                    if let Some(s) = short {
                        declared_map_keys.insert(s.to_string());
                    }
                }
            }
        }
        let has_hilt_import = imports.iter().any(|i| {
            i.path.starts_with("dagger.hilt.") || i.path.starts_with("androidx.hilt.")
        });
        let has_dagger_import = imports.iter().any(|i| i.path.starts_with("dagger."));
        let has_metro_import = imports
            .iter()
            .any(|i| i.path.starts_with("dev.zacsweers.metro."));
        let has_metro_wildcard = imports
            .iter()
            .any(|i| i.is_wildcard && i.path.trim_end_matches(".*") == "dev.zacsweers.metro");
        Self {
            imports,
            declared_qualifiers,
            declared_scopes,
            declared_map_keys,
            has_hilt_import,
            has_dagger_import,
            has_metro_import,
            has_metro_wildcard,
        }
    }

    fn is_known_qualifier(&self, ann: &DiRawAnnotation) -> bool {
        let short = annotation_short_name(&ann.name);
        self.is_framework_ann(ann, "Named")
            || self.is_framework_ann(ann, "ApplicationContext")
            || self.is_framework_ann(ann, "ActivityContext")
            || self.declared_qualifiers.contains(&ann.name)
            || self.declared_qualifiers.contains(short)
    }

    fn is_known_scope(&self, ann: &DiRawAnnotation) -> bool {
        let short = annotation_short_name(&ann.name);
        let (resolved_short, contradicted) = self.resolve_framework_ann(&ann.name);
        (!contradicted
            && matches!(
                resolved_short.as_str(),
                "Singleton"
                    | "Reusable"
                    | "SingleIn"
                    | "ActivityScoped"
                    | "ActivityRetainedScoped"
                    | "FragmentScoped"
                    | "ViewScoped"
                    | "ViewModelScoped"
                    | "ServiceScoped"
            ))
            || self.declared_scopes.contains(&ann.name)
            || self.declared_scopes.contains(short)
    }

    fn is_known_map_key(&self, ann: &DiRawAnnotation) -> bool {
        let short = annotation_short_name(&ann.name);
        self.resolved_builtin_map_key_fqcn(ann).is_some()
            || self.declared_map_keys.contains(&ann.name)
            || self.declared_map_keys.contains(short)
    }

    fn resolved_builtin_qualifier_fqcn(&self, ann: &DiRawAnnotation) -> Option<String> {
        if self.is_framework_ann(ann, "ApplicationContext") {
            Some("dagger.hilt.android.qualifiers.ApplicationContext".to_string())
        } else if self.is_framework_ann(ann, "ActivityContext") {
            Some("dagger.hilt.android.qualifiers.ActivityContext".to_string())
        } else {
            None
        }
    }

    fn resolved_builtin_map_key_fqcn(&self, ann: &DiRawAnnotation) -> Option<&'static str> {
        let fq = if ann.name.starts_with("dagger.multibindings.")
            || ann.name.starts_with("dev.zacsweers.metro.")
        {
            Some(ann.name.as_str())
        } else if let Some(found) = self.imports.iter().find_map(|i| {
            if i.is_wildcard
                || (!i.path.starts_with("dagger.multibindings.")
                    && !i.path.starts_with("dev.zacsweers.metro."))
            {
                return None;
            }
            let eff = i
                .alias
                .as_deref()
                .unwrap_or_else(|| i.path.rsplit('.').next().unwrap_or(i.path.as_str()));
            (eff == ann.name).then_some(i.path.as_str())
        }) {
            Some(found)
        } else if self.has_metro_wildcard && !self.has_dagger_import {
            match ann.name.as_str() {
                "StringKey" => Some("dev.zacsweers.metro.StringKey"),
                "IntKey" => Some("dev.zacsweers.metro.IntKey"),
                "LongKey" => Some("dev.zacsweers.metro.LongKey"),
                "ClassKey" => Some("dev.zacsweers.metro.ClassKey"),
                _ => None,
            }
        } else {
            None
        };
        match fq? {
            "dagger.multibindings.StringKey" => Some("dagger.multibindings.StringKey"),
            "dagger.multibindings.IntKey" => Some("dagger.multibindings.IntKey"),
            "dagger.multibindings.LongKey" => Some("dagger.multibindings.LongKey"),
            "dagger.multibindings.ClassKey" => Some("dagger.multibindings.ClassKey"),
            "dev.zacsweers.metro.StringKey" => Some("dev.zacsweers.metro.StringKey"),
            "dev.zacsweers.metro.IntKey" => Some("dev.zacsweers.metro.IntKey"),
            "dev.zacsweers.metro.LongKey" => Some("dev.zacsweers.metro.LongKey"),
            "dev.zacsweers.metro.ClassKey" => Some("dev.zacsweers.metro.ClassKey"),
            _ => None,
        }
    }

    fn resolve_ann_with_origin(&self, ann_name: &str) -> (String, AnnotationOrigin) {
        resolve_di_annotation(self.imports, ann_name)
    }

    /// Resolves an annotation's canonical short name respecting explicit imports and aliases.
    /// Returns `(short_name, contradicted_by_explicit_import)`.
    fn resolve_framework_ann(&self, ann_name: &str) -> (String, bool) {
        let (short, origin) = self.resolve_ann_with_origin(ann_name);
        (short, origin.is_contradicted())
    }

    fn is_framework_ann(&self, ann: &DiRawAnnotation, expected: &str) -> bool {
        let (short, contradicted) = self.resolve_framework_ann(&ann.name);
        !contradicted && short == expected
    }

    fn is_metro_ann(&self, ann: &DiRawAnnotation, expected: &str) -> bool {
        let (short, origin) = self.resolve_ann_with_origin(&ann.name);
        if origin.is_contradicted() || short != expected {
            return false;
        }
        matches!(origin, AnnotationOrigin::Metro)
            || (matches!(origin, AnnotationOrigin::Unqualified) && self.has_metro_import)
            || (matches!(origin, AnnotationOrigin::Unqualified)
                && matches!(
                    expected,
                    "DependencyGraph"
                        | "DependencyGraph.Factory"
                        | "GraphExtension"
                        | "GraphExtension.Factory"
                        | "ContributesGraphExtension"
                        | "ContributesGraphExtension.Factory"
                        | "BindingContainer"
                        | "ContributesTo"
                        | "ContributesBinding"
                        | "ContributesIntoSet"
                        | "ContributesIntoMap"
                        | "SingleIn"
                ))
    }

    fn is_known_structural(&self, ann: &DiRawAnnotation) -> bool {
        let (resolved_short, origin) = self.resolve_ann_with_origin(&ann.name);
        if origin.is_contradicted() {
            return false;
        }
        let is_unimported_builtin_mk = self.resolved_builtin_map_key_fqcn(ann).is_none()
            && matches!(
                annotation_short_name(&ann.name),
                "StringKey" | "IntKey" | "LongKey" | "ClassKey"
            );
        if is_unimported_builtin_mk {
            return false;
        }
        if is_known_dagger_structural_annotation(&resolved_short) {
            return true;
        }
        is_known_metro_structural_annotation(&resolved_short)
            && (origin == AnnotationOrigin::Metro
                || self.has_metro_import
                || matches!(
                    resolved_short.as_str(),
                    "DependencyGraph"
                        | "DependencyGraph.Factory"
                        | "GraphExtension"
                        | "GraphExtension.Factory"
                        | "ContributesGraphExtension"
                        | "ContributesGraphExtension.Factory"
                        | "BindingContainer"
                        | "ContributesTo"
                        | "ContributesBinding"
                        | "ContributesIntoSet"
                        | "ContributesIntoMap"
                        | "SingleIn"
                ))
    }

    fn family_and_origin_for_decl(
        &self,
        decl_anns: &[DiRawAnnotation],
    ) -> (BindingFamily, OriginTag) {
        let has_explicit_metro = decl_anns.iter().any(|a| {
            let (s, o) = self.resolve_ann_with_origin(&a.name);
            o == AnnotationOrigin::Metro
                || (!o.is_contradicted()
                    && matches!(
                        s.as_str(),
                        "DependencyGraph"
                            | "DependencyGraph.Factory"
                            | "GraphExtension"
                            | "GraphExtension.Factory"
                            | "ContributesGraphExtension"
                            | "ContributesGraphExtension.Factory"
                            | "BindingContainer"
                            | "ContributesTo"
                            | "ContributesBinding"
                            | "ContributesIntoSet"
                            | "ContributesIntoMap"
                            | "SingleIn"
                    ))
        });
        let has_explicit_hilt_or_dagger = decl_anns.iter().any(|a| {
            let (s, o) = self.resolve_ann_with_origin(&a.name);
            matches!(o, AnnotationOrigin::Hilt | AnnotationOrigin::Dagger)
                || (!o.is_contradicted()
                    && matches!(
                        s.as_str(),
                        "InstallIn"
                            | "TestInstallIn"
                            | "HiltViewModel"
                            | "HiltWorker"
                            | "HiltAndroidApp"
                            | "HiltAndroidTest"
                            | "AndroidEntryPoint"
                            | "EntryPoint"
                            | "Module"
                            | "Component"
                            | "Subcomponent"
                    ))
        });
        if has_explicit_metro && !has_explicit_hilt_or_dagger {
            return (BindingFamily::Metro, OriginTag::Metro);
        }
        if has_explicit_hilt_or_dagger {
            return (BindingFamily::Dagger, self.origin_tag_for_class(decl_anns));
        }
        if self.has_metro_import && !self.has_dagger_import && !self.has_hilt_import {
            return (BindingFamily::Metro, OriginTag::Metro);
        }
        (BindingFamily::Dagger, self.origin_tag_for_class(decl_anns))
    }

    fn is_inject_annotation(&self, ann: &DiRawAnnotation) -> bool {
        self.is_framework_ann(ann, "Inject")
    }

    fn is_inject_or_assisted_inject(&self, ann: &DiRawAnnotation) -> (bool, bool) {
        (
            self.is_framework_ann(ann, "Inject"),
            self.is_framework_ann(ann, "AssistedInject"),
        )
    }

    fn is_named_qualifier(&self, ann: &DiRawAnnotation) -> bool {
        self.is_framework_ann(ann, "Named")
    }

    fn is_assisted_param(&self, ann: &DiRawAnnotation) -> bool {
        self.is_framework_ann(ann, "Assisted")
    }

    fn origin_tag_for_class(&self, class_anns: &[DiRawAnnotation]) -> OriginTag {
        let has_hilt = self.has_hilt_import
            || class_anns.iter().any(|a| {
                let (s, c) = self.resolve_framework_ann(&a.name);
                !c && matches!(
                    s.as_str(),
                    "InstallIn"
                        | "TestInstallIn"
                        | "HiltViewModel"
                        | "HiltWorker"
                        | "HiltAndroidApp"
                        | "HiltAndroidTest"
                        | "AndroidEntryPoint"
                        | "EntryPoint"
                )
            });
        if has_hilt {
            OriginTag::Hilt
        } else if self.has_dagger_import
            || class_anns.iter().any(|a| {
                let (s, c) = self.resolve_framework_ann(&a.name);
                !c && matches!(
                    s.as_str(),
                    "Module" | "Component" | "Subcomponent" | "AssistedInject"
                )
            })
        {
            OriginTag::Dagger
        } else {
            OriginTag::Jsr330
        }
    }
}

pub(super) fn extract_annotation_di(
    syntax: &ParsedSyntax,
    source: &str,
    package_name: Option<&str>,
    imports: &[DiRawImport],
    meta_decls: &[DiMetaAnnotationDecl],
) -> AnnotationExtractResult {
    let ctx = AnnotationFileContext::new(imports, meta_decls);
    let mut out = AnnotationExtractResult {
        modules: Vec::new(),
        bindings: Vec::new(),
        requests: Vec::new(),
        non_reg_targets: Vec::new(),
        diags: Vec::new(),
    };

    enum DaggerWork<'tree> {
        Node(Node<'tree>),
        EnterBody(Node<'tree>),
        ExitScope {
            prev_owner_len: usize,
            prev_tp_len: usize,
        },
    }

    let root = syntax.tree().root_node();
    let mut owner_chain: Vec<String> = Vec::new();
    let mut type_params_stack: Vec<String> = Vec::new();
    let mut pending_stack: Vec<Vec<DiRawAnnotation>> = vec![Vec::new()];
    let mut stack: Vec<DaggerWork<'_>> = Vec::new();
    {
        let mut cursor = root.walk();
        let children: Vec<Node<'_>> = root.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(DaggerWork::Node(child));
        }
    }

    while let Some(work) = stack.pop() {
        match work {
            DaggerWork::ExitScope {
                prev_owner_len,
                prev_tp_len,
            } => {
                owner_chain.truncate(prev_owner_len);
                type_params_stack.truncate(prev_tp_len);
                if pending_stack.len() > 1 {
                    pending_stack.pop();
                }
            }
            DaggerWork::EnterBody(body) => {
                pending_stack.push(Vec::new());
                let mut c = body.walk();
                let children: Vec<Node<'_>> = body.children(&mut c).collect();
                for ch in children.into_iter().rev() {
                    stack.push(DaggerWork::Node(ch));
                }
            }
            DaggerWork::Node(node) => {
                if matches!(node.kind(), "package_header" | "import") || is_kotlin_comment(node) {
                    continue;
                }
                let pending = pending_stack.last_mut().expect("pending scope exists");
                match node.kind() {
                    "annotated_expression" => {
                        let (anns, tail) = flatten_annotated_expression(syntax, node, source);
                        if tail.is_none() {
                            pending.extend(anns);
                            continue;
                        }
                        let Some(recovered) = recover_annotated_type_decl(syntax, node, source)
                        else {
                            pending.clear();
                            continue;
                        };
                        let mut anns = std::mem::take(pending);
                        anns.extend(recovered.anns);
                        let prev_owner_len = owner_chain.len();
                        let prev_tp_len = type_params_stack.len();
                        if recovered.kind == "object" {
                            if let Some(body) = process_object_decl(
                                &ctx,
                                syntax,
                                node,
                                source,
                                package_name,
                                &owner_chain,
                                &type_params_stack,
                                recovered.name.clone(),
                                anns,
                                false,
                                Some(recovered.body),
                                &mut out,
                            ) {
                                owner_chain.push(recovered.name);
                                stack.push(DaggerWork::ExitScope {
                                    prev_owner_len,
                                    prev_tp_len,
                                });
                                stack.push(DaggerWork::EnterBody(body));
                            }
                        } else if let Some(body) = process_class_decl(
                            &ctx,
                            syntax,
                            node,
                            source,
                            package_name,
                            &owner_chain,
                            recovered.name.clone(),
                            type_params_stack.clone(),
                            anns,
                            false,
                            None,
                            Some(recovered.body),
                            &mut out,
                        ) {
                            owner_chain.push(recovered.name);
                            stack.push(DaggerWork::ExitScope {
                                prev_owner_len,
                                prev_tp_len,
                            });
                            stack.push(DaggerWork::EnterBody(body));
                        }
                    }
                    "class_declaration" => {
                        let extra_anns = std::mem::take(pending);
                        let Some(name_node) = node.child_by_field_name("name") else {
                            continue;
                        };
                        let name = node_text(name_node, source).trim().to_string();
                        let added_tps = extract_type_param_names(node, source);
                        let mut full_tps = type_params_stack.clone();
                        full_tps.extend(added_tps.iter().cloned());
                        let mut anns = extra_anns;
                        anns.extend(extract_annotations(syntax, node, source));
                        let ctor = first_child_of_kind(node, "primary_constructor");
                        let body = first_child_of_kind(node, "class_body");
                        let prev_owner_len = owner_chain.len();
                        let prev_tp_len = type_params_stack.len();
                        if let Some(nested_body) = process_class_decl(
                            &ctx,
                            syntax,
                            node,
                            source,
                            package_name,
                            &owner_chain,
                            name.clone(),
                            full_tps,
                            anns,
                            has_modifier(node, source, "actual"),
                            ctor,
                            body,
                            &mut out,
                        ) {
                            owner_chain.push(name);
                            type_params_stack.extend(added_tps);
                            stack.push(DaggerWork::ExitScope {
                                prev_owner_len,
                                prev_tp_len,
                            });
                            stack.push(DaggerWork::EnterBody(nested_body));
                        }
                    }
                    "object_declaration" => {
                        let extra_anns = std::mem::take(pending);
                        let Some(name_node) = node.child_by_field_name("name") else {
                            continue;
                        };
                        let name = node_text(name_node, source).trim().to_string();
                        let mut anns = extra_anns;
                        anns.extend(extract_annotations(syntax, node, source));
                        let body = first_child_of_kind(node, "class_body");
                        let prev_owner_len = owner_chain.len();
                        let prev_tp_len = type_params_stack.len();
                        if let Some(nested_body) = process_object_decl(
                            &ctx,
                            syntax,
                            node,
                            source,
                            package_name,
                            &owner_chain,
                            &type_params_stack,
                            name.clone(),
                            anns,
                            has_modifier(node, source, "actual"),
                            body,
                            &mut out,
                        ) {
                            owner_chain.push(name);
                            stack.push(DaggerWork::ExitScope {
                                prev_owner_len,
                                prev_tp_len,
                            });
                            stack.push(DaggerWork::EnterBody(nested_body));
                        }
                    }
                    "companion_object" | "class_member_declaration" => {
                        let mut c = node.walk();
                        let children: Vec<Node<'_>> = node.children(&mut c).collect();
                        if node.kind() == "companion_object" {
                            let mut anns = std::mem::take(pending);
                            anns.extend(extract_annotations(syntax, node, source));
                            let body = first_child_of_kind(node, "class_body");
                            let Some(comp_name) = companion_owner_name(node, source) else {
                                continue;
                            };
                            if anns.iter().any(|a| {
                                ctx.is_framework_ann(a, "Module")
                                    || ctx.is_metro_ann(a, "BindingContainer")
                                    || ctx.is_metro_ann(a, "ContributesTo")
                            }) {
                                let prev_owner_len = owner_chain.len();
                                let prev_tp_len = type_params_stack.len();
                                if let Some(nested_body) = process_object_decl(
                                    &ctx,
                                    syntax,
                                    node,
                                    source,
                                    package_name,
                                    &owner_chain,
                                    &type_params_stack,
                                    comp_name.clone(),
                                    anns,
                                    has_modifier(node, source, "actual"),
                                    body,
                                    &mut out,
                                ) {
                                    owner_chain.push(comp_name);
                                    stack.push(DaggerWork::ExitScope {
                                        prev_owner_len,
                                        prev_tp_len,
                                    });
                                    stack.push(DaggerWork::EnterBody(nested_body));
                                }
                            } else if let Some(body) = body {
                                let prev_owner_len = owner_chain.len();
                                owner_chain.push(comp_name);
                                stack.push(DaggerWork::ExitScope {
                                    prev_owner_len,
                                    prev_tp_len: type_params_stack.len(),
                                });
                                stack.push(DaggerWork::EnterBody(body));
                            } else {
                                for ch in children.into_iter().rev() {
                                    stack.push(DaggerWork::Node(ch));
                                }
                            }
                        } else {
                            for ch in children.into_iter().rev() {
                                stack.push(DaggerWork::Node(ch));
                            }
                        }
                    }
                    _ => {
                        pending.clear();
                    }
                }
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn process_class_decl<'tree>(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    node: Node<'tree>,
    source: &str,
    package_name: Option<&str>,
    owner_chain: &[String],
    name: String,
    type_params: Vec<String>,
    anns: Vec<DiRawAnnotation>,
    is_actual: bool,
    primary_ctor: Option<Node<'tree>>,
    body: Option<Node<'tree>>,
    out: &mut AnnotationExtractResult,
) -> Option<Node<'tree>> {
    let mut next_chain = owner_chain.to_vec();
    next_chain.push(name);
    let rel_name = next_chain.join(".");
    let symbol = match package_name {
        Some(pkg) if !pkg.is_empty() => format!("{pkg}.{rel_name}"),
        _ => rel_name,
    };
    let decl_span = union_leading_span(&anns, node_span(syntax, node));

    let is_module = anns.iter().any(|a| ctx.is_framework_ann(a, "Module"));
    let is_entry_point = anns.iter().any(|a| ctx.is_framework_ann(a, "EntryPoint"));
    let is_hilt_vm = anns.iter().any(|a| ctx.is_framework_ann(a, "HiltViewModel"));
    let is_hilt_worker = anns.iter().any(|a| ctx.is_framework_ann(a, "HiltWorker"));
    let is_android_entry_point = anns.iter().any(|a| {
        ctx.is_framework_ann(a, "AndroidEntryPoint")
            || ctx.is_framework_ann(a, "HiltAndroidApp")
            || ctx.is_framework_ann(a, "HiltAndroidTest")
    });
    let is_component_builder = anns.iter().any(|a| {
        ctx.is_framework_ann(a, "Component")
            || ctx.is_framework_ann(a, "Subcomponent")
            || matches!(
                annotation_short_name(&a.name),
                "Component.Builder"
                    | "Subcomponent.Builder"
                    | "Component.Factory"
                    | "Subcomponent.Factory"
                    | "Builder"
                    | "Factory"
            )
    });

    // Metro graph / graph-extension / binding-container handling.
    let metro_graph_ann = anns.iter().find(|a| ctx.is_metro_ann(a, "DependencyGraph"));
    let metro_ext_ann = anns
        .iter()
        .find(|a| ctx.is_metro_ann(a, "GraphExtension") || ctx.is_metro_ann(a, "ContributesGraphExtension"));
    let metro_bc_ann = anns.iter().find(|a| ctx.is_metro_ann(a, "BindingContainer"));
    let metro_contributes_to_anns: Vec<&DiRawAnnotation> = anns
        .iter()
        .filter(|a| ctx.is_metro_ann(a, "ContributesTo"))
        .collect();
    let is_metro_factory = anns.iter().any(|a| {
        ctx.is_metro_ann(a, "DependencyGraph.Factory")
            || ctx.is_metro_ann(a, "GraphExtension.Factory")
            || ctx.is_metro_ann(a, "ContributesGraphExtension.Factory")
    });
    let is_assisted_factory = anns.iter().any(|a| ctx.is_framework_ann(a, "AssistedFactory"));

    if metro_graph_ann.is_some() || metro_ext_ann.is_some() {
        let is_ext = metro_ext_ann.is_some() && metro_graph_ann.is_none();
        let ann = metro_graph_ann.or(metro_ext_ann).expect("graph ann present");
        let spec = metro::parse_graph_ann(ann);
        let mut installed_in = Vec::new();
        let mut replaces = Vec::new();
        let mut includes = spec.binding_containers;
        let mut has_bad = spec.has_unsupported;
        if let Some(bc) = metro_bc_ann {
            let (bc_inc, bc_bad) = metro::parse_binding_container_includes(bc);
            includes.extend(bc_inc);
            has_bad |= bc_bad;
        }
        for ct in &metro_contributes_to_anns {
            let cts = metro::parse_contributes_to_ann(ct);
            installed_in.extend(cts.scopes);
            replaces.extend(cts.replaces);
            has_bad |= cts.has_unsupported;
        }
        let has_syntax_error = has_bad || syntax.intersects_error(node.start_byte(), node.end_byte());
        if let Some(body) = body {
            extract_metro_graph_members(
                ctx,
                syntax,
                body,
                source,
                &symbol,
                &type_params,
                &mut includes,
                &mut installed_in,
                &mut replaces,
                out,
            );
        }
        out.modules.push(DiRawModuleFact {
            family: BindingFamily::Metro,
            kind: if is_ext {
                DiModuleKind::MetroGraphExtension
            } else {
                DiModuleKind::MetroGraph
            },
            symbol,
            is_actual,
            is_test_install_in: false,
            has_syntax_error,
            type_params,
            installed_in,
            replaces,
            includes,
            scopes: spec.scopes,
            excludes: spec.excludes,
            span: decl_span,
        });
        return body;
    }

    if !is_module
        && !is_metro_factory
        && !is_assisted_factory
        && (metro_bc_ann.is_some() || !metro_contributes_to_anns.is_empty())
    {
        emit_metro_binding_container(
            ctx,
            syntax,
            node,
            source,
            &symbol,
            &type_params,
            &anns,
            metro_bc_ann,
            &metro_contributes_to_anns,
            is_actual,
            body,
            decl_span,
            out,
        );
        return body;
    }

    // Do not treat `@DependencyGraph.Factory`, `@GraphExtension.Factory`, or `@AssistedFactory`
    // as standalone injectable classes.
    if is_metro_factory || is_assisted_factory {
        return body;
    }

    if is_module {
        let (installed_in, replaces, is_test_install_in, install_in_unsupported) =
            parse_install_in(ctx, &anns);
        let (includes, includes_unsupported) = parse_module_includes(ctx, &anns);
        let has_syntax_error = install_in_unsupported
            || includes_unsupported
            || syntax.intersects_error(node.start_byte(), node.end_byte());
        out.modules.push(DiRawModuleFact {
            family: BindingFamily::Dagger,
            kind: DiModuleKind::DaggerModule,
            symbol: symbol.clone(),
            is_actual,
            is_test_install_in,
            has_syntax_error,
            type_params: type_params.clone(),
            installed_in,
            replaces,
            includes,
            scopes: Vec::new(),
            excludes: Vec::new(),
            span: decl_span,
        });
        if let Some(body) = body {
            extract_module_members(
                ctx,
                syntax,
                body,
                source,
                &symbol,
                &type_params,
                &anns,
                out,
            );
        }
        return body;
    }

    if is_entry_point {
        let (family, _) = ctx.family_and_origin_for_decl(&anns);
        out.non_reg_targets.push(DiRawNonRegTarget {
            symbol: symbol.clone(),
            target_kind: RequestOwnerKind::EntryPoint,
            family,
            type_params,
            span: decl_span,
        });
        if let Some(body) = body {
            extract_entry_point_methods(ctx, syntax, body, source, &symbol, family, out);
        }
        return body;
    }

    // Record non-registration framework target metadata.
    if is_hilt_vm {
        let target_kind = if anns
            .iter()
            .find(|a| ctx.is_framework_ann(a, "HiltViewModel"))
            .is_some_and(|a| a.args.iter().any(|arg| arg.contains("assistedFactory")))
        {
            RequestOwnerKind::AssistedTarget
        } else {
            RequestOwnerKind::ManagedViewModel
        };
        out.non_reg_targets.push(DiRawNonRegTarget {
            symbol: symbol.clone(),
            target_kind,
            family: BindingFamily::Dagger,
            type_params: type_params.clone(),
            span: decl_span,
        });
    }
    if is_hilt_worker {
        out.non_reg_targets.push(DiRawNonRegTarget {
            symbol: symbol.clone(),
            target_kind: RequestOwnerKind::AssistedTarget,
            family: BindingFamily::Dagger,
            type_params: type_params.clone(),
            span: decl_span,
        });
    }
    if is_android_entry_point {
        out.non_reg_targets.push(DiRawNonRegTarget {
            symbol: symbol.clone(),
            target_kind: RequestOwnerKind::MembersInjection,
            family: BindingFamily::Dagger,
            type_params: type_params.clone(),
            span: decl_span,
        });
    }

    // Primary constructor (`@Inject` or `@AssistedInject` on ctor OR Metro class header).
    let class_has_inject = anns.iter().any(|a| ctx.is_inject_annotation(a));
    let class_has_assisted_inject = anns
        .iter()
        .any(|a| ctx.is_framework_ann(a, "AssistedInject"));
    if let Some(ctor) = primary_ctor {
        extract_constructor_injection(
            ctx,
            syntax,
            ctor,
            source,
            &symbol,
            &anns,
            &type_params,
            is_hilt_vm,
            is_hilt_worker,
            class_has_inject,
            class_has_assisted_inject,
            out,
        );
    } else if class_has_inject || class_has_assisted_inject {
        extract_class_level_zero_arg_inject(
            ctx,
            node,
            syntax,
            &symbol,
            &anns,
            &type_params,
            is_hilt_vm,
            is_hilt_worker,
            class_has_assisted_inject,
            out,
        );
    }

    // Metro repeatable `@ContributesBinding` / `@ContributesIntoSet` / `@ContributesIntoMap`.
    extract_metro_contributions(
        ctx,
        syntax,
        node,
        source,
        &symbol,
        &type_params,
        &anns,
        false,
        decl_span,
        out,
    );

    // Body: secondary constructors, `@Inject` fields/properties, `@BindsInstance` builders.
    // Nested types are returned for iterative traversal (preserving detached leading annotations).
    if let Some(body) = body {
        let mut c = body.walk();
        for ch in body.children(&mut c) {
            let member = unwrap_class_member(ch);
            match member.kind() {
                "secondary_constructor" => {
                    extract_constructor_injection(
                        ctx,
                        syntax,
                        member,
                        source,
                        &symbol,
                        &anns,
                        &type_params,
                        is_hilt_vm,
                        is_hilt_worker,
                        false,
                        false,
                        out,
                    );
                }
                "property_declaration" => {
                    extract_member_property_injection(
                        ctx,
                        syntax,
                        member,
                        source,
                        &symbol,
                        &type_params,
                        is_android_entry_point,
                        out,
                    );
                }
                "function_declaration" => {
                    if is_component_builder {
                        extract_binds_instance_method(
                            ctx,
                            syntax,
                            member,
                            source,
                            &symbol,
                            &type_params,
                            out,
                        );
                    }
                    let fn_anns = extract_annotations(syntax, member, source);
                    if fn_anns.iter().any(|a| ctx.is_framework_ann(a, "Inject")) {
                        let (family, _) = ctx.family_and_origin_for_decl(&anns);
                        if !type_params.is_empty()
                            && !out.non_reg_targets.iter().any(|t| {
                                t.symbol == symbol
                                    && t.target_kind == RequestOwnerKind::MembersInjection
                            })
                        {
                            out.non_reg_targets.push(DiRawNonRegTarget {
                                symbol: symbol.clone(),
                                target_kind: RequestOwnerKind::MembersInjection,
                                family,
                                type_params: type_params.clone(),
                                span: node_span(syntax, member),
                            });
                        }
                        let params = extract_fn_params(syntax, member, source);
                        for p in params {
                            emit_dagger_param_request(
                                ctx,
                                family,
                                &symbol,
                                RequestOwnerKind::MembersInjection,
                                &p,
                                out,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        return Some(body);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn process_object_decl<'tree>(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    node: Node<'tree>,
    source: &str,
    package_name: Option<&str>,
    owner_chain: &[String],
    enclosing_type_params: &[String],
    name: String,
    anns: Vec<DiRawAnnotation>,
    is_actual: bool,
    body: Option<Node<'tree>>,
    out: &mut AnnotationExtractResult,
) -> Option<Node<'tree>> {
    let mut next_chain = owner_chain.to_vec();
    next_chain.push(name);
    let rel_name = next_chain.join(".");
    let symbol = match package_name {
        Some(pkg) if !pkg.is_empty() => format!("{pkg}.{rel_name}"),
        _ => rel_name,
    };
    let decl_span = union_leading_span(&anns, node_span(syntax, node));

    let is_module = anns.iter().any(|a| ctx.is_framework_ann(a, "Module"));
    let metro_bc_ann = anns.iter().find(|a| ctx.is_metro_ann(a, "BindingContainer"));
    let metro_contributes_to_anns: Vec<&DiRawAnnotation> = anns
        .iter()
        .filter(|a| ctx.is_metro_ann(a, "ContributesTo"))
        .collect();

    if is_module {
        let (installed_in, replaces, is_test_install_in, install_in_unsupported) =
            parse_install_in(ctx, &anns);
        let (includes, includes_unsupported) = parse_module_includes(ctx, &anns);
        let has_syntax_error = install_in_unsupported
            || includes_unsupported
            || syntax.intersects_error(node.start_byte(), node.end_byte());
        out.modules.push(DiRawModuleFact {
            family: BindingFamily::Dagger,
            kind: DiModuleKind::DaggerModule,
            symbol: symbol.clone(),
            is_actual,
            is_test_install_in,
            has_syntax_error,
            type_params: enclosing_type_params.to_vec(),
            installed_in,
            replaces,
            includes,
            scopes: Vec::new(),
            excludes: Vec::new(),
            span: decl_span,
        });
        if let Some(body) = body {
            extract_module_members(
                ctx,
                syntax,
                body,
                source,
                &symbol,
                enclosing_type_params,
                &anns,
                out,
            );
        }
        return body;
    }

    if metro_bc_ann.is_some() || !metro_contributes_to_anns.is_empty() {
        emit_metro_binding_container(
            ctx,
            syntax,
            node,
            source,
            &symbol,
            enclosing_type_params,
            &anns,
            metro_bc_ann,
            &metro_contributes_to_anns,
            is_actual,
            body,
            decl_span,
            out,
        );
        return body;
    }

    extract_metro_contributions(
        ctx,
        syntax,
        node,
        source,
        &symbol,
        enclosing_type_params,
        &anns,
        true,
        decl_span,
        out,
    );
    body
}
