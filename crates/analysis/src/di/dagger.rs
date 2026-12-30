//! Hilt / Dagger / JSR-330 Phase A Kotlin AST extraction (no `import dagger.` guard).

use std::collections::BTreeSet;

use tree_sitter::Node;

use crate::di::kotlin_ast::{
    annotation_short_name, children_of_kind, clean_type_text, extract_annotations,
    extract_type_param_names, first_child_of_kind, function_return_type, has_modifier,
    parse_kclass_list_arg_checked, property_declared_type, property_name,
};
use crate::di::types::{
    META_BINDING_HEURISTIC_TYPE, META_BINDING_TYPE_PARAMS, META_BINDING_UNRESOLVED_ANN,
    META_CONDITIONAL_RETURN, META_DAGGER_BINDING_ALIAS_QUALIFIER_RAW,
    META_DAGGER_PROVIDES_BODY_RETURN,
    META_MAP_KEY, META_MODULE_TEST_INSTALL_IN, META_NON_REG_TARGET,
    META_OWNER_TYPE_PARAMS, META_SYNTAX_ERROR, META_VARARG_ELEM, QUAL_NAMED_CONST_PREFIX,
    QUAL_NAMED_DYNAMIC_PREFIX, QUAL_NAMED_STR_PREFIX, encode_candidate_anns,
    is_known_dagger_structural_annotation, is_known_non_di_annotation, make_meta, node_span,
    node_text,
};
use crate::model::di::{
    BindingFamily, DiModuleKind, DiRawAnnotation, DiRawBindingFact, DiRawExposureFact,
    DiRawImport, DiRawModuleFact, DiRawRequestFact, Lifetime, OriginTag, RequestContext,
    RequestKind, RequestOwnerKind,
};
use crate::syntax::ParsedSyntax;

pub struct DaggerExtractResult {
    pub modules: Vec<DiRawModuleFact>,
    pub bindings: Vec<DiRawBindingFact>,
    pub requests: Vec<DiRawRequestFact>,
    pub raw_annotations: Vec<DiRawAnnotation>,
    pub meta_annotations: Vec<DiRawAnnotation>,
}

struct FileDaggerContext<'a> {
    imports: &'a [DiRawImport],
    declared_qualifiers: BTreeSet<String>,
    declared_scopes: BTreeSet<String>,
    declared_map_keys: BTreeSet<String>,
    has_hilt_import: bool,
    has_dagger_import: bool,
}

impl<'a> FileDaggerContext<'a> {
    fn new(imports: &'a [DiRawImport], decl_meta: &[DiRawAnnotation]) -> Self {
        let mut declared_qualifiers = BTreeSet::new();
        let mut declared_scopes = BTreeSet::new();
        let mut declared_map_keys = BTreeSet::new();
        for m in decl_meta {
            match m.name.as_str() {
                crate::di::types::META_QUALIFIER_DECL => {
                    for a in &m.args {
                        declared_qualifiers.insert(a.clone());
                        if let Some(short) = a.rsplit('.').next() {
                            declared_qualifiers.insert(short.to_string());
                        }
                    }
                }
                crate::di::types::META_SCOPE_DECL => {
                    for a in &m.args {
                        declared_scopes.insert(a.clone());
                        if let Some(short) = a.rsplit('.').next() {
                            declared_scopes.insert(short.to_string());
                        }
                    }
                }
                crate::di::types::META_MAP_KEY_DECL => {
                    if let Some(fq) = m.args.first() {
                        declared_map_keys.insert(fq.clone());
                    }
                    if let Some(rel) = m.args.get(1) {
                        declared_map_keys.insert(rel.clone());
                        if let Some(short) = rel.rsplit('.').next() {
                            declared_map_keys.insert(short.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        let has_hilt_import = imports.iter().any(|i| {
            i.path.starts_with("dagger.hilt.") || i.path.starts_with("androidx.hilt.")
        });
        let has_dagger_import = imports.iter().any(|i| i.path.starts_with("dagger."));
        Self {
            imports,
            declared_qualifiers,
            declared_scopes,
            declared_map_keys,
            has_hilt_import,
            has_dagger_import,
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
        let fq = if ann.name.starts_with("dagger.multibindings.") {
            Some(ann.name.as_str())
        } else {
            self.imports.iter().find_map(|i| {
                if i.is_wildcard || !i.path.starts_with("dagger.multibindings.") {
                    return None;
                }
                let eff = i
                    .alias
                    .as_deref()
                    .unwrap_or_else(|| i.path.rsplit('.').next().unwrap_or(i.path.as_str()));
                if eff == ann.name {
                    Some(i.path.as_str())
                } else {
                    None
                }
            })
        };
        match fq? {
            "dagger.multibindings.StringKey" => Some("dagger.multibindings.StringKey"),
            "dagger.multibindings.IntKey" => Some("dagger.multibindings.IntKey"),
            "dagger.multibindings.LongKey" => Some("dagger.multibindings.LongKey"),
            "dagger.multibindings.ClassKey" => Some("dagger.multibindings.ClassKey"),
            _ => None,
        }
    }

    /// Resolves an annotation's canonical short name respecting explicit imports and aliases.
    /// Returns `(short_name, contradicted_by_explicit_import)`.
    fn resolve_framework_ann(&self, ann_name: &str) -> (String, bool) {
        crate::di::kotlin_ast::resolve_framework_ann(self.imports, ann_name)
    }

    fn is_framework_ann(&self, ann: &DiRawAnnotation, expected: &str) -> bool {
        let (short, contradicted) = self.resolve_framework_ann(&ann.name);
        !contradicted && short == expected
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

pub fn extract_dagger(
    syntax: &ParsedSyntax,
    source: &str,
    package_name: Option<&str>,
    imports: &[DiRawImport],
    decl_meta: &[DiRawAnnotation],
) -> DaggerExtractResult {
    let ctx = FileDaggerContext::new(imports, decl_meta);
    let mut out = DaggerExtractResult {
        modules: Vec::new(),
        bindings: Vec::new(),
        requests: Vec::new(),
        raw_annotations: Vec::new(),
        meta_annotations: Vec::new(),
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
                if matches!(node.kind(), "package_header" | "import")
                    || crate::di::kotlin_ast::is_kotlin_comment(node)
                {
                    continue;
                }
                let pending = pending_stack.last_mut().expect("pending scope exists");
                match node.kind() {
                    "annotated_expression" => {
                        let (anns, tail) = crate::di::kotlin_ast::flatten_annotated_expression(
                            syntax, node, source,
                        );
                        if tail.is_none() {
                            pending.extend(anns);
                            continue;
                        }
                        let Some(recovered) =
                            crate::di::kotlin_ast::recover_annotated_type_decl(
                                syntax, node, source,
                            )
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
                            let Some(comp_name) =
                                crate::di::kotlin_ast::companion_owner_name(node, source)
                            else {
                                continue;
                            };
                            if anns.iter().any(|a| ctx.is_framework_ann(a, "Module")) {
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
    ctx: &FileDaggerContext<'_>,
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
    out: &mut DaggerExtractResult,
) -> Option<Node<'tree>> {
    let mut next_chain = owner_chain.to_vec();
    next_chain.push(name);
    let rel_name = next_chain.join(".");
    let symbol = match package_name {
        Some(pkg) if !pkg.is_empty() => format!("{pkg}.{rel_name}"),
        _ => rel_name,
    };
    if !anns.is_empty() {
        out.raw_annotations.extend(anns.clone());
    }
    let decl_span = crate::di::kotlin_ast::union_leading_span(&anns, node_span(syntax, node));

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

    if !type_params.is_empty()
        && (is_module || is_entry_point || is_hilt_vm || is_hilt_worker || is_android_entry_point)
    {
        let mut args = vec![symbol.clone()];
        args.extend(type_params.clone());
        out.meta_annotations
            .push(make_meta(META_OWNER_TYPE_PARAMS, args, decl_span));
    }

    if is_module {
        let (installed_in, replaces, is_test_install_in, install_in_unsupported) =
            parse_install_in(ctx, &anns);
        let (includes, includes_unsupported) = parse_module_includes(ctx, &anns);
        if is_test_install_in {
            out.meta_annotations
                .push(make_meta(META_MODULE_TEST_INSTALL_IN, vec![symbol.clone()], decl_span));
        }
        if install_in_unsupported
            || includes_unsupported
            || syntax.intersects_error(node.start_byte(), node.end_byte())
        {
            out.meta_annotations
                .push(make_meta(META_SYNTAX_ERROR, vec![symbol.clone()], decl_span));
        }
        out.modules.push(DiRawModuleFact {
            family: BindingFamily::Dagger,
            kind: DiModuleKind::DaggerModule,
            symbol: symbol.clone(),
            is_actual,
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
        out.meta_annotations.push(make_meta(
            META_NON_REG_TARGET,
            vec![symbol.clone(), "entry_point".to_string()],
            decl_span,
        ));
        if let Some(body) = body {
            extract_entry_point_methods(ctx, syntax, body, source, &symbol, out);
        }
        return body;
    }

    // Record non-registration framework target metadata.
    if is_hilt_vm {
        let mut args = vec![symbol.clone(), "managed_view_model".to_string()];
        if let Some(vm_ann) = anns
            .iter()
            .find(|a| ctx.is_framework_ann(a, "HiltViewModel"))
            && vm_ann.args.iter().any(|a| a.contains("assistedFactory"))
        {
            args[1] = "assisted_target".to_string();
        }
        out.meta_annotations
            .push(make_meta(META_NON_REG_TARGET, args, decl_span));
    }
    if is_hilt_worker {
        out.meta_annotations.push(make_meta(
            META_NON_REG_TARGET,
            vec![symbol.clone(), "assisted_target".to_string()],
            decl_span,
        ));
    }
    if is_android_entry_point {
        out.meta_annotations.push(make_meta(
            META_NON_REG_TARGET,
            vec![symbol.clone(), "members_injection".to_string()],
            decl_span,
        ));
    }

    // Primary constructor (`@Inject` or `@AssistedInject`).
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
            out,
        );
    }

    // Body: secondary constructors, `@Inject` fields/properties, `@BindsInstance` builders.
    // Nested types are returned for iterative traversal (preserving detached leading annotations).
    if let Some(body) = body {
        let mut c = body.walk();
        for ch in body.children(&mut c) {
            let member = if ch.kind() == "class_member_declaration" {
                let mut mc = ch.walk();
                ch.children(&mut mc).find(|x| x.is_named()).unwrap_or(ch)
            } else {
                ch
            };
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
                        let params = extract_fn_params(syntax, member, source);
                        for p in params {
                            emit_dagger_param_request(
                                ctx,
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
    ctx: &FileDaggerContext<'_>,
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
    out: &mut DaggerExtractResult,
) -> Option<Node<'tree>> {
    let mut next_chain = owner_chain.to_vec();
    next_chain.push(name);
    let rel_name = next_chain.join(".");
    let symbol = match package_name {
        Some(pkg) if !pkg.is_empty() => format!("{pkg}.{rel_name}"),
        _ => rel_name,
    };
    if !anns.is_empty() {
        out.raw_annotations.extend(anns.clone());
    }
    if anns.iter().any(|a| ctx.is_framework_ann(a, "Module")) {
        let (installed_in, replaces, is_test_install_in, install_in_unsupported) =
            parse_install_in(ctx, &anns);
        let (includes, includes_unsupported) = parse_module_includes(ctx, &anns);
        let decl_span = crate::di::kotlin_ast::union_leading_span(&anns, node_span(syntax, node));
        if is_test_install_in {
            out.meta_annotations
                .push(make_meta(META_MODULE_TEST_INSTALL_IN, vec![symbol.clone()], decl_span));
        }
        if install_in_unsupported
            || includes_unsupported
            || syntax.intersects_error(node.start_byte(), node.end_byte())
        {
            out.meta_annotations
                .push(make_meta(META_SYNTAX_ERROR, vec![symbol.clone()], decl_span));
        }
        out.modules.push(DiRawModuleFact {
            family: BindingFamily::Dagger,
            kind: DiModuleKind::DaggerModule,
            symbol: symbol.clone(),
            is_actual,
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
    body
}

fn parse_module_includes(
    ctx: &FileDaggerContext<'_>,
    anns: &[DiRawAnnotation],
) -> (Vec<String>, bool) {
    let mut includes = Vec::new();
    let mut has_unsupported = false;
    for ann in anns {
        if !ctx.is_framework_ann(ann, "Module") {
            continue;
        }
        for arg in &ann.args {
            let trimmed = arg.trim();
            if let Some((k, _)) = trimmed.split_once('=')
                && k.trim() == "includes"
            {
                let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                includes.extend(parsed);
                has_unsupported |= bad;
            }
        }
    }
    (includes, has_unsupported)
}

fn parse_install_in(
    ctx: &FileDaggerContext<'_>,
    anns: &[DiRawAnnotation],
) -> (Vec<String>, Vec<String>, bool, bool) {
    let mut installed_in = Vec::new();
    let mut replaces = Vec::new();
    let mut is_test_install_in = false;
    let mut has_unsupported = false;
    for ann in anns {
        if ctx.is_framework_ann(ann, "InstallIn") {
            for arg in &ann.args {
                let (parsed, bad) = parse_kclass_list_arg_checked(arg);
                installed_in.extend(parsed);
                has_unsupported |= bad;
            }
        } else if ctx.is_framework_ann(ann, "TestInstallIn") {
            is_test_install_in = true;
            for arg in &ann.args {
                let trimmed = arg.trim();
                if let Some((k, _)) = trimmed.split_once('=') {
                    match k.trim() {
                        "components" => {
                            let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                            installed_in.extend(parsed);
                            has_unsupported |= bad;
                        }
                        "replaces" => {
                            let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                            replaces.extend(parsed);
                            has_unsupported |= bad;
                        }
                        _ => {}
                    }
                } else {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    installed_in.extend(parsed);
                    has_unsupported |= bad;
                }
            }
        }
    }
    (installed_in, replaces, is_test_install_in, has_unsupported)
}

#[allow(clippy::too_many_arguments)]
fn extract_module_members(
    ctx: &FileDaggerContext<'_>,
    syntax: &ParsedSyntax,
    body: Node<'_>,
    source: &str,
    module_symbol: &str,
    enclosing_type_params: &[String],
    module_anns: &[DiRawAnnotation],
    out: &mut DaggerExtractResult,
) {
    let origin_tag = ctx.origin_tag_for_class(module_anns);
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        let member = if ch.kind() == "class_member_declaration" {
            let mut mc = ch.walk();
            ch.children(&mut mc).find(|x| x.is_named()).unwrap_or(ch)
        } else {
            ch
        };
        match member.kind() {
            "companion_object" => {
                let comp_anns = extract_annotations(syntax, member, source);
                if comp_anns.iter().any(|a| ctx.is_framework_ann(a, "Module")) {
                    // `@Module companion object` is extracted as its own module by `walk_dagger_top`.
                    continue;
                }
                if let Some(comp_body) = first_child_of_kind(member, "class_body") {
                    extract_module_members(
                        ctx,
                        syntax,
                        comp_body,
                        source,
                        module_symbol,
                        enclosing_type_params,
                        module_anns,
                        out,
                    );
                }
            }
            "function_declaration" => {
                extract_module_function(
                    ctx,
                    syntax,
                    member,
                    source,
                    module_symbol,
                    enclosing_type_params,
                    origin_tag,
                    out,
                );
            }
            "property_declaration" => {
                extract_module_property(
                    ctx,
                    syntax,
                    member,
                    source,
                    module_symbol,
                    enclosing_type_params,
                    origin_tag,
                    out,
                );
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_module_property(
    ctx: &FileDaggerContext<'_>,
    syntax: &ParsedSyntax,
    prop_node: Node<'_>,
    source: &str,
    module_symbol: &str,
    enclosing_type_params: &[String],
    origin_tag: OriginTag,
    out: &mut DaggerExtractResult,
) {
    let anns = extract_annotations(syntax, prop_node, source);
    let is_provides = anns.iter().any(|a| ctx.is_framework_ann(a, "Provides"));
    let is_binds = anns.iter().any(|a| ctx.is_framework_ann(a, "Binds"));
    if !(is_provides || is_binds) {
        return;
    }
    if !anns.is_empty() {
        out.raw_annotations.extend(anns.clone());
    }
    let Some(prop_name) = property_name(prop_node, source) else {
        return;
    };
    let declared_ty = property_declared_type(prop_node, source)
        .unwrap_or_else(|| "<unresolved>".to_string());
    let span = node_span(syntax, prop_node);
    let decl_signature = format!("val:{prop_name}");
    let owner_key = format!("{module_symbol}#{decl_signature}");
    if !enclosing_type_params.is_empty() {
        let mut args = vec![owner_key.clone()];
        args.extend(enclosing_type_params.iter().cloned());
        out.meta_annotations
            .push(make_meta(META_BINDING_TYPE_PARAMS, args, span));
    }
    let (lifetime, scope_label) = extract_scope_and_lifetime(ctx, &anns);
    let multibinding_kind = extract_multibinding_kind(ctx, &anns);
    let qualifier_raw = extract_qualifier_tag(ctx, &anns);
    out.bindings.push(DiRawBindingFact {
        family: BindingFamily::Dagger,
        origin_tag,
        owner_symbol: Some(module_symbol.to_string()),
        decl_signature,
        binding_kind: if is_binds { "alias" } else { "provider" }.to_string(),
        lifetime,
        scope_label,
        koin_scope_raw: None,
        multibinding_kind,
        source_order: None,
        declared_override_raw: None,
        exposures: vec![DiRawExposureFact {
            declared_type: declared_ty,
            is_primary: true,
            raw_qualifier: qualifier_raw,
            span,
        }],
        alias_target: None,
        alias_qualifier_raw: None,
        contributes_to: Vec::new(),
        replaces: Vec::new(),
        span,
    });
}

#[allow(clippy::too_many_arguments)]
fn extract_module_function(
    ctx: &FileDaggerContext<'_>,
    syntax: &ParsedSyntax,
    fn_node: Node<'_>,
    source: &str,
    module_symbol: &str,
    enclosing_type_params: &[String],
    origin_tag: OriginTag,
    out: &mut DaggerExtractResult,
) {
    let anns = extract_annotations(syntax, fn_node, source);
    if !anns.is_empty() {
        out.raw_annotations.extend(anns.clone());
    }
    let is_provides = anns.iter().any(|a| ctx.is_framework_ann(a, "Provides"));
    let is_binds = anns.iter().any(|a| ctx.is_framework_ann(a, "Binds"));
    let is_binds_optional = anns.iter().any(|a| ctx.is_framework_ann(a, "BindsOptionalOf"));
    let is_binds_instance = anns.iter().any(|a| ctx.is_framework_ann(a, "BindsInstance"));
    let is_multibinds = anns.iter().any(|a| ctx.is_framework_ann(a, "Multibinds"));

    if !(is_provides || is_binds || is_binds_optional || is_binds_instance || is_multibinds) {
        return;
    }

    let fn_name = fn_node
        .child_by_field_name("name")
        .map(|n| node_text(n, source).trim().to_string())
        .unwrap_or_else(|| "anon".to_string());
    let params = extract_fn_params(syntax, fn_node, source);
    let param_types: Vec<String> = params.iter().map(|p| p.type_name.clone()).collect();
    // Registration signature excludes return type and qualifier per design invariant §2.2.
    let decl_signature = format!("{fn_name}({})", param_types.join(","));
    let span = node_span(syntax, fn_node);
    let owner_key = format!("{module_symbol}#{decl_signature}");

    let mut type_params = enclosing_type_params.to_vec();
    type_params.extend(extract_type_param_names(fn_node, source));
    if !type_params.is_empty() {
        let mut args = vec![owner_key.clone()];
        args.extend(type_params);
        out.meta_annotations
            .push(make_meta(META_BINDING_TYPE_PARAMS, args, span));
    }

    if syntax.intersects_error(fn_node.start_byte(), fn_node.end_byte()) {
        out.meta_annotations
            .push(make_meta(META_SYNTAX_ERROR, vec![owner_key.clone()], span));
    }

    let (lifetime, scope_label) = extract_scope_and_lifetime(ctx, &anns);
    let qualifier_raw = extract_qualifier_tag(ctx, &anns);
    let multibinding_kind = extract_multibinding_kind(ctx, &anns);

    // Record map-key annotation if `@IntoMap` (using resolved FQCN when explicitly imported from
    // `dagger.multibindings.*`, leaving bare/ambiguous `@StringKey` for Phase B cross-file lookup
    // so a same-package custom `com.example.StringKey` wins!).
    if multibinding_kind.as_deref() == Some("into_map") {
        for ann in &anns {
            if let Some(builtin_mk) = ctx.resolved_builtin_map_key_fqcn(ann) {
                let mut args = vec![owner_key.clone(), builtin_mk.to_string()];
                args.extend(ann.args.clone());
                out.meta_annotations.push(make_meta(META_MAP_KEY, args, ann.span));
            } else if ctx.is_known_map_key(ann) {
                let mut args = vec![owner_key.clone(), ann.name.clone()];
                args.extend(ann.args.clone());
                out.meta_annotations.push(make_meta(META_MAP_KEY, args, ann.span));
            }
        }
    }

    // Record unindexed/unknown annotations on binding method (resolved cross-file in Phase B).
    for ann in &anns {
        let short = annotation_short_name(&ann.name);
        let (resolved_short, contradicted) = ctx.resolve_framework_ann(&ann.name);
        let is_unimported_builtin_mk = ctx.resolved_builtin_map_key_fqcn(ann).is_none()
            && matches!(short, "StringKey" | "IntKey" | "LongKey" | "ClassKey");
        let is_known_framework = !contradicted
            && !is_unimported_builtin_mk
            && is_known_dagger_structural_annotation(&resolved_short);
        if !is_known_framework
            && !is_known_non_di_annotation(short)
            && !ctx.is_known_qualifier(ann)
            && !ctx.is_known_scope(ann)
            && !ctx.is_known_map_key(ann)
        {
            let mut margs = vec![owner_key.clone(), ann.name.clone()];
            margs.extend(ann.args.clone());
            out.meta_annotations.push(make_meta(
                META_BINDING_UNRESOLVED_ANN,
                margs,
                ann.span,
            ));
        }
    }

    let declared_ret = function_return_type(fn_node, source);
    let (binding_kind, exposed_type, alias_target, is_heuristic_return) = if is_binds {
        let alias_param = params.first();
        let alias_t = alias_param.map(|p| p.type_name.clone());
        if let Some(p) = alias_param
            && let Some(pq) = extract_qualifier_tag(ctx, &p.annotations)
        {
            out.meta_annotations.push(make_meta(
                META_DAGGER_BINDING_ALIAS_QUALIFIER_RAW,
                vec![owner_key.clone(), pq],
                p.span,
            ));
        }
        (
            "alias",
            declared_ret.unwrap_or_else(|| "<unresolved>".to_string()),
            alias_t,
            false,
        )
    } else if is_binds_optional {
        let raw_t = declared_ret.unwrap_or_else(|| "<unresolved>".to_string());
        (
            "optional_binding",
            format!("java.util.Optional<{raw_t}>"),
            None,
            false,
        )
    } else if is_binds_instance {
        let inst_t = declared_ret
            .or_else(|| params.first().map(|p| p.type_name.clone()))
            .unwrap_or_else(|| "<unresolved>".to_string());
        ("instance_binding", inst_t, None, false)
    } else if is_multibinds {
        (
            "multibind_declaration",
            declared_ret.unwrap_or_else(|| "<unresolved>".to_string()),
            None,
            false,
        )
    } else {
        // `@Provides`: always inspect expression body for conditional branch evidence even when
        // an explicit return type is declared. Never fabricate pipe-joined composite return types!
        let (inferred_single, cond_cands, is_cond) = infer_expression_body_type(fn_node, source);
        if is_cond {
            let mut margs = vec![owner_key.clone()];
            margs.extend(cond_cands);
            out.meta_annotations
                .push(make_meta(META_CONDITIONAL_RETURN, margs, span));
        }
        if let Some(ret) = declared_ret {
            ("provider", ret, None, false)
        } else if let Some(inferred) = inferred_single {
            out.meta_annotations.push(make_meta(
                META_DAGGER_PROVIDES_BODY_RETURN,
                vec![owner_key.clone(), inferred.clone()],
                span,
            ));
            out.meta_annotations.push(make_meta(
                META_BINDING_HEURISTIC_TYPE,
                vec![owner_key.clone(), inferred.clone()],
                span,
            ));
            ("provider", inferred, None, true)
        } else {
            out.meta_annotations.push(make_meta(
                META_DAGGER_PROVIDES_BODY_RETURN,
                vec![owner_key.clone(), "<unresolved>".to_string()],
                span,
            ));
            ("provider", "<unresolved>".to_string(), None, true)
        }
    };

    let exposure = DiRawExposureFact {
        declared_type: exposed_type,
        is_primary: true,
        raw_qualifier: qualifier_raw.clone(),
        span,
    };

    let _ = is_heuristic_return;
    out.bindings.push(DiRawBindingFact {
        family: BindingFamily::Dagger,
        origin_tag,
        owner_symbol: Some(module_symbol.to_string()),
        decl_signature: decl_signature.clone(),
        binding_kind: binding_kind.to_string(),
        lifetime,
        scope_label,
        koin_scope_raw: None,
        multibinding_kind,
        source_order: None,
        declared_override_raw: None,
        exposures: vec![exposure],
        alias_target,
        alias_qualifier_raw: None,
        contributes_to: Vec::new(),
        replaces: Vec::new(),
        span,
    });

    // `@Provides` emits injected parameter requests owned by the binding's Implementation.
    if is_provides {
        for p in params {
            emit_dagger_param_request(
                ctx,
                &owner_key,
                RequestOwnerKind::Implementation,
                &p,
                out,
            );
        }
    }
}

fn extract_binds_instance_method(
    ctx: &FileDaggerContext<'_>,
    syntax: &ParsedSyntax,
    fn_node: Node<'_>,
    source: &str,
    owner_symbol: &str,
    enclosing_type_params: &[String],
    out: &mut DaggerExtractResult,
) {
    let anns = extract_annotations(syntax, fn_node, source);
    let params = extract_fn_params(syntax, fn_node, source);
    let fn_name = fn_node
        .child_by_field_name("name")
        .map(|n| node_text(n, source).trim().to_string())
        .unwrap_or_else(|| "bindInstance".to_string());
    let span = node_span(syntax, fn_node);

    // 1. Method-level `@BindsInstance` on `@Component.Builder` / `@Subcomponent.Builder`.
    if anns.iter().any(|a| ctx.is_framework_ann(a, "BindsInstance")) {
        let first_p = params.first();
        let param_t = first_p
            .map(|p| p.type_name.clone())
            .or_else(|| function_return_type(fn_node, source))
            .unwrap_or_else(|| "<unresolved>".to_string());
        let method_q = extract_qualifier_tag(ctx, &anns);
        let param_q = first_p.and_then(|p| extract_qualifier_tag(ctx, &p.annotations));
        let qualifier_raw = match (method_q, param_q) {
            (Some(mq), Some(pq)) if mq != pq => {
                Some(format!("{QUAL_NAMED_DYNAMIC_PREFIX}conflicting_qualifiers"))
            }
            (Some(mq), _) => Some(mq),
            (None, pq) => pq,
        };
        let decl_sig = format!("{fn_name}({param_t})");
        let owner_key = format!("{owner_symbol}#{decl_sig}");
        if syntax.intersects_error(fn_node.start_byte(), fn_node.end_byte()) {
            out.meta_annotations
                .push(make_meta(META_SYNTAX_ERROR, vec![owner_key.clone()], span));
        }
        if !enclosing_type_params.is_empty() {
            let mut args = vec![owner_key.clone()];
            args.extend(enclosing_type_params.iter().cloned());
            out.meta_annotations
                .push(make_meta(META_BINDING_TYPE_PARAMS, args, span));
        }
        if let Some(p) = first_p
            && p.is_vararg
            && p.type_name.starts_with("kotlin.Array<")
            && !p
                .type_name
                .strip_prefix("kotlin.Array<")
                .and_then(|s| s.strip_suffix('>'))
                .is_some_and(|inner| inner.trim().ends_with('?'))
        {
            out.meta_annotations.push(make_meta(
                META_VARARG_ELEM,
                vec![owner_key.clone(), String::new(), p.type_name.clone()],
                p.span,
            ));
        }
        out.bindings.push(DiRawBindingFact {
            family: BindingFamily::Dagger,
            origin_tag: OriginTag::Dagger,
            owner_symbol: Some(owner_symbol.to_string()),
            decl_signature: decl_sig,
            binding_kind: "instance_binding".to_string(),
            lifetime: None,
            scope_label: None,
            koin_scope_raw: None,
            multibinding_kind: None,
            source_order: None,
            declared_override_raw: None,
            exposures: vec![DiRawExposureFact {
                declared_type: param_t,
                is_primary: true,
                raw_qualifier: qualifier_raw,
                span,
            }],
            alias_target: None,
            alias_qualifier_raw: None,
            contributes_to: Vec::new(),
            replaces: Vec::new(),
            span,
        });
        return;
    }

    // 2. Parameter-level `@BindsInstance` on `@Component.Factory` / `@Subcomponent.Factory`.
    for (p_idx, p) in params.iter().enumerate() {
        if !p.annotations.iter().any(|a| ctx.is_framework_ann(a, "BindsInstance")) {
            continue;
        }
        let qualifier_raw = extract_qualifier_tag(ctx, &p.annotations);
        let decl_sig = format!("{fn_name}:param{p_idx}({})", p.type_name);
        let owner_key = format!("{owner_symbol}#{decl_sig}");
        if !enclosing_type_params.is_empty() {
            let mut args = vec![owner_key.clone()];
            args.extend(enclosing_type_params.iter().cloned());
            out.meta_annotations
                .push(make_meta(META_BINDING_TYPE_PARAMS, args, p.span));
        }
        if p.is_vararg
            && p.type_name.starts_with("kotlin.Array<")
            && !p
                .type_name
                .strip_prefix("kotlin.Array<")
                .and_then(|s| s.strip_suffix('>'))
                .is_some_and(|inner| inner.trim().ends_with('?'))
        {
            out.meta_annotations.push(make_meta(
                META_VARARG_ELEM,
                vec![owner_key.clone(), String::new(), p.type_name.clone()],
                p.span,
            ));
        }
        out.bindings.push(DiRawBindingFact {
            family: BindingFamily::Dagger,
            origin_tag: OriginTag::Dagger,
            owner_symbol: Some(owner_symbol.to_string()),
            decl_signature: decl_sig,
            binding_kind: "instance_binding".to_string(),
            lifetime: None,
            scope_label: None,
            koin_scope_raw: None,
            multibinding_kind: None,
            source_order: None,
            declared_override_raw: None,
            exposures: vec![DiRawExposureFact {
                declared_type: p.type_name.clone(),
                is_primary: true,
                raw_qualifier: qualifier_raw,
                span: p.span,
            }],
            alias_target: None,
            alias_qualifier_raw: None,
            contributes_to: Vec::new(),
            replaces: Vec::new(),
            span: p.span,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_constructor_injection(
    ctx: &FileDaggerContext<'_>,
    syntax: &ParsedSyntax,
    ctor_node: Node<'_>,
    source: &str,
    class_symbol: &str,
    class_anns: &[DiRawAnnotation],
    type_params: &[String],
    is_hilt_vm: bool,
    is_hilt_worker: bool,
    out: &mut DaggerExtractResult,
) {
    let ctor_anns = extract_annotations(syntax, ctor_node, source);
    if !ctor_anns.is_empty() {
        out.raw_annotations.extend(ctor_anns.clone());
    }
    let mut is_inject = false;
    let mut is_assisted_inject = false;
    for ann in &ctor_anns {
        let (inj, asst) = ctx.is_inject_or_assisted_inject(ann);
        is_inject |= inj;
        is_assisted_inject |= asst;
    }
    if !is_inject && !is_assisted_inject {
        return;
    }

    let params = extract_ctor_params(syntax, ctor_node, source);
    let span = node_span(syntax, ctor_node);

    // Non-registration RequestOwner exclusion rules (design invariant §2.3 item 1).
    let excluded_owner_kind = if is_assisted_inject || is_hilt_worker {
        Some(RequestOwnerKind::AssistedTarget)
    } else if is_hilt_vm {
        let assisted_factory = class_anns
            .iter()
            .find(|a| ctx.is_framework_ann(a, "HiltViewModel"))
            .is_some_and(|a| a.args.iter().any(|arg| arg.contains("assistedFactory")));
        if assisted_factory {
            Some(RequestOwnerKind::AssistedTarget)
        } else {
            Some(RequestOwnerKind::ManagedViewModel)
        }
    } else {
        None
    };

    if let Some(owner_kind) = excluded_owner_kind {
        for p in params {
            if p.annotations.iter().any(|a| ctx.is_assisted_param(a)) {
                continue;
            }
            emit_dagger_param_request(ctx, class_symbol, owner_kind, &p, out);
        }
        return;
    }

    // Plain `@Inject constructor`: emits constructor registration binding.
    let param_types: Vec<String> = params.iter().map(|p| p.type_name.clone()).collect();
    let decl_sig = format!("<init>({})", param_types.join(","));
    let owner_key = format!("{class_symbol}#{decl_sig}");
    let (lifetime, scope_label) = extract_scope_and_lifetime(ctx, class_anns);
    let origin_tag = ctx.origin_tag_for_class(class_anns);

    if !type_params.is_empty() {
        let mut args = vec![owner_key.clone()];
        args.extend(type_params.iter().cloned());
        out.meta_annotations
            .push(make_meta(META_BINDING_TYPE_PARAMS, args, span));
    }
    if syntax.intersects_error(ctor_node.start_byte(), ctor_node.end_byte()) {
        out.meta_annotations
            .push(make_meta(META_SYNTAX_ERROR, vec![owner_key.clone()], span));
    }

    for ann in class_anns {
        let short = annotation_short_name(&ann.name);
        let (resolved_short, contradicted) = ctx.resolve_framework_ann(&ann.name);
        let is_known_framework =
            !contradicted && is_known_dagger_structural_annotation(&resolved_short);
        if !is_known_framework
            && !is_known_non_di_annotation(short)
            && !ctx.is_known_qualifier(ann)
            && !ctx.is_known_scope(ann)
        {
            let mut margs = vec![owner_key.clone(), ann.name.clone()];
            margs.extend(ann.args.clone());
            out.meta_annotations.push(make_meta(
                META_BINDING_UNRESOLVED_ANN,
                margs,
                ann.span,
            ));
        }
    }

    out.bindings.push(DiRawBindingFact {
        family: BindingFamily::Dagger,
        origin_tag,
        owner_symbol: Some(class_symbol.to_string()),
        decl_signature: decl_sig,
        binding_kind: "constructor".to_string(),
        lifetime,
        scope_label,
        koin_scope_raw: None,
        multibinding_kind: None,
        source_order: None,
        declared_override_raw: None,
        exposures: vec![DiRawExposureFact {
            declared_type: class_symbol.to_string(),
            is_primary: true,
            raw_qualifier: None,
            span,
        }],
        alias_target: None,
        alias_qualifier_raw: None,
        contributes_to: Vec::new(),
        replaces: Vec::new(),
        span,
    });

    for p in params {
        emit_dagger_param_request(
            ctx,
            &owner_key,
            RequestOwnerKind::Implementation,
            &p,
            out,
        );
    }
}

fn extract_member_property_injection(
    ctx: &FileDaggerContext<'_>,
    syntax: &ParsedSyntax,
    prop_node: Node<'_>,
    source: &str,
    class_symbol: &str,
    is_android_entry_point: bool,
    out: &mut DaggerExtractResult,
) {
    let anns = extract_annotations(syntax, prop_node, source);
    if !anns.iter().any(|a| ctx.is_inject_annotation(a)) {
        return;
    }
    out.raw_annotations.extend(anns.clone());
    let prop_t = property_declared_type(prop_node, source)
        .unwrap_or_else(|| "<unresolved>".to_string());
    let prop_n = property_name(prop_node, source);
    let span = node_span(syntax, prop_node);

    // Ensure owner gets a non-registration MembersInjection target node even without `@AndroidEntryPoint`.
    if !is_android_entry_point {
        out.meta_annotations.push(make_meta(
            META_NON_REG_TARGET,
            vec![class_symbol.to_string(), "members_injection".to_string()],
            span,
        ));
    }

    let param = RawParam {
        name: prop_n,
        type_name: prop_t,
        annotations: anns,
        is_vararg: false,
        span,
    };
    emit_dagger_param_request(
        ctx,
        class_symbol,
        RequestOwnerKind::MembersInjection,
        &param,
        out,
    );
}

fn extract_entry_point_methods(
    ctx: &FileDaggerContext<'_>,
    syntax: &ParsedSyntax,
    body: Node<'_>,
    source: &str,
    entry_point_symbol: &str,
    out: &mut DaggerExtractResult,
) {
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        let member = if ch.kind() == "class_member_declaration" {
            let mut mc = ch.walk();
            ch.children(&mut mc).find(|x| x.is_named()).unwrap_or(ch)
        } else {
            ch
        };
        if member.kind() == "function_declaration" {
            let anns = extract_annotations(syntax, member, source);
            let ret = function_return_type(member, source)
                .unwrap_or_else(|| "<unresolved>".to_string());
            let name = member
                .child_by_field_name("name")
                .map(|n| node_text(n, source).trim().to_string());
            let span = node_span(syntax, member);
            let param = RawParam {
                name,
                type_name: ret,
                annotations: anns,
                is_vararg: false,
                span,
            };
            emit_dagger_param_request(
                ctx,
                entry_point_symbol,
                RequestOwnerKind::EntryPoint,
                &param,
                out,
            );
        } else if member.kind() == "property_declaration" {
            let anns = extract_annotations(syntax, member, source);
            let ty = property_declared_type(member, source)
                .unwrap_or_else(|| "<unresolved>".to_string());
            let name = property_name(member, source);
            let span = node_span(syntax, member);
            let param = RawParam {
                name,
                type_name: ty,
                annotations: anns,
                is_vararg: false,
                span,
            };
            emit_dagger_param_request(
                ctx,
                entry_point_symbol,
                RequestOwnerKind::EntryPoint,
                &param,
                out,
            );
        }
    }
}

fn emit_dagger_param_request(
    ctx: &FileDaggerContext<'_>,
    owner_symbol: &str,
    owner_kind: RequestOwnerKind,
    param: &RawParam,
    out: &mut DaggerExtractResult,
) {
    let raw_qual = extract_qualifier_tag(ctx, &param.annotations);

    // Parameter annotations stay strictly on `DiRawRequestFact.raw_qualifier` (via `extract_qualifier_tag`);
    // NEVER leak them into `META_BINDING_UNRESOLVED_ANN` on the enclosing registration!
    // Record `META_VARARG_ELEM` ONLY for non-nullable vararg element types whose resolved type
    // is still `kotlin.Array<T>` so Phase B can specialize non-null `typealias Count = Int` -> `kotlin.IntArray`.
    if param.type_name.starts_with("kotlin.Array<")
        && param.is_vararg
        && !param
            .type_name
            .strip_prefix("kotlin.Array<")
            .and_then(|s| s.strip_suffix('>'))
            .is_some_and(|inner| inner.trim().ends_with('?'))
    {
        out.meta_annotations.push(make_meta(
            META_VARARG_ELEM,
            vec![
                owner_symbol.to_string(),
                param.name.clone().unwrap_or_default(),
                param.type_name.clone(),
            ],
            param.span,
        ));
    }
    out.requests.push(DiRawRequestFact {
        owner_symbol: owner_symbol.to_string(),
        owner_kind,
        request_kind: RequestKind::Direct,
        request_context: RequestContext::FactoryBody,
        is_conditional: false,
        is_collection: false,
        is_optional_lookup: false,
        requested_type: param.type_name.clone(),
        raw_qualifier: raw_qual,
        parameter_hint: param.name.clone(),
        span: param.span,
    });
}

fn extract_scope_and_lifetime(
    ctx: &FileDaggerContext<'_>,
    anns: &[DiRawAnnotation],
) -> (Option<Lifetime>, Option<String>) {
    for ann in anns {
        let (resolved_short, contradicted) = ctx.resolve_framework_ann(&ann.name);
        if !contradicted && resolved_short == "Singleton" {
            return (Some(Lifetime::Singleton), Some("Singleton".to_string()));
        }
        if !contradicted && resolved_short == "Reusable" {
            // @Reusable explicitly has lifetime = None (preserved!).
            return (None, Some("Reusable".to_string()));
        }
        if (!contradicted
            && matches!(
                resolved_short.as_str(),
                "ActivityScoped"
                    | "ActivityRetainedScoped"
                    | "FragmentScoped"
                    | "ViewScoped"
                    | "ViewModelScoped"
                    | "ServiceScoped"
            ))
            || ctx.is_known_scope(ann)
        {
            return (Some(Lifetime::Scoped), Some(resolved_short));
        }
    }
    (Some(Lifetime::Transient), None)
}

fn extract_multibinding_kind(
    ctx: &FileDaggerContext<'_>,
    anns: &[DiRawAnnotation],
) -> Option<String> {
    for ann in anns {
        if ctx.is_framework_ann(ann, "IntoSet") {
            return Some("into_set".to_string());
        }
        if ctx.is_framework_ann(ann, "ElementsIntoSet") {
            return Some("elements_into_set".to_string());
        }
        if ctx.is_framework_ann(ann, "IntoMap") {
            return Some("into_map".to_string());
        }
    }
    None
}

fn parse_dagger_named_const_arg(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let val = if let Some((lhs, rhs)) = trimmed.split_once('=') {
        if lhs.trim() == "value" {
            rhs.trim()
        } else {
            return None;
        }
    } else {
        trimmed
    };
    let mut chars = val.chars();
    let first = chars.next()?;
    if !(first.is_alphabetic() || first == '_' || first == '$') {
        return None;
    }
    if !chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$') {
        return None;
    }
    Some(val)
}

fn extract_qualifier_tag(ctx: &FileDaggerContext<'_>, anns: &[DiRawAnnotation]) -> Option<String> {
    let mut known_named: Option<String> = None;
    let mut known_qual_ann: Option<(String, Vec<String>)> = None;
    let mut candidates: Vec<(String, Vec<String>)> = Vec::new();
    for ann in anns {
        if ctx.is_named_qualifier(ann) {
            if known_named.is_none() {
                known_named = Some(if let Some(arg) = ann.args.first() {
                    if let Some(s) = crate::di::kotlin_ast::parse_simple_string_arg(arg) {
                        format!("{QUAL_NAMED_STR_PREFIX}{s}")
                    } else if let Some(cname) = parse_dagger_named_const_arg(arg) {
                        format!("{QUAL_NAMED_CONST_PREFIX}{cname}")
                    } else {
                        format!("{QUAL_NAMED_DYNAMIC_PREFIX}{}", arg.trim())
                    }
                } else {
                    format!("{QUAL_NAMED_DYNAMIC_PREFIX}<empty>")
                });
            }
            continue;
        }
        if let Some(builtin_fq) = ctx.resolved_builtin_qualifier_fqcn(ann) {
            if known_qual_ann.is_none() {
                known_qual_ann = Some((builtin_fq, ann.args.clone()));
            }
            continue;
        }
        if ctx.is_known_qualifier(ann) {
            if known_qual_ann.is_none() {
                known_qual_ann = Some((ann.name.clone(), ann.args.clone()));
            }
            continue;
        }
        let short = annotation_short_name(&ann.name);
        let (resolved_short, contradicted) = ctx.resolve_framework_ann(&ann.name);
        let is_known_framework =
            !contradicted && is_known_dagger_structural_annotation(&resolved_short);
        if !is_known_framework
            && !is_known_non_di_annotation(short)
            && !ctx.is_known_scope(ann)
            && !ctx.is_known_map_key(ann)
        {
            candidates.push((ann.name.clone(), ann.args.clone()));
        }
    }
    // If ANY unknown candidate annotation is present alongside a known qualifier, preserve the
    // uncertainty instead of short-circuiting!
    if !candidates.is_empty() {
        if let Some(kq) = known_qual_ann {
            candidates.push(kq);
        }
        // Preserve the actual `@Named` value (never a lossy sentinel!) so Phase B recovers
        // `@Named("remote")` when sibling candidates resolve as `@Scope`/`@MapKey`.
        if let Some(named) = known_named {
            candidates.push((named, Vec::new()));
        }
        return Some(encode_candidate_anns(&candidates));
    }
    if let Some(named) = known_named {
        return Some(named);
    }
    known_qual_ann.map(|kq| encode_candidate_anns(&[kq]))
}

/// Attempts conservative syntactic inference for `@Provides fun foo() = ...` expression bodies.
/// Returns `(single_inferred_type, branch_candidates, is_conditional)`.
/// Never fabricates pipe-joined composite types and never guesses from `Foo.create(...)`!
fn infer_expression_body_type(fn_node: Node<'_>, source: &str) -> (Option<String>, Vec<String>, bool) {
    let Some(body) = first_child_of_kind(fn_node, "function_body") else {
        return (None, Vec::new(), false);
    };
    let mut has_eq = false;
    let mut expr_node = None;
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        if ch.kind() == "=" {
            has_eq = true;
            continue;
        }
        if has_eq
            && ch.is_named()
            && !crate::di::kotlin_ast::is_kotlin_comment(ch)
        {
            expr_node = Some(ch);
            break;
        }
    }
    let Some(expr) = expr_node else {
        return (None, Vec::new(), false);
    };
    infer_expr_type(expr, source)
}

fn infer_expr_type(root_expr: Node<'_>, source: &str) -> (Option<String>, Vec<String>, bool) {
    let mut stack = vec![root_expr];
    let mut candidates = Vec::new();
    let mut is_conditional = false;
    let mut first_single: Option<String> = None;

    while let Some(expr) = stack.pop() {
        match expr.kind() {
            "call_expression" => {
                let Some(callee) = expr.named_child(0) else {
                    continue;
                };
                if callee.kind() == "navigation_expression" {
                    continue;
                }
                let callee_txt = node_text(callee, source).trim();
                if callee_txt
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase())
                {
                    let mut t = clean_type_text(callee_txt);
                    if let Some(targs) = first_child_of_kind(expr, "type_arguments") {
                        t.push_str(&clean_type_text(node_text(targs, source)));
                    }
                    if !is_conditional && first_single.is_none() {
                        first_single = Some(t.clone());
                    }
                    candidates.push(t);
                }
            }
            "if_expression" => {
                is_conditional = true;
                first_single = None;
                let cond_range = expr
                    .child_by_field_name("condition")
                    .map(|c| (c.start_byte(), c.end_byte()));
                let mut c = expr.walk();
                let mut branches = Vec::new();
                for ch in expr.children(&mut c) {
                    if ch.is_named()
                        && cond_range != Some((ch.start_byte(), ch.end_byte()))
                        && let Some(branch) = crate::di::kotlin_ast::unwrap_block_tail(ch)
                    {
                        branches.push(branch);
                    }
                }
                for branch in branches.into_iter().rev() {
                    stack.push(branch);
                }
            }
            "when_expression" => {
                is_conditional = true;
                first_single = None;
                let mut branches = Vec::new();
                for entry in children_of_kind(expr, "when_entry") {
                    if let Some(last) =
                        entry.named_child(entry.named_child_count().saturating_sub(1) as u32)
                        && let Some(branch) = crate::di::kotlin_ast::unwrap_block_tail(last)
                    {
                        branches.push(branch);
                    }
                }
                for branch in branches.into_iter().rev() {
                    stack.push(branch);
                }
            }
            _ => {}
        }
    }

    if is_conditional {
        (None, candidates, true)
    } else {
        (first_single, candidates, false)
    }
}

struct RawParam {
    name: Option<String>,
    type_name: String,
    annotations: Vec<DiRawAnnotation>,
    is_vararg: bool,
    span: crate::provenance::Span,
}

fn extract_parameter_modifier_annotations(
    syntax: &ParsedSyntax,
    mods_node: Node<'_>,
    source: &str,
) -> (Vec<DiRawAnnotation>, bool) {
    let mut out = Vec::new();
    let mut is_vararg = false;
    let mut c = mods_node.walk();
    for ch in mods_node.children(&mut c) {
        if ch.kind() == "annotation" {
            out.extend(crate::di::kotlin_ast::parse_annotation_node(syntax, ch, source));
        } else if ch.kind() == "parameter_modifier"
            && node_text(ch, source).trim() == "vararg"
        {
            is_vararg = true;
        }
    }
    (out, is_vararg)
}

/// Wraps a `vararg` parameter in `kotlin.Array<T>` and defers primitive specialization
/// (`IntArray`, etc.) strictly to Phase B so type-parameter shadowing (`class C<Int>`),
/// same-package types, import aliases, and typealiases share one authoritative resolver.
fn vararg_array_type(raw_type: &str) -> String {
    format!("kotlin.Array<{}>", raw_type.trim())
}

/// Associates each sibling `parameter_modifiers` node with its immediately following `parameter`
/// (per `tree-sitter-kotlin-ng-1.1.0/grammar.js:279-289`).
fn extract_fvp_params(
    syntax: &ParsedSyntax,
    fvp: Node<'_>,
    source: &str,
) -> Vec<RawParam> {
    let mut out = Vec::new();
    let mut pending_anns: Vec<DiRawAnnotation> = Vec::new();
    let mut pending_vararg = false;
    let mut c = fvp.walk();
    for ch in fvp.children(&mut c) {
        match ch.kind() {
            "parameter_modifiers" => {
                let (anns, vararg) = extract_parameter_modifier_annotations(syntax, ch, source);
                pending_anns.extend(anns);
                pending_vararg |= vararg;
            }
            "parameter" => {
                let mut anns = std::mem::take(&mut pending_anns);
                let is_vararg = std::mem::take(&mut pending_vararg);
                anns.extend(extract_annotations(syntax, ch, source));
                let name = first_child_of_kind(ch, "identifier")
                    .map(|n| node_text(n, source).trim().to_string());
                let raw_type = ch
                    .children(&mut ch.walk())
                    .find(|t| {
                        matches!(
                            t.kind(),
                            "user_type"
                                | "nullable_type"
                                | "type"
                                | "function_type"
                                | "parenthesized_type"
                        )
                    })
                    .map(|t| clean_type_text(node_text(t, source)))
                    .unwrap_or_else(|| "<unresolved>".to_string());
                let type_name = if is_vararg {
                    vararg_array_type(&raw_type)
                } else {
                    raw_type
                };
                out.push(RawParam {
                    name,
                    type_name,
                    annotations: anns,
                    is_vararg,
                    span: node_span(syntax, ch),
                });
            }
            "," => {
                pending_anns.clear();
                pending_vararg = false;
            }
            _ => {}
        }
    }
    out
}

fn extract_fn_params(
    syntax: &ParsedSyntax,
    fn_node: Node<'_>,
    source: &str,
) -> Vec<RawParam> {
    let Some(fvp) = first_child_of_kind(fn_node, "function_value_parameters") else {
        return Vec::new();
    };
    extract_fvp_params(syntax, fvp, source)
}

fn extract_ctor_params(
    syntax: &ParsedSyntax,
    ctor_node: Node<'_>,
    source: &str,
) -> Vec<RawParam> {
    if let Some(fvp) = first_child_of_kind(ctor_node, "function_value_parameters") {
        return extract_fvp_params(syntax, fvp, source);
    }
    let Some(cp) = first_child_of_kind(ctor_node, "class_parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut c = cp.walk();
    for ch in cp.children(&mut c) {
        if ch.kind() == "class_parameter" {
            let anns = extract_annotations(syntax, ch, source);
            let is_vararg = crate::di::kotlin_ast::has_modifier(ch, source, "vararg");
            let name = first_child_of_kind(ch, "identifier")
                .map(|n| node_text(n, source).trim().to_string());
            let raw_type = ch
                .children(&mut ch.walk())
                .find(|t| {
                    matches!(
                        t.kind(),
                        "user_type" | "nullable_type" | "type" | "function_type" | "parenthesized_type"
                    )
                })
                .map(|t| clean_type_text(node_text(t, source)))
                .unwrap_or_else(|| "<unresolved>".to_string());
            let type_name = if is_vararg {
                vararg_array_type(&raw_type)
            } else {
                raw_type
            };
            out.push(RawParam {
                name,
                type_name,
                annotations: anns,
                is_vararg,
                span: node_span(syntax, ch),
            });
        }
    }
    out
}
