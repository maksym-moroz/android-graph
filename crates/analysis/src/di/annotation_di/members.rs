//! Dagger/Hilt/Metro module members, constructor/field/method injection, and `@BindsInstance`.

use tree_sitter::Node;

use super::metadata::{
    RawParam, collect_unresolved_and_map_key, emit_dagger_param_request, extract_ctor_params,
    extract_fn_params, extract_multibinding_kind, extract_qualifier_tag,
    extract_scope_and_lifetime, infer_expression_body_type, is_non_null_vararg_param,
};
use super::{AnnotationExtractResult, AnnotationFileContext};
use crate::di::kotlin_ast::{
    annotation_short_name, extract_annotations, extract_receiver_annotations,
    extract_type_param_names, first_child_of_kind, function_receiver_type, function_return_type,
    parse_kclass_list_arg_checked, property_declared_type, property_name, property_receiver_type,
    split_named_arg, unwrap_class_member,
};
use crate::di::types::{is_known_non_di_annotation, node_span, node_text};
use crate::model::di::{
    BindingFamily, DiBindingKind, DiRawAnnotation, DiRawBindingFact, DiRawExposureFact,
    DiRawNonRegTarget, DiRawQualifier, OriginTag, RequestOwnerKind,
};
use crate::syntax::ParsedSyntax;

pub(super) fn parse_module_includes(
    ctx: &AnnotationFileContext<'_>,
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
            if let Some((k, _)) = split_named_arg(trimmed)
                && k == "includes"
            {
                let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                includes.extend(parsed);
                has_unsupported |= bad;
            }
        }
    }
    (includes, has_unsupported)
}

pub(super) fn parse_install_in(
    ctx: &AnnotationFileContext<'_>,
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
                if let Some((k, _)) = split_named_arg(trimmed) {
                    match k {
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
pub(super) fn extract_module_members(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    body: Node<'_>,
    source: &str,
    module_symbol: &str,
    enclosing_type_params: &[String],
    module_anns: &[DiRawAnnotation],
    out: &mut AnnotationExtractResult,
) {
    let (family, origin_tag) = ctx.family_and_origin_for_decl(module_anns);
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        let member = unwrap_class_member(ch);
        match member.kind() {
            "companion_object" => {
                let comp_anns = extract_annotations(syntax, member, source);
                if comp_anns.iter().any(|a| ctx.is_framework_ann(a, "Module")) {
                    // `@Module companion object` is extracted as its own module by `extract_annotation_di`.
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
                    family,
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
                    family,
                    origin_tag,
                    out,
                );
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_module_property(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    prop_node: Node<'_>,
    source: &str,
    module_symbol: &str,
    enclosing_type_params: &[String],
    family: BindingFamily,
    origin_tag: OriginTag,
    out: &mut AnnotationExtractResult,
) {
    let anns = extract_annotations(syntax, prop_node, source);
    let is_provides = anns.iter().any(|a| ctx.is_framework_ann(a, "Provides"));
    let is_binds = anns.iter().any(|a| ctx.is_framework_ann(a, "Binds"));
    let is_multibinds = anns.iter().any(|a| ctx.is_framework_ann(a, "Multibinds"));
    if !(is_provides || is_binds || is_multibinds) {
        return;
    }
    let Some(prop_name) = property_name(prop_node, source) else {
        return;
    };
    let declared_ty =
        property_declared_type(prop_node, source).unwrap_or_else(|| "<unresolved>".to_string());
    let receiver_ty = if is_binds {
        property_receiver_type(prop_node, source)
    } else {
        None
    };
    let span = node_span(syntax, prop_node);
    let decl_signature = match &receiver_ty {
        Some(recv) => format!("val:{recv}.{prop_name}"),
        None => format!("val:{prop_name}"),
    };
    let (lifetime, scope_label) = extract_scope_and_lifetime(ctx, &anns);
    let multibinding_kind = extract_multibinding_kind(ctx, &anns);
    let qualifier = extract_qualifier_tag(ctx, &anns);
    let alias_qualifier = if is_binds && receiver_ty.is_some() {
        let recv_anns = extract_receiver_annotations(syntax, prop_node, source);
        extract_qualifier_tag(ctx, &recv_anns)
    } else {
        None
    };

    let (map_key, unresolved_annotations) =
        collect_unresolved_and_map_key(ctx, &anns, multibinding_kind.as_deref());

    let binding_kind = if is_binds {
        DiBindingKind::Alias
    } else if is_multibinds {
        DiBindingKind::MultibindDeclaration
    } else {
        DiBindingKind::Provider
    };
    out.bindings.push(DiRawBindingFact {
        family,
        origin_tag,
        owner_symbol: Some(module_symbol.to_string()),
        decl_signature,
        binding_kind,
        lifetime,
        scope_label,
        koin_scope: None,
        multibinding_kind,
        source_order: None,
        declared_override_raw: None,
        exposures: vec![DiRawExposureFact {
            declared_type: declared_ty,
            is_primary: true,
            qualifier,
            span,
        }],
        alias_target: receiver_ty,
        alias_qualifier,
        contributes_to: Vec::new(),
        replaces: Vec::new(),
        type_params: enclosing_type_params.to_vec(),
        has_syntax_error: syntax.intersects_error(prop_node.start_byte(), prop_node.end_byte()),
        is_primary_heuristic: false,
        is_deferred_callable: false,
        is_forwarding_factory: false,
        is_property_projection: false,
        is_conditional: false,
        conditional_candidates: Vec::new(),
        impl_expr_kind: None,
        map_key,
        unresolved_annotations,
        has_non_null_vararg: false,
        span,
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_module_function(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    fn_node: Node<'_>,
    source: &str,
    module_symbol: &str,
    enclosing_type_params: &[String],
    family: BindingFamily,
    origin_tag: OriginTag,
    out: &mut AnnotationExtractResult,
) {
    let anns = extract_annotations(syntax, fn_node, source);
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
    let recv_ty = if is_binds && params.is_empty() {
        function_receiver_type(fn_node, source)
    } else {
        None
    };
    let param_types: Vec<String> = params.iter().map(|p| p.type_name.clone()).collect();
    // Registration signature excludes return type and qualifier per design invariant §2.2.
    let decl_signature = if let Some(ref recv) = recv_ty {
        format!("{fn_name}({recv})")
    } else {
        format!("{fn_name}({})", param_types.join(","))
    };
    let span = node_span(syntax, fn_node);
    let owner_key = format!("{module_symbol}#{decl_signature}");

    let mut type_params = enclosing_type_params.to_vec();
    type_params.extend(extract_type_param_names(fn_node, source));

    let (lifetime, scope_label) = extract_scope_and_lifetime(ctx, &anns);
    let qualifier = extract_qualifier_tag(ctx, &anns);
    let multibinding_kind = extract_multibinding_kind(ctx, &anns);
    let (map_key, unresolved_annotations) =
        collect_unresolved_and_map_key(ctx, &anns, multibinding_kind.as_deref());

    let declared_ret = function_return_type(fn_node, source);
    let mut alias_qualifier = None;
    let mut is_conditional = false;
    let mut conditional_candidates = Vec::new();
    let (binding_kind, exposed_type, alias_target, is_primary_heuristic) = if is_binds {
        let alias_t = if let Some(p) = params.first() {
            alias_qualifier = extract_qualifier_tag(ctx, &p.annotations);
            Some(p.type_name.clone())
        } else if let Some(ref recv) = recv_ty {
            let recv_anns = extract_receiver_annotations(syntax, fn_node, source);
            alias_qualifier = extract_qualifier_tag(ctx, &recv_anns);
            Some(recv.clone())
        } else {
            None
        };
        (
            DiBindingKind::Alias,
            declared_ret.unwrap_or_else(|| "<unresolved>".to_string()),
            alias_t,
            false,
        )
    } else if is_binds_optional {
        let raw_t = declared_ret.unwrap_or_else(|| "<unresolved>".to_string());
        (
            DiBindingKind::OptionalBinding,
            format!("java.util.Optional<{raw_t}>"),
            None,
            false,
        )
    } else if is_binds_instance {
        let inst_t = declared_ret
            .or_else(|| params.first().map(|p| p.type_name.clone()))
            .unwrap_or_else(|| "<unresolved>".to_string());
        (DiBindingKind::InstanceBinding, inst_t, None, false)
    } else if is_multibinds {
        (
            DiBindingKind::MultibindDeclaration,
            declared_ret.unwrap_or_else(|| "<unresolved>".to_string()),
            None,
            false,
        )
    } else {
        // `@Provides`: always inspect expression body for conditional branch evidence even when
        // an explicit return type is declared. Never fabricate pipe-joined composite return types!
        let (inferred_single, cond_cands, is_cond) = infer_expression_body_type(fn_node, source);
        if is_cond {
            is_conditional = true;
            conditional_candidates = cond_cands;
        }
        if let Some(ret) = declared_ret {
            (DiBindingKind::Provider, ret, None, false)
        } else if let Some(inferred) = inferred_single {
            (DiBindingKind::Provider, inferred, None, true)
        } else {
            (
                DiBindingKind::Provider,
                "<unresolved>".to_string(),
                None,
                true,
            )
        }
    };

    let exposure = DiRawExposureFact {
        declared_type: exposed_type,
        is_primary: true,
        qualifier,
        span,
    };

    out.bindings.push(DiRawBindingFact {
        family,
        origin_tag,
        owner_symbol: Some(module_symbol.to_string()),
        decl_signature,
        binding_kind,
        lifetime,
        scope_label,
        koin_scope: None,
        multibinding_kind,
        source_order: None,
        declared_override_raw: None,
        exposures: vec![exposure],
        alias_target,
        alias_qualifier,
        contributes_to: Vec::new(),
        replaces: Vec::new(),
        type_params,
        has_syntax_error: syntax.intersects_error(fn_node.start_byte(), fn_node.end_byte()),
        is_primary_heuristic,
        is_deferred_callable: false,
        is_forwarding_factory: false,
        is_property_projection: false,
        is_conditional,
        conditional_candidates,
        impl_expr_kind: None,
        map_key,
        unresolved_annotations,
        has_non_null_vararg: false,
        span,
    });

    // `@Provides` emits injected parameter requests owned by the binding's Implementation.
    if is_provides {
        for p in params {
            emit_dagger_param_request(
                ctx,
                family,
                &owner_key,
                RequestOwnerKind::Implementation,
                &p,
                out,
            );
        }
    }
}

pub(super) fn extract_binds_instance_method(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    fn_node: Node<'_>,
    source: &str,
    owner_symbol: &str,
    enclosing_type_params: &[String],
    out: &mut AnnotationExtractResult,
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
        let qualifier = match (method_q, param_q) {
            (Some(mq), Some(pq)) if mq != pq => {
                Some(DiRawQualifier::Dynamic("conflicting_qualifiers".to_string()))
            }
            (Some(mq), _) => Some(mq),
            (None, pq) => pq,
        };
        let decl_sig = format!("{fn_name}({param_t})");
        let has_non_null_vararg = first_p.is_some_and(is_non_null_vararg_param);
        out.bindings.push(DiRawBindingFact {
            family: BindingFamily::Dagger,
            origin_tag: OriginTag::Dagger,
            owner_symbol: Some(owner_symbol.to_string()),
            decl_signature: decl_sig,
            binding_kind: DiBindingKind::InstanceBinding,
            lifetime: None,
            scope_label: None,
            koin_scope: None,
            multibinding_kind: None,
            source_order: None,
            declared_override_raw: None,
            exposures: vec![DiRawExposureFact {
                declared_type: param_t,
                is_primary: true,
                qualifier,
                span,
            }],
            alias_target: None,
            alias_qualifier: None,
            contributes_to: Vec::new(),
            replaces: Vec::new(),
            type_params: enclosing_type_params.to_vec(),
            has_syntax_error: syntax.intersects_error(fn_node.start_byte(), fn_node.end_byte()),
            is_primary_heuristic: false,
            is_deferred_callable: false,
            is_forwarding_factory: false,
            is_property_projection: false,
            is_conditional: false,
            conditional_candidates: Vec::new(),
            impl_expr_kind: None,
            map_key: None,
            unresolved_annotations: Vec::new(),
            has_non_null_vararg,
            span,
        });
        return;
    }

    // 2. Parameter-level `@BindsInstance` on `@Component.Factory` / `@Subcomponent.Factory`.
    for (p_idx, p) in params.iter().enumerate() {
        if !p.annotations.iter().any(|a| ctx.is_framework_ann(a, "BindsInstance")) {
            continue;
        }
        let qualifier = extract_qualifier_tag(ctx, &p.annotations);
        let decl_sig = format!("{fn_name}:param{p_idx}({})", p.type_name);
        let has_non_null_vararg = is_non_null_vararg_param(p);
        out.bindings.push(DiRawBindingFact {
            family: BindingFamily::Dagger,
            origin_tag: OriginTag::Dagger,
            owner_symbol: Some(owner_symbol.to_string()),
            decl_signature: decl_sig,
            binding_kind: DiBindingKind::InstanceBinding,
            lifetime: None,
            scope_label: None,
            koin_scope: None,
            multibinding_kind: None,
            source_order: None,
            declared_override_raw: None,
            exposures: vec![DiRawExposureFact {
                declared_type: p.type_name.clone(),
                is_primary: true,
                qualifier,
                span: p.span,
            }],
            alias_target: None,
            alias_qualifier: None,
            contributes_to: Vec::new(),
            replaces: Vec::new(),
            type_params: enclosing_type_params.to_vec(),
            has_syntax_error: false,
            is_primary_heuristic: false,
            is_deferred_callable: false,
            is_forwarding_factory: false,
            is_property_projection: false,
            is_conditional: false,
            conditional_candidates: Vec::new(),
            impl_expr_kind: None,
            map_key: None,
            unresolved_annotations: Vec::new(),
            has_non_null_vararg,
            span: p.span,
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_constructor_injection(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    ctor_node: Node<'_>,
    source: &str,
    class_symbol: &str,
    class_anns: &[DiRawAnnotation],
    type_params: &[String],
    is_hilt_vm: bool,
    is_hilt_worker: bool,
    class_has_inject: bool,
    class_has_assisted_inject: bool,
    out: &mut AnnotationExtractResult,
) {
    let ctor_anns = extract_annotations(syntax, ctor_node, source);
    let mut is_inject = class_has_inject;
    let mut is_assisted_inject = class_has_assisted_inject;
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

    let (family, origin_tag) = ctx.family_and_origin_for_decl(class_anns);

    if let Some(owner_kind) = excluded_owner_kind {
        if family == BindingFamily::Metro
            && !out
                .non_reg_targets
                .iter()
                .any(|t| t.symbol == class_symbol && t.target_kind == owner_kind)
        {
            out.non_reg_targets.push(DiRawNonRegTarget {
                symbol: class_symbol.to_string(),
                target_kind: owner_kind,
                family,
                type_params: type_params.to_vec(),
                span,
            });
        }
        for p in params {
            if p.annotations.iter().any(|a| ctx.is_assisted_param(a)) {
                continue;
            }
            emit_dagger_param_request(ctx, family, class_symbol, owner_kind, &p, out);
        }
        return;
    }

    // Plain `@Inject constructor` (or Metro class-level `@Inject`): emits constructor registration binding.
    let param_types: Vec<String> = params.iter().map(|p| p.type_name.clone()).collect();
    let decl_sig = format!("<init>({})", param_types.join(","));
    let owner_key = format!("{class_symbol}#{decl_sig}");
    let (lifetime, scope_label) = extract_scope_and_lifetime(ctx, class_anns);
    let unresolved_annotations = collect_unresolved_class_anns(ctx, class_anns);

    out.bindings.push(DiRawBindingFact {
        family,
        origin_tag,
        owner_symbol: Some(class_symbol.to_string()),
        decl_signature: decl_sig,
        binding_kind: DiBindingKind::Constructor,
        lifetime,
        scope_label,
        koin_scope: None,
        multibinding_kind: None,
        source_order: None,
        declared_override_raw: None,
        exposures: vec![DiRawExposureFact {
            declared_type: class_symbol.to_string(),
            is_primary: true,
            qualifier: None,
            span,
        }],
        alias_target: None,
        alias_qualifier: None,
        contributes_to: Vec::new(),
        replaces: Vec::new(),
        type_params: type_params.to_vec(),
        has_syntax_error: syntax.intersects_error(ctor_node.start_byte(), ctor_node.end_byte()),
        is_primary_heuristic: false,
        is_deferred_callable: false,
        is_forwarding_factory: false,
        is_property_projection: false,
        is_conditional: false,
        conditional_candidates: Vec::new(),
        impl_expr_kind: None,
        map_key: None,
        unresolved_annotations,
        has_non_null_vararg: false,
        span,
    });

    for p in params {
        emit_dagger_param_request(
            ctx,
            family,
            &owner_key,
            RequestOwnerKind::Implementation,
            &p,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_class_level_zero_arg_inject(
    ctx: &AnnotationFileContext<'_>,
    node: Node<'_>,
    syntax: &ParsedSyntax,
    class_symbol: &str,
    class_anns: &[DiRawAnnotation],
    type_params: &[String],
    is_hilt_vm: bool,
    is_hilt_worker: bool,
    is_assisted_inject: bool,
    out: &mut AnnotationExtractResult,
) {
    if is_assisted_inject || is_hilt_vm || is_hilt_worker {
        return;
    }
    let span = node_span(syntax, node);
    let decl_sig = "<init>()".to_string();
    let (lifetime, scope_label) = extract_scope_and_lifetime(ctx, class_anns);
    let (family, origin_tag) = ctx.family_and_origin_for_decl(class_anns);
    let unresolved_annotations = collect_unresolved_class_anns(ctx, class_anns);

    out.bindings.push(DiRawBindingFact {
        family,
        origin_tag,
        owner_symbol: Some(class_symbol.to_string()),
        decl_signature: decl_sig,
        binding_kind: DiBindingKind::Constructor,
        lifetime,
        scope_label,
        koin_scope: None,
        multibinding_kind: None,
        source_order: None,
        declared_override_raw: None,
        exposures: vec![DiRawExposureFact {
            declared_type: class_symbol.to_string(),
            is_primary: true,
            qualifier: None,
            span,
        }],
        alias_target: None,
        alias_qualifier: None,
        contributes_to: Vec::new(),
        replaces: Vec::new(),
        type_params: type_params.to_vec(),
        has_syntax_error: false,
        is_primary_heuristic: false,
        is_deferred_callable: false,
        is_forwarding_factory: false,
        is_property_projection: false,
        is_conditional: false,
        conditional_candidates: Vec::new(),
        impl_expr_kind: None,
        map_key: None,
        unresolved_annotations,
        has_non_null_vararg: false,
        span,
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_member_property_injection(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    prop_node: Node<'_>,
    source: &str,
    class_symbol: &str,
    type_params: &[String],
    is_android_entry_point: bool,
    out: &mut AnnotationExtractResult,
) {
    let anns = extract_annotations(syntax, prop_node, source);
    if !anns.iter().any(|a| ctx.is_inject_annotation(a)) {
        return;
    }
    let prop_t =
        property_declared_type(prop_node, source).unwrap_or_else(|| "<unresolved>".to_string());
    let prop_n = property_name(prop_node, source);
    let span = node_span(syntax, prop_node);

    // Ensure owner gets a non-registration MembersInjection target node even without `@AndroidEntryPoint`
    // (emitted once per owner rather than once per `@Inject` property).
    if !is_android_entry_point
        && !out
            .non_reg_targets
            .iter()
            .any(|t| t.symbol == class_symbol && t.target_kind == RequestOwnerKind::MembersInjection)
    {
        out.non_reg_targets.push(DiRawNonRegTarget {
            symbol: class_symbol.to_string(),
            target_kind: RequestOwnerKind::MembersInjection,
            family: BindingFamily::Dagger,
            type_params: type_params.to_vec(),
            span,
        });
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
        BindingFamily::Dagger,
        class_symbol,
        RequestOwnerKind::MembersInjection,
        &param,
        out,
    );
}

pub(super) fn extract_entry_point_methods(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    body: Node<'_>,
    source: &str,
    entry_point_symbol: &str,
    family: BindingFamily,
    out: &mut AnnotationExtractResult,
) {
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        let member = unwrap_class_member(ch);
        if member.kind() == "function_declaration" {
            let anns = extract_annotations(syntax, member, source);
            let ret =
                function_return_type(member, source).unwrap_or_else(|| "<unresolved>".to_string());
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
                family,
                entry_point_symbol,
                RequestOwnerKind::EntryPoint,
                &param,
                out,
            );
        } else if member.kind() == "property_declaration" {
            let anns = extract_annotations(syntax, member, source);
            let ty =
                property_declared_type(member, source).unwrap_or_else(|| "<unresolved>".to_string());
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
                family,
                entry_point_symbol,
                RequestOwnerKind::EntryPoint,
                &param,
                out,
            );
        }
    }
}

fn collect_unresolved_class_anns(
    ctx: &AnnotationFileContext<'_>,
    class_anns: &[DiRawAnnotation],
) -> Vec<DiRawAnnotation> {
    let mut out = Vec::new();
    for ann in class_anns {
        let short = annotation_short_name(&ann.name);
        if !ctx.is_known_structural(ann)
            && !is_known_non_di_annotation(short)
            && !ctx.is_known_qualifier(ann)
            && !ctx.is_known_scope(ann)
            && !ctx.is_known_map_key(ann)
        {
            out.push(ann.clone());
        }
    }
    out
}
