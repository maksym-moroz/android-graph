//! Metro-specific annotation parsing and extraction (`@DependencyGraph`, `@BindingContainer`, `@Contributes*`, `@SingleIn`).

use std::collections::BTreeMap;

use tree_sitter::Node;

use super::members::{extract_module_function, extract_module_members, extract_module_property};
use super::metadata::{
    RawParam, collect_unresolved_and_map_key, emit_dagger_param_request, extract_fn_params,
    extract_qualifier_tag, extract_scope_and_lifetime,
};
use super::{AnnotationExtractResult, AnnotationFileContext};
use crate::di::kotlin_ast::{
    clean_type_text, extract_annotations, extract_class_supertypes, first_child_of_kind,
    flatten_annotated_expression, function_return_type, has_modifier, is_kotlin_comment,
    parse_kclass_list_arg_checked, parse_kclass_ref, property_declared_type, property_initializer,
    property_name, recover_annotated_type_decl, split_named_arg, unwrap_class_member,
};
use crate::di::types::{node_span, node_text, split_top_level_commas};
use crate::model::di::{
    BindingFamily, DiBindingKind, DiModuleKind, DiRawAnnotation, DiRawBindingFact, DiRawDiag,
    DiRawExposureFact, DiRawModuleFact, Lifetime, OriginTag, RequestOwnerKind,
};
use crate::provenance::{DiagnosticSeverity, ReasonCode, Span};
use crate::syntax::ParsedSyntax;

#[derive(Clone, Debug, Default)]
pub(super) struct MetroGraphSpec {
    pub scopes: Vec<String>,
    pub binding_containers: Vec<String>,
    pub excludes: Vec<String>,
    pub has_unsupported: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct MetroContributesToSpec {
    pub scopes: Vec<String>,
    pub replaces: Vec<String>,
    pub has_unsupported: bool,
}

#[derive(Clone, Debug)]
pub(super) struct MetroContributionBindingSpec {
    pub kind_label: &'static str,
    pub multibinding_kind: Option<&'static str>,
    pub scope: Option<String>,
    pub explicit_binding_type: Option<String>,
    pub binding_arg_malformed: bool,
    pub replaces: Vec<String>,
    pub ignore_qualifier: bool,
    pub has_unsupported: bool,
    pub span: Span,
}

/// Parses `@DependencyGraph(...)`, `@GraphExtension(...)`, or `@ContributesGraphExtension(...)`.
pub(super) fn parse_graph_ann(ann: &DiRawAnnotation) -> MetroGraphSpec {
    let mut spec = MetroGraphSpec::default();
    for (idx, raw) in ann.args.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = split_named_arg(trimmed) {
            match k {
                "scope" => {
                    if let Some(sc) = parse_kclass_ref(v) {
                        push_unique(&mut spec.scopes, sc);
                    } else {
                        spec.has_unsupported = true;
                    }
                }
                "additionalScopes" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    for s in parsed {
                        push_unique(&mut spec.scopes, s);
                    }
                    spec.has_unsupported |= bad;
                }
                "bindingContainers" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    for bc in parsed {
                        push_unique(&mut spec.binding_containers, bc);
                    }
                    spec.has_unsupported |= bad;
                }
                "excludes" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    for ex in parsed {
                        push_unique(&mut spec.excludes, ex);
                    }
                    spec.has_unsupported |= bad;
                }
                _ => {}
            }
        } else if idx == 0 {
            if let Some(sc) = parse_kclass_ref(trimmed) {
                push_unique(&mut spec.scopes, sc);
            } else {
                spec.has_unsupported = true;
            }
        }
    }
    spec
}

/// Parses `@ContributesTo(scope, replaces = [...])` or `@ContributesGraphExtension.Factory(scope, replaces = [...])`.
pub(super) fn parse_contributes_to_ann(ann: &DiRawAnnotation) -> MetroContributesToSpec {
    let mut spec = MetroContributesToSpec::default();
    for (idx, raw) in ann.args.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = split_named_arg(trimmed) {
            match k {
                "scope" => {
                    if let Some(sc) = parse_kclass_ref(v) {
                        push_unique(&mut spec.scopes, sc);
                    } else {
                        spec.has_unsupported = true;
                    }
                }
                "replaces" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    for r in parsed {
                        push_unique(&mut spec.replaces, r);
                    }
                    spec.has_unsupported |= bad;
                }
                _ => {}
            }
        } else if idx == 0 {
            if let Some(sc) = parse_kclass_ref(trimmed) {
                push_unique(&mut spec.scopes, sc);
            } else {
                spec.has_unsupported = true;
            }
        }
    }
    spec
}

/// Parses `@BindingContainer(includes = [...])`.
pub(super) fn parse_binding_container_includes(ann: &DiRawAnnotation) -> (Vec<String>, bool) {
    let mut includes = Vec::new();
    let mut bad = false;
    for raw in &ann.args {
        let trimmed = raw.trim();
        if let Some((k, _)) = split_named_arg(trimmed)
            && k == "includes"
        {
            let (parsed, arg_bad) = parse_kclass_list_arg_checked(trimmed);
            includes.extend(parsed);
            bad |= arg_bad;
        }
    }
    (includes, bad)
}

/// Parses `@ContributesBinding`, `@ContributesIntoSet`, or `@ContributesIntoMap`.
pub(super) fn parse_contribution_ann(
    ann: &DiRawAnnotation,
    short_name: &str,
) -> MetroContributionBindingSpec {
    let (kind_label, multibinding_kind) = match short_name {
        "ContributesIntoSet" => ("into_set", Some("into_set")),
        "ContributesIntoMap" => ("into_map", Some("into_map")),
        _ => ("binding", None),
    };
    let mut spec = MetroContributionBindingSpec {
        kind_label,
        multibinding_kind,
        scope: None,
        explicit_binding_type: None,
        binding_arg_malformed: false,
        replaces: Vec::new(),
        ignore_qualifier: false,
        has_unsupported: false,
        span: ann.span,
    };

    for (idx, raw) in ann.args.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = split_named_arg(trimmed) {
            match k {
                "scope" => {
                    if let Some(sc) = parse_kclass_ref(v) {
                        spec.scope = Some(sc);
                    } else {
                        spec.has_unsupported = true;
                    }
                }
                "binding" => match parse_metro_binding_arg(v) {
                    Some(ty) => spec.explicit_binding_type = Some(ty),
                    None => {
                        spec.binding_arg_malformed = true;
                        spec.has_unsupported = true;
                    }
                },
                "replaces" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    spec.replaces.extend(parsed);
                    spec.has_unsupported |= bad;
                }
                "ignoreQualifier" if v.trim() == "true" => {
                    spec.ignore_qualifier = true;
                }
                _ => {}
            }
        } else if idx == 0 {
            if let Some(sc) = parse_kclass_ref(trimmed) {
                spec.scope = Some(sc);
            } else {
                spec.has_unsupported = true;
            }
        }
    }

    spec
}

/// Strictly parses Metro `binding<T>()` (including `dev.zacsweers.metro.binding<T>()`).
/// Returns `None` for any malformed or dynamic binding expression.
pub(super) fn parse_metro_binding_arg(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let without_call = trimmed.strip_suffix("()")?.trim();
    let lt = without_call.find('<')?;
    let gt = without_call.rfind('>')?;
    if gt <= lt + 1 || gt + 1 != without_call.len() {
        return None;
    }
    let callee = without_call[..lt].trim();
    if callee != "binding" && callee != "dev.zacsweers.metro.binding" {
        return None;
    }
    let inner = without_call[lt + 1..gt].trim();
    let args = split_top_level_commas(inner);
    if args.len() != 1 {
        return None;
    }
    let cleaned = clean_type_text(args[0]);
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Extracts `@SingleIn(AppScope::class)` -> `(Some(Lifetime::Scoped), Some("SingleIn(AppScope)"))`.
pub(super) fn parse_single_in(ann: &DiRawAnnotation) -> (Option<Lifetime>, Option<String>) {
    let scope = ann
        .args
        .first()
        .and_then(|a| {
            let trimmed = a.trim();
            let val = split_named_arg(trimmed).map_or(trimmed, |(_, v)| v);
            parse_kclass_ref(val)
        })
        .map(|sc| {
            let short = sc.rsplit('.').next().unwrap_or(&sc);
            format!("SingleIn({short})")
        })
        .unwrap_or_else(|| "SingleIn".to_string());
    (Some(Lifetime::Scoped), Some(scope))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_metro_binding_container(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    node: Node<'_>,
    source: &str,
    symbol: &str,
    type_params: &[String],
    anns: &[DiRawAnnotation],
    bc_ann: Option<&DiRawAnnotation>,
    contributes_to_anns: &[&DiRawAnnotation],
    is_actual: bool,
    body: Option<Node<'_>>,
    decl_span: Span,
    out: &mut AnnotationExtractResult,
) {
    let mut includes = Vec::new();
    let mut installed_in = Vec::new();
    let mut replaces = Vec::new();
    let mut has_bad = false;
    if let Some(bc) = bc_ann {
        let (bc_inc, bc_bad) = parse_binding_container_includes(bc);
        includes.extend(bc_inc);
        has_bad |= bc_bad;
    }
    for ct in contributes_to_anns {
        let cts = parse_contributes_to_ann(ct);
        installed_in.extend(cts.scopes);
        replaces.extend(cts.replaces);
        has_bad |= cts.has_unsupported;
    }
    let has_syntax_error = has_bad || syntax.intersects_error(node.start_byte(), node.end_byte());
    out.modules.push(DiRawModuleFact {
        family: BindingFamily::Metro,
        kind: DiModuleKind::MetroBindingContainer,
        symbol: symbol.to_string(),
        is_actual,
        is_test_install_in: false,
        has_syntax_error,
        type_params: type_params.to_vec(),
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
            symbol,
            type_params,
            anns,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_metro_graph_members(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    body: Node<'_>,
    source: &str,
    graph_symbol: &str,
    enclosing_type_params: &[String],
    includes: &mut Vec<String>,
    installed_in: &mut Vec<String>,
    replaces: &mut Vec<String>,
    out: &mut AnnotationExtractResult,
) {
    let mut pending_anns: Vec<DiRawAnnotation> = Vec::new();
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        let member = unwrap_class_member(ch);
        if is_kotlin_comment(member) {
            continue;
        }
        match member.kind() {
            "annotated_expression" => {
                let (mut anns, tail) = flatten_annotated_expression(syntax, member, source);
                if tail.is_none() {
                    pending_anns.extend(anns);
                    continue;
                }
                let Some(recovered) = recover_annotated_type_decl(syntax, member, source) else {
                    pending_anns.clear();
                    continue;
                };
                let mut full_anns = std::mem::take(&mut pending_anns);
                full_anns.append(&mut anns);
                full_anns.extend(recovered.anns);
                let is_graph_factory = full_anns.iter().any(|a| {
                    ctx.is_metro_ann(a, "DependencyGraph.Factory")
                        || ctx.is_metro_ann(a, "GraphExtension.Factory")
                        || ctx.is_metro_ann(a, "ContributesGraphExtension.Factory")
                });
                if is_graph_factory {
                    for fa in &full_anns {
                        if ctx.is_metro_ann(fa, "ContributesGraphExtension.Factory") {
                            let cts = parse_contributes_to_ann(fa);
                            installed_in.extend(cts.scopes);
                            replaces.extend(cts.replaces);
                        }
                    }
                    extract_metro_factory_members(
                        ctx,
                        syntax,
                        recovered.body,
                        source,
                        graph_symbol,
                        enclosing_type_params,
                        includes,
                        out,
                    );
                }
            }
            "companion_object" => {
                pending_anns.clear();
                if let Some(comp_body) = first_child_of_kind(member, "class_body") {
                    let metro_marker = [DiRawAnnotation {
                        name: "dev.zacsweers.metro.DependencyGraph".to_string(),
                        use_site_target: None,
                        args: Vec::new(),
                        span: node_span(syntax, member),
                    }];
                    extract_module_members(
                        ctx,
                        syntax,
                        comp_body,
                        source,
                        graph_symbol,
                        enclosing_type_params,
                        &metro_marker,
                        out,
                    );
                }
            }
            "class_declaration" => {
                let mut cls_anns = std::mem::take(&mut pending_anns);
                cls_anns.extend(extract_annotations(syntax, member, source));
                let is_graph_factory = cls_anns.iter().any(|a| {
                    ctx.is_metro_ann(a, "DependencyGraph.Factory")
                        || ctx.is_metro_ann(a, "GraphExtension.Factory")
                        || ctx.is_metro_ann(a, "ContributesGraphExtension.Factory")
                });
                if is_graph_factory {
                    for fa in &cls_anns {
                        if ctx.is_metro_ann(fa, "ContributesGraphExtension.Factory") {
                            let cts = parse_contributes_to_ann(fa);
                            installed_in.extend(cts.scopes);
                            replaces.extend(cts.replaces);
                        }
                    }
                    if let Some(fbody) = first_child_of_kind(member, "class_body") {
                        extract_metro_factory_members(
                            ctx,
                            syntax,
                            fbody,
                            source,
                            graph_symbol,
                            enclosing_type_params,
                            includes,
                            out,
                        );
                    }
                }
            }
            "function_declaration" => {
                let mut anns = std::mem::take(&mut pending_anns);
                anns.extend(extract_annotations(syntax, member, source));
                let is_binding = anns.iter().any(|a| {
                    ctx.is_framework_ann(a, "Provides")
                        || ctx.is_framework_ann(a, "Binds")
                        || ctx.is_framework_ann(a, "BindsOptionalOf")
                        || ctx.is_framework_ann(a, "Multibinds")
                });
                if is_binding {
                    extract_module_function(
                        ctx,
                        syntax,
                        member,
                        source,
                        graph_symbol,
                        enclosing_type_params,
                        BindingFamily::Metro,
                        OriginTag::Metro,
                        out,
                    );
                } else if !has_modifier(member, source, "private")
                    && !has_modifier(member, source, "override")
                    && first_child_of_kind(member, "function_body").is_none()
                {
                    let params = extract_fn_params(syntax, member, source);
                    let ret = function_return_type(member, source);
                    let name = member
                        .child_by_field_name("name")
                        .map(|n| node_text(n, source).trim().to_string());
                    let span = node_span(syntax, member);
                    if params.is_empty()
                        && let Some(ref ret_ty) = ret
                        && ret_ty != "Unit"
                        && ret_ty != "kotlin.Unit"
                    {
                        let param = RawParam {
                            name,
                            type_name: ret_ty.clone(),
                            annotations: anns,
                            is_vararg: false,
                            span,
                        };
                        emit_dagger_param_request(
                            ctx,
                            BindingFamily::Metro,
                            graph_symbol,
                            RequestOwnerKind::EntryPoint,
                            &param,
                            out,
                        );
                    } else if params.len() == 1
                        && ret
                            .as_deref()
                            .is_none_or(|r| r == "Unit" || r == "kotlin.Unit")
                    {
                        emit_dagger_param_request(
                            ctx,
                            BindingFamily::Metro,
                            graph_symbol,
                            RequestOwnerKind::MembersInjection,
                            &params[0],
                            out,
                        );
                    }
                }
            }
            "property_declaration" => {
                let mut anns = std::mem::take(&mut pending_anns);
                anns.extend(extract_annotations(syntax, member, source));
                let is_binding = anns.iter().any(|a| {
                    ctx.is_framework_ann(a, "Provides")
                        || ctx.is_framework_ann(a, "Binds")
                        || ctx.is_framework_ann(a, "Multibinds")
                });
                if is_binding {
                    extract_module_property(
                        ctx,
                        syntax,
                        member,
                        source,
                        graph_symbol,
                        enclosing_type_params,
                        BindingFamily::Metro,
                        OriginTag::Metro,
                        out,
                    );
                } else if !has_modifier(member, source, "private")
                    && !has_modifier(member, source, "override")
                    && property_initializer(member).is_none()
                    && first_child_of_kind(member, "getter").is_none()
                    && let Some(ty) = property_declared_type(member, source)
                {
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
                        BindingFamily::Metro,
                        graph_symbol,
                        RequestOwnerKind::EntryPoint,
                        &param,
                        out,
                    );
                }
            }
            _ => {
                pending_anns.clear();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_metro_factory_members(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    body: Node<'_>,
    source: &str,
    graph_symbol: &str,
    enclosing_type_params: &[String],
    includes: &mut Vec<String>,
    out: &mut AnnotationExtractResult,
) {
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        let member = unwrap_class_member(ch);
        if member.kind() != "function_declaration" {
            continue;
        }
        let fn_name = member
            .child_by_field_name("name")
            .map(|n| node_text(n, source).trim().to_string())
            .unwrap_or_else(|| "create".to_string());
        let params = extract_fn_params(syntax, member, source);
        for (p_idx, p) in params.iter().enumerate() {
            if p.annotations.iter().any(|a| ctx.is_metro_ann(a, "Includes")) {
                includes.push(p.type_name.clone());
            } else if p.annotations.iter().any(|a| ctx.is_framework_ann(a, "Provides")) {
                let qualifier = extract_qualifier_tag(ctx, &p.annotations);
                let decl_sig = format!("{fn_name}:param{p_idx}({})", p.type_name);
                out.bindings.push(DiRawBindingFact {
                    family: BindingFamily::Metro,
                    origin_tag: OriginTag::Metro,
                    owner_symbol: Some(graph_symbol.to_string()),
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
                    has_non_null_vararg: false,
                    span: p.span,
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_metro_contributions(
    ctx: &AnnotationFileContext<'_>,
    syntax: &ParsedSyntax,
    node: Node<'_>,
    source: &str,
    owner_symbol: &str,
    type_params: &[String],
    anns: &[DiRawAnnotation],
    is_object: bool,
    decl_span: Span,
    out: &mut AnnotationExtractResult,
) {
    let supertypes = extract_class_supertypes(node, source);
    let class_qual = extract_qualifier_tag(ctx, anns);
    let (lifetime, scope_label) = if is_object {
        (Some(Lifetime::Singleton), Some("object".to_string()))
    } else {
        extract_scope_and_lifetime(ctx, anns)
    };
    let node_has_syntax_error = syntax.intersects_error(node.start_byte(), node.end_byte());

    for ann in anns {
        let short = if ctx.is_metro_ann(ann, "ContributesBinding") {
            "ContributesBinding"
        } else if ctx.is_metro_ann(ann, "ContributesIntoSet") {
            "ContributesIntoSet"
        } else if ctx.is_metro_ann(ann, "ContributesIntoMap") {
            "ContributesIntoMap"
        } else {
            continue;
        };
        let spec = parse_contribution_ann(ann, short);
        let Some(scope) = spec.scope else {
            out.diags.push(DiRawDiag {
                reason_code: ReasonCode::UnsupportedExpression,
                severity: DiagnosticSeverity::Warning,
                message_key: "metro_unsupported_contribution".to_string(),
                owner_symbol: owner_symbol.to_string(),
                params: BTreeMap::from([
                    ("symbol".to_string(), owner_symbol.to_string()),
                    ("detail".to_string(), "missing_or_dynamic_scope".to_string()),
                ]),
                span: ann.span,
            });
            continue;
        };

        let exposed_type = if let Some(explicit) = spec.explicit_binding_type {
            explicit
        } else if spec.binding_arg_malformed {
            out.diags.push(DiRawDiag {
                reason_code: ReasonCode::UnsupportedExpression,
                severity: DiagnosticSeverity::Warning,
                message_key: "metro_unsupported_contribution".to_string(),
                owner_symbol: owner_symbol.to_string(),
                params: BTreeMap::from([
                    ("symbol".to_string(), owner_symbol.to_string()),
                    ("detail".to_string(), "malformed_binding_arg".to_string()),
                ]),
                span: ann.span,
            });
            "<unresolved>".to_string()
        } else if supertypes.len() == 1 {
            supertypes[0].clone()
        } else {
            out.diags.push(DiRawDiag {
                reason_code: ReasonCode::AmbiguousBinding,
                severity: DiagnosticSeverity::Warning,
                message_key: "metro_ambiguous_contributed_supertype".to_string(),
                owner_symbol: owner_symbol.to_string(),
                params: BTreeMap::from([
                    ("symbol".to_string(), owner_symbol.to_string()),
                    (
                        "detail".to_string(),
                        format!("supertype_count_{}", supertypes.len()),
                    ),
                ]),
                span: ann.span,
            });
            "<unresolved>".to_string()
        };

        let qualifier = if spec.ignore_qualifier {
            None
        } else {
            class_qual.clone()
        };
        let decl_sig = format!("contributes_{}({scope})->{exposed_type}", spec.kind_label);
        let (map_key, unresolved_annotations) =
            collect_unresolved_and_map_key(ctx, anns, spec.multibinding_kind);

        out.bindings.push(DiRawBindingFact {
            family: BindingFamily::Metro,
            origin_tag: OriginTag::Metro,
            owner_symbol: Some(owner_symbol.to_string()),
            decl_signature: decl_sig,
            binding_kind: if is_object {
                DiBindingKind::ContributesBinding
            } else {
                DiBindingKind::Alias
            },
            lifetime,
            scope_label: scope_label.clone(),
            koin_scope: None,
            multibinding_kind: spec.multibinding_kind.map(str::to_string),
            source_order: None,
            declared_override_raw: None,
            exposures: vec![DiRawExposureFact {
                declared_type: exposed_type,
                is_primary: true,
                qualifier,
                span: spec.span,
            }],
            alias_target: if is_object {
                None
            } else {
                Some(owner_symbol.to_string())
            },
            alias_qualifier: None,
            contributes_to: vec![scope],
            replaces: spec.replaces,
            type_params: type_params.to_vec(),
            has_syntax_error: spec.has_unsupported || node_has_syntax_error,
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
            span: decl_span,
        });
    }
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}
