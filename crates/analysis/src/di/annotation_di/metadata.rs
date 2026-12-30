//! Annotation DI parameter extraction, qualifiers, scopes, multibindings, and expression inference.

use tree_sitter::Node;

use super::metro::parse_single_in;
use super::{AnnotationExtractResult, AnnotationFileContext};
use crate::di::kotlin_ast::{
    annotation_short_name, clean_type_text, collect_conditional_branches, extract_annotations,
    first_child_of_kind, has_modifier, is_kotlin_comment, parse_annotation_node,
    parse_simple_string_arg, split_named_arg,
};
use crate::di::types::{is_known_non_di_annotation, node_span, node_text};
use crate::model::di::{
    BindingFamily, DiNamedValue, DiRawAnnotation, DiRawMapKey, DiRawQualifier, DiRawRequestFact,
    Lifetime, RequestContext, RequestKind, RequestOwnerKind,
};
use crate::provenance::Span;
use crate::syntax::ParsedSyntax;

pub(super) struct RawParam {
    pub name: Option<String>,
    pub type_name: String,
    pub annotations: Vec<DiRawAnnotation>,
    pub is_vararg: bool,
    pub span: Span,
}

pub(super) fn is_non_null_vararg_param(param: &RawParam) -> bool {
    param.is_vararg
        && param.type_name.starts_with("kotlin.Array<")
        && !param
            .type_name
            .strip_prefix("kotlin.Array<")
            .and_then(|s| s.strip_suffix('>'))
            .is_some_and(|inner| inner.trim().ends_with('?'))
}

pub(super) fn emit_dagger_param_request(
    ctx: &AnnotationFileContext<'_>,
    family: BindingFamily,
    owner_symbol: &str,
    owner_kind: RequestOwnerKind,
    param: &RawParam,
    out: &mut AnnotationExtractResult,
) {
    let qualifier = extract_qualifier_tag(ctx, &param.annotations);
    // Parameter annotations stay strictly on `DiRawRequestFact.qualifier`;
    // NEVER leak them into `unresolved_annotations` on the enclosing registration!
    // Record `is_non_null_vararg` ONLY for non-nullable vararg element types whose resolved type
    // is still `kotlin.Array<T>` so Phase B can specialize non-null `typealias Count = Int` -> `kotlin.IntArray`.
    let is_non_null_vararg = is_non_null_vararg_param(param);
    out.requests.push(DiRawRequestFact {
        family,
        owner_symbol: owner_symbol.to_string(),
        owner_kind,
        request_kind: RequestKind::Direct,
        request_context: RequestContext::FactoryBody,
        is_conditional: false,
        is_collection: false,
        is_optional_lookup: false,
        is_non_null_vararg,
        requested_type: param.type_name.clone(),
        qualifier,
        parameter_hint: param.name.clone(),
        span: param.span,
    });
}

pub(super) fn extract_scope_and_lifetime(
    ctx: &AnnotationFileContext<'_>,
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
        if !contradicted && resolved_short == "SingleIn" {
            return parse_single_in(ann);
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

pub(super) fn extract_multibinding_kind(
    ctx: &AnnotationFileContext<'_>,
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
    let val = if let Some((lhs, rhs)) = split_named_arg(trimmed) {
        if lhs == "value" {
            rhs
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

pub(super) fn extract_qualifier_tag(
    ctx: &AnnotationFileContext<'_>,
    anns: &[DiRawAnnotation],
) -> Option<DiRawQualifier> {
    let mut known_named: Option<DiNamedValue> = None;
    let mut known_qual_ann: Option<DiRawAnnotation> = None;
    let mut candidates: Vec<DiRawAnnotation> = Vec::new();
    for ann in anns {
        if ctx.is_named_qualifier(ann) {
            if known_named.is_none() {
                known_named = Some(if let Some(arg) = ann.args.first() {
                    if let Some(s) = parse_simple_string_arg(arg) {
                        DiNamedValue::Literal(s)
                    } else if let Some(cname) = parse_dagger_named_const_arg(arg) {
                        DiNamedValue::Const(cname.to_string())
                    } else {
                        DiNamedValue::Dynamic(arg.trim().to_string())
                    }
                } else {
                    DiNamedValue::Dynamic("<empty>".to_string())
                });
            }
            continue;
        }
        if let Some(builtin_fq) = ctx.resolved_builtin_qualifier_fqcn(ann) {
            if known_qual_ann.is_none() {
                known_qual_ann = Some(DiRawAnnotation {
                    name: builtin_fq,
                    use_site_target: ann.use_site_target.clone(),
                    args: ann.args.clone(),
                    span: ann.span,
                });
            }
            continue;
        }
        if ctx.is_known_qualifier(ann) {
            if known_qual_ann.is_none() {
                known_qual_ann = Some(ann.clone());
            }
            continue;
        }
        let short = annotation_short_name(&ann.name);
        if !ctx.is_known_structural(ann)
            && !is_known_non_di_annotation(short)
            && !ctx.is_known_scope(ann)
            && !ctx.is_known_map_key(ann)
        {
            candidates.push(ann.clone());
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
        return Some(DiRawQualifier::CandidateAnnotations {
            annotations: candidates,
            known_named,
        });
    }
    if let Some(named) = known_named {
        return Some(DiRawQualifier::Named(named));
    }
    known_qual_ann.map(|kq| DiRawQualifier::CandidateAnnotations {
        annotations: vec![kq],
        known_named: None,
    })
}

/// Attempts conservative syntactic inference for `@Provides fun foo() = ...` expression bodies.
/// Returns `(single_inferred_type, branch_candidates, is_conditional)`.
/// Never fabricates pipe-joined composite types and never guesses from `Foo.create(...)`!
pub(super) fn infer_expression_body_type(
    fn_node: Node<'_>,
    source: &str,
) -> (Option<String>, Vec<String>, bool) {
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
        if has_eq && ch.is_named() && !is_kotlin_comment(ch) {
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
            "if_expression" | "when_expression" => {
                is_conditional = true;
                first_single = None;
                for branch in collect_conditional_branches(expr).into_iter().rev() {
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
            out.extend(parse_annotation_node(syntax, ch, source));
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
fn extract_fvp_params(syntax: &ParsedSyntax, fvp: Node<'_>, source: &str) -> Vec<RawParam> {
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

pub(super) fn extract_fn_params(
    syntax: &ParsedSyntax,
    fn_node: Node<'_>,
    source: &str,
) -> Vec<RawParam> {
    let Some(fvp) = first_child_of_kind(fn_node, "function_value_parameters") else {
        return Vec::new();
    };
    extract_fvp_params(syntax, fvp, source)
}

pub(super) fn extract_ctor_params(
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
            let is_vararg = has_modifier(ch, source, "vararg");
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

pub(super) fn collect_unresolved_and_map_key(
    ctx: &AnnotationFileContext<'_>,
    anns: &[DiRawAnnotation],
    multibinding_kind: Option<&str>,
) -> (Option<DiRawMapKey>, Vec<DiRawAnnotation>) {
    let mut map_key = None;
    if multibinding_kind == Some("into_map") {
        for ann in anns {
            if let Some(builtin_mk) = ctx.resolved_builtin_map_key_fqcn(ann) {
                map_key = Some(DiRawMapKey {
                    name_or_fqcn: builtin_mk.to_string(),
                    args: ann.args.clone(),
                });
            } else if ctx.is_known_map_key(ann) {
                map_key = Some(DiRawMapKey {
                    name_or_fqcn: ann.name.clone(),
                    args: ann.args.clone(),
                });
            }
        }
    }

    let mut unresolved = Vec::new();
    for ann in anns {
        let short = annotation_short_name(&ann.name);
        if !ctx.is_known_structural(ann)
            && !is_known_non_di_annotation(short)
            && !ctx.is_known_qualifier(ann)
            && !ctx.is_known_scope(ann)
            && !ctx.is_known_map_key(ann)
        {
            unresolved.push(ann.clone());
        }
    }
    (map_key, unresolved)
}
