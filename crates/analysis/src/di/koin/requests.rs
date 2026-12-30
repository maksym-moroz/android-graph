//! Koin dependency lookup extraction (`get`, `inject`, `getOrNull`, `getAll`), qualifiers, and tail inference.

use tree_sitter::Node;

use super::{KoinExtractResult, KoinFileCtx};
use crate::di::kotlin_ast::{
    children_of_kind, clean_type_text, collect_conditional_branches,
    extract_simple_string_literal, first_child_of_kind, is_kotlin_comment, parse_kclass_ref,
    parse_simple_string_arg, split_value_arg,
};
use crate::di::types::{node_span, node_text};
use crate::model::di::{
    BindingFamily, DiNamedValue, DiRawQualifier, DiRawRequestFact, RequestContext, RequestKind,
    RequestOwnerKind,
};
use crate::provenance::Span;
use crate::syntax::ParsedSyntax;

pub(super) struct LambdaTail {
    pub inferred_type: Option<String>,
    pub candidates: Vec<String>,
    pub conditional: bool,
    pub forwarding: bool,
    pub property_projection: bool,
    pub expression_kind: &'static str,
}

impl Default for LambdaTail {
    fn default() -> Self {
        Self {
            inferred_type: None,
            candidates: Vec::new(),
            conditional: false,
            forwarding: false,
            property_projection: false,
            expression_kind: "lambda",
        }
    }
}

pub(super) fn extract_requests(
    ctx: &KoinFileCtx<'_>,
    lambda: Node<'_>,
    owner_key: &str,
    builder_label: &str,
    out: &mut KoinExtractResult,
) {
    let scope = ReceiverScope {
        builder_label,
        this_shadowed: false,
        context: RequestContext::FactoryBody,
        conditional: false,
    };
    let mut c = lambda.walk();
    for ch in lambda.children(&mut c) {
        if !ch.is_named() || ch.kind() == "lambda_parameters" || is_kotlin_comment(ch) {
            continue;
        }
        walk_expr(ctx, ch, owner_key, scope, None, out);
    }
}

fn walk_expr<'tree, 'src>(
    ctx: &KoinFileCtx<'src>,
    root_node: Node<'tree>,
    owner_key: &str,
    initial_scope: ReceiverScope<'_>,
    initial_param_hint: Option<&'src str>,
    out: &mut KoinExtractResult,
) {
    let source = ctx.source;
    let mut stack: Vec<(Node<'tree>, ReceiverScope<'_>, Option<&'src str>)> =
        vec![(root_node, initial_scope, initial_param_hint)];

    while let Some((node, scope, param_hint)) = stack.pop() {
        match node.kind() {
            "if_expression" | "when_expression" => {
                let mut branch_scope = scope;
                branch_scope.conditional = true;
                let cond_range = node
                    .child_by_field_name("condition")
                    .map(|c| (c.start_byte(), c.end_byte()));
                let mut c = node.walk();
                let children: Vec<Node<'tree>> =
                    node.children(&mut c).filter(|ch| ch.is_named()).collect();
                for ch in children.into_iter().rev() {
                    let s = if cond_range == Some((ch.start_byte(), ch.end_byte()))
                        || ch.kind() == "when_subject"
                    {
                        scope
                    } else {
                        branch_scope
                    };
                    stack.push((ch, s, param_hint));
                }
                continue;
            }
            "value_argument" => {
                // Capture named parameter hint: `logger = get()` -> Some("logger").
                let hint = {
                    let mut c = node.walk();
                    let mut eq_seen = false;
                    let mut id_before_eq = None;
                    for ch in node.children(&mut c) {
                        if ch.kind() == "=" {
                            eq_seen = true;
                            break;
                        }
                        if ch.kind() == "identifier" && id_before_eq.is_none() {
                            id_before_eq = Some(node_text(ch, source).trim());
                        }
                    }
                    if eq_seen { id_before_eq } else { None }
                };
                let mut c = node.walk();
                let children: Vec<Node<'tree>> = node
                    .children(&mut c)
                    .filter(|ch| ch.is_named() && ch.kind() != "identifier")
                    .collect();
                for ch in children.into_iter().rev() {
                    stack.push((ch, scope, hint.or(param_hint)));
                }
                continue;
            }
            "binary_expression" => {
                if let Some((mname, req_type, qualifier)) = decompose_binary_lookup(ctx, node) {
                    out.requests.push(DiRawRequestFact {
                        family: BindingFamily::Koin,
                        owner_symbol: owner_key.to_string(),
                        owner_kind: RequestOwnerKind::Implementation,
                        request_kind: if mname == "inject" {
                            RequestKind::Lazy
                        } else {
                            RequestKind::Direct
                        },
                        request_context: scope.context,
                        is_conditional: scope.conditional,
                        is_collection: mname == "getAll",
                        is_optional_lookup: mname == "getOrNull",
                        is_non_null_vararg: false,
                        requested_type: req_type,
                        qualifier,
                        parameter_hint: param_hint.map(|s| s.to_string()),
                        span: node_span(ctx.syntax, node),
                    });
                    continue;
                }
            }
            "call_expression" => {
                let Some(callee) = node.named_child(0) else {
                    continue;
                };
                let (recv_ok, method_name) = classify_koin_call_receiver(callee, source, scope);

                if recv_ok {
                    match method_name.as_str() {
                        "get" | "getOrNull" | "getAll" | "inject" => {
                            let req_type = extract_type_arg_first(node, source)
                                .unwrap_or_else(|| "<untyped>".to_string());
                            let qualifier = extract_first_lookup_qualifier(ctx, node);
                            let is_collection = method_name == "getAll";
                            let is_optional_lookup = method_name == "getOrNull";
                            let request_kind = if method_name == "inject" {
                                RequestKind::Lazy
                            } else {
                                RequestKind::Direct
                            };
                            out.requests.push(DiRawRequestFact {
                                family: BindingFamily::Koin,
                                owner_symbol: owner_key.to_string(),
                                owner_kind: RequestOwnerKind::Implementation,
                                request_kind,
                                request_context: scope.context,
                                is_conditional: scope.conditional,
                                is_collection,
                                is_optional_lookup,
                                is_non_null_vararg: false,
                                requested_type: req_type,
                                qualifier,
                                parameter_hint: param_hint.map(|s| s.to_string()),
                                span: node_span(ctx.syntax, node),
                            });
                        }
                        "androidContext" | "androidApplication" => {
                            let explicit = if method_name == "androidContext" {
                                ctx.explicit_android_context_import
                            } else {
                                ctx.explicit_android_app_import
                            };
                            let ty = if method_name == "androidContext" {
                                "android.content.Context"
                            } else {
                                "android.app.Application"
                            };
                            out.requests.push(DiRawRequestFact {
                                family: BindingFamily::Koin,
                                owner_symbol: owner_key.to_string(),
                                owner_kind: RequestOwnerKind::Implementation,
                                request_kind: RequestKind::Direct,
                                request_context: scope.context,
                                is_conditional: scope.conditional,
                                is_collection: false,
                                is_optional_lookup: false,
                                is_non_null_vararg: false,
                                requested_type: if explicit {
                                    ty.to_string()
                                } else {
                                    format!("<unverified:{ty}>")
                                },
                                qualifier: None,
                                parameter_hint: param_hint.map(|s| s.to_string()),
                                span: node_span(ctx.syntax, node),
                            });
                        }
                        _ => {}
                    }
                }

                // Traverse arguments & nested lambdas (marking `NestedLambda` + receiver shadowing!).
                // `let` and `also` keep the enclosing `this` receiver; `run`, `apply`, `with`, etc. shadow `this`.
                let shadows_this = matches!(
                    method_name.as_str(),
                    "run"
                        | "apply"
                        | "with"
                        | "buildString"
                        | "buildList"
                        | "buildMap"
                        | "buildSet"
                );
                let mut c = node.walk();
                let children: Vec<Node<'tree>> =
                    node.children(&mut c).filter(|ch| ch.is_named()).collect();
                for ch in children.into_iter().rev() {
                    if ch.kind() == "annotated_lambda" || ch.kind() == "lambda_literal" {
                        let lam = if ch.kind() == "annotated_lambda" {
                            first_child_of_kind(ch, "lambda_literal").unwrap_or(ch)
                        } else {
                            ch
                        };
                        let mut nested = scope;
                        nested.context = RequestContext::NestedLambda;
                        if shadows_this {
                            nested.this_shadowed = true;
                        }
                        let mut lc = lam.walk();
                        let lchildren: Vec<Node<'tree>> = lam
                            .children(&mut lc)
                            .filter(|lch| lch.is_named() && lch.kind() != "lambda_parameters")
                            .collect();
                        for lch in lchildren.into_iter().rev() {
                            stack.push((lch, nested, None));
                        }
                    } else {
                        stack.push((ch, scope, None));
                    }
                }
                continue;
            }
            _ => {}
        }

        let mut c = node.walk();
        let children: Vec<Node<'tree>> =
            node.children(&mut c).filter(|ch| ch.is_named()).collect();
        for ch in children.into_iter().rev() {
            stack.push((ch, scope, param_hint));
        }
    }
}

pub(super) fn extract_type_arg_first(call_node: Node<'_>, source: &str) -> Option<String> {
    extract_type_args_all(call_node, source).into_iter().next()
}

pub(super) fn extract_type_args_all(call_node: Node<'_>, source: &str) -> Vec<String> {
    let Some(targs) = first_child_of_kind(call_node, "type_arguments") else {
        return Vec::new();
    };
    children_of_kind(targs, "type_projection")
        .into_iter()
        .map(|tp| clean_type_text(node_text(tp, source)))
        .collect()
}

pub(super) fn extract_callable_ref_from_vargs(vargs: Node<'_>, source: &str) -> Option<String> {
    let first = children_of_kind(vargs, "value_argument").into_iter().next()?;
    let txt = node_text(first, source).trim().trim_end_matches(',').trim();
    if let Some((lhs, rhs)) = txt.split_once("::") {
        let lhs = lhs.trim();
        let name = rhs.trim();
        if name.is_empty() {
            return None;
        }
        if name.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
            return Some("<unresolved>".to_string());
        }
        if !lhs.is_empty() && lhs.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            return Some(format!("{lhs}.{name}"));
        }
        return Some(name.to_string());
    }
    None
}

pub(super) fn extract_override_from_vargs(
    syntax: &ParsedSyntax,
    vargs: Node<'_>,
    source: &str,
) -> (Option<bool>, Option<Span>) {
    for va in children_of_kind(vargs, "value_argument") {
        let (arg_name, expr_opt) = split_value_arg(va, source);
        if arg_name == Some("override")
            && let Some(expr) = expr_opt
        {
            match node_text(expr, source).trim() {
                "true" => return (Some(true), None),
                "false" => return (Some(false), None),
                _ => return (None, Some(node_span(syntax, expr))),
            }
        }
    }
    (None, None)
}

pub(super) fn extract_koin_qualifier_from_vargs(
    ctx: &KoinFileCtx<'_>,
    vargs: Node<'_>,
) -> Option<DiRawQualifier> {
    let source = ctx.source;
    for va in children_of_kind(vargs, "value_argument") {
        let (arg_name, expr_opt) = split_value_arg(va, source);
        if let Some(name) = arg_name {
            if name == "qualifier"
                && let Some(expr) = expr_opt
            {
                let raw = node_text(expr, source).trim();
                if raw == "null" {
                    return None;
                }
                return Some(parse_raw_qualifier_text(ctx, raw));
            }
            continue;
        }
        // Positional qualifier arg: `named("a=b")`, `qualifier(...)`, `named<T>()`, OR any
        // opaque positional expression (`remote`, `tenantQualifier()`) preserved as unresolved!
        if let Some(expr) = expr_opt {
            if expr.kind() == "call_expression"
                && let Some(callee) = expr.named_child(0)
            {
                let cname = node_text(callee, source).trim();
                if matches!(
                    cname,
                    "named" | "qualifier" | "StringQualifier" | "TypeQualifier"
                ) {
                    return Some(parse_qualifier_call_expr(ctx, expr));
                }
            }
            let raw = node_text(expr, source).trim();
            if matches!(raw, "true" | "false" | "null")
                || expr.kind() == "lambda_literal"
                || expr.kind() == "annotated_lambda"
                || expr.kind() == "callable_reference"
                || raw.contains("::")
            {
                continue;
            }
            if !raw.is_empty() {
                return Some(DiRawQualifier::Dynamic(raw.to_string()));
            }
        }
    }
    None
}

pub(super) fn parse_qualifier_call_expr(ctx: &KoinFileCtx<'_>, call: Node<'_>) -> DiRawQualifier {
    let source = ctx.source;
    let cname = call
        .named_child(0)
        .map(|n| node_text(n, source).trim())
        .unwrap_or("named");
    if let Some(ty) = extract_type_arg_first(call, source) {
        return DiRawQualifier::Type(ty);
    }
    if let Some(vargs) = first_child_of_kind(call, "value_arguments")
        && let Some(first) = children_of_kind(vargs, "value_argument").into_iter().next()
    {
        let (_arg_name, expr_opt) = split_value_arg(first, source);
        if let Some(expr) = expr_opt {
            if let Some(lit) = extract_simple_string_literal(expr, source) {
                return DiRawQualifier::Named(DiNamedValue::Literal(lit));
            }
            let val = node_text(expr, source).trim();
            return parse_qualifier_value_token(ctx, val);
        }
    }
    DiRawQualifier::Dynamic(format!("{cname}()"))
}

pub(super) fn parse_raw_qualifier_text(ctx: &KoinFileCtx<'_>, raw: &str) -> DiRawQualifier {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("named(")
        .or_else(|| trimmed.strip_prefix("qualifier("))
        .or_else(|| trimmed.strip_prefix("StringQualifier("))
        .or_else(|| trimmed.strip_prefix("TypeQualifier("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let val = inner.trim();
        if let Some(lit) = parse_simple_string_arg(val) {
            return DiRawQualifier::Named(DiNamedValue::Literal(lit));
        }
        return parse_qualifier_value_token(ctx, val);
    }
    if let Some(inner) = trimmed
        .strip_prefix("named<")
        .or_else(|| trimmed.strip_prefix("qualifier<"))
        .and_then(|s| s.strip_suffix(">()"))
    {
        return DiRawQualifier::Type(inner.trim().to_string());
    }
    if let Some(k) = parse_kclass_ref(trimmed) {
        return DiRawQualifier::Type(k);
    }
    DiRawQualifier::Dynamic(trimmed.to_string())
}

fn parse_qualifier_value_token(ctx: &KoinFileCtx<'_>, val: &str) -> DiRawQualifier {
    if let Some(lit) = parse_simple_string_arg(val) {
        return DiRawQualifier::Named(DiNamedValue::Literal(lit));
    }
    if let Some(k) = parse_kclass_ref(val) {
        return DiRawQualifier::Type(k);
    }
    if val.contains('.') {
        // Likely enum entry `InjectQualifier.Local` (verified in Phase B against enum index).
        return DiRawQualifier::Named(DiNamedValue::EnumOrNested(val.to_string()));
    }
    if ctx.const_strings.contains(val) {
        return DiRawQualifier::Named(DiNamedValue::Const(val.to_string()));
    }
    // Simple uppercase identifier is likely a cross-file `const val` (resolved in Phase B).
    if val
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && val
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && val.chars().any(|c| c.is_ascii_uppercase())
    {
        return DiRawQualifier::Named(DiNamedValue::Const(val.to_string()));
    }
    DiRawQualifier::Named(DiNamedValue::Dynamic(val.to_string()))
}

/// Shared decoder for `tree-sitter-kotlin-ng-1.1.0`'s `binary_expression` parse of
/// `get<Api>(remote)` (identifier argument inside generic lookup call).
fn decompose_binary_lookup(
    ctx: &KoinFileCtx<'_>,
    node: Node<'_>,
) -> Option<(&'static str, String, Option<DiRawQualifier>)> {
    let source = ctx.source;
    if node.kind() != "binary_expression" {
        return None;
    }
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    if right.kind() != "parenthesized_expression" {
        return None;
    }
    let (mname_raw, rest) = node_text(left, source).trim().split_once('<')?;
    let mname = match mname_raw.trim() {
        "get" => "get",
        "getOrNull" => "getOrNull",
        "getAll" => "getAll",
        "inject" => "inject",
        _ => return None,
    };
    let between = source.get(left.end_byte()..right.start_byte()).unwrap_or("");
    let combined = format!("{rest}{between}");
    let req_type = combined
        .rfind('>')
        .map(|gt| clean_type_text(&combined[..gt]))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "<untyped>".to_string());
    let inner_arg = node_text(right, source)
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .map(str::trim)
        .unwrap_or("");
    let inner_arg = inner_arg
        .strip_prefix("qualifier")
        .and_then(|rest| rest.trim_start().strip_prefix('='))
        .map(str::trim)
        .unwrap_or(inner_arg);
    let qualifier = if inner_arg.is_empty() || matches!(inner_arg, "true" | "false" | "null") {
        None
    } else {
        Some(parse_raw_qualifier_text(ctx, inner_arg))
    };
    Some((mname, req_type, qualifier))
}

/// Classifies the tail expression of a Koin factory lambda.
///
/// - `single<I> { get<Impl>() }` -> forwarding factory (`forwarding = true`, NOT `@Binds`).
/// - `single<Api> { get<RemoteApi>(remote) }` -> forwarding factory via `decompose_binary_lookup`.
/// - `single<Boolean> { get<PlatformConfigProvider>().isDebug }` -> property projection (`property_projection = true`, NOT forwarding!).
/// - `single { DefaultFoo(get()) }` -> inferred constructor `DefaultFoo` (Heuristic).
/// - `single { if (cond) LogLevel.VERBOSE else LogLevel.DEBUG }` -> conditional return candidates (`LogLevel.VERBOSE`, `LogLevel.DEBUG`).
pub(super) fn classify_koin_tail(ctx: &KoinFileCtx<'_>, lambda: Node<'_>) -> LambdaTail {
    let mut last_stmt = None;
    let mut c = lambda.walk();
    for ch in lambda.children(&mut c) {
        if !ch.is_named() || ch.kind() == "lambda_parameters" || is_kotlin_comment(ch) {
            continue;
        }
        let stmt = if ch.kind() == "statement" {
            ch.named_child(0).unwrap_or(ch)
        } else {
            ch
        };
        last_stmt = Some(stmt);
    }
    let Some(tail) = last_stmt else {
        return LambdaTail::default();
    };
    classify_tail_expr(ctx, tail)
}

fn classify_tail_expr(ctx: &KoinFileCtx<'_>, root_expr: Node<'_>) -> LambdaTail {
    let source = ctx.source;
    let mut out = LambdaTail::default();
    let mut stack = vec![(root_expr, true)];
    while let Some((expr, is_root)) = stack.pop() {
        match expr.kind() {
            "binary_expression" => {
                if let Some((mname, req_type, _raw_qual)) = decompose_binary_lookup(ctx, expr)
                    && matches!(mname, "get" | "getOrNull")
                    && is_root
                {
                    out.forwarding = true;
                    out.expression_kind = "forwarding_get";
                    out.inferred_type = Some(req_type);
                }
            }
            "call_expression" => {
                let Some(callee) = expr.named_child(0) else {
                    continue;
                };
                if callee.kind() == "navigation_expression" {
                    if is_root {
                        out.expression_kind = "nav_call";
                    }
                    continue;
                }
                let name = node_text(callee, source).trim();
                if matches!(name, "get" | "getOrNull") {
                    if is_root {
                        out.forwarding = true;
                        out.expression_kind = "forwarding_get";
                        out.inferred_type = extract_type_arg_first(expr, source);
                    }
                } else if name
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_uppercase())
                {
                    let cleaned = clean_type_text(name);
                    out.candidates.push(cleaned.clone());
                    if is_root {
                        out.expression_kind = "ctor_call";
                        out.inferred_type = Some(cleaned);
                    }
                } else if is_root {
                    out.expression_kind = "fn_call";
                }
            }
            "navigation_expression" => {
                if let Some(recv) = expr.named_child(0)
                    && recv.kind() == "call_expression"
                    && let Some(rcallee) = recv.named_child(0)
                    && matches!(node_text(rcallee, source).trim(), "get" | "getOrNull")
                {
                    if is_root {
                        out.property_projection = true;
                        out.forwarding = false;
                        out.expression_kind = "property_projection";
                    }
                    continue;
                }
                let txt = clean_type_text(node_text(expr, source));
                if txt
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase())
                    && !txt.contains('(')
                {
                    out.candidates.push(txt);
                }
            }
            "identifier" => {
                let id = node_text(expr, source).trim();
                if id.chars().next().is_some_and(|ch| ch.is_ascii_uppercase()) {
                    out.candidates.push(id.to_string());
                    if is_root {
                        out.expression_kind = "object_ref";
                        out.inferred_type = Some(id.to_string());
                    }
                } else if is_root {
                    out.expression_kind = "var_ref";
                }
            }
            "if_expression" | "when_expression" => {
                out.conditional = true;
                if is_root {
                    out.expression_kind = if expr.kind() == "if_expression" {
                        "conditional_if"
                    } else {
                        "conditional_when"
                    };
                }
                for branch in collect_conditional_branches(expr).into_iter().rev() {
                    stack.push((branch, false));
                }
            }
            _ => {}
        }
    }
    out
}

#[derive(Clone, Copy)]
struct ReceiverScope<'a> {
    builder_label: &'a str,
    this_shadowed: bool,
    context: RequestContext,
    conditional: bool,
}

/// Returns `(is_koin_scope_receiver, method_name)`.
fn classify_koin_call_receiver(
    callee: Node<'_>,
    source: &str,
    scope: ReceiverScope<'_>,
) -> (bool, String) {
    if callee.kind() == "navigation_expression" {
        let Some(recv) = callee.named_child(0) else {
            return (false, String::new());
        };
        let Some(method_node) = callee.named_child(1) else {
            return (false, String::new());
        };
        let method = node_text(method_node, source).trim().to_string();

        // `getKoin().get<T>()` diagnostics are emitted once by `scan_non_builder_koin_signals`.
        if recv.kind() == "call_expression"
            && recv
                .named_child(0)
                .is_some_and(|n| node_text(n, source).trim() == "getKoin")
        {
            return (false, method);
        }

        // Labeled `this@single` / `this@factory` MUST match the exact active builder label.
        if recv.kind() == "this_expression" {
            let label =
                first_child_of_kind(recv, "identifier").map(|id| node_text(id, source).trim());
            if let Some(lbl) = label {
                return (lbl == scope.builder_label, method);
            }
            // Bare `this` is valid ONLY when NOT shadowed by nested `run`/`apply`/`with`/etc.
            return (!scope.this_shadowed, method);
        }

        // Reject caller parameter receivers (`parameters.get<T>()`, `params.get()`, lambda params)
        // and any other non-scope receiver (`repository.getAll()`, `unknown.get<T>()`).
        return (false, method);
    }

    let method = node_text(callee, source).trim().to_string();
    (true, method)
}

fn extract_first_lookup_qualifier(
    ctx: &KoinFileCtx<'_>,
    call: Node<'_>,
) -> Option<DiRawQualifier> {
    let vargs = first_child_of_kind(call, "value_arguments")?;
    extract_koin_qualifier_from_vargs(ctx, vargs)
}
