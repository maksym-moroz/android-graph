//! Koin Phase A Kotlin AST extraction (modules, extensions, expect/actual, receiver-aware lookups).

use std::collections::BTreeSet;

use tree_sitter::Node;

use crate::di::kotlin_ast::{
    children_of_kind, clean_type_text, extract_simple_string_literal, first_child_of_kind,
    function_receiver_type, function_return_type, has_modifier, parse_kclass_list_arg_checked,
    parse_kclass_ref, parse_simple_string_arg, property_declared_type, property_initializer,
    property_name, split_value_arg,
};
use crate::di::types::{
    META_CONDITIONAL_RETURN, META_DEFERRED_CALLABLE, META_EXPECT_MODULE_PKG,
    META_FORWARDING_FACTORY, META_KOIN_ANDROID_EXT_IMPORT, META_KOIN_BINDING_PRIMARY_HEURISTIC,
    META_KOIN_CUSTOM_DSL, META_KOIN_IMPL_EXPR_KIND, META_KOIN_SECONDARY_EXPOSURE_COUNT,
    META_KOIN_SERVICE_LOCATOR, META_PROPERTY_PROJECTION, META_SYNTAX_ERROR,
    QUAL_NAMED_CONST_PREFIX, QUAL_NAMED_DYNAMIC_PREFIX, QUAL_NAMED_ENUM_PREFIX,
    QUAL_NAMED_STR_PREFIX, QUAL_NAMED_TYPE_PREFIX, make_meta, node_span, node_text,
};
use crate::model::di::{
    BindingFamily, DiModuleKind, DiRawAnnotation, DiRawBindingFact, DiRawExposureFact,
    DiRawImport, DiRawModuleFact, DiRawRequestFact, Lifetime, OriginTag, RequestContext,
    RequestKind, RequestOwnerKind,
};
use crate::provenance::Span;
use crate::syntax::ParsedSyntax;

pub struct KoinExtractResult {
    pub modules: Vec<DiRawModuleFact>,
    pub bindings: Vec<DiRawBindingFact>,
    pub requests: Vec<DiRawRequestFact>,
    pub meta_annotations: Vec<DiRawAnnotation>,
    pub has_delegated_injection: bool,
    pub has_compose_injection: bool,
}

struct KoinFileCtx<'a> {
    imports: &'a [DiRawImport],
    has_koin_module_import: bool,
    explicit_android_context_import: bool,
    explicit_android_app_import: bool,
    imported_extension_names: BTreeSet<String>,
    const_strings: BTreeSet<String>,
}

impl<'a> KoinFileCtx<'a> {
    fn new(imports: &'a [DiRawImport], const_strings: &[crate::model::di::DiConstFact]) -> Self {
        let has_koin_module_import = imports.iter().any(|i| {
            i.path == "org.koin.dsl.module"
                || i.path == "org.koin.core.module.Module"
                || i.path.starts_with("org.koin.dsl.")
        });
        let explicit_android_context_import = imports
            .iter()
            .any(|i| !i.is_wildcard && i.path == "org.koin.android.ext.koin.androidContext");
        let explicit_android_app_import = imports
            .iter()
            .any(|i| !i.is_wildcard && i.path == "org.koin.android.ext.koin.androidApplication");
        let mut imported_extension_names = BTreeSet::new();
        for i in imports {
            if !i.is_wildcard && !i.path.starts_with("org.koin.") {
                let eff = i.alias.as_deref().unwrap_or_else(|| {
                    i.path.rsplit('.').next().unwrap_or(i.path.as_str())
                });
                if eff.ends_with("Additions") || eff.ends_with("ModuleAdditions") || eff.contains("Module") {
                    imported_extension_names.insert(eff.to_string());
                }
            }
        }
        let const_set = const_strings.iter().map(|c| c.name.clone()).collect();
        Self {
            imports,
            has_koin_module_import,
            explicit_android_context_import,
            explicit_android_app_import,
            imported_extension_names,
            const_strings: const_set,
        }
    }

    fn is_module_type(&self, ty: &str) -> bool {
        let clean = ty.trim().trim_end_matches('?');
        clean == "Module" || clean == "org.koin.core.module.Module"
    }

    fn is_likely_koin_file(&self) -> bool {
        self.has_koin_module_import
            || self.imports.iter().any(|i| i.path.starts_with("org.koin."))
    }
}

pub fn extract_koin(
    syntax: &ParsedSyntax,
    source: &str,
    package_name: Option<&str>,
    imports: &[DiRawImport],
    const_strings: &[crate::model::di::DiConstFact],
) -> KoinExtractResult {
    let ctx = KoinFileCtx::new(imports, const_strings);
    let mut out = KoinExtractResult {
        modules: Vec::new(),
        bindings: Vec::new(),
        requests: Vec::new(),
        meta_annotations: Vec::new(),
        has_delegated_injection: false,
        has_compose_injection: false,
    };

    if ctx.explicit_android_context_import || ctx.explicit_android_app_import {
        let mut args = Vec::new();
        if ctx.explicit_android_context_import {
            args.push("androidContext".to_string());
        }
        if ctx.explicit_android_app_import {
            args.push("androidApplication".to_string());
        }
        out.meta_annotations.push(make_meta(
            META_KOIN_ANDROID_EXT_IMPORT,
            args,
            crate::di::types::point_span(1, 1),
        ));
    }

    let root = syntax.tree().root_node();
    // Lightweight scan for non-builder Kotlin consumer signals (`by inject<`, `koinInject<`, `getKoin().get`).
    scan_non_builder_koin_signals(syntax, root, source, &ctx, &mut out);

    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        walk_koin_top(&ctx, syntax, child, source, package_name, &[], &mut out);
    }

    out
}

fn scan_non_builder_koin_signals(
    syntax: &ParsedSyntax,
    root: Node<'_>,
    source: &str,
    ctx: &KoinFileCtx<'_>,
    out: &mut KoinExtractResult,
) {
    let has_koin_import = ctx.imports.iter().any(|i| i.path.starts_with("org.koin."));
    let has_compose_import = ctx
        .imports
        .iter()
        .any(|i| i.path.starts_with("org.koin.compose.") || i.path.contains("koinInject"));
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "property_delegate" {
            let txt = node_text(node, source);
            if has_koin_import && (txt.contains("inject<") || txt.contains("inject(")) {
                out.has_delegated_injection = true;
            }
        } else if node.kind() == "call_expression"
            && let Some(callee) = node.named_child(0)
        {
            if callee.kind() == "navigation_expression"
                && let Some(recv) = callee.named_child(0)
                && let Some(method_node) = callee.named_child(1)
                && recv.kind() == "call_expression"
                && recv
                    .named_child(0)
                    .is_some_and(|n| node_text(n, source).trim() == "getKoin")
            {
                let mname = node_text(method_node, source).trim();
                if matches!(mname, "get" | "getOrNull" | "getAll" | "inject") {
                    out.meta_annotations.push(make_meta(
                        META_KOIN_SERVICE_LOCATOR,
                        vec!["file_scope".to_string(), format!("getKoin().{mname}")],
                        node_span(syntax, node),
                    ));
                }
            }
            let name = node_text(callee, source).trim();
            if name == "koinInject" && (has_compose_import || has_koin_import) {
                out.has_compose_injection = true;
            }
        }
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }
}

fn walk_koin_top(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    root_node: Node<'_>,
    source: &str,
    package_name: Option<&str>,
    initial_owner_chain: &[String],
    out: &mut KoinExtractResult,
) {
    enum KoinWork<'tree> {
        Node(Node<'tree>),
        PopOwner,
    }

    let mut owner_chain = initial_owner_chain.to_vec();
    let mut stack = vec![KoinWork::Node(root_node)];

    while let Some(work) = stack.pop() {
        let node = match work {
            KoinWork::PopOwner => {
                owner_chain.pop();
                continue;
            }
            KoinWork::Node(n) => n,
        };
        match node.kind() {
            "property_declaration" => {
                extract_koin_property(ctx, syntax, node, source, package_name, &owner_chain, out);
            }
            "function_declaration" => {
                extract_koin_function(ctx, syntax, node, source, package_name, &owner_chain, out);
            }
            "object_declaration" | "class_declaration" => {
                if let Some(name_node) = node.child_by_field_name("name")
                    && let Some(body) = first_child_of_kind(node, "class_body")
                {
                    owner_chain.push(node_text(name_node, source).trim().to_string());
                    stack.push(KoinWork::PopOwner);
                    let mut c = body.walk();
                    let children: Vec<Node<'_>> = body.children(&mut c).collect();
                    for ch in children.into_iter().rev() {
                        let member = if ch.kind() == "class_member_declaration" {
                            let mut mc = ch.walk();
                            ch.children(&mut mc).find(|x| x.is_named()).unwrap_or(ch)
                        } else {
                            ch
                        };
                        stack.push(KoinWork::Node(member));
                    }
                }
            }
            _ => {}
        }
    }
}

fn make_symbol(package_name: Option<&str>, owner_chain: &[String], name: &str) -> String {
    let rel = if owner_chain.is_empty() {
        name.to_string()
    } else {
        format!("{}.{}", owner_chain.join("."), name)
    };
    match package_name {
        Some(pkg) if !pkg.is_empty() => format!("{pkg}.{rel}"),
        _ => rel,
    }
}

fn extract_koin_property(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    prop_node: Node<'_>,
    source: &str,
    package_name: Option<&str>,
    owner_chain: &[String],
    out: &mut KoinExtractResult,
) {
    let Some(name) = property_name(prop_node, source) else {
        return;
    };
    let declared_ty = property_declared_type(prop_node, source);
    let is_expect = has_modifier(prop_node, source, "expect");
    let is_actual = has_modifier(prop_node, source, "actual");
    let symbol = make_symbol(package_name, owner_chain, &name);
    let span = node_span(syntax, prop_node);

    // KMP `expect val x: Module` -> ExpectModuleRef (never an empty module!).
    if is_expect && declared_ty.as_deref().is_some_and(|t| ctx.is_module_type(t)) {
        out.meta_annotations.push(make_meta(
            META_EXPECT_MODULE_PKG,
            vec![symbol.clone()],
            span,
        ));
        out.modules.push(DiRawModuleFact {
            family: BindingFamily::Koin,
            kind: DiModuleKind::ExpectModuleRef,
            symbol,
            is_actual: false,
            installed_in: Vec::new(),
            replaces: Vec::new(),
            includes: Vec::new(),
            invoked_extensions: Vec::new(),
            span,
        });
        return;
    }

    let Some(init) = property_initializer(prop_node) else {
        return;
    };
    let Some((call_node, lambda_node)) = match_koin_module_call(init, source, ctx) else {
        return;
    };
    let _ = call_node;

    if syntax.intersects_error(prop_node.start_byte(), prop_node.end_byte()) {
        out.meta_annotations
            .push(make_meta(META_SYNTAX_ERROR, vec![symbol.clone()], span));
    }

    let mut module_fact = DiRawModuleFact {
        family: BindingFamily::Koin,
        kind: DiModuleKind::KoinModule,
        symbol: symbol.clone(),
        is_actual,
        installed_in: Vec::new(),
        replaces: Vec::new(),
        includes: Vec::new(),
        invoked_extensions: Vec::new(),
        span,
    };

    let mut order = 0u32;
    let mut fp_counts = std::collections::BTreeMap::new();
    parse_koin_module_body(
        ctx,
        syntax,
        lambda_node,
        source,
        &mut module_fact,
        None,
        &mut order,
        &mut fp_counts,
        out,
    );
    out.modules.push(module_fact);
}

fn extract_koin_function(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    fn_node: Node<'_>,
    source: &str,
    package_name: Option<&str>,
    owner_chain: &[String],
    out: &mut KoinExtractResult,
) {
    let Some(name_node) = fn_node.child_by_field_name("name") else {
        return;
    };
    let fn_name = node_text(name_node, source).trim().to_string();
    let recv = function_receiver_type(fn_node, source);
    let ret = function_return_type(fn_node, source);
    let symbol = make_symbol(package_name, owner_chain, &fn_name);
    let span = node_span(syntax, fn_node);
    let is_actual = has_modifier(fn_node, source, "actual");
    let is_expect = has_modifier(fn_node, source, "expect");

    // `expect fun x(): Module`
    if is_expect && ret.as_deref().is_some_and(|t| ctx.is_module_type(t)) {
        out.meta_annotations.push(make_meta(
            META_EXPECT_MODULE_PKG,
            vec![symbol.clone()],
            span,
        ));
        out.modules.push(DiRawModuleFact {
            family: BindingFamily::Koin,
            kind: DiModuleKind::ExpectModuleRef,
            symbol,
            is_actual: false,
            installed_in: Vec::new(),
            replaces: Vec::new(),
            includes: Vec::new(),
            invoked_extensions: Vec::new(),
            span,
        });
        return;
    }

    // `fun Module.developmentModuleAdditions() { ... }` -> KoinModuleExtension.
    if recv.as_deref().is_some_and(|t| ctx.is_module_type(t)) && ctx.is_likely_koin_file() {
        let Some(body) = first_child_of_kind(fn_node, "function_body") else {
            return;
        };
        let Some(block) = first_child_of_kind(body, "block") else {
            return;
        };
        let mut module_fact = DiRawModuleFact {
            family: BindingFamily::Koin,
            kind: DiModuleKind::KoinModuleExtension,
            symbol: symbol.clone(),
            is_actual,
            installed_in: Vec::new(),
            replaces: Vec::new(),
            includes: Vec::new(),
            invoked_extensions: Vec::new(),
            span,
        };
        let mut order = 0u32;
        let mut fp_counts = std::collections::BTreeMap::new();
        parse_koin_statements_in_container(
            ctx,
            syntax,
            block,
            source,
            &mut module_fact,
            None,
            &mut order,
            &mut fp_counts,
            out,
        );
        if !module_fact.includes.is_empty()
            || !module_fact.invoked_extensions.is_empty()
            || out
                .bindings
                .iter()
                .any(|b| b.owner_symbol.as_deref() == Some(&symbol))
        {
            out.modules.push(module_fact);
        }
        return;
    }

    // `fun foo(): Module = module { ... }` or `fun foo() = module { ... }`.
    if let Some(body) = first_child_of_kind(fn_node, "function_body") {
        let mut has_eq = false;
        let mut expr = None;
        let mut c = body.walk();
        for ch in body.children(&mut c) {
            if ch.kind() == "=" {
                has_eq = true;
                continue;
            }
            if has_eq && ch.is_named() {
                expr = Some(ch);
                break;
            }
        }
        if let Some(init) = expr
            && let Some((_, lambda_node)) = match_koin_module_call(init, source, ctx)
        {
            let mut module_fact = DiRawModuleFact {
                family: BindingFamily::Koin,
                kind: DiModuleKind::KoinModule,
                symbol,
                is_actual,
                installed_in: Vec::new(),
                replaces: Vec::new(),
                includes: Vec::new(),
                invoked_extensions: Vec::new(),
                span,
            };
            let mut order = 0u32;
            let mut fp_counts = std::collections::BTreeMap::new();
            parse_koin_module_body(
                ctx,
                syntax,
                lambda_node,
                source,
                &mut module_fact,
                None,
                &mut order,
                &mut fp_counts,
                out,
            );
            out.modules.push(module_fact);
        }
    }
}

fn match_koin_module_call<'a>(
    expr: Node<'a>,
    source: &str,
    ctx: &KoinFileCtx<'_>,
) -> Option<(Node<'a>, Node<'a>)> {
    if expr.kind() != "call_expression" {
        return None;
    }
    let callee = expr.named_child(0)?;
    let callee_txt = node_text(callee, source).trim();
    let is_qualified = matches!(
        callee_txt,
        "org.koin.dsl.module" | "org.koin.dsl.lazyModule"
    );
    let is_unqualified = matches!(callee_txt, "module" | "lazyModule");
    if !is_qualified && !(is_unqualified && ctx.is_likely_koin_file()) {
        return None;
    }
    let lambda = first_child_of_kind(expr, "annotated_lambda")
        .or_else(|| {
            first_child_of_kind(expr, "call_suffix")
                .and_then(|cs| first_child_of_kind(cs, "annotated_lambda"))
        })
        .and_then(|al| first_child_of_kind(al, "lambda_literal"))?;
    Some((expr, lambda))
}

#[allow(clippy::too_many_arguments)]
fn parse_koin_module_body(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    lambda_literal: Node<'_>,
    source: &str,
    module_fact: &mut DiRawModuleFact,
    current_scope: Option<&str>,
    order: &mut u32,
    fp_counts: &mut std::collections::BTreeMap<String, usize>,
    out: &mut KoinExtractResult,
) {
    parse_koin_statements_in_container(
        ctx,
        syntax,
        lambda_literal,
        source,
        module_fact,
        current_scope,
        order,
        fp_counts,
        out,
    );
}

enum KoinBodyWork<'tree> {
    EnterContainer(Node<'tree>, Option<String>),
    Stmt(Node<'tree>),
    ExitScope,
}

#[allow(clippy::too_many_arguments)]
fn parse_koin_statements_in_container<'tree>(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    root_container: Node<'tree>,
    source: &str,
    module_fact: &mut DiRawModuleFact,
    initial_scope: Option<&str>,
    order: &mut u32,
    fp_counts: &mut std::collections::BTreeMap<String, usize>,
    out: &mut KoinExtractResult,
) {
    // Single LIFO work stack + scope stack preserves exact DFS `source_order` across nested
    // `scope<S> { ... }` bodies without cloning scope strings per sibling statement.
    let mut scope_stack: Vec<Option<String>> = Vec::new();
    let mut work: Vec<KoinBodyWork<'tree>> = vec![KoinBodyWork::EnterContainer(
        root_container,
        initial_scope.map(str::to_string),
    )];
    while let Some(item) = work.pop() {
        match item {
            KoinBodyWork::ExitScope => {
                scope_stack.pop();
            }
            KoinBodyWork::EnterContainer(container, scope) => {
                scope_stack.push(scope);
                work.push(KoinBodyWork::ExitScope);
                let mut c = container.walk();
                let children: Vec<Node<'tree>> = container.children(&mut c).collect();
                for ch in children.into_iter().rev() {
                    if !ch.is_named() || ch.kind() == "lambda_parameters" {
                        continue;
                    }
                    // Unwrap `statement` wrapper if present in grammar.
                    let stmt = if ch.kind() == "statement" {
                        ch.named_child(0).unwrap_or(ch)
                    } else {
                        ch
                    };
                    work.push(KoinBodyWork::Stmt(stmt));
                }
            }
            KoinBodyWork::Stmt(stmt) => {
                let current_scope = scope_stack
                    .last()
                    .expect("active scope exists")
                    .as_deref();
                parse_koin_statement(
                    ctx,
                    syntax,
                    stmt,
                    source,
                    module_fact,
                    current_scope,
                    order,
                    fp_counts,
                    &mut work,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_koin_statement<'tree>(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    stmt: Node<'tree>,
    source: &str,
    module_fact: &mut DiRawModuleFact,
    current_scope: Option<&str>,
    order: &mut u32,
    fp_counts: &mut std::collections::BTreeMap<String, usize>,
    work: &mut Vec<KoinBodyWork<'tree>>,
    out: &mut KoinExtractResult,
) {
    parse_koin_binding_or_chain(
        ctx,
        syntax,
        stmt,
        source,
        module_fact,
        current_scope,
        order,
        fp_counts,
        Vec::new(),
        work,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn parse_koin_binding_or_chain<'tree>(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    expr: Node<'tree>,
    source: &str,
    module_fact: &mut DiRawModuleFact,
    current_scope: Option<&str>,
    order: &mut u32,
    fp_counts: &mut std::collections::BTreeMap<String, usize>,
    mut extra_secondary_types: Vec<String>,
    work: &mut Vec<KoinBodyWork<'tree>>,
    out: &mut KoinExtractResult,
) {
    let mut cur = expr;
    let mut extra_qualifier: Option<String> = None;
    let mut extra_override: Option<bool> = None;

    // Unwind chained calls: `.binds(arrayOf(...))`, `.bind<T>()`, `.bind(T::class)`, `.withOptions { ... }`.
    loop {
        if cur.kind() == "call_expression"
            && let Some(callee) = cur.named_child(0)
            && callee.kind() == "navigation_expression"
            && let Some(receiver) = callee.named_child(0)
            && let Some(method_node) = callee.named_child(1)
        {
            let method = node_text(method_node, source).trim();
            match method {
                "bind" => {
                    if let Some(targs) = first_child_of_kind(cur, "type_arguments") {
                        for tp in children_of_kind(targs, "type_projection") {
                            extra_secondary_types.push(clean_type_text(node_text(tp, source)));
                        }
                    } else if let Some(vargs) = first_child_of_kind(cur, "value_arguments") {
                        for va in children_of_kind(vargs, "value_argument") {
                            if let Some(k) = parse_kclass_ref(node_text(va, source)) {
                                extra_secondary_types.push(k);
                            } else {
                                emit_koin_custom_dsl(
                                    syntax,
                                    cur,
                                    module_fact,
                                    "bind_unsupported_operand",
                                    None,
                                    current_scope,
                                    fp_counts,
                                    out,
                                );
                            }
                        }
                    }
                    cur = receiver;
                    continue;
                }
                "binds" => {
                    if let Some(vargs) = first_child_of_kind(cur, "value_arguments") {
                        for va in children_of_kind(vargs, "value_argument") {
                            let (parsed, has_unsupported) =
                                parse_kclass_list_arg_checked(node_text(va, source));
                            extra_secondary_types.extend(parsed);
                            if has_unsupported {
                                emit_koin_custom_dsl(
                                    syntax,
                                    cur,
                                    module_fact,
                                    "binds_unsupported_operand",
                                    None,
                                    current_scope,
                                    fp_counts,
                                    out,
                                );
                            }
                        }
                    }
                    cur = receiver;
                    continue;
                }
                "withOptions" => {
                    if let Some(lambda) = first_child_of_kind(cur, "annotated_lambda")
                        .and_then(|al| first_child_of_kind(al, "lambda_literal"))
                    {
                        let unsupported_opts = parse_with_options_lambda(
                            ctx,
                            syntax,
                            lambda,
                            source,
                            &mut extra_secondary_types,
                            &mut extra_qualifier,
                            &mut extra_override,
                        );
                        for (label, opt_span) in unsupported_opts {
                            emit_koin_custom_dsl_at_span(
                                module_fact,
                                &label,
                                current_scope,
                                fp_counts,
                                opt_span,
                                out,
                            );
                        }
                    }
                    cur = receiver;
                    continue;
                }
                "onClose" => {
                    cur = receiver;
                    continue;
                }
                _ => {}
            }
        }
        // Unwrap parenthesized expressions: e.g. `(single { } bind A::class) onClose { it?.close() }`.
        if cur.kind() == "parenthesized_expression"
            && let Some(inner) = cur.named_child(0)
        {
            cur = inner;
            continue;
        }
        // Handle infix chain: `bind`, `binds`, `onClose`, or emit UnsupportedDsl for unknown ops.
        if cur.kind() == "infix_expression"
            && let Some((lhs, op, rhs)) = split_infix(cur, source)
        {
            match op.as_str() {
                "bind" | "binds" => {
                    let (parsed, has_unsupported) = parse_secondary_bind_expr(&op, rhs, source);
                    extra_secondary_types.extend(parsed);
                    if has_unsupported {
                        emit_koin_custom_dsl(
                            syntax,
                            cur,
                            module_fact,
                            if op == "bind" {
                                "bind_unsupported_operand"
                            } else {
                                "binds_unsupported_operand"
                            },
                            None,
                            current_scope,
                            fp_counts,
                            out,
                        );
                    }
                }
                "onClose" => {}
                _ => {
                    emit_koin_custom_dsl(
                        syntax,
                        cur,
                        module_fact,
                        &op,
                        None,
                        current_scope,
                        fp_counts,
                        out,
                    );
                }
            }
            cur = lhs;
            continue;
        }
        break;
    }

    if cur.kind() == "binary_expression"
        && let Some(d) = decompose_generic_lambda_binary(cur, source)
    {
        handle_decomposed_koin_call(
            ctx,
            syntax,
            cur,
            d,
            source,
            module_fact,
            current_scope,
            order,
            fp_counts,
            extra_secondary_types,
            extra_qualifier,
            extra_override,
            work,
            out,
        );
        return;
    }

    if cur.kind() != "call_expression" {
        return;
    }
    let Some(d) = decompose_koin_call(cur, source) else {
        return;
    };
    handle_decomposed_koin_call(
        ctx,
        syntax,
        cur,
        d,
        source,
        module_fact,
        current_scope,
        order,
        fp_counts,
        extra_secondary_types,
        extra_qualifier,
        extra_override,
        work,
        out,
    );
}

struct DecomposedCall<'a> {
    callee_name: String,
    type_arg: Option<String>,
    value_args_node: Option<Node<'a>>,
    lambda_literal: Option<Node<'a>>,
}

/// Unwraps `tree-sitter-kotlin-ng`'s nested `call_expression(call_expression(...), annotated_lambda)`
/// representation of trailing-lambda calls like `single<String>(named("x")) { ... }` and `singleOf(::Foo) { ... }`.
fn decompose_koin_call<'a>(call_node: Node<'a>, source: &str) -> Option<DecomposedCall<'a>> {
    let first = call_node.named_child(0)?;
    let outer_lambda = first_child_of_kind(call_node, "annotated_lambda")
        .and_then(|al| first_child_of_kind(al, "lambda_literal"))
        .or_else(|| first_child_of_kind(call_node, "lambda_literal"));

    if first.kind() == "call_expression" {
        let inner_callee = first.named_child(0)?;
        let callee_name = node_text(inner_callee, source).trim().to_string();
        let type_arg = extract_type_arg_first(first, source)
            .or_else(|| extract_type_arg_first(call_node, source));
        let value_args_node = first_child_of_kind(first, "value_arguments")
            .or_else(|| first_child_of_kind(call_node, "value_arguments"));
        let lambda_literal = outer_lambda.or_else(|| {
            first_child_of_kind(first, "annotated_lambda")
                .and_then(|al| first_child_of_kind(al, "lambda_literal"))
        });
        return Some(DecomposedCall {
            callee_name,
            type_arg,
            value_args_node,
            lambda_literal,
        });
    }

    let callee_name = node_text(first, source).trim().to_string();
    let type_arg = extract_type_arg_first(call_node, source);
    let value_args_node = first_child_of_kind(call_node, "value_arguments");
    Some(DecomposedCall {
        callee_name,
        type_arg,
        value_args_node,
        lambda_literal: outer_lambda,
    })
}

/// Handles `tree-sitter-kotlin-ng`'s `binary_expression` parse of paren-less generic trailing-lambda
/// Koin calls like `single<Foo> { ... }`, `factory<Bar> { ... }`, `scope<S> { ... }`.
fn decompose_generic_lambda_binary<'a>(
    node: Node<'a>,
    source: &str,
) -> Option<DecomposedCall<'a>> {
    if node.kind() != "binary_expression" {
        return None;
    }
    let right = node.child_by_field_name("right")?;
    let (lambda_literal, value_args_node) = if right.kind() == "lambda_literal" {
        (Some(right), None)
    } else if right.kind() == "annotated_lambda" {
        (first_child_of_kind(right, "lambda_literal"), None)
    } else if right.kind() == "parenthesized_expression" {
        (find_first_lambda_literal(right), Some(right))
    } else {
        return None;
    };
    let left = node.child_by_field_name("left")?;
    let left_txt = node_text(left, source).trim();
    let (callee_raw, rest) = left_txt.split_once('<')?;
    let callee_name = callee_raw.trim();
    if !is_valid_callee_ident(callee_name) || rest.contains("&&") || rest.contains("||") {
        return None;
    }
    let between = source.get(left.end_byte()..right.start_byte()).unwrap_or("");
    let combined = format!("{rest}{between}");
    let type_arg = combined
        .rfind('>')
        .map(|gt| clean_type_text(&combined[..gt]))
        .filter(|t| !t.is_empty())?;

    Some(DecomposedCall {
        callee_name: callee_name.to_string(),
        type_arg: Some(type_arg),
        value_args_node,
        lambda_literal,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_decomposed_koin_call<'tree>(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    cur: Node<'tree>,
    d: DecomposedCall<'tree>,
    source: &str,
    module_fact: &mut DiRawModuleFact,
    current_scope: Option<&str>,
    order: &mut u32,
    fp_counts: &mut std::collections::BTreeMap<String, usize>,
    mut extra_secondary_types: Vec<String>,
    extra_qualifier: Option<String>,
    extra_override: Option<bool>,
    work: &mut Vec<KoinBodyWork<'tree>>,
    out: &mut KoinExtractResult,
) {
    let callee_name = d.callee_name.as_str();

    // `includes(a, b, ...)`
    if callee_name == "includes" {
        if let Some(vargs) = d.value_args_node {
            for va in children_of_kind(vargs, "value_argument") {
                let raw = node_text(va, source).trim();
                let cleaned = raw
                    .split_once('=')
                    .map(|(_, r)| r.trim())
                    .unwrap_or(raw);
                if !cleaned.is_empty() {
                    module_fact.includes.push(cleaned.to_string());
                }
            }
        }
        return;
    }

    // `scope<S> { ... }` or `scope(named(...)) { ... }`
    if callee_name == "scope" {
        let scope_qual = d
            .type_arg
            .map(|t| format!("{QUAL_NAMED_TYPE_PREFIX}{t}"))
            .or_else(|| {
                d.value_args_node
                    .and_then(|va| extract_koin_qualifier_from_vargs(ctx, va, source))
            });
        if let Some(lambda) = d.lambda_literal {
            let scope_val = scope_qual.unwrap_or_else(|| "unknown".to_string());
            work.push(KoinBodyWork::EnterContainer(lambda, Some(scope_val)));
        }
        return;
    }

    // Custom `Module` DSL helpers like `singleListOf<T>(...)` / `factoryListOf<T>(...)`.
    // Emit unsupported-DSL metadata and preserve inner lambda requests WITHOUT fabricating an
    // unqualified `List<T>` exposure (helpers apply their own `defaultListQualifier<T>()`).
    if matches!(callee_name, "singleListOf" | "factoryListOf") {
        let span = node_span(syntax, cur);
        let fp = format!(
            "koin_dsl:{}:{}:{}",
            callee_name,
            crate::id::pct_enc(d.type_arg.as_deref().unwrap_or("*")),
            crate::id::pct_enc(current_scope.unwrap_or("root"))
        );
        let dup_idx = *fp_counts
            .entry(fp.clone())
            .and_modify(|v| *v += 1)
            .or_insert(0);
        let owner_key = format!("{}#{fp}#{dup_idx}", module_fact.symbol);
        out.meta_annotations.push(make_meta(
            META_KOIN_CUSTOM_DSL,
            vec![owner_key.clone(), callee_name.to_string()],
            span,
        ));
        if let Some(vargs) = d.value_args_node {
            if vargs.kind() == "parenthesized_expression" {
                if let Some(lam) = find_first_lambda_literal(vargs) {
                    let mut dummy_cond = false;
                    let mut dummy_ret = Vec::new();
                    extract_koin_lambda_requests(
                        ctx,
                        syntax,
                        lam,
                        source,
                        &owner_key,
                        callee_name,
                        &mut dummy_cond,
                        &mut dummy_ret,
                        out,
                    );
                }
            } else {
                for va in children_of_kind(vargs, "value_argument") {
                    if let Some(lam) = find_first_lambda_literal(va) {
                        let mut dummy_cond = false;
                        let mut dummy_ret = Vec::new();
                        extract_koin_lambda_requests(
                            ctx,
                            syntax,
                            lam,
                            source,
                            &owner_key,
                            callee_name,
                            &mut dummy_cond,
                            &mut dummy_ret,
                            out,
                        );
                    }
                }
            }
        }
        *order += 1;
        return;
    }

    // Standard Koin builder DSLs.
    let (lifetime, is_of_builder) = match callee_name {
        "single" => (Lifetime::Singleton, false),
        "factory" => (Lifetime::Transient, false),
        "scoped" => (Lifetime::Scoped, false),
        "viewModel" => (Lifetime::Transient, false),
        "worker" => (Lifetime::Transient, false),
        "singleOf" => (Lifetime::Singleton, true),
        "factoryOf" => (Lifetime::Transient, true),
        "scopedOf" => (Lifetime::Scoped, true),
        "viewModelOf" => (Lifetime::Transient, true),
        "workerOf" => (Lifetime::Transient, true),
        _ => {
            if is_possible_extension_call(callee_name, ctx) {
                module_fact.invoked_extensions.push(callee_name.to_string());
            } else if !is_ignored_koin_stmt_helper(callee_name) {
                emit_koin_custom_dsl(
                    syntax,
                    cur,
                    module_fact,
                    callee_name,
                    d.type_arg.as_deref(),
                    current_scope,
                    fp_counts,
                    out,
                );
            }
            return;
        }
    };

    let span = node_span(syntax, cur);
    let mut qualifier = d
        .value_args_node
        .and_then(|va| extract_koin_qualifier_from_vargs(ctx, va, source))
        .or(extra_qualifier);
    let (varg_override, dynamic_override_span) = d
        .value_args_node
        .map(|va| extract_override_from_vargs(syntax, va, source))
        .unwrap_or((None, None));
    if let Some(dyn_span) = dynamic_override_span {
        emit_koin_custom_dsl_at_span(
            module_fact,
            "dynamic_override",
            current_scope,
            fp_counts,
            dyn_span,
            out,
        );
    }
    let mut declared_override = varg_override.or(extra_override);

    if is_of_builder {
        if let Some(opt_lambda) = d.lambda_literal {
            let unsupported_opts = parse_with_options_lambda(
                ctx,
                syntax,
                opt_lambda,
                source,
                &mut extra_secondary_types,
                &mut qualifier,
                &mut declared_override,
            );
            for (label, opt_span) in unsupported_opts {
                emit_koin_custom_dsl_at_span(
                    module_fact,
                    &label,
                    current_scope,
                    fp_counts,
                    opt_span,
                    out,
                );
            }
        }

        let callable_ref = d
            .value_args_node
            .and_then(|va| extract_callable_ref_from_vargs(va, source))
            .unwrap_or_else(|| "<unresolved>".to_string());
        let fp = format!(
            "{callee_name}:{}:{}:{}:{}",
            crate::id::pct_enc(&callable_ref),
            crate::id::pct_enc(qualifier.as_deref().unwrap_or("none")),
            crate::id::pct_enc(current_scope.unwrap_or("root")),
            extra_secondary_types
                .iter()
                .map(|s| crate::id::pct_enc(s))
                .collect::<Vec<_>>()
                .join(",")
        );
        let dup_idx = *fp_counts
            .entry(fp.clone())
            .and_modify(|v| *v += 1)
            .or_insert(0);
        let decl_sig = format!("{fp}#{dup_idx}");
        let reg_key = format!("{}#{decl_sig}", module_fact.symbol);

        if syntax.intersects_error(cur.start_byte(), cur.end_byte()) {
            out.meta_annotations
                .push(make_meta(META_SYNTAX_ERROR, vec![reg_key.clone()], span));
        }

        out.meta_annotations.push(make_meta(
            META_DEFERRED_CALLABLE,
            vec![reg_key.clone(), callable_ref.clone()],
            span,
        ));
        out.meta_annotations.push(make_meta(
            META_KOIN_BINDING_PRIMARY_HEURISTIC,
            vec![reg_key.clone()],
            span,
        ));

        let mut exposures = vec![DiRawExposureFact {
            declared_type: callable_ref,
            is_primary: true,
            raw_qualifier: qualifier.clone(),
            span,
        }];
        let secondary_count = extra_secondary_types.len();
        for sec in extra_secondary_types {
            exposures.push(DiRawExposureFact {
                declared_type: sec,
                is_primary: false,
                raw_qualifier: qualifier.clone(),
                span,
            });
        }
        if secondary_count > 0 {
            out.meta_annotations.push(make_meta(
                META_KOIN_SECONDARY_EXPOSURE_COUNT,
                vec![reg_key.clone(), secondary_count.to_string()],
                span,
            ));
        }

        out.bindings.push(DiRawBindingFact {
            family: BindingFamily::Koin,
            origin_tag: OriginTag::Koin,
            owner_symbol: Some(module_fact.symbol.clone()),
            decl_signature: decl_sig,
            binding_kind: format!("koin_{callee_name}"),
            lifetime: Some(lifetime),
            scope_label: Some(callee_name.to_string()),
            koin_scope_raw: current_scope.map(|s| s.to_string()),
            multibinding_kind: None,
            source_order: Some(*order),
            declared_override_raw: declared_override,
            exposures,
            alias_target: None,
            span,
        });
        *order += 1;
        return;
    }

    // Lambda builder (`single`, `factory`, `scoped`, `viewModel`, `worker`).
    let explicit_type = d.type_arg;
    let lambda_opt = d.lambda_literal;

    let mut is_conditional = false;
    let mut tail_candidates = Vec::new();
    let mut primary_is_heuristic = false;
    let mut is_forwarding = false;
    let mut is_property_projection = false;
    let mut impl_expr_kind = "lambda";

    let inferred_primary = if let Some(exp) = explicit_type.clone() {
        if let Some(lam) = lambda_opt {
            classify_koin_tail(
                ctx,
                lam,
                source,
                &mut is_conditional,
                &mut tail_candidates,
                &mut is_forwarding,
                &mut is_property_projection,
                &mut impl_expr_kind,
            );
        }
        exp
    } else if let Some(lam) = lambda_opt {
        primary_is_heuristic = true;
        classify_koin_tail(
            ctx,
            lam,
            source,
            &mut is_conditional,
            &mut tail_candidates,
            &mut is_forwarding,
            &mut is_property_projection,
            &mut impl_expr_kind,
        )
        .unwrap_or_else(|| "<unresolved>".to_string())
    } else {
        primary_is_heuristic = true;
        "<unresolved>".to_string()
    };

    // Closed-grammar identity matches constructor-DSL builders (`singleOf`, etc.) — independent of
    // lambda body edits. Unambiguous percent-encoded fields prevent delimiter collisions across
    // qualifiers/scopes (e.g., `scope(named("c")) { scoped(named("a:named_str:b")) }` vs swapped).
    let fp = format!(
        "{callee_name}:{}:{}:{}:{}",
        crate::id::pct_enc(&inferred_primary),
        crate::id::pct_enc(qualifier.as_deref().unwrap_or("none")),
        crate::id::pct_enc(current_scope.unwrap_or("root")),
        extra_secondary_types
            .iter()
            .map(|s| crate::id::pct_enc(s))
            .collect::<Vec<_>>()
            .join(",")
    );
    let dup_idx = *fp_counts
        .entry(fp.clone())
        .and_modify(|v| *v += 1)
        .or_insert(0);
    let decl_sig = format!("{fp}#{dup_idx}");
    let reg_key = format!("{}#{decl_sig}", module_fact.symbol);

    if syntax.intersects_error(cur.start_byte(), cur.end_byte()) {
        out.meta_annotations
            .push(make_meta(META_SYNTAX_ERROR, vec![reg_key.clone()], span));
    }
    if primary_is_heuristic {
        out.meta_annotations.push(make_meta(
            META_KOIN_BINDING_PRIMARY_HEURISTIC,
            vec![reg_key.clone()],
            span,
        ));
    }
    if is_forwarding {
        out.meta_annotations
            .push(make_meta(META_FORWARDING_FACTORY, vec![reg_key.clone()], span));
    }
    if is_property_projection {
        out.meta_annotations
            .push(make_meta(META_PROPERTY_PROJECTION, vec![reg_key.clone()], span));
    }
    if is_conditional || tail_candidates.len() > 1 {
        let mut args = vec![reg_key.clone()];
        args.extend(tail_candidates);
        out.meta_annotations
            .push(make_meta(META_CONDITIONAL_RETURN, args, span));
    }
    out.meta_annotations.push(make_meta(
        META_KOIN_IMPL_EXPR_KIND,
        vec![reg_key.clone(), impl_expr_kind.to_string()],
        span,
    ));

    if let Some(lam) = lambda_opt {
        let mut cond_seen = false;
        let mut unused_cands = Vec::new();
        extract_koin_lambda_requests(
            ctx,
            syntax,
            lam,
            source,
            &reg_key,
            callee_name,
            &mut cond_seen,
            &mut unused_cands,
            out,
        );
    }

    let mut exposures = vec![DiRawExposureFact {
        declared_type: inferred_primary,
        is_primary: true,
        raw_qualifier: qualifier.clone(),
        span,
    }];
    let secondary_count = extra_secondary_types.len();
    for sec in extra_secondary_types {
        exposures.push(DiRawExposureFact {
            declared_type: sec,
            is_primary: false,
            raw_qualifier: qualifier.clone(),
            span,
        });
    }
    if secondary_count > 0 {
        out.meta_annotations.push(make_meta(
            META_KOIN_SECONDARY_EXPOSURE_COUNT,
            vec![reg_key.clone(), secondary_count.to_string()],
            span,
        ));
    }

    out.bindings.push(DiRawBindingFact {
        family: BindingFamily::Koin,
        origin_tag: OriginTag::Koin,
        owner_symbol: Some(module_fact.symbol.clone()),
        decl_signature: decl_sig,
        binding_kind: format!("koin_{callee_name}"),
        lifetime: Some(lifetime),
        scope_label: Some(callee_name.to_string()),
        koin_scope_raw: current_scope.map(|s| s.to_string()),
        multibinding_kind: None,
        source_order: Some(*order),
        declared_override_raw: declared_override,
        exposures,
        alias_target: None,
        span,
    });
    *order += 1;
}

fn is_valid_callee_ident(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.'))
}

fn is_ignored_koin_stmt_helper(callee_name: &str) -> bool {
    matches!(
        callee_name,
        "require"
            | "check"
            | "error"
            | "println"
            | "print"
            | "readConfig"
            | "TODO"
            | "run"
            | "apply"
            | "also"
            | "let"
            | "with"
            | "if"
            | "when"
            | "for"
            | "while"
            | "module"
            | "includes"
            | "scope"
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_koin_custom_dsl(
    syntax: &ParsedSyntax,
    node: Node<'_>,
    module_fact: &DiRawModuleFact,
    label: &str,
    type_arg: Option<&str>,
    current_scope: Option<&str>,
    fp_counts: &mut std::collections::BTreeMap<String, usize>,
    out: &mut KoinExtractResult,
) {
    let span = node_span(syntax, node);
    if out.meta_annotations.iter().any(|m| {
        m.name == META_KOIN_CUSTOM_DSL
            && m.span.line() == span.line()
            && m.span.col() == span.col()
            && m.args.get(1).map(String::as_str) == Some(label)
    }) {
        return;
    }
    let fp = format!(
        "koin_dsl:{}:{}:{}",
        crate::id::pct_enc(label),
        crate::id::pct_enc(type_arg.unwrap_or("*")),
        crate::id::pct_enc(current_scope.unwrap_or("root"))
    );
    let dup_idx = *fp_counts
        .entry(fp.clone())
        .and_modify(|v| *v += 1)
        .or_insert(0);
    let owner_key = format!("{}#{fp}#{dup_idx}", module_fact.symbol);
    out.meta_annotations.push(make_meta(
        META_KOIN_CUSTOM_DSL,
        vec![owner_key, label.to_string()],
        span,
    ));
}

fn is_possible_extension_call(callee_name: &str, ctx: &KoinFileCtx<'_>) -> bool {
    if ctx.imported_extension_names.contains(callee_name) {
        return true;
    }
    // Reject standard Kotlin/Koin helper statements that are NOT Module extensions.
    if is_ignored_koin_stmt_helper(callee_name) {
        return false;
    }
    callee_name.ends_with("ModuleAdditions") || callee_name.ends_with("DiModuleAdditions")
}

fn split_infix<'a>(node: Node<'a>, source: &str) -> Option<(Node<'a>, String, Node<'a>)> {
    let mut named = Vec::new();
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.is_named() {
            named.push(ch);
        }
    }
    if named.len() >= 3 {
        let lhs = named[0];
        let op = node_text(named[1], source).trim().to_string();
        let rhs = named[2];
        Some((lhs, op, rhs))
    } else {
        None
    }
}

fn emit_koin_custom_dsl_at_span(
    module_fact: &DiRawModuleFact,
    label: &str,
    current_scope: Option<&str>,
    fp_counts: &mut std::collections::BTreeMap<String, usize>,
    span: Span,
    out: &mut KoinExtractResult,
) {
    let fp = format!(
        "koin_dsl:{}:*:{}",
        crate::id::pct_enc(label),
        crate::id::pct_enc(current_scope.unwrap_or("root"))
    );
    let dup_idx = *fp_counts
        .entry(fp.clone())
        .and_modify(|v| *v += 1)
        .or_insert(0);
    let owner_key = format!("{}#{fp}#{dup_idx}", module_fact.symbol);
    out.meta_annotations.push(make_meta(
        META_KOIN_CUSTOM_DSL,
        vec![owner_key, label.to_string()],
        span,
    ));
}

fn parse_secondary_bind_expr(op: &str, rhs: Node<'_>, source: &str) -> (Vec<String>, bool) {
    let txt = node_text(rhs, source).trim();
    if op == "bind" {
        match parse_kclass_ref(txt) {
            Some(k) => (vec![k], false),
            None => (Vec::new(), true),
        }
    } else {
        parse_kclass_list_arg_checked(txt)
    }
}

fn parse_with_options_lambda(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    lambda: Node<'_>,
    source: &str,
    secondary_types: &mut Vec<String>,
    qualifier: &mut Option<String>,
    declared_override: &mut Option<bool>,
) -> Vec<(String, Span)> {
    let mut unsupported = Vec::new();
    let mut c = lambda.walk();
    for ch in lambda.children(&mut c) {
        let stmt = if ch.kind() == "statement" {
            ch.named_child(0).unwrap_or(ch)
        } else {
            ch
        };
        if !stmt.is_named() {
            continue;
        }
        if stmt.kind() == "call_expression"
            && let Some(callee) = stmt.named_child(0)
        {
            let name = node_text(callee, source).trim();
            match name {
                "bind" => {
                    if let Some(t) = extract_type_arg_first(stmt, source) {
                        secondary_types.push(t);
                    } else if let Some(vargs) = first_child_of_kind(stmt, "value_arguments") {
                        for va in children_of_kind(vargs, "value_argument") {
                            if let Some(k) = parse_kclass_ref(node_text(va, source)) {
                                secondary_types.push(k);
                            } else {
                                unsupported.push((
                                    "bind_unsupported_operand".to_string(),
                                    node_span(syntax, stmt),
                                ));
                            }
                        }
                    }
                }
                "binds" => {
                    if let Some(vargs) = first_child_of_kind(stmt, "value_arguments") {
                        for va in children_of_kind(vargs, "value_argument") {
                            let (parsed, has_unsupported) =
                                parse_kclass_list_arg_checked(node_text(va, source));
                            secondary_types.extend(parsed);
                            if has_unsupported {
                                unsupported.push((
                                    "binds_unsupported_operand".to_string(),
                                    node_span(syntax, stmt),
                                ));
                            }
                        }
                    }
                }
                "named" | "qualifier" => {
                    *qualifier = Some(parse_qualifier_call_expr(ctx, stmt, source));
                }
                "override" => {
                    *declared_override = Some(true);
                }
                "createdAtStart" => {}
                other => {
                    unsupported.push((
                        format!("with_options:{other}"),
                        node_span(syntax, stmt),
                    ));
                }
            }
        } else if stmt.kind() == "assignment" {
            let txt = node_text(stmt, source);
            if let Some((lhs, rhs)) = txt.split_once('=') {
                let lhs = lhs.trim();
                let rhs = rhs.trim();
                if lhs == "qualifier" {
                    *qualifier = Some(parse_raw_qualifier_text(ctx, rhs));
                } else if lhs == "override" {
                    if rhs == "true" {
                        *declared_override = Some(true);
                    } else if rhs == "false" {
                        *declared_override = Some(false);
                    } else {
                        unsupported.push((
                            "dynamic_override".to_string(),
                            node_span(syntax, stmt),
                        ));
                    }
                }
            }
        }
    }
    unsupported
}

fn extract_type_arg_first(call_node: Node<'_>, source: &str) -> Option<String> {
    let targs = first_child_of_kind(call_node, "type_arguments")?;
    let tp = first_child_of_kind(targs, "type_projection")?;
    Some(clean_type_text(node_text(tp, source)))
}

fn extract_callable_ref_from_vargs(vargs: Node<'_>, source: &str) -> Option<String> {
    let first = children_of_kind(vargs, "value_argument").into_iter().next()?;
    let txt = node_text(first, source).trim();
    if let Some((_, rhs)) = txt.split_once("::") {
        let name = rhs.trim().trim_end_matches(',').trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

fn extract_override_from_vargs(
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

fn extract_koin_qualifier_from_vargs(
    ctx: &KoinFileCtx<'_>,
    vargs: Node<'_>,
    source: &str,
) -> Option<String> {
    for va in children_of_kind(vargs, "value_argument") {
        let (arg_name, expr_opt) = split_value_arg(va, source);
        if let Some(name) = arg_name {
            if name == "qualifier"
                && let Some(expr) = expr_opt
            {
                return Some(parse_raw_qualifier_text(ctx, node_text(expr, source).trim()));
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
                if matches!(cname, "named" | "qualifier" | "StringQualifier" | "TypeQualifier") {
                    return Some(parse_qualifier_call_expr(ctx, expr, source));
                }
            }
            let raw = node_text(expr, source).trim();
            if matches!(raw, "true" | "false")
                || expr.kind() == "lambda_literal"
                || expr.kind() == "annotated_lambda"
                || expr.kind() == "callable_reference"
                || raw.contains("::")
            {
                continue;
            }
            if !raw.is_empty() {
                return Some(format!("{QUAL_NAMED_DYNAMIC_PREFIX}{raw}"));
            }
        }
    }
    None
}

fn parse_qualifier_call_expr(ctx: &KoinFileCtx<'_>, call: Node<'_>, source: &str) -> String {
    let cname = call
        .named_child(0)
        .map(|n| node_text(n, source).trim())
        .unwrap_or("named");
    if let Some(ty) = extract_type_arg_first(call, source) {
        return format!("{QUAL_NAMED_TYPE_PREFIX}{ty}");
    }
    if let Some(vargs) = first_child_of_kind(call, "value_arguments")
        && let Some(first) = children_of_kind(vargs, "value_argument").into_iter().next()
    {
        let (_arg_name, expr_opt) = split_value_arg(first, source);
        if let Some(expr) = expr_opt {
            if let Some(lit) = extract_simple_string_literal(expr, source) {
                return format!("{QUAL_NAMED_STR_PREFIX}{lit}");
            }
            let val = node_text(expr, source).trim();
            return parse_qualifier_value_token(ctx, cname, val);
        }
    }
    format!("{QUAL_NAMED_DYNAMIC_PREFIX}{cname}()")
}

fn parse_raw_qualifier_text(ctx: &KoinFileCtx<'_>, raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("named(")
        .or_else(|| trimmed.strip_prefix("qualifier("))
        .or_else(|| trimmed.strip_prefix("StringQualifier("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let val = inner.trim();
        if let Some(lit) = parse_simple_string_arg(val) {
            return format!("{QUAL_NAMED_STR_PREFIX}{lit}");
        }
        return parse_qualifier_value_token(ctx, "named", val);
    }
    if let Some(inner) = trimmed
        .strip_prefix("named<")
        .and_then(|s| s.strip_suffix(">()"))
    {
        return format!("{QUAL_NAMED_TYPE_PREFIX}{}", inner.trim());
    }
    if let Some(k) = parse_kclass_ref(trimmed) {
        return format!("{QUAL_NAMED_TYPE_PREFIX}{k}");
    }
    format!("{QUAL_NAMED_DYNAMIC_PREFIX}{trimmed}")
}

fn parse_qualifier_value_token(ctx: &KoinFileCtx<'_>, _fn_name: &str, val: &str) -> String {
    if let Some(lit) = parse_simple_string_arg(val) {
        return format!("{QUAL_NAMED_STR_PREFIX}{lit}");
    }
    if let Some(k) = parse_kclass_ref(val) {
        return format!("{QUAL_NAMED_TYPE_PREFIX}{k}");
    }
    if val.contains('.') {
        // Likely enum entry `InjectQualifier.Local` (verified in Phase B against enum index).
        return format!("{QUAL_NAMED_ENUM_PREFIX}{val}");
    }
    if ctx.const_strings.contains(val) {
        return format!("{QUAL_NAMED_CONST_PREFIX}{val}");
    }
    // Simple uppercase identifier is likely a cross-file `const val` (resolved in Phase B).
    if val
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && !val.is_empty()
    {
        return format!("{QUAL_NAMED_CONST_PREFIX}{val}");
    }
    format!("{QUAL_NAMED_DYNAMIC_PREFIX}{val}")
}

/// Shared decoder for `tree-sitter-kotlin-ng-1.1.0`'s `binary_expression` parse of
/// `get<Api>(remote)` (identifier argument inside generic lookup call).
fn decompose_binary_lookup<'a>(
    ctx: &KoinFileCtx<'_>,
    node: Node<'a>,
    source: &'a str,
) -> Option<(&'static str, String, Option<String>)> {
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
    let raw_qual = if inner_arg.is_empty() || matches!(inner_arg, "true" | "false") {
        None
    } else {
        Some(parse_raw_qualifier_text(ctx, inner_arg))
    };
    Some((mname, req_type, raw_qual))
}

/// Classifies the tail expression of a Koin factory lambda.
///
/// - `single<I> { get<Impl>() }` -> forwarding factory (`is_forwarding = true`, NOT `@Binds`).
/// - `single<Api> { get<RemoteApi>(remote) }` -> forwarding factory via `decompose_binary_lookup`.
/// - `single<Boolean> { get<PlatformConfigProvider>().isDebug }` -> property projection (`is_property_projection = true`, NOT forwarding!).
/// - `single { DefaultFoo(get()) }` -> inferred constructor `DefaultFoo` (Heuristic).
/// - `single { if (cond) LogLevel.VERBOSE else LogLevel.DEBUG }` -> conditional return candidates (`LogLevel.VERBOSE`, `LogLevel.DEBUG`).
#[allow(clippy::too_many_arguments)]
fn classify_koin_tail(
    ctx: &KoinFileCtx<'_>,
    lambda: Node<'_>,
    source: &str,
    is_conditional: &mut bool,
    candidates: &mut Vec<String>,
    is_forwarding: &mut bool,
    is_property_projection: &mut bool,
    impl_expr_kind: &mut &'static str,
) -> Option<String> {
    let mut last_stmt = None;
    let mut c = lambda.walk();
    for ch in lambda.children(&mut c) {
        if !ch.is_named()
            || ch.kind() == "lambda_parameters"
            || crate::di::kotlin_ast::is_kotlin_comment(ch)
        {
            continue;
        }
        let stmt = if ch.kind() == "statement" {
            ch.named_child(0).unwrap_or(ch)
        } else {
            ch
        };
        last_stmt = Some(stmt);
    }
    let tail = last_stmt?;
    classify_tail_expr(
        ctx,
        tail,
        source,
        is_conditional,
        candidates,
        is_forwarding,
        is_property_projection,
        impl_expr_kind,
    )
}

#[allow(clippy::too_many_arguments)]
fn classify_tail_expr(
    ctx: &KoinFileCtx<'_>,
    root_expr: Node<'_>,
    source: &str,
    is_conditional: &mut bool,
    candidates: &mut Vec<String>,
    is_forwarding: &mut bool,
    is_property_projection: &mut bool,
    impl_expr_kind: &mut &'static str,
) -> Option<String> {
    let mut stack = vec![(root_expr, true)];
    let mut root_result = None;
    while let Some((expr, is_root)) = stack.pop() {
        match expr.kind() {
            "binary_expression" => {
                if let Some((mname, req_type, _raw_qual)) = decompose_binary_lookup(ctx, expr, source)
                    && matches!(mname, "get" | "getOrNull")
                    && is_root
                {
                    *is_forwarding = true;
                    *impl_expr_kind = "forwarding_get";
                    root_result = Some(req_type);
                }
            }
            "call_expression" => {
                let Some(callee) = expr.named_child(0) else {
                    continue;
                };
                if callee.kind() == "navigation_expression" {
                    if is_root {
                        *impl_expr_kind = "nav_call";
                    }
                    continue;
                }
                let name = node_text(callee, source).trim();
                if matches!(name, "get" | "getOrNull") {
                    if is_root {
                        *is_forwarding = true;
                        *impl_expr_kind = "forwarding_get";
                        root_result = extract_type_arg_first(expr, source);
                    }
                } else if name
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_uppercase())
                {
                    let cleaned = clean_type_text(name);
                    candidates.push(cleaned.clone());
                    if is_root {
                        *impl_expr_kind = "ctor_call";
                        root_result = Some(cleaned);
                    }
                } else if is_root {
                    *impl_expr_kind = "fn_call";
                }
            }
            "navigation_expression" => {
                if let Some(recv) = expr.named_child(0)
                    && recv.kind() == "call_expression"
                    && let Some(rcallee) = recv.named_child(0)
                    && matches!(node_text(rcallee, source).trim(), "get" | "getOrNull")
                {
                    if is_root {
                        *is_property_projection = true;
                        *is_forwarding = false;
                        *impl_expr_kind = "property_projection";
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
                    candidates.push(txt);
                }
            }
            "identifier" => {
                let id = node_text(expr, source).trim();
                if id.chars().next().is_some_and(|ch| ch.is_ascii_uppercase()) {
                    candidates.push(id.to_string());
                    if is_root {
                        *impl_expr_kind = "object_ref";
                        root_result = Some(id.to_string());
                    }
                } else if is_root {
                    *impl_expr_kind = "var_ref";
                }
            }
            "if_expression" => {
                *is_conditional = true;
                if is_root {
                    *impl_expr_kind = "conditional_if";
                }
                let cond_range = expr
                    .child_by_field_name("condition")
                    .map(|c| (c.start_byte(), c.end_byte()));
                let mut c = expr.walk();
                let mut branches = Vec::new();
                for ch in expr.children(&mut c) {
                    if !ch.is_named() || cond_range == Some((ch.start_byte(), ch.end_byte())) {
                        continue;
                    }
                    if let Some(branch) = crate::di::kotlin_ast::unwrap_block_tail(ch) {
                        branches.push(branch);
                    }
                }
                for branch in branches.into_iter().rev() {
                    stack.push((branch, false));
                }
            }
            "when_expression" => {
                *is_conditional = true;
                if is_root {
                    *impl_expr_kind = "conditional_when";
                }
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
                    stack.push((branch, false));
                }
            }
            _ => {}
        }
    }
    root_result
}

#[derive(Clone, Copy)]
struct ReceiverScope<'a> {
    builder_label: &'a str,
    this_shadowed: bool,
    context: RequestContext,
    conditional: bool,
}

#[allow(clippy::too_many_arguments)]
fn extract_koin_lambda_requests(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    lambda: Node<'_>,
    source: &str,
    owner_key: &str,
    builder_label: &str,
    _cond_seen: &mut bool,
    _unused_cands: &mut Vec<String>,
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
        if !ch.is_named()
            || ch.kind() == "lambda_parameters"
            || crate::di::kotlin_ast::is_kotlin_comment(ch)
        {
            continue;
        }
        walk_koin_expr(ctx, syntax, ch, source, owner_key, scope, None, out);
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_koin_expr<'a, 'tree>(
    ctx: &KoinFileCtx<'_>,
    syntax: &ParsedSyntax,
    root_node: Node<'tree>,
    source: &'a str,
    owner_key: &str,
    initial_scope: ReceiverScope<'a>,
    initial_param_hint: Option<&'a str>,
    out: &mut KoinExtractResult,
) {
    let mut stack: Vec<(Node<'tree>, ReceiverScope<'a>, Option<&'a str>)> =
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
                if let Some((mname, req_type, raw_qual)) = decompose_binary_lookup(ctx, node, source)
                {
                    out.requests.push(DiRawRequestFact {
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
                        requested_type: req_type,
                        raw_qualifier: raw_qual,
                        parameter_hint: param_hint.map(|s| s.to_string()),
                        span: node_span(syntax, node),
                    });
                    continue;
                }
            }
            "call_expression" => {
                let Some(callee) = node.named_child(0) else {
                    continue;
                };
                let (recv_ok, method_name, is_service_locator) =
                    classify_koin_call_receiver(callee, source, scope);

                // `getKoin().get<T>()` diagnostics are emitted once by `scan_non_builder_koin_signals`.
                let _ = is_service_locator;

                if recv_ok {
                    match method_name.as_str() {
                        "get" | "getOrNull" | "getAll" | "inject" => {
                            let req_type = extract_type_arg_first(node, source)
                                .unwrap_or_else(|| "<untyped>".to_string());
                            let raw_qual = extract_first_lookup_qualifier(ctx, node, source);
                            let is_collection = method_name == "getAll";
                            let is_optional_lookup = method_name == "getOrNull";
                            let request_kind = if method_name == "inject" {
                                RequestKind::Lazy
                            } else {
                                RequestKind::Direct
                            };
                            out.requests.push(DiRawRequestFact {
                                owner_symbol: owner_key.to_string(),
                                owner_kind: RequestOwnerKind::Implementation,
                                request_kind,
                                request_context: scope.context,
                                is_conditional: scope.conditional,
                                is_collection,
                                is_optional_lookup,
                                requested_type: req_type,
                                raw_qualifier: raw_qual,
                                parameter_hint: param_hint.map(|s| s.to_string()),
                                span: node_span(syntax, node),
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
                                owner_symbol: owner_key.to_string(),
                                owner_kind: RequestOwnerKind::Implementation,
                                request_kind: RequestKind::Direct,
                                request_context: scope.context,
                                is_conditional: scope.conditional,
                                is_collection: false,
                                is_optional_lookup: false,
                                requested_type: if explicit {
                                    ty.to_string()
                                } else {
                                    format!("<unverified:{ty}>")
                                },
                                raw_qualifier: None,
                                parameter_hint: param_hint.map(|s| s.to_string()),
                                span: node_span(syntax, node),
                            });
                        }
                        _ => {}
                    }
                }

                // Traverse arguments & nested lambdas (marking `NestedLambda` + receiver shadowing!).
                // `let` and `also` keep the enclosing `this` receiver; `run`, `apply`, `with`, etc. shadow `this`.
                let shadows_this = matches!(
                    method_name.as_str(),
                    "run" | "apply" | "with" | "buildString" | "buildList" | "buildMap" | "buildSet"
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

/// Returns `(is_koin_scope_receiver, method_name, is_service_locator)`.
fn classify_koin_call_receiver(
    callee: Node<'_>,
    source: &str,
    scope: ReceiverScope<'_>,
) -> (bool, String, bool) {
    if callee.kind() == "navigation_expression" {
        let Some(recv) = callee.named_child(0) else {
            return (false, String::new(), false);
        };
        let Some(method_node) = callee.named_child(1) else {
            return (false, String::new(), false);
        };
        let method = node_text(method_node, source).trim().to_string();

        // Detect `getKoin().get<T>()` service locator.
        if recv.kind() == "call_expression"
            && recv
                .named_child(0)
                .is_some_and(|n| node_text(n, source).trim() == "getKoin")
        {
            return (false, method, true);
        }

        // Labeled `this@single` / `this@factory` MUST match the exact active builder label.
        if recv.kind() == "this_expression" {
            let label = first_child_of_kind(recv, "identifier")
                .map(|id| node_text(id, source).trim());
            if let Some(lbl) = label {
                return (lbl == scope.builder_label, method, false);
            }
            // Bare `this` is valid ONLY when NOT shadowed by nested `run`/`apply`/`with`/etc.
            return (!scope.this_shadowed, method, false);
        }

        // Reject caller parameter receivers (`parameters.get<T>()`, `params.get()`, lambda params)
        // and any other non-scope receiver (`repository.getAll()`, `unknown.get<T>()`).
        return (false, method, false);
    }

    let method = node_text(callee, source).trim().to_string();
    (true, method, false)
}

fn extract_first_lookup_qualifier(
    ctx: &KoinFileCtx<'_>,
    call: Node<'_>,
    source: &str,
) -> Option<String> {
    let vargs = first_child_of_kind(call, "value_arguments")?;
    extract_koin_qualifier_from_vargs(ctx, vargs, source)
}

fn find_first_lambda_literal(root: Node<'_>) -> Option<Node<'_>> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "lambda_literal" {
            return Some(node);
        }
        let mut c = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut c).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
    None
}
