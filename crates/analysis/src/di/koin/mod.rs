//! Koin Phase A Kotlin AST extraction (modules, extensions, expect/actual, receiver-aware lookups).

mod dsl;
mod requests;

use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use crate::di::kotlin_ast::{
    companion_owner_name, first_child_of_kind, function_receiver_type, function_return_type,
    has_modifier, is_kotlin_comment, property_declared_type, property_initializer, property_name,
    unwrap_class_member,
};
use crate::di::types::{node_span, node_text};
use crate::model::di::{
    BindingFamily, DiConstFact, DiModuleKind, DiRawBindingFact, DiRawCustomCall, DiRawDiag,
    DiRawImport, DiRawKoinScope, DiRawModuleFact, DiRawRequestFact,
};
use crate::provenance::{DiagnosticSeverity, ReasonCode, Span};
use crate::syntax::ParsedSyntax;

use dsl::KoinModule;

pub(super) struct KoinExtractResult {
    pub modules: Vec<DiRawModuleFact>,
    pub bindings: Vec<DiRawBindingFact>,
    pub requests: Vec<DiRawRequestFact>,
    pub custom_calls: Vec<DiRawCustomCall>,
    pub diags: Vec<DiRawDiag>,
    pub has_delegated_injection: bool,
    pub has_compose_injection: bool,
}

pub(super) struct KoinFileCtx<'a> {
    pub syntax: &'a ParsedSyntax,
    pub source: &'a str,
    pub imports: &'a [DiRawImport],
    pub has_koin_import: bool,
    pub has_koin_module_import: bool,
    pub explicit_android_context_import: bool,
    pub explicit_android_app_import: bool,
    pub const_strings: BTreeSet<String>,
}

impl<'a> KoinFileCtx<'a> {
    fn new(
        syntax: &'a ParsedSyntax,
        source: &'a str,
        imports: &'a [DiRawImport],
        const_strings: &[DiConstFact],
    ) -> Self {
        let has_koin_import = imports.iter().any(|i| i.path.starts_with("org.koin."));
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
        let const_set = const_strings.iter().map(|c| c.name.clone()).collect();
        Self {
            syntax,
            source,
            imports,
            has_koin_import,
            has_koin_module_import,
            explicit_android_context_import,
            explicit_android_app_import,
            const_strings: const_set,
        }
    }

    fn is_module_type(&self, ty: &str) -> bool {
        let clean = ty.trim().trim_end_matches('?');
        clean == "Module" || clean == "org.koin.core.module.Module"
    }

    fn is_scope_dsl_type(&self, ty: &str) -> bool {
        let clean = ty.trim().trim_end_matches('?');
        clean == "ScopeDSL" || clean == "org.koin.dsl.ScopeDSL"
    }

    fn is_likely_koin_file(&self) -> bool {
        self.has_koin_module_import || self.has_koin_import
    }
}

pub(super) fn extract_koin(
    syntax: &ParsedSyntax,
    source: &str,
    package_name: Option<&str>,
    imports: &[DiRawImport],
    const_strings: &[DiConstFact],
) -> KoinExtractResult {
    let ctx = KoinFileCtx::new(syntax, source, imports, const_strings);
    let mut out = KoinExtractResult {
        modules: Vec::new(),
        bindings: Vec::new(),
        requests: Vec::new(),
        custom_calls: Vec::new(),
        diags: Vec::new(),
        has_delegated_injection: false,
        has_compose_injection: false,
    };

    let root = syntax.tree().root_node();
    // Lightweight scan for non-builder Kotlin consumer signals (`by inject<`, `koinInject<`, `getKoin().get`).
    scan_non_builder_koin_signals(root, &ctx, &mut out);

    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        walk_koin_top(&ctx, child, package_name, &[], &mut out);
    }

    out
}

fn scan_non_builder_koin_signals(
    root: Node<'_>,
    ctx: &KoinFileCtx<'_>,
    out: &mut KoinExtractResult,
) {
    let has_koin_import = ctx.has_koin_import;
    let has_compose_import = ctx
        .imports
        .iter()
        .any(|i| i.path.starts_with("org.koin.compose.") || i.path.contains("koinInject"));
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "property_delegate" {
            let txt = node_text(node, ctx.source);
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
                    .is_some_and(|n| node_text(n, ctx.source).trim() == "getKoin")
            {
                let mname = node_text(method_node, ctx.source).trim();
                if matches!(mname, "get" | "getOrNull" | "getAll" | "inject") {
                    out.diags.push(DiRawDiag {
                        reason_code: ReasonCode::UnsupportedDsl,
                        severity: DiagnosticSeverity::Warning,
                        message_key: "koin_service_locator_unsupported".to_string(),
                        owner_symbol: "file_scope".to_string(),
                        params: BTreeMap::from([(
                            "call".to_string(),
                            format!("getKoin().{mname}"),
                        )]),
                        span: node_span(ctx.syntax, node),
                    });
                }
            }
            let name = node_text(callee, ctx.source).trim();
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
    root_node: Node<'_>,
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
                extract_koin_property(ctx, node, package_name, &owner_chain, out);
            }
            "function_declaration" => {
                extract_koin_function(ctx, node, package_name, &owner_chain, out);
            }
            "companion_object" => {
                let Some(comp_name) = companion_owner_name(node, ctx.source) else {
                    continue;
                };
                if let Some(body) = first_child_of_kind(node, "class_body") {
                    owner_chain.push(comp_name);
                    stack.push(KoinWork::PopOwner);
                    let mut c = body.walk();
                    let children: Vec<Node<'_>> = body.children(&mut c).collect();
                    for ch in children.into_iter().rev() {
                        stack.push(KoinWork::Node(unwrap_class_member(ch)));
                    }
                }
            }
            "object_declaration" | "class_declaration" => {
                if let Some(name_node) = node.child_by_field_name("name")
                    && let Some(body) = first_child_of_kind(node, "class_body")
                {
                    owner_chain.push(node_text(name_node, ctx.source).trim().to_string());
                    stack.push(KoinWork::PopOwner);
                    let mut c = body.walk();
                    let children: Vec<Node<'_>> = body.children(&mut c).collect();
                    for ch in children.into_iter().rev() {
                        stack.push(KoinWork::Node(unwrap_class_member(ch)));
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

fn make_module_fact(
    kind: DiModuleKind,
    symbol: String,
    is_actual: bool,
    has_syntax_error: bool,
    span: Span,
) -> DiRawModuleFact {
    DiRawModuleFact {
        family: BindingFamily::Koin,
        kind,
        symbol,
        is_actual,
        is_test_install_in: false,
        has_syntax_error,
        type_params: Vec::new(),
        installed_in: Vec::new(),
        replaces: Vec::new(),
        includes: Vec::new(),
        scopes: Vec::new(),
        excludes: Vec::new(),
        span,
    }
}

fn extract_koin_property(
    ctx: &KoinFileCtx<'_>,
    prop_node: Node<'_>,
    package_name: Option<&str>,
    owner_chain: &[String],
    out: &mut KoinExtractResult,
) {
    let Some(name) = property_name(prop_node, ctx.source) else {
        return;
    };
    let declared_ty = property_declared_type(prop_node, ctx.source);
    let is_expect = has_modifier(prop_node, ctx.source, "expect");
    let is_actual = has_modifier(prop_node, ctx.source, "actual");
    let symbol = make_symbol(package_name, owner_chain, &name);
    let span = node_span(ctx.syntax, prop_node);

    // KMP `expect val x: Module` -> ExpectModuleRef (never an empty module!).
    if is_expect && declared_ty.as_deref().is_some_and(|t| ctx.is_module_type(t)) {
        out.modules.push(make_module_fact(
            DiModuleKind::ExpectModuleRef,
            symbol,
            false,
            false,
            span,
        ));
        return;
    }

    let Some(init) = property_initializer(prop_node) else {
        return;
    };
    let Some(lambda_node) = match_koin_module_call(init, ctx) else {
        return;
    };

    let has_syntax_error = ctx
        .syntax
        .intersects_error(prop_node.start_byte(), prop_node.end_byte());
    let mut km = KoinModule::new(
        ctx,
        make_module_fact(
            DiModuleKind::KoinModule,
            symbol,
            is_actual,
            has_syntax_error,
            span,
        ),
        out,
    );
    km.walk(lambda_node);
    let module_fact = km.module;
    out.modules.push(module_fact);
}

fn extract_koin_function(
    ctx: &KoinFileCtx<'_>,
    fn_node: Node<'_>,
    package_name: Option<&str>,
    owner_chain: &[String],
    out: &mut KoinExtractResult,
) {
    let Some(name_node) = fn_node.child_by_field_name("name") else {
        return;
    };
    let fn_name = node_text(name_node, ctx.source).trim().to_string();
    let recv = function_receiver_type(fn_node, ctx.source);
    let ret = function_return_type(fn_node, ctx.source);
    let symbol = make_symbol(package_name, owner_chain, &fn_name);
    let span = node_span(ctx.syntax, fn_node);
    let is_actual = has_modifier(fn_node, ctx.source, "actual");
    let is_expect = has_modifier(fn_node, ctx.source, "expect");

    // `expect fun x(): Module`
    if is_expect && ret.as_deref().is_some_and(|t| ctx.is_module_type(t)) {
        out.modules.push(make_module_fact(
            DiModuleKind::ExpectModuleRef,
            symbol,
            false,
            false,
            span,
        ));
        return;
    }

    // `fun Module.foo() { ... }`, `fun Module.foo() = ...`, `fun ScopeDSL.foo() = scopedOf(::Bar)` -> KoinModuleExtension.
    let is_scope_dsl_ext = recv
        .as_deref()
        .is_some_and(|t| ctx.is_scope_dsl_type(t));
    let is_ext_recv = recv.as_deref().is_some_and(|t| ctx.is_module_type(t)) || is_scope_dsl_ext;
    if is_ext_recv && ctx.is_likely_koin_file() {
        let Some(body) = first_child_of_kind(fn_node, "function_body") else {
            return;
        };
        let initial_scope = is_scope_dsl_ext.then_some(DiRawKoinScope::Inherited);
        let mut km = KoinModule::new(
            ctx,
            make_module_fact(
                DiModuleKind::KoinModuleExtension,
                symbol.clone(),
                is_actual,
                false,
                span,
            ),
            out,
        );
        if let Some(block) = first_child_of_kind(body, "block") {
            km.walk_with_scope(block, initial_scope);
        } else {
            let mut has_eq = false;
            let mut expr = None;
            let mut c = body.walk();
            for ch in body.children(&mut c) {
                if ch.kind() == "=" {
                    has_eq = true;
                    continue;
                }
                if has_eq && ch.is_named() && !is_kotlin_comment(ch) {
                    expr = Some(ch);
                    break;
                }
            }
            if let Some(rhs) = expr {
                km.walk_expr_body_with_scope(rhs, initial_scope);
            }
        }
        let module_fact = km.module;
        if !module_fact.includes.is_empty()
            || out
                .bindings
                .iter()
                .any(|b| b.owner_symbol.as_deref() == Some(&symbol))
            || out
                .custom_calls
                .iter()
                .any(|c| c.owner_module_symbol == symbol)
        {
            out.modules.push(module_fact);
        }
        return;
    }

    // `fun foo(): Module = module { ... }`, `fun foo() = module { ... }`, or `fun foo(): Module { return module { ... } }`.
    if let Some(body) = first_child_of_kind(fn_node, "function_body") {
        let expr = if let Some(block) = first_child_of_kind(body, "block") {
            let stmts_container = first_child_of_kind(block, "statements").unwrap_or(block);
            let mut c = stmts_container.walk();
            stmts_container.children(&mut c).find_map(|ch| {
                if !ch.is_named() || is_kotlin_comment(ch) {
                    return None;
                }
                let stmt = if ch.kind() == "statement" {
                    let mut sc = ch.walk();
                    ch.children(&mut sc)
                        .find(|x| x.is_named() && !is_kotlin_comment(*x))
                        .unwrap_or(ch)
                } else {
                    ch
                };
                if matches!(stmt.kind(), "jump_expression" | "return_expression") {
                    first_child_of_kind(stmt, "call_expression")
                } else {
                    None
                }
            })
        } else {
            let mut has_eq = false;
            let mut found = None;
            let mut c = body.walk();
            for ch in body.children(&mut c) {
                if ch.kind() == "=" {
                    has_eq = true;
                    continue;
                }
                if has_eq && ch.is_named() && !is_kotlin_comment(ch) {
                    found = Some(ch);
                    break;
                }
            }
            found
        };
        if let Some(init) = expr
            && let Some(lambda_node) = match_koin_module_call(init, ctx)
        {
            let mut km = KoinModule::new(
                ctx,
                make_module_fact(DiModuleKind::KoinModule, symbol, is_actual, false, span),
                out,
            );
            km.walk(lambda_node);
            let module_fact = km.module;
            out.modules.push(module_fact);
        }
    }
}

fn match_koin_module_call<'a>(expr: Node<'a>, ctx: &KoinFileCtx<'_>) -> Option<Node<'a>> {
    if expr.kind() != "call_expression" {
        return None;
    }
    let callee = expr.named_child(0)?;
    let callee_txt = node_text(callee, ctx.source).trim();
    let is_qualified = matches!(
        callee_txt,
        "org.koin.dsl.module" | "org.koin.dsl.lazyModule"
    );
    let is_unqualified = matches!(callee_txt, "module" | "lazyModule");
    if !is_qualified && !(is_unqualified && ctx.is_likely_koin_file()) {
        return None;
    }
    first_child_of_kind(expr, "annotated_lambda")
        .or_else(|| {
            first_child_of_kind(expr, "call_suffix")
                .and_then(|cs| first_child_of_kind(cs, "annotated_lambda"))
        })
        .and_then(|al| first_child_of_kind(al, "lambda_literal"))
}
