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
    META_CONDITIONAL_RETURN, META_DEFERRED_CALLABLE,
    META_FORWARDING_FACTORY, META_KOIN_BINDING_PRIMARY_HEURISTIC,
    META_KOIN_CUSTOM_DSL, META_KOIN_IMPL_EXPR_KIND,
    META_KOIN_SERVICE_LOCATOR, META_PROPERTY_PROJECTION, META_SYNTAX_ERROR,
    QUAL_NAMED_CONST_PREFIX, QUAL_NAMED_DYNAMIC_PREFIX, QUAL_NAMED_ENUM_PREFIX,
    QUAL_NAMED_STR_PREFIX, QUAL_NAMED_TYPE_PREFIX, make_meta, node_span, node_text,
};
use crate::model::di::{
    BindingFamily, DiModuleKind, DiRawAnnotation, DiRawBindingFact, DiRawCustomCall,
    DiRawExposureFact, DiRawImport, DiRawModuleFact, DiRawRequestFact, Lifetime, OriginTag,
    RequestContext, RequestKind, RequestOwnerKind,
};
use crate::provenance::Span;
use crate::syntax::ParsedSyntax;

pub struct KoinExtractResult {
    pub modules: Vec<DiRawModuleFact>,
    pub bindings: Vec<DiRawBindingFact>,
    pub requests: Vec<DiRawRequestFact>,
    pub custom_calls: Vec<DiRawCustomCall>,
    pub meta_annotations: Vec<DiRawAnnotation>,
    pub has_delegated_injection: bool,
    pub has_compose_injection: bool,
}

struct KoinFileCtx<'a> {
    syntax: &'a ParsedSyntax,
    source: &'a str,
    imports: &'a [DiRawImport],
    has_koin_import: bool,
    has_koin_module_import: bool,
    explicit_android_context_import: bool,
    explicit_android_app_import: bool,
    const_strings: BTreeSet<String>,
}

impl<'a> KoinFileCtx<'a> {
    fn new(
        syntax: &'a ParsedSyntax,
        source: &'a str,
        imports: &'a [DiRawImport],
        const_strings: &[crate::model::di::DiConstFact],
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

pub fn extract_koin(
    syntax: &ParsedSyntax,
    source: &str,
    package_name: Option<&str>,
    imports: &[DiRawImport],
    const_strings: &[crate::model::di::DiConstFact],
) -> KoinExtractResult {
    let ctx = KoinFileCtx::new(syntax, source, imports, const_strings);
    let mut out = KoinExtractResult {
        modules: Vec::new(),
        bindings: Vec::new(),
        requests: Vec::new(),
        custom_calls: Vec::new(),
        meta_annotations: Vec::new(),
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
                    out.meta_annotations.push(make_meta(
                        META_KOIN_SERVICE_LOCATOR,
                        vec!["file_scope".to_string(), format!("getKoin().{mname}")],
                        node_span(ctx.syntax, node),
                    ));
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
                if let Some(body) = first_child_of_kind(node, "class_body") {
                    let comp_name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, ctx.source).trim().to_string())
                        .unwrap_or_else(|| "Companion".to_string());
                    owner_chain.push(comp_name);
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
            "object_declaration" | "class_declaration" => {
                if let Some(name_node) = node.child_by_field_name("name")
                    && let Some(body) = first_child_of_kind(node, "class_body")
                {
                    owner_chain.push(node_text(name_node, ctx.source).trim().to_string());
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

fn make_module_fact(
    kind: DiModuleKind,
    symbol: String,
    is_actual: bool,
    span: Span,
) -> DiRawModuleFact {
    DiRawModuleFact {
        family: BindingFamily::Koin,
        kind,
        symbol,
        is_actual,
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

    if ctx
        .syntax
        .intersects_error(prop_node.start_byte(), prop_node.end_byte())
    {
        out.meta_annotations
            .push(make_meta(META_SYNTAX_ERROR, vec![symbol.clone()], span));
    }

    let mut km = KoinModule::new(
        ctx,
        make_module_fact(DiModuleKind::KoinModule, symbol, is_actual, span),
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
        let initial_scope = if is_scope_dsl_ext {
            Some("__scope_dsl_inherited__")
        } else {
            None
        };
        let mut km = KoinModule::new(
            ctx,
            make_module_fact(
                DiModuleKind::KoinModuleExtension,
                symbol.clone(),
                is_actual,
                span,
            ),
            out,
        );
        if let Some(block) = first_child_of_kind(body, "block") {
            km.walk_with_scope(block, initial_scope.map(str::to_string));
        } else {
            let mut has_eq = false;
            let mut expr = None;
            let mut c = body.walk();
            for ch in body.children(&mut c) {
                if ch.kind() == "=" {
                    has_eq = true;
                    continue;
                }
                if has_eq && ch.is_named() && !crate::di::kotlin_ast::is_kotlin_comment(ch) {
                    expr = Some(ch);
                    break;
                }
            }
            if let Some(rhs) = expr {
                let mut work = Vec::new();
                km.parse_chain(rhs, initial_scope, &mut work);
                let mut scope_stack: Vec<Option<String>> =
                    vec![initial_scope.map(str::to_string)];
                while let Some(item) = work.pop() {
                    match item {
                        KoinBodyWork::ExitScope => {
                            scope_stack.pop();
                        }
                        KoinBodyWork::EnterContainer(container, scope) => {
                            scope_stack.push(scope);
                            work.push(KoinBodyWork::ExitScope);
                            let mut cc = container.walk();
                            let children: Vec<Node<'_>> = container.children(&mut cc).collect();
                            for ch in children.into_iter().rev() {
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
                                work.push(KoinBodyWork::Stmt(stmt));
                            }
                        }
                        KoinBodyWork::Stmt(stmt) => {
                            let cur_scope = scope_stack
                                .last()
                                .and_then(|s| s.as_deref())
                                .map(str::to_string);
                            km.parse_chain(stmt, cur_scope.as_deref(), &mut work);
                        }
                    }
                }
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
                if !ch.is_named() || crate::di::kotlin_ast::is_kotlin_comment(ch) {
                    return None;
                }
                let stmt = if ch.kind() == "statement" {
                    let mut sc = ch.walk();
                    ch.children(&mut sc)
                        .find(|x| x.is_named() && !crate::di::kotlin_ast::is_kotlin_comment(*x))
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
                if has_eq && ch.is_named() && !crate::di::kotlin_ast::is_kotlin_comment(ch) {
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
                make_module_fact(DiModuleKind::KoinModule, symbol, is_actual, span),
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

enum KoinBodyWork<'tree> {
    EnterContainer(Node<'tree>, Option<String>),
    Stmt(Node<'tree>),
    ExitScope,
}

#[derive(Default)]
struct BindingOptions {
    secondary_types: Vec<String>,
    qualifier: Option<String>,
    declared_override: Option<bool>,
}

struct LambdaTail {
    inferred_type: Option<String>,
    candidates: Vec<String>,
    conditional: bool,
    forwarding: bool,
    property_projection: bool,
    expression_kind: &'static str,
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

struct KoinModule<'a, 'src> {
    file: &'a KoinFileCtx<'src>,
    module: DiRawModuleFact,
    order: u32,
    fingerprints: std::collections::BTreeMap<String, usize>,
    out: &'a mut KoinExtractResult,
}

impl<'a, 'src> KoinModule<'a, 'src> {
    fn new(
        file: &'a KoinFileCtx<'src>,
        module: DiRawModuleFact,
        out: &'a mut KoinExtractResult,
    ) -> Self {
        Self {
            file,
            module,
            order: 0,
            fingerprints: std::collections::BTreeMap::new(),
            out,
        }
    }

    fn next_dup_index(&mut self, fp: &str) -> usize {
        *self
            .fingerprints
            .entry(fp.to_string())
            .and_modify(|v| *v += 1)
            .or_insert(0)
    }

    fn walk<'tree>(&mut self, root_container: Node<'tree>) {
        self.walk_with_scope(root_container, None);
    }

    fn walk_with_scope<'tree>(
        &mut self,
        root_container: Node<'tree>,
        initial_scope: Option<String>,
    ) {
        // Single LIFO work stack + scope stack preserves exact DFS `source_order` across nested
        // `scope<S> { ... }` bodies without cloning scope strings per sibling statement.
        let mut scope_stack: Vec<Option<String>> = Vec::new();
        let mut work: Vec<KoinBodyWork<'tree>> =
            vec![KoinBodyWork::EnterContainer(root_container, initial_scope)];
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
                        .as_deref()
                        .map(str::to_string);
                    self.parse_chain(stmt, current_scope.as_deref(), &mut work);
                }
            }
        }
    }

    fn parse_chain<'tree>(
        &mut self,
        expr: Node<'tree>,
        current_scope: Option<&str>,
        work: &mut Vec<KoinBodyWork<'tree>>,
    ) {
        let source = self.file.source;
        let mut cur = expr;
        let mut options = BindingOptions::default();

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
                                options
                                    .secondary_types
                                    .push(clean_type_text(node_text(tp, source)));
                            }
                        } else if let Some(vargs) = first_child_of_kind(cur, "value_arguments") {
                            for va in children_of_kind(vargs, "value_argument") {
                                if let Some(k) = parse_kclass_ref(node_text(va, source)) {
                                    options.secondary_types.push(k);
                                } else {
                                    self.emit_custom_dsl(
                                        cur,
                                        "bind_unsupported_operand",
                                        None,
                                        current_scope,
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
                                options.secondary_types.extend(parsed);
                                if has_unsupported {
                                    self.emit_custom_dsl(
                                        cur,
                                        "binds_unsupported_operand",
                                        None,
                                        current_scope,
                                    );
                                }
                            }
                        }
                        cur = receiver;
                        continue;
                    }
                    "withOptions" => {
                        let lambda_opt = first_child_of_kind(cur, "annotated_lambda")
                            .and_then(|al| first_child_of_kind(al, "lambda_literal"))
                            .or_else(|| {
                                first_child_of_kind(cur, "value_arguments").and_then(|va| {
                                    find_first_lambda_literal(va)
                                })
                            });
                        if let Some(lambda) = lambda_opt {
                            let unsupported_opts =
                                parse_with_options_lambda(self.file, lambda, &mut options);
                            for (label, opt_span) in unsupported_opts {
                                self.emit_custom_dsl_at_span(opt_span, &label, current_scope);
                            }
                        } else {
                            self.emit_custom_dsl(cur, "withOptions", None, current_scope);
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
                        options.secondary_types.extend(parsed);
                        if has_unsupported {
                            let label = if op == "bind" {
                                "bind_unsupported_operand"
                            } else {
                                "binds_unsupported_operand"
                            };
                            self.emit_custom_dsl(cur, label, None, current_scope);
                        }
                    }
                    "onClose" => {}
                    "withOptions" => {
                        let lambda_opt = if rhs.kind() == "lambda_literal" {
                            Some(rhs)
                        } else {
                            first_child_of_kind(rhs, "lambda_literal").or_else(|| {
                                first_child_of_kind(rhs, "annotated_lambda")
                                    .and_then(|al| first_child_of_kind(al, "lambda_literal"))
                            })
                        };
                        if let Some(lambda) = lambda_opt {
                            let unsupported_opts =
                                parse_with_options_lambda(self.file, lambda, &mut options);
                            for (label, opt_span) in unsupported_opts {
                                self.emit_custom_dsl_at_span(opt_span, &label, current_scope);
                            }
                        } else {
                            self.emit_custom_dsl(cur, "withOptions", None, current_scope);
                        }
                    }
                    _ => {
                        self.emit_custom_dsl(cur, &op, None, current_scope);
                    }
                }
                cur = lhs;
                continue;
            }
            break;
        }

        let call = match cur.kind() {
            "binary_expression" => decompose_generic_lambda_binary(cur, source),
            "call_expression" => decompose_koin_call(cur, source),
            _ => None,
        };
        if let Some(call) = call {
            self.handle_call(cur, call, options, current_scope, work);
        }
    }

    fn handle_call<'tree>(
        &mut self,
        cur: Node<'tree>,
        d: DecomposedCall<'tree>,
        options: BindingOptions,
        current_scope: Option<&str>,
        work: &mut Vec<KoinBodyWork<'tree>>,
    ) {
        let source = self.file.source;
        let callee_name = d.callee_name.as_str();

        // `includes(a, b, ...)` — inspect AST nodes directly instead of splitting raw text on `=`.
        if callee_name == "includes" {
            if let Some(vargs) = d.value_args_node {
                for va in children_of_kind(vargs, "value_argument") {
                    let (_, expr_opt) = crate::di::kotlin_ast::split_value_arg(va, source);
                    if let Some(expr) = expr_opt {
                        collect_koin_include_refs(expr, source, &mut self.module.includes);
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
                        .and_then(|va| extract_koin_qualifier_from_vargs(self.file, va))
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
            let span = node_span(self.file.syntax, cur);
            let fp = format!(
                "koin_dsl:{}:{}:{}",
                callee_name,
                crate::id::pct_enc(d.type_arg.as_deref().unwrap_or("*")),
                crate::id::pct_enc(current_scope.unwrap_or("root"))
            );
            let dup_idx = self.next_dup_index(&fp);
            let owner_key = format!("{}#{fp}#{dup_idx}", self.module.symbol);
            self.out.meta_annotations.push(make_meta(
                META_KOIN_CUSTOM_DSL,
                vec![owner_key.clone(), callee_name.to_string()],
                span,
            ));
            if let Some(vargs) = d.value_args_node {
                if vargs.kind() == "parenthesized_expression" {
                    if let Some(lam) = find_first_lambda_literal(vargs) {
                        self.extract_requests(lam, &owner_key, callee_name);
                    }
                } else {
                    for va in children_of_kind(vargs, "value_argument") {
                        if let Some(lam) = find_first_lambda_literal(va) {
                            self.extract_requests(lam, &owner_key, callee_name);
                        }
                    }
                }
            }
            self.order += 1;
            return;
        }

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
                if !is_ignored_koin_stmt_helper(callee_name) {
                    let span = node_span(self.file.syntax, cur);
                    let mut raw_qualifier = options.qualifier.clone();
                    let mut declared_override_raw = options.declared_override;
                    if let Some(vargs) = d.value_args_node {
                        if raw_qualifier.is_none() {
                            raw_qualifier = extract_koin_qualifier_from_vargs(self.file, vargs);
                        }
                        if declared_override_raw.is_none() {
                            declared_override_raw =
                                extract_override_from_vargs(self.file.syntax, vargs, source).0;
                        }
                    }
                    let req_start = self.out.requests.len();
                    let req_owner_key = format!(
                        "{}#custom_call#{}",
                        self.module.symbol, self.order
                    );
                    if let Some(lam) = d.lambda_literal {
                        self.extract_requests(lam, &req_owner_key, callee_name);
                    }
                    let requests = self.out.requests.split_off(req_start);
                    self.out.custom_calls.push(DiRawCustomCall {
                        owner_module_symbol: self.module.symbol.clone(),
                        callee: callee_name.to_string(),
                        type_arg: d.type_arg.clone(),
                        type_args: d.type_args.clone(),
                        secondary_types: options.secondary_types,
                        raw_qualifier,
                        declared_override_raw,
                        requests,
                        koin_scope_raw: current_scope.map(str::to_string),
                        source_order: self.order,
                        span,
                    });
                    self.order += 1;
                }
                return;
            }
        };

        self.emit_standard_binding(cur, d, options, current_scope, lifetime, is_of_builder);
    }

    fn emit_standard_binding(
        &mut self,
        cur: Node<'_>,
        d: DecomposedCall<'_>,
        mut options: BindingOptions,
        current_scope: Option<&str>,
        lifetime: Lifetime,
        is_of_builder: bool,
    ) {
        let source = self.file.source;
        let callee_name = d.callee_name.as_str();
        let span = node_span(self.file.syntax, cur);

        options.qualifier = d
            .value_args_node
            .and_then(|va| extract_koin_qualifier_from_vargs(self.file, va))
            .or(options.qualifier);
        let (varg_override, dynamic_override_span) = d
            .value_args_node
            .map(|va| extract_override_from_vargs(self.file.syntax, va, source))
            .unwrap_or((None, None));
        if let Some(dyn_span) = dynamic_override_span {
            self.emit_custom_dsl_at_span(dyn_span, "dynamic_override", current_scope);
        }
        options.declared_override = varg_override.or(options.declared_override);

        if is_of_builder && let Some(opt_lambda) = d.lambda_literal {
            let unsupported_opts = parse_with_options_lambda(self.file, opt_lambda, &mut options);
            for (label, opt_span) in unsupported_opts {
                self.emit_custom_dsl_at_span(opt_span, &label, current_scope);
            }
        }

        // Builder-specific extraction runs BEFORE shared registration identity & emission.
        let (primary_type, tail_opt) = if is_of_builder {
            let callable_ref = d
                .value_args_node
                .and_then(|va| extract_callable_ref_from_vargs(va, source))
                .unwrap_or_else(|| "<unresolved>".to_string());
            (callable_ref, None)
        } else {
            // Always classify lambda tail even when an explicit primary type exists so
            // forwarding, property-projection, and conditional metadata are still emitted.
            let tail = d
                .lambda_literal
                .map(|lam| classify_koin_tail(self.file, lam));
            let explicit = d.type_arg;
            let primary_is_heuristic = explicit.is_none();
            let primary = explicit
                .or_else(|| tail.as_ref().and_then(|t| t.inferred_type.clone()))
                .unwrap_or_else(|| "<unresolved>".to_string());
            (primary, Some((primary_is_heuristic, tail.unwrap_or_default())))
        };

        // Closed-grammar identity matches constructor-DSL builders (`singleOf`, etc.) —
        // independent of lambda body edits. Unambiguous percent-encoded fields prevent
        // delimiter collisions across qualifiers/scopes.
        let fp = format!(
            "{callee_name}:{}:{}:{}:{}",
            crate::id::pct_enc(&primary_type),
            crate::id::pct_enc(options.qualifier.as_deref().unwrap_or("none")),
            crate::id::pct_enc(current_scope.unwrap_or("root")),
            options
                .secondary_types
                .iter()
                .map(|s| crate::id::pct_enc(s))
                .collect::<Vec<_>>()
                .join(",")
        );
        let dup_idx = self.next_dup_index(&fp);
        let decl_sig = format!("{fp}#{dup_idx}");
        let reg_key = format!("{}#{decl_sig}", self.module.symbol);

        if self
            .file
            .syntax
            .intersects_error(cur.start_byte(), cur.end_byte())
        {
            self.out
                .meta_annotations
                .push(make_meta(META_SYNTAX_ERROR, vec![reg_key.clone()], span));
        }

        if let Some((primary_is_heuristic, tail)) = tail_opt {
            if primary_is_heuristic {
                self.out.meta_annotations.push(make_meta(
                    META_KOIN_BINDING_PRIMARY_HEURISTIC,
                    vec![reg_key.clone()],
                    span,
                ));
            }
            if tail.forwarding {
                self.out.meta_annotations.push(make_meta(
                    META_FORWARDING_FACTORY,
                    vec![reg_key.clone()],
                    span,
                ));
            }
            if tail.property_projection {
                self.out.meta_annotations.push(make_meta(
                    META_PROPERTY_PROJECTION,
                    vec![reg_key.clone()],
                    span,
                ));
            }
            if tail.conditional || tail.candidates.len() > 1 {
                let mut args = vec![reg_key.clone()];
                args.extend(tail.candidates);
                self.out
                    .meta_annotations
                    .push(make_meta(META_CONDITIONAL_RETURN, args, span));
            }
            self.out.meta_annotations.push(make_meta(
                META_KOIN_IMPL_EXPR_KIND,
                vec![reg_key.clone(), tail.expression_kind.to_string()],
                span,
            ));
            if let Some(lam) = d.lambda_literal {
                self.extract_requests(lam, &reg_key, callee_name);
            }
        } else {
            self.out.meta_annotations.push(make_meta(
                META_DEFERRED_CALLABLE,
                vec![reg_key.clone(), primary_type.clone()],
                span,
            ));
            self.out.meta_annotations.push(make_meta(
                META_KOIN_BINDING_PRIMARY_HEURISTIC,
                vec![reg_key.clone()],
                span,
            ));
        }

        let mut exposures = vec![DiRawExposureFact {
            declared_type: primary_type,
            is_primary: true,
            raw_qualifier: options.qualifier.clone(),
            span,
        }];
        for sec in options.secondary_types {
            exposures.push(DiRawExposureFact {
                declared_type: sec,
                is_primary: false,
                raw_qualifier: options.qualifier.clone(),
                span,
            });
        }

        self.out.bindings.push(DiRawBindingFact {
            family: BindingFamily::Koin,
            origin_tag: OriginTag::Koin,
            owner_symbol: Some(self.module.symbol.clone()),
            decl_signature: decl_sig,
            binding_kind: format!("koin_{callee_name}"),
            lifetime: Some(lifetime),
            scope_label: Some(callee_name.to_string()),
            koin_scope_raw: current_scope.map(|s| s.to_string()),
            multibinding_kind: None,
            source_order: Some(self.order),
            declared_override_raw: options.declared_override,
            exposures,
            alias_target: None,
            alias_qualifier_raw: None,
            contributes_to: Vec::new(),
            replaces: Vec::new(),
            span,
        });
        self.order += 1;
    }

    fn emit_custom_dsl(
        &mut self,
        node: Node<'_>,
        label: &str,
        type_arg: Option<&str>,
        current_scope: Option<&str>,
    ) {
        let span = node_span(self.file.syntax, node);
        if self.out.meta_annotations.iter().any(|m| {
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
        let dup_idx = self.next_dup_index(&fp);
        let owner_key = format!("{}#{fp}#{dup_idx}", self.module.symbol);
        self.out.meta_annotations.push(make_meta(
            META_KOIN_CUSTOM_DSL,
            vec![owner_key, label.to_string()],
            span,
        ));
    }

    // Unlike `emit_custom_dsl`, span-based emission intentionally does NOT deduplicate and keeps
    // a literal `*` placeholder (NOT `pct_enc("*") = "%2A"`) to preserve existing identity strings.
    fn emit_custom_dsl_at_span(
        &mut self,
        span: Span,
        label: &str,
        current_scope: Option<&str>,
    ) {
        let fp = format!(
            "koin_dsl:{}:*:{}",
            crate::id::pct_enc(label),
            crate::id::pct_enc(current_scope.unwrap_or("root"))
        );
        let dup_idx = self.next_dup_index(&fp);
        let owner_key = format!("{}#{fp}#{dup_idx}", self.module.symbol);
        self.out.meta_annotations.push(make_meta(
            META_KOIN_CUSTOM_DSL,
            vec![owner_key, label.to_string()],
            span,
        ));
    }

    fn extract_requests(&mut self, lambda: Node<'_>, owner_key: &str, builder_label: &str) {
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
            self.walk_expr(ch, owner_key, scope, None);
        }
    }

    fn walk_expr<'tree>(
        &mut self,
        root_node: Node<'tree>,
        owner_key: &str,
        initial_scope: ReceiverScope<'_>,
        initial_param_hint: Option<&'src str>,
    ) {
        let source = self.file.source;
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
                    if let Some((mname, req_type, raw_qual)) =
                        decompose_binary_lookup(self.file, node)
                    {
                        self.out.requests.push(DiRawRequestFact {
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
                            span: node_span(self.file.syntax, node),
                        });
                        continue;
                    }
                }
                "call_expression" => {
                    let Some(callee) = node.named_child(0) else {
                        continue;
                    };
                    let (recv_ok, method_name) =
                        classify_koin_call_receiver(callee, source, scope);

                    if recv_ok {
                        match method_name.as_str() {
                            "get" | "getOrNull" | "getAll" | "inject" => {
                                let req_type = extract_type_arg_first(node, source)
                                    .unwrap_or_else(|| "<untyped>".to_string());
                                let raw_qual = extract_first_lookup_qualifier(self.file, node);
                                let is_collection = method_name == "getAll";
                                let is_optional_lookup = method_name == "getOrNull";
                                let request_kind = if method_name == "inject" {
                                    RequestKind::Lazy
                                } else {
                                    RequestKind::Direct
                                };
                                self.out.requests.push(DiRawRequestFact {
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
                                    span: node_span(self.file.syntax, node),
                                });
                            }
                            "androidContext" | "androidApplication" => {
                                let explicit = if method_name == "androidContext" {
                                    self.file.explicit_android_context_import
                                } else {
                                    self.file.explicit_android_app_import
                                };
                                let ty = if method_name == "androidContext" {
                                    "android.content.Context"
                                } else {
                                    "android.app.Application"
                                };
                                self.out.requests.push(DiRawRequestFact {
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
                                    span: node_span(self.file.syntax, node),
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
}

struct DecomposedCall<'a> {
    callee_name: String,
    type_arg: Option<String>,
    type_args: Vec<String>,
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
        let mut type_args = extract_type_args_all(first, source);
        if type_args.is_empty() {
            type_args = extract_type_args_all(call_node, source);
        }
        let type_arg = type_args.first().cloned();
        let value_args_node = first_child_of_kind(first, "value_arguments")
            .or_else(|| first_child_of_kind(call_node, "value_arguments"));
        let lambda_literal = outer_lambda.or_else(|| {
            first_child_of_kind(first, "annotated_lambda")
                .and_then(|al| first_child_of_kind(al, "lambda_literal"))
        });
        return Some(DecomposedCall {
            callee_name,
            type_arg,
            type_args,
            value_args_node,
            lambda_literal,
        });
    }

    let callee_name = node_text(first, source).trim().to_string();
    let type_args = extract_type_args_all(call_node, source);
    let type_arg = type_args.first().cloned();
    let value_args_node = first_child_of_kind(call_node, "value_arguments");
    Some(DecomposedCall {
        callee_name,
        type_arg,
        type_args,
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
    let raw_targs = combined
        .rfind('>')
        .map(|gt| &combined[..gt])
        .filter(|t| !t.trim().is_empty())?;
    let mut type_args = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in raw_targs.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let seg = clean_type_text(&raw_targs[start..i]);
                if !seg.is_empty() {
                    type_args.push(seg);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let last_seg = clean_type_text(&raw_targs[start..]);
    if !last_seg.is_empty() {
        type_args.push(last_seg);
    }
    let type_arg = type_args.first().cloned()?;

    Some(DecomposedCall {
        callee_name: callee_name.to_string(),
        type_arg: Some(type_arg),
        type_args,
        value_args_node,
        lambda_literal,
    })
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

fn split_infix<'a>(node: Node<'a>, source: &str) -> Option<(Node<'a>, String, Node<'a>)> {
    let mut named = Vec::new();
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.is_named() && !crate::di::kotlin_ast::is_kotlin_comment(ch) {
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
    lambda: Node<'_>,
    options: &mut BindingOptions,
) -> Vec<(String, Span)> {
    let source = ctx.source;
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
                        options.secondary_types.push(t);
                    } else if let Some(vargs) = first_child_of_kind(stmt, "value_arguments") {
                        for va in children_of_kind(vargs, "value_argument") {
                            if let Some(k) = parse_kclass_ref(node_text(va, source)) {
                                options.secondary_types.push(k);
                            } else {
                                unsupported.push((
                                    "bind_unsupported_operand".to_string(),
                                    node_span(ctx.syntax, stmt),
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
                            options.secondary_types.extend(parsed);
                            if has_unsupported {
                                unsupported.push((
                                    "binds_unsupported_operand".to_string(),
                                    node_span(ctx.syntax, stmt),
                                ));
                            }
                        }
                    }
                }
                "named" | "qualifier" | "TypeQualifier" | "StringQualifier" => {
                    options.qualifier = Some(parse_qualifier_call_expr(ctx, stmt));
                }
                "override" => {
                    options.declared_override = Some(true);
                }
                "createdAtStart" | "onClose" => {}
                other => {
                    unsupported.push((
                        format!("with_options:{other}"),
                        node_span(ctx.syntax, stmt),
                    ));
                }
            }
        } else if stmt.kind() == "assignment" {
            let txt = node_text(stmt, source);
            if let Some((lhs, rhs)) = txt.split_once('=') {
                let lhs = lhs.trim();
                let rhs = rhs.trim();
                if lhs == "qualifier" {
                    if rhs == "null" {
                        options.qualifier = None;
                    } else {
                        options.qualifier = Some(parse_raw_qualifier_text(ctx, rhs));
                    }
                } else if lhs == "secondaryTypes" {
                    let (parsed, has_unsupported) = parse_kclass_list_arg_checked(rhs);
                    options.secondary_types.extend(parsed);
                    if has_unsupported {
                        unsupported.push((
                            "secondary_types_unsupported_operand".to_string(),
                            node_span(ctx.syntax, stmt),
                        ));
                    }
                } else if lhs == "override" {
                    if rhs == "true" {
                        options.declared_override = Some(true);
                    } else if rhs == "false" {
                        options.declared_override = Some(false);
                    } else {
                        unsupported.push((
                            "dynamic_override".to_string(),
                            node_span(ctx.syntax, stmt),
                        ));
                    }
                }
            }
        }
    }
    unsupported
}

fn extract_type_arg_first(call_node: Node<'_>, source: &str) -> Option<String> {
    extract_type_args_all(call_node, source).into_iter().next()
}

fn extract_type_args_all(call_node: Node<'_>, source: &str) -> Vec<String> {
    let Some(targs) = first_child_of_kind(call_node, "type_arguments") else {
        return Vec::new();
    };
    children_of_kind(targs, "type_projection")
        .into_iter()
        .map(|tp| clean_type_text(node_text(tp, source)))
        .collect()
}

fn extract_callable_ref_from_vargs(vargs: Node<'_>, source: &str) -> Option<String> {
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

fn extract_koin_qualifier_from_vargs(ctx: &KoinFileCtx<'_>, vargs: Node<'_>) -> Option<String> {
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
                return Some(format!("{QUAL_NAMED_DYNAMIC_PREFIX}{raw}"));
            }
        }
    }
    None
}

fn parse_qualifier_call_expr(ctx: &KoinFileCtx<'_>, call: Node<'_>) -> String {
    let source = ctx.source;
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
            return parse_qualifier_value_token(ctx, val);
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
        .or_else(|| trimmed.strip_prefix("TypeQualifier("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let val = inner.trim();
        if let Some(lit) = parse_simple_string_arg(val) {
            return format!("{QUAL_NAMED_STR_PREFIX}{lit}");
        }
        return parse_qualifier_value_token(ctx, val);
    }
    if let Some(inner) = trimmed
        .strip_prefix("named<")
        .or_else(|| trimmed.strip_prefix("qualifier<"))
        .and_then(|s| s.strip_suffix(">()"))
    {
        return format!("{QUAL_NAMED_TYPE_PREFIX}{}", inner.trim());
    }
    if let Some(k) = parse_kclass_ref(trimmed) {
        return format!("{QUAL_NAMED_TYPE_PREFIX}{k}");
    }
    format!("{QUAL_NAMED_DYNAMIC_PREFIX}{trimmed}")
}

fn parse_qualifier_value_token(ctx: &KoinFileCtx<'_>, val: &str) -> String {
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
        .next()
        .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && val
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && val.chars().any(|c| c.is_ascii_uppercase())
    {
        return format!("{QUAL_NAMED_CONST_PREFIX}{val}");
    }
    format!("{QUAL_NAMED_DYNAMIC_PREFIX}{val}")
}

/// Shared decoder for `tree-sitter-kotlin-ng-1.1.0`'s `binary_expression` parse of
/// `get<Api>(remote)` (identifier argument inside generic lookup call).
fn decompose_binary_lookup(
    ctx: &KoinFileCtx<'_>,
    node: Node<'_>,
) -> Option<(&'static str, String, Option<String>)> {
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
    let raw_qual = if inner_arg.is_empty() || matches!(inner_arg, "true" | "false" | "null") {
        None
    } else {
        Some(parse_raw_qualifier_text(ctx, inner_arg))
    };
    Some((mname, req_type, raw_qual))
}

/// Classifies the tail expression of a Koin factory lambda.
///
/// - `single<I> { get<Impl>() }` -> forwarding factory (`forwarding = true`, NOT `@Binds`).
/// - `single<Api> { get<RemoteApi>(remote) }` -> forwarding factory via `decompose_binary_lookup`.
/// - `single<Boolean> { get<PlatformConfigProvider>().isDebug }` -> property projection (`property_projection = true`, NOT forwarding!).
/// - `single { DefaultFoo(get()) }` -> inferred constructor `DefaultFoo` (Heuristic).
/// - `single { if (cond) LogLevel.VERBOSE else LogLevel.DEBUG }` -> conditional return candidates (`LogLevel.VERBOSE`, `LogLevel.DEBUG`).
fn classify_koin_tail(ctx: &KoinFileCtx<'_>, lambda: Node<'_>) -> LambdaTail {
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
            "if_expression" => {
                out.conditional = true;
                if is_root {
                    out.expression_kind = "conditional_if";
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
                out.conditional = true;
                if is_root {
                    out.expression_kind = "conditional_when";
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
            let label = first_child_of_kind(recv, "identifier")
                .map(|id| node_text(id, source).trim());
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

fn extract_first_lookup_qualifier(ctx: &KoinFileCtx<'_>, call: Node<'_>) -> Option<String> {
    let vargs = first_child_of_kind(call, "value_arguments")?;
    extract_koin_qualifier_from_vargs(ctx, vargs)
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

fn extract_clean_ref_chain(node: Node<'_>, source: &str) -> Option<String> {
    let mut cur = node;
    let mut segments = Vec::new();
    loop {
        match cur.kind() {
            "identifier" | "simple_identifier" => {
                let txt = node_text(cur, source).trim();
                if txt.is_empty() {
                    return None;
                }
                segments.push(txt.to_string());
                break;
            }
            "navigation_expression" => {
                let mut named = Vec::new();
                let mut c = cur.walk();
                for ch in cur.children(&mut c) {
                    if ch.is_named() && !crate::di::kotlin_ast::is_kotlin_comment(ch) {
                        named.push(ch);
                    }
                }
                if named.len() != 2 {
                    return None;
                }
                let rhs = named[1];
                if !matches!(rhs.kind(), "identifier" | "simple_identifier") {
                    return None;
                }
                let rhs_txt = node_text(rhs, source).trim();
                if rhs_txt.is_empty() {
                    return None;
                }
                segments.push(rhs_txt.to_string());
                cur = named[0];
            }
            _ => return None,
        }
    }
    segments.reverse();
    (!segments.is_empty()).then(|| segments.join("."))
}

fn collect_koin_include_refs(expr: Node<'_>, source: &str, out: &mut Vec<String>) {
    let mut cur = expr;
    loop {
        match cur.kind() {
            "parenthesized_expression" => {
                let mut c = cur.walk();
                let inner = cur
                    .children(&mut c)
                    .find(|ch| ch.is_named() && !crate::di::kotlin_ast::is_kotlin_comment(*ch));
                if let Some(next) = inner {
                    cur = next;
                } else {
                    return;
                }
            }
            "prefix_expression" => {
                let txt = node_text(cur, source).trim();
                if txt.starts_with('*') {
                    let mut c = cur.walk();
                    if let Some(inner) = cur
                        .children(&mut c)
                        .find(|ch| ch.is_named() && !crate::di::kotlin_ast::is_kotlin_comment(*ch))
                    {
                        cur = inner;
                        continue;
                    }
                }
                break;
            }
            _ => break,
        }
    }

    match cur.kind() {
        "call_expression" => {
            if let Some(callee) = cur.named_child(0)
                && let Some(ref_chain) = extract_clean_ref_chain(callee, source)
            {
                let (is_collection_factory, is_valid_collection_recv) =
                    match ref_chain.rsplit_once('.') {
                        Some((recv, short)) => (
                            matches!(short, "listOf" | "arrayOf" | "mutableListOf"),
                            recv == "kotlin.collections",
                        ),
                        None => (
                            matches!(ref_chain.as_str(), "listOf" | "arrayOf" | "mutableListOf"),
                            true,
                        ),
                    };
                if is_collection_factory && is_valid_collection_recv {
                    if let Some(vargs) = first_child_of_kind(cur, "value_arguments") {
                        for va in children_of_kind(vargs, "value_argument") {
                            let (_, arg_expr) =
                                crate::di::kotlin_ast::split_value_arg(va, source);
                            if let Some(ae) = arg_expr {
                                collect_koin_include_refs(ae, source, out);
                            }
                        }
                    }
                    return;
                }
                out.push(ref_chain);
            } else {
                let raw = node_text(cur, source).trim();
                if !raw.is_empty() {
                    out.push(raw.to_string());
                }
            }
        }
        "identifier" | "simple_identifier" | "navigation_expression" => {
            if let Some(ref_chain) = extract_clean_ref_chain(cur, source) {
                out.push(ref_chain);
            } else {
                let raw = node_text(cur, source).trim();
                if !raw.is_empty() {
                    out.push(raw.to_string());
                }
            }
        }
        _ => {
            let raw = node_text(cur, source).trim();
            if !raw.is_empty() {
                out.push(raw.to_string());
            }
        }
    }
}
