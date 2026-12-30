//! Koin module DSL body walking, `scope`/`includes`/`withOptions`/`bind`/`binds`, and standard bindings.

use std::collections::BTreeMap;

use tree_sitter::Node;

use super::requests::{
    classify_koin_tail, extract_callable_ref_from_vargs, extract_koin_qualifier_from_vargs,
    extract_override_from_vargs, extract_requests, extract_type_arg_first, extract_type_args_all,
    parse_qualifier_call_expr, parse_raw_qualifier_text,
};
use super::{KoinExtractResult, KoinFileCtx};
use crate::di::kotlin_ast::{
    children_of_kind, clean_type_text, first_child_of_kind, is_kotlin_comment,
    parse_kclass_list_arg_checked, parse_kclass_ref, split_named_arg, split_value_arg,
};
use crate::di::types::{node_span, node_text};
use crate::id::pct_enc;
use crate::model::di::{
    BindingFamily, DiBindingKind, DiRawBindingFact, DiRawCustomCall, DiRawDiag, DiRawExposureFact,
    DiRawKoinScope, DiRawModuleFact, DiRawQualifier, Lifetime, OriginTag,
};
use crate::provenance::{DiagnosticSeverity, ReasonCode, Span};

pub(super) enum KoinBodyWork<'tree> {
    EnterContainer(Node<'tree>, Option<DiRawKoinScope>),
    Stmt(Node<'tree>),
    ExitScope,
}

#[derive(Default)]
struct BindingOptions {
    secondary_types: Vec<String>,
    qualifier: Option<DiRawQualifier>,
    declared_override: Option<bool>,
}

struct DecomposedCall<'a> {
    callee_name: String,
    type_arg: Option<String>,
    type_args: Vec<String>,
    value_args_node: Option<Node<'a>>,
    lambda_literal: Option<Node<'a>>,
}

pub(super) struct KoinModule<'a, 'src> {
    pub file: &'a KoinFileCtx<'src>,
    pub module: DiRawModuleFact,
    pub order: u32,
    fingerprints: BTreeMap<String, usize>,
    pub out: &'a mut KoinExtractResult,
}

impl<'a, 'src> KoinModule<'a, 'src> {
    pub(super) fn new(
        file: &'a KoinFileCtx<'src>,
        module: DiRawModuleFact,
        out: &'a mut KoinExtractResult,
    ) -> Self {
        Self {
            file,
            module,
            order: 0,
            fingerprints: BTreeMap::new(),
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

    pub(super) fn walk<'tree>(&mut self, root_container: Node<'tree>) {
        self.walk_with_scope(root_container, None);
    }

    pub(super) fn walk_with_scope<'tree>(
        &mut self,
        root_container: Node<'tree>,
        initial_scope: Option<DiRawKoinScope>,
    ) {
        let work = vec![KoinBodyWork::EnterContainer(root_container, initial_scope)];
        self.run_work_loop(Vec::new(), work);
    }

    pub(super) fn walk_expr_body_with_scope<'tree>(
        &mut self,
        rhs: Node<'tree>,
        initial_scope: Option<DiRawKoinScope>,
    ) {
        let work = vec![KoinBodyWork::Stmt(rhs)];
        self.run_work_loop(vec![initial_scope], work);
    }

    fn run_work_loop<'tree>(
        &mut self,
        mut scope_stack: Vec<Option<DiRawKoinScope>>,
        mut work: Vec<KoinBodyWork<'tree>>,
    ) {
        // Single LIFO work stack + scope stack preserves exact DFS `source_order` across nested
        // `scope<S> { ... }` bodies and `ScopeDSL` expression bodies.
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
                        if !ch.is_named()
                            || ch.kind() == "lambda_parameters"
                            || is_kotlin_comment(ch)
                        {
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
                    let current_scope = scope_stack.last().expect("active scope exists").clone();
                    self.parse_chain(stmt, current_scope.as_ref(), &mut work);
                }
            }
        }
    }

    fn parse_chain<'tree>(
        &mut self,
        expr: Node<'tree>,
        current_scope: Option<&DiRawKoinScope>,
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
                                first_child_of_kind(cur, "value_arguments")
                                    .and_then(find_first_lambda_literal)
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
        current_scope: Option<&DiRawKoinScope>,
        work: &mut Vec<KoinBodyWork<'tree>>,
    ) {
        let source = self.file.source;
        let callee_name = d.callee_name.as_str();

        // `includes(a, b, ...)` — inspect AST nodes directly instead of splitting raw text on `=`.
        if callee_name == "includes" {
            if let Some(vargs) = d.value_args_node {
                for va in children_of_kind(vargs, "value_argument") {
                    let (_, expr_opt) = split_value_arg(va, source);
                    if let Some(expr) = expr_opt {
                        collect_koin_include_refs(expr, source, &mut self.module.includes);
                    }
                }
            }
            return;
        }

        // `scope<S> { ... }` or `scope(named(...)) { ... }`
        if callee_name == "scope" {
            let scope_qual = d.type_arg.map(DiRawQualifier::Type).or_else(|| {
                d.value_args_node
                    .and_then(|va| extract_koin_qualifier_from_vargs(self.file, va))
            });
            if let Some(lambda) = d.lambda_literal {
                let scope_val =
                    scope_qual.map_or(DiRawKoinScope::Unknown, DiRawKoinScope::Qualifier);
                work.push(KoinBodyWork::EnterContainer(lambda, Some(scope_val)));
            }
            return;
        }

        // Custom `Module` DSL helpers like `singleListOf<T>(...)` / `factoryListOf<T>(...)`.
        // Emit unsupported-DSL metadata and preserve inner lambda requests WITHOUT fabricating an
        // unqualified `List<T>` exposure (helpers apply their own `defaultListQualifier<T>()`).
        if matches!(callee_name, "singleListOf" | "factoryListOf") {
            let span = node_span(self.file.syntax, cur);
            let scope_fp =
                current_scope.map_or_else(|| "root".to_string(), DiRawKoinScope::fingerprint_part);
            let fp = format!(
                "koin_dsl:{}:{}:{}",
                callee_name,
                pct_enc(d.type_arg.as_deref().unwrap_or("*")),
                pct_enc(&scope_fp)
            );
            let dup_idx = self.next_dup_index(&fp);
            let owner_key = format!("{}#{fp}#{dup_idx}", self.module.symbol);
            self.out.diags.push(DiRawDiag {
                reason_code: ReasonCode::UnsupportedDsl,
                severity: DiagnosticSeverity::Info,
                message_key: "koin_custom_dsl".to_string(),
                owner_symbol: owner_key.clone(),
                params: BTreeMap::from([("dsl".to_string(), callee_name.to_string())]),
                span,
            });
            if let Some(vargs) = d.value_args_node {
                if vargs.kind() == "parenthesized_expression" {
                    if let Some(lam) = find_first_lambda_literal(vargs) {
                        extract_requests(self.file, lam, &owner_key, callee_name, self.out);
                    }
                } else {
                    for va in children_of_kind(vargs, "value_argument") {
                        if let Some(lam) = find_first_lambda_literal(va) {
                            extract_requests(self.file, lam, &owner_key, callee_name, self.out);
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
                    let mut qualifier = options.qualifier.clone();
                    let mut declared_override_raw = options.declared_override;
                    if let Some(vargs) = d.value_args_node {
                        if qualifier.is_none() {
                            qualifier = extract_koin_qualifier_from_vargs(self.file, vargs);
                        }
                        if declared_override_raw.is_none() {
                            declared_override_raw =
                                extract_override_from_vargs(self.file.syntax, vargs, source).0;
                        }
                    }
                    let req_start = self.out.requests.len();
                    let req_owner_key =
                        format!("{}#custom_call#{}", self.module.symbol, self.order);
                    if let Some(lam) = d.lambda_literal {
                        extract_requests(self.file, lam, &req_owner_key, callee_name, self.out);
                    }
                    let requests = self.out.requests.split_off(req_start);
                    self.out.custom_calls.push(DiRawCustomCall {
                        owner_module_symbol: self.module.symbol.clone(),
                        callee: callee_name.to_string(),
                        type_arg: d.type_arg.clone(),
                        type_args: d.type_args.clone(),
                        secondary_types: options.secondary_types,
                        qualifier,
                        declared_override_raw,
                        requests,
                        koin_scope: current_scope.cloned(),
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
        current_scope: Option<&DiRawKoinScope>,
        lifetime: Lifetime,
        is_of_builder: bool,
    ) {
        let source = self.file.source;
        let callee_name = d.callee_name.as_str();
        let binding_kind = DiBindingKind::from_koin_callee(callee_name)
            .expect("standard Koin builder callee maps to DiBindingKind");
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
        let qual_fp = options
            .qualifier
            .as_ref()
            .map_or_else(|| "none".to_string(), DiRawQualifier::fingerprint_part);
        let scope_fp =
            current_scope.map_or_else(|| "root".to_string(), DiRawKoinScope::fingerprint_part);
        let fp = format!(
            "{callee_name}:{}:{}:{}:{}",
            pct_enc(&primary_type),
            pct_enc(&qual_fp),
            pct_enc(&scope_fp),
            options
                .secondary_types
                .iter()
                .map(|s| pct_enc(s))
                .collect::<Vec<_>>()
                .join(",")
        );
        let dup_idx = self.next_dup_index(&fp);
        let decl_sig = format!("{fp}#{dup_idx}");
        let reg_key = format!("{}#{decl_sig}", self.module.symbol);

        let has_syntax_error = self
            .file
            .syntax
            .intersects_error(cur.start_byte(), cur.end_byte());

        let (
            is_primary_heuristic,
            is_deferred_callable,
            is_forwarding_factory,
            is_property_projection,
            is_conditional,
            conditional_candidates,
            impl_expr_kind,
        ) = if let Some((primary_is_heuristic, tail)) = tail_opt {
            if let Some(lam) = d.lambda_literal {
                extract_requests(self.file, lam, &reg_key, callee_name, self.out);
            }
            let is_cond = tail.conditional || tail.candidates.len() > 1;
            let cands = if is_cond { tail.candidates } else { Vec::new() };
            (
                primary_is_heuristic,
                false,
                tail.forwarding,
                tail.property_projection,
                is_cond,
                cands,
                Some(tail.expression_kind.to_string()),
            )
        } else {
            (
                true,
                true,
                false,
                false,
                false,
                Vec::new(),
                Some("callable_ref".to_string()),
            )
        };

        let mut exposures = vec![DiRawExposureFact {
            declared_type: primary_type,
            is_primary: true,
            qualifier: options.qualifier.clone(),
            span,
        }];
        for sec in options.secondary_types {
            exposures.push(DiRawExposureFact {
                declared_type: sec,
                is_primary: false,
                qualifier: options.qualifier.clone(),
                span,
            });
        }

        self.out.bindings.push(DiRawBindingFact {
            family: BindingFamily::Koin,
            origin_tag: OriginTag::Koin,
            owner_symbol: Some(self.module.symbol.clone()),
            decl_signature: decl_sig,
            binding_kind,
            lifetime: Some(lifetime),
            scope_label: Some(callee_name.to_string()),
            koin_scope: current_scope.cloned(),
            multibinding_kind: None,
            source_order: Some(self.order),
            declared_override_raw: options.declared_override,
            exposures,
            alias_target: None,
            alias_qualifier: None,
            contributes_to: Vec::new(),
            replaces: Vec::new(),
            type_params: Vec::new(),
            has_syntax_error,
            is_primary_heuristic,
            is_deferred_callable,
            is_forwarding_factory,
            is_property_projection,
            is_conditional,
            conditional_candidates,
            impl_expr_kind,
            map_key: None,
            unresolved_annotations: Vec::new(),
            has_non_null_vararg: false,
            span,
        });
        self.order += 1;
    }

    fn emit_custom_dsl(
        &mut self,
        node: Node<'_>,
        label: &str,
        type_arg: Option<&str>,
        current_scope: Option<&DiRawKoinScope>,
    ) {
        let span = node_span(self.file.syntax, node);
        if self.out.diags.iter().any(|d| {
            d.message_key == "koin_custom_dsl"
                && d.span.line() == span.line()
                && d.span.col() == span.col()
                && d.params.get("dsl").map(String::as_str) == Some(label)
        }) {
            return;
        }
        let scope_fp =
            current_scope.map_or_else(|| "root".to_string(), DiRawKoinScope::fingerprint_part);
        let fp = format!(
            "koin_dsl:{}:{}:{}",
            pct_enc(label),
            pct_enc(type_arg.unwrap_or("*")),
            pct_enc(&scope_fp)
        );
        let dup_idx = self.next_dup_index(&fp);
        let owner_key = format!("{}#{fp}#{dup_idx}", self.module.symbol);
        self.out.diags.push(DiRawDiag {
            reason_code: ReasonCode::UnsupportedDsl,
            severity: DiagnosticSeverity::Info,
            message_key: "koin_custom_dsl".to_string(),
            owner_symbol: owner_key,
            params: BTreeMap::from([("dsl".to_string(), label.to_string())]),
            span,
        });
    }

    // Unlike `emit_custom_dsl`, span-based emission intentionally does NOT deduplicate and keeps
    // a literal `*` placeholder (NOT `pct_enc("*") = "%2A"`) to preserve existing identity strings.
    fn emit_custom_dsl_at_span(
        &mut self,
        span: Span,
        label: &str,
        current_scope: Option<&DiRawKoinScope>,
    ) {
        let scope_fp =
            current_scope.map_or_else(|| "root".to_string(), DiRawKoinScope::fingerprint_part);
        let fp = format!(
            "koin_dsl:{}:*:{}",
            pct_enc(label),
            pct_enc(&scope_fp)
        );
        let dup_idx = self.next_dup_index(&fp);
        let owner_key = format!("{}#{fp}#{dup_idx}", self.module.symbol);
        self.out.diags.push(DiRawDiag {
            reason_code: ReasonCode::UnsupportedDsl,
            severity: DiagnosticSeverity::Info,
            message_key: "koin_custom_dsl".to_string(),
            owner_symbol: owner_key,
            params: BTreeMap::from([("dsl".to_string(), label.to_string())]),
            span,
        });
    }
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
        if ch.is_named() && !is_kotlin_comment(ch) {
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
            if let Some((lhs, rhs)) = split_named_arg(txt.trim()) {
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
                    if ch.is_named() && !is_kotlin_comment(ch) {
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
                    .find(|ch| ch.is_named() && !is_kotlin_comment(*ch));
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
                        .find(|ch| ch.is_named() && !is_kotlin_comment(*ch))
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
                            let (_, arg_expr) = split_value_arg(va, source);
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
