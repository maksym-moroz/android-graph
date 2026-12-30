//! Real `tree-sitter` Groovy AST extractor for `build.gradle`.
//!
//! Handles both parenthesized calls and parenthesis-less command expressions (including multi-arg),
//! single- and double-quoted literals, GString interpolation rejection, map notation, and closures.

use std::collections::BTreeMap;

use tree_sitter::Node;

use crate::contracts::{ExtractionOutput, ParseStatus};
use crate::gradle::ast_util::{
    MAX_CONDITIONAL_DEPTH, StringExpr, call_header_has_error,
    enclosing_has_error, extract_room_schema_dir_from_raw, is_extra_comment_node,
    is_valid_gradle_configuration_name, is_valid_gradle_plugin_id, is_valid_gradle_project_path,
    is_valid_gradle_source_set_name,
    kotlin_assignment_is_plain_eq, make_guard, node_has_error, node_span, node_text, parse_validated_external_coord,
    semantic_named_children, strict_ident_chain,
};
use crate::gradle::build_kts::{is_known_config_callee, safe_target_expr_label};
use crate::gradle::settings::{decompose_groovy_call_with_receiver, groovy_string_literal};
use crate::model::gradle::{
    GradleBuildFileFacts, GradleDependencySite, GradlePluginApplySite, GradleProjectRelationSite,
    GradleRawTargetKind, Guard, GuardBranch, ModifierKind, ProjectRelationKind, TargetRequest,
};
use crate::provenance::{
    Diagnostic, DiagnosticSeverity, LineIndex, ReasonCode, Span,
};
use crate::source::{DeclaredLiteral, DeclaredPathKind, DeclaredPathRef, RepoPath};
use crate::syntax::ParsedSyntax;

/// Extracts [`GradleBuildFileFacts`] from a Groovy DSL (`build.gradle`) AST.
pub fn extract_build_groovy(
    path: &RepoPath,
    source: &str,
    parsed: &ParsedSyntax,
) -> ExtractionOutput<GradleBuildFileFacts> {
    let mut ctx = GroovyBuildExtractor {
        path,
        source,
        parsed,
        line_index: parsed.line_index(),
        facts: GradleBuildFileFacts {
            applied_plugins: Vec::new(),
            dependencies: Vec::new(),
            relations: Vec::new(),
            room_schema_dirs: Vec::new(),
            declared_refs: Vec::new(),
            has_buildscript_deps: false,
            has_constraints_project_ref: false,
            has_cross_project_block: false,
        },
        diagnostics: Vec::new(),
        diag_ord: 0,
    };

    ctx.walk_top_level(parsed.tree().root_node(), &[], false);

    ExtractionOutput {
        parse_status: if parsed.has_errors() {
            ParseStatus::Partial
        } else {
            ParseStatus::Ok
        },
        facts: ctx.facts,
        diagnostics: ctx.diagnostics,
    }
}

struct GroovyBuildExtractor<'a> {
    path: &'a RepoPath,
    source: &'a str,
    parsed: &'a ParsedSyntax,
    line_index: &'a LineIndex,
    facts: GradleBuildFileFacts,
    diagnostics: Vec<Diagnostic>,
    diag_ord: usize,
}

impl<'a> GroovyBuildExtractor<'a> {
    fn emit_diag(
        &mut self,
        reason: ReasonCode,
        severity: DiagnosticSeverity,
        key: &str,
        span: Span,
    ) {
        self.diagnostics.push(Diagnostic::file(
            self.path,
            reason,
            severity,
            key,
            span,
            self.diag_ord,
        ));
        self.diag_ord += 1;
    }

    fn walk_top_level(
        &mut self,
        root_container: Node<'_>,
        initial_guards: &[Guard],
        initial_err: bool,
    ) {
        enum WalkItem<'tree> {
            PopGuard,
            PushGuard(Guard),
            Container { node: Node<'tree>, owner_err: bool },
            Node { node: Node<'tree>, owner_err: bool },
        }

        let mut guards = initial_guards.to_vec();
        let mut stack = vec![WalkItem::Container {
            node: root_container,
            owner_err: initial_err,
        }];

        while let Some(item) = stack.pop() {
            match item {
                WalkItem::PopGuard => {
                    guards.pop();
                }
                WalkItem::PushGuard(guard) => {
                    guards.push(guard);
                }
                WalkItem::Container { node, owner_err } => {
                    let mut cursor = node.walk();
                    let children: Vec<Node<'_>> = node
                        .children(&mut cursor)
                        .filter(|c| c.is_named())
                        .collect();
                    for child in children.into_iter().rev() {
                        stack.push(WalkItem::Node {
                            node: child,
                            owner_err,
                        });
                    }
                }
                WalkItem::Node { node, owner_err } => match node.kind() {
                    "if_statement" => {
                        let branches = self.if_branches(node, &guards, owner_err);
                        for (branch_node, guard, branch_err) in branches.into_iter().rev() {
                            stack.push(WalkItem::PopGuard);
                            stack.push(WalkItem::Node {
                                node: branch_node,
                                owner_err: branch_err,
                            });
                            stack.push(WalkItem::PushGuard(guard));
                        }
                    }
                    "command_chain" | "method_invocation" => {
                        self.handle_top_level_call(node, &guards, owner_err);
                    }
                    "assignment_expression" => {
                        self.handle_assignment(node, &guards, owner_err);
                    }
                    "expression_statement" | "block" | "closure" => {
                        stack.push(WalkItem::Container { node, owner_err });
                    }
                    _ => {}
                },
            }
        }
    }

    fn if_branches<'tree>(
        &mut self,
        node: Node<'tree>,
        outer_guards: &[Guard],
        owner_err: bool,
    ) -> Vec<(Node<'tree>, Guard, bool)> {
        if outer_guards.len() >= MAX_CONDITIONAL_DEPTH {
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                DiagnosticSeverity::Warning,
                "conditional_nesting_limit",
                node_span(node, self.line_index),
            );
            return Vec::new();
        }
        let named = semantic_named_children(node);
        if named.is_empty() {
            return Vec::new();
        }
        let cond = named[0];
        let cond_err = owner_err || node_has_error(cond, self.parsed);
        let mk_guard = |branch| {
            if cond_err {
                Guard {
                    expr_span: node_span(cond, self.line_index),
                    branch,
                    summary: "malformed_condition".to_string(),
                }
            } else {
                make_guard(cond, self.source, self.line_index, branch)
            }
        };
        let mut out = Vec::new();
        if let Some(&then_node) = named.get(1) {
            out.push((then_node, mk_guard(GuardBranch::Then), cond_err));
        }
        if let Some(&else_node) = named.get(2) {
            out.push((else_node, mk_guard(GuardBranch::Else), cond_err));
        }
        out
    }

    fn handle_assignment(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        let named = semantic_named_children(node);
        if named.len() < 2 {
            return;
        }
        let Some(lhs_segs) = strict_ident_chain(named[0], self.source) else {
            return;
        };
        let rhs = named[1];
        if matches!(
            lhs_segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["targetProjectPath"] | ["android", "targetProjectPath"]
        ) {
            let has_err = owner_err || enclosing_has_error(node, self.parsed);
            let is_plain_eq = kotlin_assignment_is_plain_eq(node, self.source);
            let target_path = if has_err || !is_plain_eq {
                None
            } else if let StringExpr::Literal(s) = groovy_string_literal(rhs, self.source)
                && is_valid_gradle_project_path(&s, true)
            {
                Some(s)
            } else {
                None
            };
            self.facts.relations.push(GradleProjectRelationSite {
                kind: ProjectRelationKind::TestTarget,
                target_expr: if target_path.is_some() {
                    "target_project_path".to_string()
                } else {
                    "unresolved_expr".to_string()
                },
                target_path,
                qualifier: None,
                guards: guards.to_vec(),
                span: node_span(node, self.line_index),
            });
        }
    }

    fn handle_top_level_call(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        let (recv_opt, name, args, closure_opt) =
            decompose_groovy_call_with_receiver(node, self.source);
        let span = node_span(node, self.line_index);
        let header_err = owner_err || call_header_has_error(node, self.parsed);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);

        if recv_opt.is_some_and(|r| r != "project") {
            return;
        }

        match name.as_str() {
            "plugins" => {
                if let Some(cl) = closure_opt {
                    self.walk_plugins_block(cl, guards, header_err);
                }
            }
            "dependencies" => {
                if let Some(cl) = closure_opt {
                    self.walk_dependencies_block(cl, guards, header_err);
                }
            }
            "buildscript" => {
                if let Some(cl) = closure_opt
                    && groovy_block_has_bare_call(cl, self.source, "dependencies")
                {
                    self.facts.has_buildscript_deps = true;
                }
            }
            "subprojects" | "allprojects" => {
                if let Some(cl) = closure_opt
                    && groovy_block_has_bare_call(cl, self.source, "dependencies")
                {
                    self.facts.has_cross_project_block = true;
                }
            }
            "afterEvaluate" => {
                if let Some(cl) = closure_opt
                    && groovy_block_has_bare_call(cl, self.source, "dependencies")
                {
                    self.emit_diag(
                        ReasonCode::DynamicContextMutation,
                        DiagnosticSeverity::Warning,
                        "dynamic_after_evaluate_dependencies",
                        span,
                    );
                }
            }
            "room" => {
                if let Some(cl) = closure_opt {
                    if guards.is_empty() {
                        self.walk_room_block(cl, header_err);
                    } else {
                        self.emit_diag(
                            ReasonCode::ConditionalRegistration,
                            DiagnosticSeverity::Warning,
                            "conditional_room_schema_dir",
                            span,
                        );
                    }
                }
            }
            "apply" => {
                for arg in args {
                    if arg.kind() == "named_argument" {
                        let named = semantic_named_children(arg);
                        if named.len() >= 2 {
                            let k = node_text(named[0], self.source).trim();
                            if k == "from" {
                                self.emit_diag(
                                    ReasonCode::UnsupportedDsl,
                                    DiagnosticSeverity::Warning,
                                    "unsupported_script_plugin",
                                    span,
                                );
                            } else if k == "plugin" && !has_err {
                                if let StringExpr::Literal(pid) =
                                    groovy_string_literal(named[1], self.source)
                                {
                                    self.facts.applied_plugins.push(GradlePluginApplySite {
                                        plugin_id: is_valid_gradle_plugin_id(&pid).then_some(pid),
                                        catalog_alias: None,
                                        constant_ref: None,
                                        apply_false: false,
                                        guards: guards.to_vec(),
                                        span,
                                    });
                                } else {
                                    self.emit_diag(
                                        ReasonCode::UnsupportedExpression,
                                        DiagnosticSeverity::Warning,
                                        "dynamic_plugin_application",
                                        span,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            "android" => {
                if let Some(cl) = closure_opt {
                    self.walk_android_block(cl, guards, header_err);
                }
            }
            "baselineProfile" => {
                if let Some(first) = args.first() {
                    self.record_baseline_profile_relation(*first, None, guards, span, has_err);
                }
                if let Some(cl) = closure_opt {
                    self.walk_baseline_profile_block(cl, guards, header_err);
                }
            }
            _ => {}
        }
    }

    fn walk_plugins_block(
        &mut self,
        root_container: Node<'_>,
        initial_guards: &[Guard],
        initial_err: bool,
    ) {
        enum PluginWork<'tree> {
            PopGuard,
            PushGuard(Guard),
            Container { node: Node<'tree>, owner_err: bool },
            Node { node: Node<'tree>, owner_err: bool },
            PluginApply {
                plugin_id: Option<String>,
                catalog_alias: Option<String>,
                apply_false: bool,
                span: Span,
            },
        }

        let mut guards = initial_guards.to_vec();
        let mut stack = vec![PluginWork::Container {
            node: root_container,
            owner_err: initial_err,
        }];

        while let Some(item) = stack.pop() {
            match item {
                PluginWork::PopGuard => {
                    guards.pop();
                }
                PluginWork::PushGuard(g) => {
                    guards.push(g);
                }
                PluginWork::PluginApply {
                    plugin_id,
                    catalog_alias,
                    apply_false,
                    span,
                } => {
                    self.facts.applied_plugins.push(GradlePluginApplySite {
                        plugin_id,
                        catalog_alias,
                        constant_ref: None,
                        apply_false,
                        guards: guards.clone(),
                        span,
                    });
                }
                PluginWork::Node { node, owner_err } => match node.kind() {
                    "if_statement" => {
                        let branches = self.if_branches(node, &guards, owner_err);
                        for (branch_node, guard, branch_err) in branches.into_iter().rev() {
                            stack.push(PluginWork::PopGuard);
                            stack.push(PluginWork::Node {
                                node: branch_node,
                                owner_err: branch_err,
                            });
                            stack.push(PluginWork::PushGuard(guard));
                        }
                    }
                    "expression_statement" | "block" | "closure" => {
                        stack.push(PluginWork::Container { node, owner_err });
                    }
                    "command_chain" | "method_invocation" => {
                        stack.push(PluginWork::Container {
                            node,
                            owner_err,
                        });
                    }
                    _ => {}
                },
                PluginWork::Container { node, owner_err } => {
                    // Preserve `id 'foo' [version '1.0'] apply false` consecutive sibling lookahead.
                    let children = if matches!(node.kind(), "command_chain" | "method_invocation") {
                        vec![node]
                    } else {
                        semantic_named_children(node)
                    };
                    let mut deferred: Vec<PluginWork<'_>> = Vec::new();
                    let mut i = 0;
                    while i < children.len() {
                        let child = children[i];
                        match child.kind() {
                            "if_statement" | "expression_statement" | "block" | "closure" => {
                                deferred.push(PluginWork::Node {
                                    node: child,
                                    owner_err,
                                });
                            }
                            "command_chain" | "method_invocation" => {
                                let (recv_opt, name, args, _) =
                                    decompose_groovy_call_with_receiver(child, self.source);
                                if recv_opt.is_some() {
                                    i += 1;
                                    continue;
                                }
                                let span = node_span(child, self.line_index);
                                let mut has_err =
                                    owner_err || enclosing_has_error(child, self.parsed);
                                let mut apply_false = groovy_has_apply_false(child, self.source);
                                let mut j = i + 1;
                                if matches!(name.as_str(), "id" | "alias") {
                                    while j < children.len() {
                                        let sib = children[j];
                                        if !matches!(
                                            sib.kind(),
                                            "command_chain" | "method_invocation"
                                        ) {
                                            break;
                                        }
                                        let (srecv, sname, sargs, scl) =
                                            decompose_groovy_call_with_receiver(sib, self.source);
                                        if srecv.is_some() || scl.is_some() {
                                            break;
                                        }
                                        if sname == "version" && sargs.len() == 1 {
                                            j += 1;
                                            continue;
                                        }
                                        if sname == "apply" && sargs.len() == 1 {
                                            let is_bool_lit = sargs[0].kind() == "boolean_literal";
                                            let btxt = node_text(sargs[0], self.source).trim();
                                            if enclosing_has_error(sib, self.parsed)
                                                || !(is_bool_lit && matches!(btxt, "true" | "false"))
                                            {
                                                has_err = true;
                                            } else if btxt == "false" {
                                                apply_false = true;
                                            }
                                            j += 1;
                                        }
                                        break;
                                    }
                                }
                                if name == "id"
                                    && let Some(first) = args.first()
                                {
                                    let plugin_id = if has_err {
                                        None
                                    } else if let StringExpr::Literal(s) =
                                        groovy_string_literal(*first, self.source)
                                    {
                                        is_valid_gradle_plugin_id(&s).then_some(s)
                                    } else {
                                        None
                                    };
                                    deferred.push(PluginWork::PluginApply {
                                        plugin_id,
                                        catalog_alias: None,
                                        apply_false,
                                        span,
                                    });
                                } else if name == "alias"
                                    && let Some(first) = args.first()
                                {
                                    let raw_expr = node_text(*first, self.source).trim();
                                    let validated = (!has_err
                                        && is_valid_catalog_plugin_alias(raw_expr))
                                        .then(|| raw_expr.to_string());
                                    deferred.push(PluginWork::PluginApply {
                                        plugin_id: None,
                                        catalog_alias: validated,
                                        apply_false,
                                        span,
                                    });
                                }
                                i = j;
                                continue;
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                    for w in deferred.into_iter().rev() {
                        stack.push(w);
                    }
                }
            }
        }
    }

    fn walk_dependencies_block(
        &mut self,
        root_container: Node<'_>,
        initial_guards: &[Guard],
        initial_err: bool,
    ) {
        enum DepWork<'tree> {
            PopGuard,
            PushGuard(Guard),
            Container { node: Node<'tree>, owner_err: bool },
            Node { node: Node<'tree>, owner_err: bool },
        }

        let mut guards = initial_guards.to_vec();
        let mut stack = vec![DepWork::Container {
            node: root_container,
            owner_err: initial_err,
        }];

        while let Some(item) = stack.pop() {
            match item {
                DepWork::PopGuard => {
                    guards.pop();
                }
                DepWork::PushGuard(g) => {
                    guards.push(g);
                }
                DepWork::Container { node, owner_err } => {
                    let mut cursor = node.walk();
                    let children: Vec<Node<'_>> = node
                        .children(&mut cursor)
                        .filter(|c| c.is_named())
                        .collect();
                    for child in children.into_iter().rev() {
                        stack.push(DepWork::Node {
                            node: child,
                            owner_err,
                        });
                    }
                }
                DepWork::Node { node, owner_err } => match node.kind() {
                    "if_statement" => {
                        let branches = self.if_branches(node, &guards, owner_err);
                        for (branch_node, guard, branch_err) in branches.into_iter().rev() {
                            stack.push(DepWork::PopGuard);
                            stack.push(DepWork::Node {
                                node: branch_node,
                                owner_err: branch_err,
                            });
                            stack.push(DepWork::PushGuard(guard));
                        }
                    }
                    "command_chain" | "method_invocation" => {
                        self.handle_dependency_call(node, &guards, owner_err);
                    }
                    "expression_statement" | "block" | "closure" => {
                        stack.push(DepWork::Container { node, owner_err });
                    }
                    _ => {}
                },
            }
        }
    }

    fn handle_dependency_call(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        let (recv_opt, raw_name, args, closure_opt) =
            decompose_groovy_call_with_receiver(node, self.source);
        if recv_opt.is_some() {
            return;
        }
        let span = node_span(node, self.line_index);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);

        if raw_name == "constraints" {
            if let Some(cl) = closure_opt
                && groovy_block_has_project_ref(cl, self.source)
            {
                self.facts.has_constraints_project_ref = true;
            }
            return;
        }
        if raw_name == "baselineProfile" {
            for arg in args {
                self.record_baseline_profile_relation(arg, None, guards, span, has_err);
            }
            return;
        }
        if args.is_empty() {
            if let Some(cl) = closure_opt
                && groovy_block_has_project_ref(cl, self.source)
            {
                self.emit_diag(
                    ReasonCode::UnsupportedDsl,
                    DiagnosticSeverity::Warning,
                    "unknown_dependency_call",
                    span,
                );
            }
            return;
        }
        if raw_name == "add" && args.len() >= 2 {
            let cfg = match groovy_string_literal(args[0], self.source) {
                StringExpr::Literal(cfg) => cfg,
                _ => {
                    self.emit_diag(
                        ReasonCode::UnsupportedExpression,
                        DiagnosticSeverity::Warning,
                        "dynamic_add_configuration",
                        span,
                    );
                    return;
                }
            };
            if !is_valid_gradle_configuration_name(&cfg) {
                self.emit_diag(
                    ReasonCode::UnsupportedExpression,
                    DiagnosticSeverity::Warning,
                    "invalid_configuration_name",
                    span,
                );
                return;
            }
            if cfg == "baselineProfile" {
                self.record_baseline_profile_relation(args[1], None, guards, span, has_err);
                return;
            }
            let modifiers = closure_opt
                .map(|cl| extract_groovy_modifiers(cl, self.source))
                .unwrap_or_default();
            let (tk, tr) = if has_err {
                (
                    GradleRawTargetKind::Unresolved {
                        reason: "syntax_error_region".to_string(),
                        callee: None,
                    },
                    TargetRequest::Default,
                )
            } else {
                parse_groovy_target_expr(args[1], self.source)
            };
            self.facts.dependencies.push(GradleDependencySite {
                configuration: cfg,
                source_set: None,
                target_expr: safe_target_expr_label(&tk).to_string(),
                target_kind: tk,
                target_request: tr,
                modifiers,
                guards: guards.to_vec(),
                span,
                is_unverified_config_callee: false,
                has_project_ref_arg: false,
            });
            return;
        }

        if !is_valid_gradle_configuration_name(&raw_name) {
            if args.iter().any(|a| groovy_block_has_project_ref(*a, self.source)) {
                self.emit_diag(
                    ReasonCode::UnsupportedExpression,
                    DiagnosticSeverity::Warning,
                    "invalid_configuration_name",
                    span,
                );
            }
            return;
        }
        let is_unverified_config_callee = !is_known_config_callee(&raw_name, &BTreeMap::new());
        let has_project_ref_arg = args
            .iter()
            .any(|a| groovy_block_has_project_ref(*a, self.source))
            || closure_opt.is_some_and(|cl| groovy_block_has_project_ref(cl, self.source));
        if is_unverified_config_callee && args.is_empty() {
            if has_project_ref_arg {
                self.emit_diag(
                    ReasonCode::UnsupportedDsl,
                    DiagnosticSeverity::Warning,
                    "unknown_dependency_call",
                    span,
                );
            }
            return;
        }

        let modifiers = closure_opt
            .map(|cl| extract_groovy_modifiers(cl, self.source))
            .unwrap_or_default();

        for arg in args {
            let (tk, tr) = if has_err {
                (
                    GradleRawTargetKind::Unresolved {
                        reason: "syntax_error_region".to_string(),
                        callee: None,
                    },
                    TargetRequest::Default,
                )
            } else {
                parse_groovy_target_expr(arg, self.source)
            };
            self.facts.dependencies.push(GradleDependencySite {
                configuration: raw_name.clone(),
                source_set: None,
                target_expr: safe_target_expr_label(&tk).to_string(),
                target_kind: tk,
                target_request: tr,
                modifiers: modifiers.clone(),
                guards: guards.to_vec(),
                span,
                is_unverified_config_callee,
                has_project_ref_arg,
            });
        }
    }

    fn walk_baseline_profile_block(
        &mut self,
        root_container: Node<'_>,
        initial_guards: &[Guard],
        initial_err: bool,
    ) {
        enum BpWork<'tree> {
            PopGuard,
            PushGuard(Guard),
            Block { node: Node<'tree>, owner_err: bool },
            Variants { node: Node<'tree>, owner_err: bool },
            Variant { node: Node<'tree>, qualifier: Option<String>, owner_err: bool },
        }

        let mut guards = initial_guards.to_vec();
        let mut stack = vec![BpWork::Block {
            node: root_container,
            owner_err: initial_err,
        }];

        while let Some(item) = stack.pop() {
            match item {
                BpWork::PopGuard => {
                    guards.pop();
                }
                BpWork::PushGuard(g) => {
                    guards.push(g);
                }
                BpWork::Block { node, owner_err } => {
                    let mut cursor = node.walk();
                    let children: Vec<Node<'_>> = node
                        .children(&mut cursor)
                        .filter(|c| c.is_named())
                        .collect();
                    for child in children.into_iter().rev() {
                        match child.kind() {
                            "if_statement" => {
                                let branches = self.if_branches(child, &guards, owner_err);
                                for (branch_node, guard, branch_err) in branches.into_iter().rev() {
                                    stack.push(BpWork::PopGuard);
                                    stack.push(BpWork::Block {
                                        node: branch_node,
                                        owner_err: branch_err,
                                    });
                                    stack.push(BpWork::PushGuard(guard));
                                }
                            }
                            "command_chain" | "method_invocation" => {
                                let (recv_opt, name, args, cl) =
                                    decompose_groovy_call_with_receiver(child, self.source);
                                let has_err = owner_err || enclosing_has_error(child, self.parsed);
                                let span = node_span(child, self.line_index);
                                if recv_opt.is_none() && name == "variants" {
                                    if let Some(body) = cl {
                                        stack.push(BpWork::Variants { node: body, owner_err: has_err });
                                    }
                                } else if recv_opt.as_deref() == Some("variants")
                                    && matches!(name.as_str(), "create" | "named" | "register")
                                {
                                    let qualifier = args.first().and_then(|arg| {
                                        match groovy_string_literal(*arg, self.source) {
                                            StringExpr::Literal(s) if is_valid_gradle_source_set_name(&s) => Some(s),
                                            _ => None,
                                        }
                                    });
                                    if let Some(body) = cl {
                                        let q_err = has_err || qualifier.is_none();
                                        stack.push(BpWork::Variant {
                                            node: body,
                                            qualifier,
                                            owner_err: q_err,
                                        });
                                    }
                                } else if recv_opt.is_none()
                                    && name == "from"
                                    && let Some(first) = args.first()
                                {
                                    self.record_baseline_profile_relation(
                                        *first,
                                        None,
                                        &guards,
                                        span,
                                        has_err,
                                    );
                                }
                            }
                            "expression_statement" | "block" | "closure" => {
                                stack.push(BpWork::Block { node: child, owner_err });
                            }
                            _ => {}
                        }
                    }
                }
                BpWork::Variants { node, owner_err } => {
                    let mut cursor = node.walk();
                    let children: Vec<Node<'_>> = node
                        .children(&mut cursor)
                        .filter(|c| c.is_named())
                        .collect();
                    for child in children.into_iter().rev() {
                        match child.kind() {
                            "if_statement" => {
                                let branches = self.if_branches(child, &guards, owner_err);
                                for (branch_node, guard, branch_err) in branches.into_iter().rev() {
                                    stack.push(BpWork::PopGuard);
                                    stack.push(BpWork::Variants {
                                        node: branch_node,
                                        owner_err: branch_err,
                                    });
                                    stack.push(BpWork::PushGuard(guard));
                                }
                            }
                            "command_chain" | "method_invocation" => {
                                let (recv_opt, name, args, cl) =
                                    decompose_groovy_call_with_receiver(child, self.source);
                                let has_err = owner_err || enclosing_has_error(child, self.parsed);
                                if recv_opt.is_none()
                                    && matches!(name.as_str(), "create" | "named" | "register")
                                    && let Some(body) = cl
                                {
                                    let qualifier = args.first().and_then(|arg| {
                                        match groovy_string_literal(*arg, self.source) {
                                            StringExpr::Literal(s) if is_valid_gradle_source_set_name(&s) => Some(s),
                                            _ => None,
                                        }
                                    });
                                    let q_err = has_err || qualifier.is_none();
                                    stack.push(BpWork::Variant {
                                        node: body,
                                        qualifier,
                                        owner_err: q_err,
                                    });
                                }
                            }
                            "expression_statement" | "block" | "closure" => {
                                stack.push(BpWork::Variants { node: child, owner_err });
                            }
                            _ => {}
                        }
                    }
                }
                BpWork::Variant { node, qualifier, owner_err } => {
                    let mut cursor = node.walk();
                    let children: Vec<Node<'_>> = node
                        .children(&mut cursor)
                        .filter(|c| c.is_named())
                        .collect();
                    for child in children.into_iter().rev() {
                        match child.kind() {
                            "command_chain" | "method_invocation" => {
                                let (recv_opt, name, args, _) =
                                    decompose_groovy_call_with_receiver(child, self.source);
                                if recv_opt.is_none()
                                    && name == "from"
                                    && let Some(first) = args.first()
                                {
                                    let span = node_span(child, self.line_index);
                                    let has_err = owner_err || enclosing_has_error(child, self.parsed);
                                    self.record_baseline_profile_relation(
                                        *first,
                                        qualifier.as_deref(),
                                        &guards,
                                        span,
                                        has_err,
                                    );
                                }
                            }
                            "expression_statement" | "block" | "closure" => {
                                stack.push(BpWork::Variant {
                                    node: child,
                                    qualifier: qualifier.clone(),
                                    owner_err,
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    fn record_baseline_profile_relation(
        &mut self,
        expr: Node<'_>,
        qualifier: Option<&str>,
        guards: &[Guard],
        span: Span,
        has_err: bool,
    ) {
        let (target_expr, target_path) = if has_err {
            ("unresolved_expr".to_string(), None)
        } else {
            match parse_groovy_target_expr(expr, self.source).0 {
                GradleRawTargetKind::ProjectPath { path, .. } => {
                    ("project_call".to_string(), Some(path))
                }
                GradleRawTargetKind::TypeSafeAccessor { accessor } => {
                    ("projects_accessor".to_string(), Some(format!("projects.{accessor}")))
                }
                _ => ("unresolved_expr".to_string(), None),
            }
        };
        self.facts.relations.push(GradleProjectRelationSite {
            kind: ProjectRelationKind::ProfileProducer,
            target_expr,
            target_path,
            qualifier: qualifier.map(str::to_string),
            guards: guards.to_vec(),
            span,
        });
    }

    fn handle_android_call(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        let (recv_opt, name, args, cl) = decompose_groovy_call_with_receiver(node, self.source);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);
        if recv_opt.is_none() && name == "targetProjectPath" {
            let target_path = if !has_err
                && args.len() == 1
                && cl.is_none()
                && let StringExpr::Literal(s) = groovy_string_literal(args[0], self.source)
                && is_valid_gradle_project_path(&s, true)
            {
                Some(s)
            } else {
                None
            };
            self.facts.relations.push(GradleProjectRelationSite {
                kind: ProjectRelationKind::TestTarget,
                target_expr: if target_path.is_some() {
                    "target_project_path".to_string()
                } else {
                    "unresolved_expr".to_string()
                },
                target_path,
                qualifier: None,
                guards: guards.to_vec(),
                span: node_span(node, self.line_index),
            });
        } else if recv_opt.is_none()
            && name == "sourceSets"
            && let Some(body) = cl
        {
            self.walk_android_source_sets(body, has_err);
        }
    }

    fn walk_android_block(
        &mut self,
        root_container: Node<'_>,
        initial_guards: &[Guard],
        initial_err: bool,
    ) {
        enum AndroidWork<'tree> {
            PopGuard,
            PushGuard(Guard),
            Container { node: Node<'tree>, owner_err: bool },
            Node { node: Node<'tree>, owner_err: bool },
        }

        let mut guards = initial_guards.to_vec();
        let mut stack = vec![AndroidWork::Container {
            node: root_container,
            owner_err: initial_err,
        }];

        while let Some(item) = stack.pop() {
            match item {
                AndroidWork::PopGuard => {
                    guards.pop();
                }
                AndroidWork::PushGuard(g) => {
                    guards.push(g);
                }
                AndroidWork::Container { node, owner_err } => {
                    let mut cursor = node.walk();
                    let children: Vec<Node<'_>> = node
                        .children(&mut cursor)
                        .filter(|c| c.is_named())
                        .collect();
                    for child in children.into_iter().rev() {
                        stack.push(AndroidWork::Node {
                            node: child,
                            owner_err,
                        });
                    }
                }
                AndroidWork::Node { node, owner_err } => match node.kind() {
                    "if_statement" => {
                        let branches = self.if_branches(node, &guards, owner_err);
                        for (branch_node, guard, branch_err) in branches.into_iter().rev() {
                            stack.push(AndroidWork::PopGuard);
                            stack.push(AndroidWork::Node {
                                node: branch_node,
                                owner_err: branch_err,
                            });
                            stack.push(AndroidWork::PushGuard(guard));
                        }
                    }
                    "assignment_expression" => self.handle_assignment(node, &guards, owner_err),
                    "command_chain" | "method_invocation" => {
                        self.handle_android_call(node, &guards, owner_err);
                    }
                    "expression_statement" | "block" | "closure" => {
                        stack.push(AndroidWork::Container { node, owner_err });
                    }
                    _ => {}
                },
            }
        }
    }

    fn walk_android_source_sets(&mut self, root_container: Node<'_>, initial_err: bool) {
        enum SourceSetWork<'tree> {
            Container(Node<'tree>, bool),
            Node(Node<'tree>, bool),
        }

        let mut stack = vec![SourceSetWork::Container(root_container, initial_err)];
        while let Some(item) = stack.pop() {
            match item {
                SourceSetWork::Container(container, owner_err) => {
                    let mut cursor = container.walk();
                    let children: Vec<Node<'_>> = container
                        .children(&mut cursor)
                        .filter(|c| c.is_named())
                        .collect();
                    for child in children.into_iter().rev() {
                        stack.push(SourceSetWork::Node(child, owner_err));
                    }
                }
                SourceSetWork::Node(node, owner_err) => {
                    if matches!(node.kind(), "command_chain" | "method_invocation") {
                        let (recv_opt, name, args, cl) =
                            decompose_groovy_call_with_receiver(node, self.source);
                        let has_err = owner_err || enclosing_has_error(node, self.parsed);
                        if name == "srcFile"
                            && recv_opt.is_some_and(|r| r == "manifest" || r.ends_with(".manifest"))
                            && !has_err
                            && let Some(first) = args.first()
                            && let StringExpr::Literal(raw) =
                                groovy_string_literal(*first, self.source)
                        {
                            self.facts.declared_refs.push(DeclaredPathRef::from_raw_literal(
                                self.path.clone(),
                                &raw,
                                DeclaredPathKind::ManifestSrcFile,
                            ));
                        } else if let Some(body) = cl {
                            stack.push(SourceSetWork::Container(body, has_err));
                        }
                    } else if matches!(node.kind(), "expression_statement" | "block" | "closure") {
                        stack.push(SourceSetWork::Container(node, owner_err));
                    }
                }
            }
        }
    }

    fn walk_room_block(&mut self, root_container: Node<'_>, initial_err: bool) {
        enum RoomWork<'tree> {
            Container(Node<'tree>, bool),
            Node(Node<'tree>, bool),
        }

        let mut stack = vec![RoomWork::Container(root_container, initial_err)];
        while let Some(item) = stack.pop() {
            match item {
                RoomWork::Container(container, owner_err) => {
                    let mut cursor = container.walk();
                    let children: Vec<Node<'_>> = container
                        .children(&mut cursor)
                        .filter(|c| c.is_named())
                        .collect();
                    for child in children.into_iter().rev() {
                        stack.push(RoomWork::Node(child, owner_err));
                    }
                }
                RoomWork::Node(node, owner_err) => {
                    if matches!(node.kind(), "command_chain" | "method_invocation") {
                        let (recv_opt, name, args, _) =
                            decompose_groovy_call_with_receiver(node, self.source);
                        let has_err = owner_err || enclosing_has_error(node, self.parsed);
                        if recv_opt.is_none() && name == "schemaDirectory" && !has_err {
                            let path_arg = match args.as_slice() {
                                [only] => Some(*only),
                                [_variant, p] => Some(*p),
                                _ => None,
                            };
                            if let Some(pa) = path_arg
                                && let Some(raw) = extract_groovy_room_dir(pa, self.source)
                            {
                                let lit = DeclaredLiteral::from_source_literal(&raw);
                                self.facts.declared_refs.push(DeclaredPathRef {
                                    base: self.path.clone(),
                                    literal: lit.clone(),
                                    kind: DeclaredPathKind::RoomSchemaDir,
                                });
                                self.facts.room_schema_dirs.push(lit);
                            }
                        }
                    } else if matches!(node.kind(), "expression_statement" | "block" | "closure") {
                        stack.push(RoomWork::Container(node, owner_err));
                    }
                }
            }
        }
    }
}

fn parse_groovy_catalog_provider_recv(recv: &str) -> Option<GradleRawTargetKind> {
    let trimmed = recv.trim();
    let base = trimmed
        .strip_suffix(".asProvider()")
        .unwrap_or(trimmed);
    let segs: Vec<&str> = base.split('.').collect();
    if segs.len() < 2
        || !segs.iter().all(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    {
        return None;
    }
    let cat = segs[0];
    if matches!(
        cat,
        "projects" | "project" | "rootProject" | "tasks" | "layout" | "providers"
    ) || matches!(segs[1], "versions" | "plugins" | "bundles")
    {
        return None;
    }
    Some(GradleRawTargetKind::CatalogLibrary {
        catalog: cat.to_string(),
        alias: segs[1..].join("."),
    })
}

/// Parses a Groovy dependency target expression iteratively.
fn parse_groovy_target_expr(expr: Node<'_>, source: &str) -> (GradleRawTargetKind, TargetRequest) {
    let mut current = expr;
    let mut outer_request: Option<TargetRequest> = None;
    let mut depth = 0usize;
    const MAX_WRAPPER_DEPTH: usize = 32;

    loop {
        if depth >= MAX_WRAPPER_DEPTH {
            return (
                GradleRawTargetKind::Unresolved {
                    reason: "wrapper_depth_exceeded".to_string(),
                    callee: None,
                },
                outer_request.unwrap_or(TargetRequest::Default),
            );
        }
        match current.kind() {
            "parenthesized_expression" => {
                if let Some(inner) = current.named_child(0) {
                    current = inner;
                    depth += 1;
                    continue;
                }
                return (
                    GradleRawTargetKind::Unresolved {
                        reason: "empty_parenthesized".to_string(),
                        callee: None,
                    },
                    outer_request.unwrap_or(TargetRequest::Default),
                );
            }
            "method_invocation" | "command_chain" => {
                let (recv_opt, name, args, _) =
                    decompose_groovy_call_with_receiver(current, source);
                // Handle zero-arg catalog provider calls (`libs.core.get()`, `libs.core.asProvider()`).
                if args.is_empty()
                    && matches!(name.as_str(), "get" | "asProvider")
                    && let Some(recv) = recv_opt
                    && let Some(kind) = parse_groovy_catalog_provider_recv(recv)
                {
                    return (kind, outer_request.unwrap_or(TargetRequest::Default));
                }
                // Handle built-in Gradle distribution helpers (`gradleApi()`, `localGroovy()`, `gradleTestKit()`).
                if recv_opt.is_none() && args.is_empty() {
                    let builtin = match name.as_str() {
                        "gradleApi" => Some(("dev.gradleplugins", "gradle-api")),
                        "localGroovy" => Some(("dev.gradleplugins", "local-groovy")),
                        "gradleTestKit" => Some(("dev.gradleplugins", "gradle-test-kit")),
                        _ => None,
                    };
                    if let Some((g, a)) = builtin {
                        return (
                            GradleRawTargetKind::ExternalCoord {
                                group: g.to_string(),
                                artifact: a.to_string(),
                                version: None,
                            },
                            outer_request.unwrap_or(TargetRequest::Default),
                        );
                    }
                }
                let is_allowed_wrapper_recv = recv_opt.is_none_or(|r| {
                    matches!(r, "dependencies" | "project.dependencies")
                });
                if is_allowed_wrapper_recv
                    && matches!(name.as_str(), "testFixtures" | "platform" | "enforcedPlatform")
                {
                    let req = match name.as_str() {
                        "testFixtures" => TargetRequest::TestFixtures,
                        "platform" => TargetRequest::Platform,
                        _ => TargetRequest::EnforcedPlatform,
                    };
                    if outer_request.is_none() {
                        outer_request = Some(req);
                    }
                    if let Some(first) = args.first() {
                        current = *first;
                        depth += 1;
                        continue;
                    }
                    return (
                        GradleRawTargetKind::Unresolved {
                            reason: "empty_wrapper".to_string(),
                            callee: None,
                        },
                        outer_request.unwrap_or(TargetRequest::Default),
                    );
                }

                let is_root_recv = recv_opt == Some("rootProject");
                if name == "project" && (recv_opt.is_none() || is_root_recv) {
                    let kind = parse_groovy_project_args(&args, is_root_recv, source);
                    return (kind, outer_request.unwrap_or(TargetRequest::Default));
                }

                // Preserve helper callee name for `[gradle.dependencies].external_helpers` matching.
                let helper_callee = (recv_opt.is_none() || recv_opt == Some("project"))
                    .then(|| name.clone())
                    .filter(|n| !n.is_empty());
                return (
                    GradleRawTargetKind::Unresolved {
                        reason: "unsupported_call".to_string(),
                        callee: helper_callee,
                    },
                    outer_request.unwrap_or(TargetRequest::Default),
                );
            }
            "member_access" | "field_access" => {
                // Clean-room safety: ONLY accept pure dotted identifier chains (reject method calls/strings/paths!).
                let Some(segs) = groovy_field_segments(current, source) else {
                    return (
                        GradleRawTargetKind::Unresolved {
                            reason: "unsupported_member_access".to_string(),
                            callee: None,
                        },
                        outer_request.unwrap_or(TargetRequest::Default),
                    );
                };
                if segs.len() < 2 {
                    return (
                        GradleRawTargetKind::Unresolved {
                            reason: "unsupported_member_access".to_string(),
                            callee: None,
                        },
                        outer_request.unwrap_or(TargetRequest::Default),
                    );
                }
                if segs[0] == "projects" {
                    let mut rest = &segs[1..];
                    if rest.last() == Some(&"dependencyProject") && rest.len() > 1 {
                        rest = &rest[..rest.len() - 1];
                    }
                    if matches!(rest.last(), Some(&"name" | &"path")) {
                        return (
                            GradleRawTargetKind::Unresolved {
                                reason: "non_path_project_accessor".to_string(),
                                callee: None,
                            },
                            outer_request.unwrap_or(TargetRequest::Default),
                        );
                    }
                    return (
                        GradleRawTargetKind::TypeSafeAccessor {
                            accessor: rest.join("."),
                        },
                        outer_request.unwrap_or(TargetRequest::Default),
                    );
                }
                let cat = segs[0];
                if !matches!(
                    cat,
                    "projects" | "project" | "rootProject" | "tasks" | "layout" | "providers"
                ) && !matches!(segs[1], "versions" | "plugins")
                {
                    let kind = if segs[1] == "bundles" && segs.len() >= 3 {
                        GradleRawTargetKind::CatalogBundle {
                            catalog: cat.to_string(),
                            alias: segs[2..].join("."),
                        }
                    } else {
                        GradleRawTargetKind::CatalogLibrary {
                            catalog: cat.to_string(),
                            alias: segs[1..].join("."),
                        }
                    };
                    return (kind, outer_request.unwrap_or(TargetRequest::Default));
                }
                return (
                    GradleRawTargetKind::Unresolved {
                        reason: "unsupported_member_access".to_string(),
                        callee: None,
                    },
                    outer_request.unwrap_or(TargetRequest::Default),
                );
            }
            "string_literal" | "gstring" | "string" => {
                let kind = match groovy_string_literal(current, source) {
                    StringExpr::Literal(s) => match parse_validated_external_coord(&s) {
                        Some((group, artifact, version)) => GradleRawTargetKind::ExternalCoord {
                            group,
                            artifact,
                            version,
                        },
                        None => GradleRawTargetKind::Unresolved {
                            reason: "invalid_external_coord".to_string(),
                            callee: None,
                        },
                    },
                    StringExpr::Template => GradleRawTargetKind::Unresolved {
                        reason: "string_template".to_string(),
                        callee: None,
                    },
                    StringExpr::Dynamic => GradleRawTargetKind::Unresolved {
                        reason: "dynamic_string".to_string(),
                        callee: None,
                    },
                };
                return (kind, outer_request.unwrap_or(TargetRequest::Default));
            }
            _ => {
                return (
                    GradleRawTargetKind::Unresolved {
                        reason: "dynamic_target_expr".to_string(),
                        callee: None,
                    },
                    outer_request.unwrap_or(TargetRequest::Default),
                );
            }
        }
    }
}

fn extract_groovy_projects_dot_path(node: Node<'_>, source: &str) -> Option<String> {
    let segs = groovy_field_segments(node, source)?;
    if segs.len() >= 3 && segs[0] == "projects" && segs.last() == Some(&"path") {
        Some(segs[1..segs.len() - 1].join("."))
    } else {
        None
    }
}

fn parse_groovy_project_args(
    args: &[Node<'_>],
    is_root_recv: bool,
    source: &str,
) -> GradleRawTargetKind {
    let mut path = None;
    let mut accessor = None;
    let mut config = None;
    let mut dynamic = false;
    for arg in args {
        if arg.kind() == "named_argument" {
            let named = semantic_named_children(*arg);
            if named.len() >= 2 {
                let k = node_text(named[0], source).trim();
                let v = named[1];
                match k {
                    "path" => match groovy_string_literal(v, source) {
                        StringExpr::Literal(s)
                            if is_valid_gradle_project_path(&s, true)
                                && path.is_none()
                                && accessor.is_none() =>
                        {
                            path = Some(s)
                        }
                        _ => {
                            if path.is_none()
                                && accessor.is_none()
                                && let Some(acc) = extract_groovy_projects_dot_path(v, source)
                            {
                                accessor = Some(acc);
                            } else {
                                dynamic = true;
                            }
                        }
                    },
                    "configuration" => match groovy_string_literal(v, source) {
                        StringExpr::Literal(s)
                            if is_valid_gradle_configuration_name(&s) && config.is_none() =>
                        {
                            config = Some(s)
                        }
                        _ => dynamic = true,
                    },
                    _ => dynamic = true,
                }
            } else {
                dynamic = true;
            }
        } else {
            match groovy_string_literal(*arg, source) {
                StringExpr::Literal(s)
                    if is_valid_gradle_project_path(&s, true)
                        && path.is_none()
                        && accessor.is_none() =>
                {
                    path = Some(s)
                }
                _ => {
                    if path.is_none()
                        && accessor.is_none()
                        && let Some(acc) = extract_groovy_projects_dot_path(*arg, source)
                    {
                        accessor = Some(acc);
                    } else {
                        dynamic = true;
                    }
                }
            }
        }
    }
    if dynamic {
        return GradleRawTargetKind::Unresolved {
            reason: "dynamic_project_expr".to_string(),
            callee: None,
        };
    }
    if let Some(acc) = accessor {
        if config.is_some() {
            return GradleRawTargetKind::Unresolved {
                reason: "accessor_with_configuration".to_string(),
                callee: None,
            };
        }
        return GradleRawTargetKind::TypeSafeAccessor { accessor: acc };
    }
    if let Some(p) = path {
        if !is_valid_gradle_project_path(&p, true) {
            return GradleRawTargetKind::Unresolved {
                reason: "invalid_project_path".to_string(),
                callee: None,
            };
        }
        let final_path = if is_root_recv && !p.starts_with(':') {
            format!(":{p}")
        } else {
            p
        };
        GradleRawTargetKind::ProjectPath {
            path: final_path,
            configuration: config,
        }
    } else {
        GradleRawTargetKind::Unresolved {
            reason: "missing_project_path".to_string(),
            callee: None,
        }
    }
}

fn extract_groovy_room_dir(expr: Node<'_>, source: &str) -> Option<String> {
    if matches!(expr.kind(), "string_literal" | "gstring" | "string") {
        return extract_room_schema_dir_from_raw(node_text(expr, source));
    }
    None
}

/// Structurally extracts dependency modifiers from a Groovy closure in forward source order.
///
/// Tracks the latest `transitive` assignment so a later `transitive = true` clears an earlier
/// `TransitiveFalse`, and a later dynamic expression invalidates certainty.
fn extract_groovy_modifiers(closure: Node<'_>, source: &str) -> Vec<ModifierKind> {
    let mut mods = Vec::new();
    let mut matched = false;
    let mut saw_stmt = false;
    let mut transitive_state: Option<bool> = None;
    let mut transitive_uncertain = false;
    let mut stmts = Vec::new();
    let mut stack = vec![closure];
    while let Some(cur) = stack.pop() {
        if matches!(cur.kind(), "closure" | "expression_statement" | "block") {
            // Push ALL children in reverse order and emit non-containers only when popped,
            // guaranteeing strict forward source order for mixed command/assignment siblings.
            let children = semantic_named_children(cur);
            for ch in children.into_iter().rev() {
                stack.push(ch);
            }
        } else {
            stmts.push(cur);
        }
    }
    for ch in stmts {
        match ch.kind() {
            "if_statement" => {
                saw_stmt = true;
                transitive_state = None;
                transitive_uncertain = true;
            }
            "assignment_expression" => {
                saw_stmt = true;
                let named = semantic_named_children(ch);
                if named.len() >= 2 && node_text(named[0], source).trim() == "transitive" {
                    let rhs_txt = node_text(named[1], source).trim();
                    match rhs_txt {
                        "false" => {
                            transitive_state = Some(false);
                            transitive_uncertain = false;
                            matched = true;
                        }
                        "true" => {
                            transitive_state = Some(true);
                            transitive_uncertain = false;
                            matched = true;
                        }
                        _ => {
                            transitive_state = None;
                            transitive_uncertain = true;
                        }
                    }
                }
            }
            "command_chain" | "method_invocation" => {
                saw_stmt = true;
                let (recv_opt, name, args, _) = decompose_groovy_call_with_receiver(ch, source);
                if recv_opt.is_none() {
                    match name.as_str() {
                        "transitive" if args.len() == 1 => {
                            match node_text(args[0], source).trim() {
                                "false" => {
                                    transitive_state = Some(false);
                                    transitive_uncertain = false;
                                    matched = true;
                                }
                                "true" => {
                                    transitive_state = Some(true);
                                    transitive_uncertain = false;
                                    matched = true;
                                }
                                _ => {
                                    transitive_state = None;
                                    transitive_uncertain = true;
                                }
                            }
                        }
                        "exclude" => {
                            if !mods.contains(&ModifierKind::Exclude) {
                                mods.push(ModifierKind::Exclude);
                            }
                            matched = true;
                        }
                        "capabilities" | "attributes" => {
                            if !mods.contains(&ModifierKind::CapabilityOrAttribute) {
                                mods.push(ModifierKind::CapabilityOrAttribute);
                            }
                            matched = true;
                        }
                        _ => {}
                    }
                }
            }
            _ => {
                saw_stmt = true;
            }
        }
    }
    if transitive_state == Some(false) {
        mods.insert(0, ModifierKind::TransitiveFalse);
    }
    if transitive_uncertain || (saw_stmt && !matched) {
        mods.push(ModifierKind::UnknownLambda);
    }
    mods
}

/// Returns dotted segments ONLY when `node` is a pure `.`-chained identifier access
/// (skipping comment extras and rejecting `?.`, `*.`, `.&`, method calls, and strings).
fn groovy_field_segments<'a>(node: Node<'_>, source: &'a str) -> Option<Vec<&'a str>> {
    let mut segs = Vec::new();
    let mut cur = node;
    loop {
        match cur.kind() {
            "identifier" => {
                segs.push(node_text(cur, source).trim());
                break;
            }
            "member_access" | "field_access" => {
                let mut cursor = cur.walk();
                let children: Vec<Node<'_>> = cur.children(&mut cursor).collect();
                let has_dot = children.iter().any(|c| !c.is_named() && c.kind() == ".");
                let has_bad_op = children
                    .iter()
                    .any(|c| !c.is_named() && matches!(c.kind(), "?." | "*." | ".&"));
                if !has_dot || has_bad_op {
                    return None;
                }
                let named: Vec<Node<'_>> = children
                    .into_iter()
                    .filter(|c| c.is_named() && !is_extra_comment_node(*c))
                    .collect();
                if named.len() != 2 || named[1].kind() != "identifier" {
                    return None;
                }
                segs.push(node_text(named[1], source).trim());
                cur = named[0];
            }
            _ => return None,
        }
    }
    segs.reverse();
    Some(segs)
}

fn is_valid_catalog_plugin_alias(raw: &str) -> bool {
    let Some((cat, rest)) = raw.split_once(".plugins.") else {
        return false;
    };
    !cat.is_empty()
        && !rest.is_empty()
        && cat.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && rest
            .split('.')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn groovy_has_apply_false(node: Node<'_>, source: &str) -> bool {
    let named = semantic_named_children(node);
    if named.len() >= 3 {
        let last = node_text(named[named.len() - 1], source).trim();
        let prev = node_text(named[named.len() - 2], source).trim();
        return prev == "apply" && last == "false";
    }
    false
}

fn groovy_block_has_bare_call(body: Node<'_>, source: &str, target: &str) -> bool {
    let mut stack = vec![body];
    while let Some(cur) = stack.pop() {
        if matches!(cur.kind(), "command_chain" | "method_invocation") {
            let (recv_opt, name, _, _) = decompose_groovy_call_with_receiver(cur, source);
            if recv_opt.is_none() && name == target {
                return true;
            }
        }
        let mut c = cur.walk();
        for ch in cur.children(&mut c) {
            if ch.is_named() {
                stack.push(ch);
            }
        }
    }
    false
}

fn groovy_block_has_project_ref(node: Node<'_>, source: &str) -> bool {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if matches!(cur.kind(), "command_chain" | "method_invocation") {
            let (recv_opt, name, _, _) = decompose_groovy_call_with_receiver(cur, source);
            if name == "project" && recv_opt.is_none_or(|r| r == "rootProject") {
                return true;
            }
        } else if matches!(cur.kind(), "member_access" | "field_access")
            && node_text(cur, source).trim().starts_with("projects.")
        {
            return true;
        }
        let mut c = cur.walk();
        for ch in cur.children(&mut c) {
            if ch.is_named() {
                stack.push(ch);
            }
        }
    }
    false
}
