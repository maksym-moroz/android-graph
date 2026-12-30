//! Real `tree-sitter` Kotlin & Groovy AST extractor for `settings.gradle.kts` and `settings.gradle`.

use tree_sitter::Node;

use crate::contracts::{ExtractionOutput, ParseStatus};
use crate::gradle::ast_util::{
    MAX_CONDITIONAL_DEPTH, StringExpr, children_by_kind,
    enclosing_has_error, first_child_by_kind, is_extra_comment_node,
    is_valid_catalog_alias_key, is_valid_gradle_plugin_id, is_valid_gradle_project_name,
    is_valid_gradle_project_path,
    is_valid_maven_module_coord, kotlin_assignment_is_plain_eq, kotlin_string_literal, make_guard, node_has_error, node_span,
    node_text, parse_raw_quoted_string, redact_when_guard_ast, semantic_named_children,
    strict_ident_chain, unwrap_kotlin_expr,
};
use crate::model::gradle::{
    BuildRole, GradleBuildInclusionSite, GradleCatalogDeclSite, GradleCustomSettingsCall,
    GradleIncludeSite, GradlePluginApplySite, GradleSettingsFacts, GradleSubstitutionSite, Guard,
    GuardBranch,
};
use crate::provenance::{Diagnostic, DiagnosticSeverity, LineIndex, ReasonCode, Span};
use crate::source::{DeclaredLiteral, DeclaredPathKind, DeclaredPathRef, RepoPath};
use crate::syntax::ParsedSyntax;

/// Extracts [`GradleSettingsFacts`] from a Kotlin DSL (`settings.gradle.kts`) AST.
pub fn extract_settings_kts(
    path: &RepoPath,
    source: &str,
    parsed: &ParsedSyntax,
) -> ExtractionOutput<GradleSettingsFacts> {
    let mut state = SettingsExtractor {
        path,
        source,
        parsed,
        line_index: parsed.line_index(),
        facts: empty_settings_facts(),
        root_dir_overridden: false,
        diagnostics: Vec::new(),
        diag_ord: 0,
    };
    let root = parsed.tree().root_node();
    state.walk_kotlin_statements(root, &[], BuildRole::CompositeBuild, false, false, 0);
    ExtractionOutput {
        parse_status: if parsed.has_errors() {
            ParseStatus::Partial
        } else {
            ParseStatus::Ok
        },
        facts: state.facts,
        diagnostics: state.diagnostics,
    }
}

/// Extracts [`GradleSettingsFacts`] from a Groovy DSL (`settings.gradle`) AST.
pub fn extract_settings_groovy(
    path: &RepoPath,
    source: &str,
    parsed: &ParsedSyntax,
) -> ExtractionOutput<GradleSettingsFacts> {
    let mut state = SettingsExtractor {
        path,
        source,
        parsed,
        line_index: parsed.line_index(),
        facts: empty_settings_facts(),
        root_dir_overridden: false,
        diagnostics: Vec::new(),
        diag_ord: 0,
    };
    let root = parsed.tree().root_node();
    state.walk_groovy_statements(root, &[], BuildRole::CompositeBuild, false, false, 0);
    ExtractionOutput {
        parse_status: if parsed.has_errors() {
            ParseStatus::Partial
        } else {
            ParseStatus::Ok
        },
        facts: state.facts,
        diagnostics: state.diagnostics,
    }
}

fn empty_settings_facts() -> GradleSettingsFacts {
    GradleSettingsFacts {
        root_project_name: None,
        root_project_name_dynamic: false,
        typesafe_accessors_enabled: false,
        typesafe_accessors_dynamic: false,
        includes: Vec::new(),
        custom_include_calls: Vec::new(),
        settings_plugins: Vec::new(),
        project_dir_overrides: Vec::new(),
        project_renames: Vec::new(),
        build_file_name_overrides: Vec::new(),
        build_inclusions: Vec::new(),
        catalog_decls: Vec::new(),
        declared_refs: Vec::new(),
    }
}

struct SettingsExtractor<'a> {
    path: &'a RepoPath,
    source: &'a str,
    parsed: &'a ParsedSyntax,
    line_index: &'a LineIndex,
    facts: GradleSettingsFacts,
    /// Tracks whether `rootProject.projectDir` has been mutated, invalidating `File(rootDir, ...)`.
    root_dir_overridden: bool,
    diagnostics: Vec<Diagnostic>,
    diag_ord: usize,
}

impl<'a> SettingsExtractor<'a> {
    fn emit_diag(&mut self, reason: ReasonCode, key: &str, span: Span) {
        self.diagnostics.push(Diagnostic::file(
            self.path,
            reason,
            DiagnosticSeverity::Warning,
            key,
            span,
            self.diag_ord,
        ));
        self.diag_ord += 1;
    }
    fn walk_kotlin_statements(
        &mut self,
        container: Node<'_>,
        guards: &[Guard],
        role: BuildRole,
        in_version_catalogs: bool,
        owner_err: bool,
        depth: usize,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                "conditional_nesting_limit",
                node_span(container, self.line_index),
            );
            return;
        }
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            let node = unwrap_kotlin_expr(node);
            match node.kind() {
                "if_expression" => {
                    self.handle_kotlin_if(node, guards, role, in_version_catalogs, owner_err, depth + 1)
                }
                "when_expression" => {
                    self.handle_kotlin_when(node, guards, role, in_version_catalogs, owner_err, depth + 1)
                }
                "assignment" => self.handle_kotlin_assignment(node, guards, owner_err),
                "call_expression" => {
                    self.handle_kotlin_call(node, guards, role, in_version_catalogs, owner_err, depth + 1);
                }
                "block" | "statements" => {
                    self.walk_kotlin_statements(node, guards, role, in_version_catalogs, owner_err, depth + 1);
                }
                "for_statement" | "while_statement" | "do_while_statement"
                    if kotlin_subtree_has_settings_include_call(node, self.source) =>
                {
                    self.record_dynamic_include(guards, node_span(node, self.line_index));
                }
                _ => {}
            }
        }
    }

    fn record_dynamic_include(&mut self, guards: &[Guard], span: Span) {
        self.facts.includes.push(GradleIncludeSite {
            paths: Vec::new(),
            dynamic: true,
            conditional: !guards.is_empty(),
            span,
        });
    }

    fn handle_kotlin_if(
        &mut self,
        node: Node<'_>,
        outer_guards: &[Guard],
        role: BuildRole,
        in_version_catalogs: bool,
        owner_err: bool,
        depth: usize,
    ) {
        if outer_guards.len() >= MAX_CONDITIONAL_DEPTH || depth >= MAX_CONDITIONAL_DEPTH {
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                "conditional_nesting_limit",
                node_span(node, self.line_index),
            );
            return;
        }
        let named = semantic_named_children(node);
        if named.is_empty() {
            return;
        }
        let cond = named[0];
        let cond_err = owner_err || node_has_error(cond, self.parsed);

        if let Some(then_node) = named.get(1) {
            let mut g = outer_guards.to_vec();
            g.push(if cond_err {
                Guard {
                    expr_span: node_span(cond, self.line_index),
                    branch: GuardBranch::Then,
                    summary: "malformed_condition".to_string(),
                }
            } else {
                make_guard(cond, self.source, self.line_index, GuardBranch::Then)
            });
            self.walk_kotlin_branch(*then_node, &g, role, in_version_catalogs, cond_err, depth + 1);
        }
        if let Some(else_node) = named.get(2) {
            let mut g = outer_guards.to_vec();
            g.push(if cond_err {
                Guard {
                    expr_span: node_span(cond, self.line_index),
                    branch: GuardBranch::Else,
                    summary: "malformed_condition".to_string(),
                }
            } else {
                make_guard(cond, self.source, self.line_index, GuardBranch::Else)
            });
            self.walk_kotlin_branch(*else_node, &g, role, in_version_catalogs, cond_err, depth + 1);
        }
    }

    fn walk_kotlin_branch(
        &mut self,
        node: Node<'_>,
        guards: &[Guard],
        role: BuildRole,
        in_version_catalogs: bool,
        owner_err: bool,
        depth: usize,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                "conditional_nesting_limit",
                node_span(node, self.line_index),
            );
            return;
        }
        match node.kind() {
            "control_structure_body" | "block" | "statements" => {
                self.walk_kotlin_statements(node, guards, role, in_version_catalogs, owner_err, depth + 1);
            }
            "if_expression" => {
                self.handle_kotlin_if(node, guards, role, in_version_catalogs, owner_err, depth + 1)
            }
            "when_expression" => {
                self.handle_kotlin_when(node, guards, role, in_version_catalogs, owner_err, depth + 1)
            }
            "call_expression" => {
                self.handle_kotlin_call(node, guards, role, in_version_catalogs, owner_err, depth + 1)
            }
            "assignment" => self.handle_kotlin_assignment(node, guards, owner_err),
            _ => self.walk_kotlin_statements(node, guards, role, in_version_catalogs, owner_err, depth + 1),
        }
    }

    fn handle_kotlin_when(
        &mut self,
        node: Node<'_>,
        outer_guards: &[Guard],
        role: BuildRole,
        in_version_catalogs: bool,
        owner_err: bool,
        depth: usize,
    ) {
        if outer_guards.len() >= MAX_CONDITIONAL_DEPTH || depth >= MAX_CONDITIONAL_DEPTH {
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                "conditional_nesting_limit",
                node_span(node, self.line_index),
            );
            return;
        }
        let subj_err = owner_err
            || node
                .named_child(0)
                .is_some_and(|c| c.kind() != "when_entry" && node_has_error(c, self.parsed));
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            if ch.kind() == "when_entry" {
                let mut g = outer_guards.to_vec();
                let cond_span = node_span(ch, self.line_index);
                let entry_err = subj_err || node_has_error(ch, self.parsed);
                let summary = if entry_err {
                    "when:malformed_condition".to_string()
                } else {
                    ch.child_by_field_name("condition")
                        .map(|c| redact_when_guard_ast(c, self.source))
                        .unwrap_or_else(|| "when:else".to_string())
                };
                g.push(Guard {
                    expr_span: cond_span,
                    branch: GuardBranch::Then,
                    summary,
                });
                if let Some(body) = crate::gradle::convention::find_kotlin_when_entry_body(ch) {
                    self.walk_kotlin_branch(body, &g, role, in_version_catalogs, entry_err, depth + 1);
                }
            }
        }
    }

    fn handle_kotlin_assignment(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        let named = semantic_named_children(node);
        if named.len() < 2 {
            return;
        }
        let lhs = named[0];
        let rhs = unwrap_kotlin_expr(named[1]);
        let is_plain_eq = kotlin_assignment_is_plain_eq(node, self.source);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);
        let is_conditional = !guards.is_empty() || has_err;
        let span = node_span(node, self.line_index);

        let lhs_segs = strict_ident_chain(lhs, self.source).unwrap_or_default();
        let lhs_pair = (
            lhs_segs.first().map(String::as_str),
            lhs_segs.get(1).map(String::as_str),
            lhs_segs.len(),
        );
        if lhs_pair == (Some("rootProject"), Some("name"), 2) {
            if is_conditional || !is_plain_eq {
                // Invalidate any stale literal from an earlier assignment!
                self.facts.root_project_name = None;
                self.facts.root_project_name_dynamic = true;
                self.facts
                    .project_renames
                    .push((":".to_string(), None, true, span));
            } else {
                match kotlin_string_literal(rhs, self.source) {
                    StringExpr::Literal(s) if is_valid_gradle_project_name(&s) => {
                        self.facts.root_project_name = Some(s.clone());
                        self.facts.root_project_name_dynamic = false;
                        self.facts
                            .project_renames
                            .push((":".to_string(), Some(s), false, span));
                    }
                    _ => {
                        self.facts.root_project_name = None;
                        self.facts.root_project_name_dynamic = true;
                        self.facts
                            .project_renames
                            .push((":".to_string(), None, false, span));
                    }
                }
            }
            return;
        }

        if lhs_pair == (Some("rootProject"), Some("projectDir"), 2) {
            // `rootProject.projectDir` mutation changes the meaning of `File(rootDir, ...)`.
            self.root_dir_overridden = true;
            let lit = if has_err || !is_plain_eq {
                None
            } else {
                extract_kotlin_project_dir_rhs(rhs, self.source, true)
            };
            self.facts
                .project_dir_overrides
                .push((":".to_string(), lit, is_conditional, span));
            return;
        }

        if lhs_pair == (Some("rootProject"), Some("buildFileName"), 2) {
            let lit = if has_err || !is_plain_eq {
                None
            } else if let StringExpr::Literal(s) = kotlin_string_literal(rhs, self.source) {
                Some(DeclaredLiteral::from_source_literal(&s))
            } else {
                None
            };
            self.facts
                .build_file_name_overrides
                .push((":".to_string(), lit, is_conditional, span));
            return;
        }

        if lhs.kind() == "navigation_expression"
            && let Some((recv, prop)) = split_kotlin_nav(lhs)
            && let Some(proj_path) = extract_kotlin_project_call_path(recv, self.source)
        {
            match node_text(prop, self.source).trim() {
                "projectDir" => {
                    let lit = if has_err || !is_plain_eq {
                        None
                    } else {
                        extract_kotlin_project_dir_rhs(rhs, self.source, self.root_dir_overridden)
                    };
                    self.facts
                        .project_dir_overrides
                        .push((proj_path, lit, is_conditional, span));
                }
                "name" => {
                    let new_name = if has_err || !is_plain_eq {
                        None
                    } else if let StringExpr::Literal(s) = kotlin_string_literal(rhs, self.source)
                        && is_valid_gradle_project_name(&s)
                    {
                        Some(s)
                    } else {
                        None
                    };
                    self.facts
                        .project_renames
                        .push((proj_path, new_name, is_conditional, span));
                }
                "buildFileName" => {
                    let lit = if has_err || !is_plain_eq {
                        None
                    } else if let StringExpr::Literal(s) = kotlin_string_literal(rhs, self.source) {
                        Some(DeclaredLiteral::from_source_literal(&s))
                    } else {
                        None
                    };
                    self.facts
                        .build_file_name_overrides
                        .push((proj_path, lit, is_conditional, span));
                }
                _ => {}
            }
        }
    }

    fn handle_kotlin_call(
        &mut self,
        node: Node<'_>,
        guards: &[Guard],
        role: BuildRole,
        in_version_catalogs: bool,
        owner_err: bool,
        depth: usize,
    ) {
        let (callee_opt, args_opt, lambda_opt) = decompose_kotlin_call(node);
        let Some(callee) = callee_opt else {
            return;
        };
        // Settings DSL calls must be bare (or `settings.`-qualified); never strip unrelated receivers!
        if !is_kotlin_bare_or_receiver(callee, self.source, "settings") {
            if lambda_opt.is_some_and(|b| kotlin_subtree_has_settings_include_call(b, self.source))
                || args_opt.is_some_and(|a| kotlin_subtree_has_settings_include_call(a, self.source))
            {
                self.record_dynamic_include(guards, node_span(node, self.line_index));
            }
            return;
        }
        let callee_name = callee_node_simple_name(callee, self.source);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);
        let span = node_span(node, self.line_index);

        match callee_name.as_str() {
            "enableFeaturePreview" => {
                if let Some(args) = args_opt {
                    for arg in kotlin_value_args(args) {
                        match kotlin_string_literal(unwrap_kotlin_expr(arg), self.source) {
                            StringExpr::Literal(s) if s == "TYPESAFE_PROJECT_ACCESSORS" => {
                                if !guards.is_empty() || has_err {
                                    self.facts.typesafe_accessors_dynamic = true;
                                } else {
                                    self.facts.typesafe_accessors_enabled = true;
                                }
                            }
                            StringExpr::Literal(_) => {}
                            _ => self.facts.typesafe_accessors_dynamic = true,
                        }
                    }
                }
            }
            "plugins" => {
                if let Some(body) = lambda_opt {
                    self.walk_kotlin_plugins_block(body, guards, has_err);
                }
            }
            "pluginManagement" | "dependencyResolutionManagement" | "versionCatalogs"
            | "buildCache" | "gradleEnterprise" | "develocity" | "buildscript" | "gradle"
            | "settings" | "rootProject" | "project" | "repositories" => {
                // Standard settings DSL blocks without custom module inclusion semantics.
                match callee_name.as_str() {
                    "pluginManagement" => {
                        if let Some(body) = lambda_opt {
                            self.walk_kotlin_statements(body, guards, BuildRole::PluginBuild, false, has_err, depth + 1);
                        }
                    }
                    "dependencyResolutionManagement" => {
                        if let Some(body) = lambda_opt {
                            self.walk_kotlin_statements(body, guards, role, false, has_err, depth + 1);
                        }
                    }
                    "versionCatalogs" => {
                        if let Some(body) = lambda_opt {
                            self.walk_kotlin_statements(body, guards, role, true, has_err, depth + 1);
                        }
                    }
                    _ => {}
                }
            }
            "create" | "register" if in_version_catalogs => {
                let alias_opt = args_opt
                    .and_then(|a| kotlin_value_args(a).into_iter().next())
                    .and_then(|first| match kotlin_string_literal(unwrap_kotlin_expr(first), self.source) {
                        StringExpr::Literal(alias) if is_valid_catalog_alias_key(&alias) => {
                            Some(alias)
                        }
                        _ => None,
                    });
                let Some(alias) = alias_opt else {
                    self.emit_diag(
                        ReasonCode::UnsupportedExpression,
                        "invalid_or_dynamic_catalog_declaration",
                        span,
                    );
                    return;
                };
                // Conditional or error-bearing catalog creation is marked unavailable (file_literal = None).
                let file_lit = if !guards.is_empty() || has_err {
                    None
                } else {
                    lambda_opt.and_then(|body| find_kotlin_catalog_from_files(body, self.source))
                };
                if let Some(ref lit) = file_lit {
                    self.facts.declared_refs.push(DeclaredPathRef {
                        base: self.path.clone(),
                        literal: lit.clone(),
                        kind: DeclaredPathKind::CatalogFile,
                    });
                }
                self.facts.catalog_decls.push(GradleCatalogDeclSite {
                    alias,
                    file_literal: file_lit,
                    span,
                });
            }
            "include" => {
                let mut paths = Vec::new();
                let mut dynamic = has_err;
                if has_err {
                    // Never promote literals from a malformed `include(...)` call.
                } else if let Some(args) = args_opt {
                    let vargs = kotlin_value_args(args);
                    if vargs.is_empty() {
                        dynamic = true;
                    }
                    for arg in vargs {
                        match kotlin_string_literal(unwrap_kotlin_expr(arg), self.source) {
                            StringExpr::Literal(s) if is_valid_gradle_project_path(&s, false) => {
                                paths.push(s)
                            }
                            _ => dynamic = true,
                        }
                    }
                } else {
                    dynamic = true;
                }
                self.facts.includes.push(GradleIncludeSite {
                    paths,
                    conditional: !guards.is_empty(),
                    dynamic,
                    span,
                });
            }
            "includeBuild" => {
                let target_raw = args_opt
                    .and_then(|a| kotlin_value_args(a).into_iter().next())
                    .map(unwrap_kotlin_expr)
                    .and_then(|arg| match kotlin_string_literal(arg, self.source) {
                        StringExpr::Literal(s) if !has_err => Some(s),
                        _ => None,
                    });
                let target_literal = target_raw
                    .as_deref()
                    .map(DeclaredLiteral::from_source_literal);
                if let Some(raw) = target_raw.as_deref() {
                    self.facts.declared_refs.push(DeclaredPathRef::from_raw_literal(
                        self.path.clone(),
                        raw,
                        DeclaredPathKind::BuildInclusion,
                    ));
                }
                let mut walker = IncludeBuildWalker::new(self.source, self.parsed, self.line_index);
                if let Some(body) = lambda_opt {
                    walker.walk_body(body, &[], has_err, 0, false, true);
                }
                let explicit_name = walker.explicit_name;
                let mut substitutions = walker.substitutions;
                let limit_hit = walker.limit_hit;
                if limit_hit {
                    // Truncation invalidates substitution uniqueness; name invalidation already
                    // happened at the point of uncertainty so later unconditional assignments recover.
                    substitutions.push(GradleSubstitutionSite {
                        module_coord: Some("?truncated".to_string()),
                        target_project_path: None,
                        guards: Vec::new(),
                        span: node_span(node, self.line_index),
                    });
                    self.emit_diag(
                        ReasonCode::UnsupportedExpression,
                        "substitution_nesting_limit",
                        node_span(node, self.line_index),
                    );
                }
                self.facts.build_inclusions.push(GradleBuildInclusionSite {
                    role,
                    target_literal,
                    explicit_name,
                    guards: guards.to_vec(),
                    substitutions,
                    span,
                });
            }
            "includeFlat" | "apply" => {}
            other if !in_version_catalogs && role == BuildRole::CompositeBuild => {
                if let Some(args) = args_opt {
                    let (string_args, has_dynamic_arg) =
                        extract_kotlin_custom_string_args(args, self.source, has_err);
                    if !string_args.is_empty() || has_dynamic_arg {
                        self.facts.custom_include_calls.push(GradleCustomSettingsCall {
                            call_name: other.to_string(),
                            string_args,
                            has_dynamic_arg,
                            conditional: !guards.is_empty(),
                            span,
                        });
                    }
                }
                if let Some(body) = lambda_opt {
                    self.walk_kotlin_custom_settings_block(body, other, guards, has_err, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn walk_kotlin_plugins_block(&mut self, container: Node<'_>, guards: &[Guard], owner_err: bool) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            let node = unwrap_kotlin_expr(node);
            match node.kind() {
                "block" | "statements" | "control_structure_body" | "lambda_literal"
                | "annotated_lambda" => {
                    self.walk_kotlin_plugins_block(node, guards, owner_err);
                }
                "infix_expression" => {
                    // Unwrap multi-level infix chains like `id("com.foo") version "1.0" apply false`.
                    let mut cur = node;
                    let mut apply_false = false;
                    while cur.kind() == "infix_expression" {
                        let txt = node_text(cur, self.source);
                        if let Some(rhs) = cur.named_child(2) {
                            let op = cur
                                .named_child(1)
                                .map(|n| node_text(n, self.source).trim())
                                .unwrap_or("");
                            if op == "apply" && node_text(rhs, self.source).trim() == "false" {
                                apply_false = true;
                            }
                        } else if txt.trim_end().ends_with("apply false") {
                            apply_false = true;
                        }
                        if let Some(first) = cur.named_child(0) {
                            cur = unwrap_kotlin_expr(first);
                        } else {
                            break;
                        }
                    }
                    if cur.kind() == "call_expression" {
                        self.handle_kotlin_plugin_entry_with_flag(
                            cur,
                            guards,
                            owner_err,
                            apply_false,
                        );
                    }
                }
                "call_expression" => {
                    self.handle_kotlin_plugin_entry_with_flag(node, guards, owner_err, false);
                }
                _ => {}
            }
        }
    }

    fn handle_kotlin_plugin_entry_with_flag(
        &mut self,
        node: Node<'_>,
        guards: &[Guard],
        owner_err: bool,
        apply_false: bool,
    ) {
        let (callee_opt, args_opt, _) = decompose_kotlin_call(node);
        let Some(callee) = callee_opt else {
            return;
        };
        if !is_kotlin_bare(callee) {
            return;
        }
        let cname = callee_node_simple_name(callee, self.source);
        let span = node_span(node, self.line_index);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);
        if cname == "id" {
            let plugin_id = args_opt
                .and_then(|a| kotlin_value_args(a).into_iter().next())
                .and_then(|arg| match kotlin_string_literal(unwrap_kotlin_expr(arg), self.source) {
                    StringExpr::Literal(s) if !has_err && is_valid_gradle_plugin_id(&s) => Some(s),
                    _ => None,
                });
            self.facts.settings_plugins.push(GradlePluginApplySite {
                plugin_id,
                catalog_alias: None,
                constant_ref: None,
                apply_false,
                guards: guards.to_vec(),
                span,
            });
        } else if cname == "alias" {
            let catalog_alias = args_opt
                .and_then(|a| kotlin_value_args(a).into_iter().next())
                .and_then(|arg| {
                    strict_ident_chain(unwrap_kotlin_expr(arg), self.source)
                        .map(|segs| segs.join("."))
                });
            self.facts.settings_plugins.push(GradlePluginApplySite {
                plugin_id: None,
                catalog_alias,
                constant_ref: None,
                apply_false,
                guards: guards.to_vec(),
                span,
            });
        }
    }

    fn walk_kotlin_custom_settings_block(
        &mut self,
        container: Node<'_>,
        block_name: &str,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            return;
        }
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            let node = unwrap_kotlin_expr(node);
            match node.kind() {
                "block" | "statements" | "control_structure_body" | "lambda_literal"
                | "annotated_lambda" => {
                    self.walk_kotlin_custom_settings_block(
                        node,
                        block_name,
                        guards,
                        owner_err,
                        depth + 1,
                    );
                }
                "if_expression" | "when_expression" => {
                    let mut cond_guards = guards.to_vec();
                    cond_guards.push(Guard {
                        expr_span: node_span(node, self.line_index),
                        branch: GuardBranch::Then,
                        summary: "custom_settings_cond".to_string(),
                    });
                    // Walk ONLY branch bodies, never condition expressions (e.g. `hasProperty("ci")`).
                    let mut bc = node.walk();
                    for ch in node.children(&mut bc) {
                        if matches!(
                            ch.kind(),
                            "control_structure_body" | "when_entry" | "block"
                        ) {
                            self.walk_kotlin_custom_settings_block(
                                ch,
                                block_name,
                                &cond_guards,
                                owner_err,
                                depth + 1,
                            );
                        }
                    }
                }
                "call_expression" => {
                    let (callee_opt, args_opt, lambda_opt) = decompose_kotlin_call(node);
                    let Some(callee) = callee_opt else {
                        continue;
                    };
                    if !is_kotlin_bare_or_receiver(callee, self.source, block_name) {
                        continue;
                    }
                    let cname = callee_node_simple_name(callee, self.source);
                    let has_err = owner_err || enclosing_has_error(node, self.parsed);
                    let span = node_span(node, self.line_index);
                    let (string_args, has_dynamic_arg) = match args_opt {
                        Some(args) => extract_kotlin_custom_string_args(args, self.source, has_err),
                        None => (Vec::new(), lambda_opt.is_some()),
                    };
                    if !string_args.is_empty() || has_dynamic_arg {
                        self.facts.custom_include_calls.push(GradleCustomSettingsCall {
                            call_name: cname,
                            string_args,
                            has_dynamic_arg,
                            conditional: !guards.is_empty(),
                            span,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    fn walk_groovy_statements(
        &mut self,
        container: Node<'_>,
        guards: &[Guard],
        role: BuildRole,
        in_version_catalogs: bool,
        owner_err: bool,
        depth: usize,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                "conditional_nesting_limit",
                node_span(container, self.line_index),
            );
            return;
        }
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "if_statement" => {
                    self.handle_groovy_if(node, guards, role, in_version_catalogs, owner_err, depth + 1)
                }
                "command_chain" | "method_invocation" => {
                    self.handle_groovy_call(node, guards, role, in_version_catalogs, owner_err, depth + 1);
                }
                "expression_statement" | "block" | "closure" => {
                    self.walk_groovy_statements(node, guards, role, in_version_catalogs, owner_err, depth + 1);
                }
                "assignment_expression" => {
                    self.handle_groovy_assignment(node, guards, owner_err);
                }
                "for_statement" | "enhanced_for_statement" | "while_statement"
                | "do_statement"
                    if groovy_subtree_has_settings_include_call(node, self.source) =>
                {
                    self.record_dynamic_include(guards, node_span(node, self.line_index));
                }
                _ => {}
            }
        }
    }

    fn handle_groovy_if(
        &mut self,
        node: Node<'_>,
        outer_guards: &[Guard],
        role: BuildRole,
        in_version_catalogs: bool,
        owner_err: bool,
        depth: usize,
    ) {
        if outer_guards.len() >= MAX_CONDITIONAL_DEPTH || depth >= MAX_CONDITIONAL_DEPTH {
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                "conditional_nesting_limit",
                node_span(node, self.line_index),
            );
            return;
        }
        let named = semantic_named_children(node);
        if named.is_empty() {
            return;
        }
        let cond = named[0];
        let cond_err = owner_err || node_has_error(cond, self.parsed);
        if let Some(then_node) = named.get(1) {
            let mut g = outer_guards.to_vec();
            g.push(if cond_err {
                Guard {
                    expr_span: node_span(cond, self.line_index),
                    branch: GuardBranch::Then,
                    summary: "malformed_condition".to_string(),
                }
            } else {
                make_guard(cond, self.source, self.line_index, GuardBranch::Then)
            });
            self.walk_groovy_statements(*then_node, &g, role, in_version_catalogs, cond_err, depth + 1);
        }
        if let Some(else_node) = named.get(2) {
            let mut g = outer_guards.to_vec();
            g.push(if cond_err {
                Guard {
                    expr_span: node_span(cond, self.line_index),
                    branch: GuardBranch::Else,
                    summary: "malformed_condition".to_string(),
                }
            } else {
                make_guard(cond, self.source, self.line_index, GuardBranch::Else)
            });
            self.walk_groovy_statements(*else_node, &g, role, in_version_catalogs, cond_err, depth + 1);
        }
    }

    fn handle_groovy_assignment(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        let named = semantic_named_children(node);
        if named.len() < 2 {
            return;
        }
        let lhs = named[0];
        let rhs = named[1];
        let is_plain_eq = kotlin_assignment_is_plain_eq(node, self.source);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);
        let is_conditional = !guards.is_empty() || has_err;
        let span = node_span(node, self.line_index);

        let lhs_segs = strict_ident_chain(lhs, self.source).unwrap_or_default();
        let lhs_pair = (
            lhs_segs.first().map(String::as_str),
            lhs_segs.get(1).map(String::as_str),
            lhs_segs.len(),
        );
        if lhs_pair == (Some("rootProject"), Some("name"), 2) {
            if is_conditional || !is_plain_eq {
                self.facts.root_project_name = None;
                self.facts.root_project_name_dynamic = true;
                self.facts
                    .project_renames
                    .push((":".to_string(), None, true, span));
            } else if let StringExpr::Literal(s) = groovy_string_literal(rhs, self.source)
                && is_valid_gradle_project_name(&s)
            {
                self.facts.root_project_name = Some(s.clone());
                self.facts.root_project_name_dynamic = false;
                self.facts
                    .project_renames
                    .push((":".to_string(), Some(s), false, span));
            } else {
                self.facts.root_project_name = None;
                self.facts.root_project_name_dynamic = true;
                self.facts
                    .project_renames
                    .push((":".to_string(), None, false, span));
            }
            return;
        }
        if lhs_pair == (Some("rootProject"), Some("projectDir"), 2) {
            self.root_dir_overridden = true;
            let lit = if has_err || !is_plain_eq {
                None
            } else {
                extract_groovy_project_dir_rhs(rhs, self.source, true)
            };
            self.facts
                .project_dir_overrides
                .push((":".to_string(), lit, is_conditional, span));
            return;
        }
        if lhs_pair == (Some("rootProject"), Some("buildFileName"), 2) {
            let lit = if has_err || !is_plain_eq {
                None
            } else if let StringExpr::Literal(s) = groovy_string_literal(rhs, self.source) {
                Some(DeclaredLiteral::from_source_literal(&s))
            } else {
                None
            };
            self.facts
                .build_file_name_overrides
                .push((":".to_string(), lit, is_conditional, span));
            return;
        }

        if let Some((proj_path, prop_name)) = extract_groovy_settings_project_lhs(lhs, self.source) {
            match prop_name.as_str() {
                "projectDir" => {
                    let lit = if has_err || !is_plain_eq {
                        None
                    } else {
                        extract_groovy_project_dir_rhs(rhs, self.source, self.root_dir_overridden)
                    };
                    self.facts
                        .project_dir_overrides
                        .push((proj_path, lit, is_conditional, span));
                }
                "name" => {
                    let new_name = if has_err || !is_plain_eq {
                        None
                    } else if let StringExpr::Literal(s) = groovy_string_literal(rhs, self.source)
                        && is_valid_gradle_project_name(&s)
                    {
                        Some(s)
                    } else {
                        None
                    };
                    self.facts
                        .project_renames
                        .push((proj_path, new_name, is_conditional, span));
                }
                "buildFileName" => {
                    let lit = if has_err || !is_plain_eq {
                        None
                    } else if let StringExpr::Literal(s) = groovy_string_literal(rhs, self.source) {
                        Some(DeclaredLiteral::from_source_literal(&s))
                    } else {
                        None
                    };
                    self.facts
                        .build_file_name_overrides
                        .push((proj_path, lit, is_conditional, span));
                }
                _ => {}
            }
        }
    }

    fn handle_groovy_call(
        &mut self,
        node: Node<'_>,
        guards: &[Guard],
        role: BuildRole,
        in_version_catalogs: bool,
        owner_err: bool,
        depth: usize,
    ) {
        let (recv_opt, name, args, closure_opt) = decompose_groovy_call_with_receiver(node, self.source);
        if recv_opt.is_some_and(|r| r != "settings") {
            if closure_opt
                .is_some_and(|cl| groovy_subtree_has_settings_include_call(cl, self.source))
                || args
                    .iter()
                    .any(|a| groovy_subtree_has_settings_include_call(*a, self.source))
            {
                self.record_dynamic_include(guards, node_span(node, self.line_index));
            }
            return;
        }
        let has_err = owner_err || enclosing_has_error(node, self.parsed);
        let span = node_span(node, self.line_index);

        match name.as_str() {
            "enableFeaturePreview" => {
                for arg in args {
                    match groovy_string_literal(arg, self.source) {
                        StringExpr::Literal(s) if s == "TYPESAFE_PROJECT_ACCESSORS" => {
                            if !guards.is_empty() || has_err {
                                self.facts.typesafe_accessors_dynamic = true;
                            } else {
                                self.facts.typesafe_accessors_enabled = true;
                            }
                        }
                        StringExpr::Literal(_) => {}
                        _ => self.facts.typesafe_accessors_dynamic = true,
                    }
                }
            }
            "plugins" => {
                if let Some(cl) = closure_opt {
                    self.walk_groovy_plugins_block(cl, guards, has_err);
                }
            }
            "pluginManagement" => {
                if let Some(cl) = closure_opt {
                    self.walk_groovy_statements(cl, guards, BuildRole::PluginBuild, false, has_err, depth + 1);
                }
            }
            "dependencyResolutionManagement" => {
                if let Some(cl) = closure_opt {
                    self.walk_groovy_statements(cl, guards, role, false, has_err, depth + 1);
                }
            }
            "versionCatalogs" => {
                if let Some(cl) = closure_opt {
                    self.walk_groovy_statements(cl, guards, role, true, has_err, depth + 1);
                }
            }
            "create" | "register" if in_version_catalogs => {
                let alias_opt = args.first().and_then(|first| match groovy_string_literal(*first, self.source) {
                    StringExpr::Literal(alias) if is_valid_catalog_alias_key(&alias) => Some(alias),
                    _ => None,
                });
                let Some(alias) = alias_opt else {
                    self.emit_diag(
                        ReasonCode::UnsupportedExpression,
                        "invalid_or_dynamic_catalog_declaration",
                        span,
                    );
                    return;
                };
                let file_lit = if !guards.is_empty() || has_err {
                    None
                } else {
                    closure_opt.and_then(|cl| find_groovy_catalog_from_files(cl, self.source))
                };
                if let Some(ref lit) = file_lit {
                    self.facts.declared_refs.push(DeclaredPathRef {
                        base: self.path.clone(),
                        literal: lit.clone(),
                        kind: DeclaredPathKind::CatalogFile,
                    });
                }
                self.facts.catalog_decls.push(GradleCatalogDeclSite {
                    alias,
                    file_literal: file_lit,
                    span,
                });
            }
            "include" => {
                let mut paths = Vec::new();
                let mut dynamic = has_err;
                if has_err {
                    // Never promote literals from malformed `include`.
                } else if args.is_empty() {
                    dynamic = true;
                } else {
                    for arg in args {
                        match groovy_string_literal(arg, self.source) {
                            StringExpr::Literal(s) if is_valid_gradle_project_path(&s, false) => {
                                paths.push(s)
                            }
                            _ => dynamic = true,
                        }
                    }
                }
                self.facts.includes.push(GradleIncludeSite {
                    paths,
                    conditional: !guards.is_empty(),
                    dynamic,
                    span,
                });
            }
            "includeBuild" => {
                let target_raw = args.first().and_then(|arg| match groovy_string_literal(*arg, self.source) {
                    StringExpr::Literal(s) if !has_err => Some(s),
                    _ => None,
                });
                let target_literal = target_raw
                    .as_deref()
                    .map(DeclaredLiteral::from_source_literal);
                if let Some(raw) = target_raw.as_deref() {
                    self.facts.declared_refs.push(DeclaredPathRef::from_raw_literal(
                        self.path.clone(),
                        raw,
                        DeclaredPathKind::BuildInclusion,
                    ));
                }
                let mut walker = IncludeBuildWalker::new(self.source, self.parsed, self.line_index);
                if let Some(cl) = closure_opt {
                    walker.walk_body(cl, &[], has_err, 0, false, false);
                }
                let explicit_name = walker.explicit_name;
                let mut substitutions = walker.substitutions;
                let limit_hit = walker.limit_hit;
                if limit_hit {
                    substitutions.push(GradleSubstitutionSite {
                        module_coord: Some("?truncated".to_string()),
                        target_project_path: None,
                        guards: Vec::new(),
                        span: node_span(node, self.line_index),
                    });
                    self.emit_diag(
                        ReasonCode::UnsupportedExpression,
                        "substitution_nesting_limit",
                        node_span(node, self.line_index),
                    );
                }
                self.facts.build_inclusions.push(GradleBuildInclusionSite {
                    role,
                    target_literal,
                    explicit_name,
                    guards: guards.to_vec(),
                    substitutions,
                    span,
                });
            }
            "buildCache" | "gradleEnterprise" | "develocity" | "buildscript" | "gradle"
            | "settings" | "rootProject" | "project" | "includeFlat" | "apply" | "repositories" => {}
            other if !in_version_catalogs && role == BuildRole::CompositeBuild => {
                if !args.is_empty() {
                    let (string_args, has_dynamic_arg) =
                        extract_groovy_custom_string_args(&args, self.source, has_err);
                    if !string_args.is_empty() || has_dynamic_arg {
                        self.facts.custom_include_calls.push(GradleCustomSettingsCall {
                            call_name: other.to_string(),
                            string_args,
                            has_dynamic_arg,
                            conditional: !guards.is_empty(),
                            span,
                        });
                    }
                }
                if let Some(cl) = closure_opt {
                    self.walk_groovy_custom_settings_block(cl, other, guards, has_err, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn walk_groovy_plugins_block(&mut self, container: Node<'_>, guards: &[Guard], owner_err: bool) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "expression_statement" | "block" | "closure" => {
                    self.walk_groovy_plugins_block(node, guards, owner_err);
                }
                "command_chain" | "method_invocation" => {
                    let (recv_opt, name, args, _) =
                        decompose_groovy_call_with_receiver(node, self.source);
                    if recv_opt.is_some() {
                        continue;
                    }
                    let span = node_span(node, self.line_index);
                    let has_err = owner_err || enclosing_has_error(node, self.parsed);
                    if name == "id" {
                        let plugin_id = args.first().and_then(|arg| match groovy_string_literal(*arg, self.source) {
                            StringExpr::Literal(s) if !has_err && is_valid_gradle_plugin_id(&s) => Some(s),
                            _ => None,
                        });
                        let apply_false = args.iter().any(|arg| {
                            node_text(*arg, self.source).trim().replace(' ', "") == "apply:false"
                        });
                        self.facts.settings_plugins.push(GradlePluginApplySite {
                            plugin_id,
                            catalog_alias: None,
                            constant_ref: None,
                            apply_false,
                            guards: guards.to_vec(),
                            span,
                        });
                    } else if name == "alias" {
                        let catalog_alias = args
                            .first()
                            .and_then(|arg| {
                                let raw = node_text(*arg, self.source).trim();
                                let segs: Vec<&str> = raw.split('.').collect();
                                (segs.len() >= 2
                                    && segs.iter().all(|s| {
                                        !s.is_empty()
                                            && s.chars()
                                                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                                    }))
                                .then(|| segs.join("."))
                            });
                        self.facts.settings_plugins.push(GradlePluginApplySite {
                            plugin_id: None,
                            catalog_alias,
                            constant_ref: None,
                            apply_false: false,
                            guards: guards.to_vec(),
                            span,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    fn walk_groovy_custom_settings_block(
        &mut self,
        container: Node<'_>,
        block_name: &str,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            return;
        }
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "expression_statement" | "block" | "closure" => {
                    self.walk_groovy_custom_settings_block(
                        node,
                        block_name,
                        guards,
                        owner_err,
                        depth + 1,
                    );
                }
                "if_statement" => {
                    let mut cond_guards = guards.to_vec();
                    cond_guards.push(Guard {
                        expr_span: node_span(node, self.line_index),
                        branch: GuardBranch::Then,
                        summary: "custom_settings_cond".to_string(),
                    });
                    // Walk ONLY branch bodies, never the `if` condition expression.
                    let mut bc = node.walk();
                    for ch in node.children(&mut bc) {
                        if matches!(ch.kind(), "block" | "expression_statement") {
                            self.walk_groovy_custom_settings_block(
                                ch,
                                block_name,
                                &cond_guards,
                                owner_err,
                                depth + 1,
                            );
                        }
                    }
                }
                "command_chain" | "method_invocation" => {
                    let (recv_opt, name, args, closure_opt) =
                        decompose_groovy_call_with_receiver(node, self.source);
                    if recv_opt.is_some_and(|r| r != block_name) {
                        continue;
                    }
                    let has_err = owner_err || enclosing_has_error(node, self.parsed);
                    let span = node_span(node, self.line_index);
                    let (string_args, has_dynamic_arg) = if !args.is_empty() {
                        extract_groovy_custom_string_args(&args, self.source, has_err)
                    } else {
                        (Vec::new(), closure_opt.is_some())
                    };
                    if !string_args.is_empty() || has_dynamic_arg {
                        self.facts.custom_include_calls.push(GradleCustomSettingsCall {
                            call_name: name,
                            string_args,
                            has_dynamic_arg,
                            conditional: !guards.is_empty(),
                            span,
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

fn is_safe_custom_settings_arg(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 256
        || s.contains("://")
        || s.contains('\\')
        || s.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }
    if s == "." || is_valid_gradle_project_path(s, false) {
        return true;
    }
    if s.starts_with('/') || s.contains(':') {
        return false;
    }
    s.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    })
}

fn extract_kotlin_custom_string_args(
    args_node: Node<'_>,
    source: &str,
    has_err: bool,
) -> (Vec<String>, bool) {
    let mut string_args = Vec::new();
    let mut has_dynamic_arg = has_err;
    if has_err {
        return (string_args, true);
    }
    for arg in kotlin_value_args(args_node) {
        match kotlin_string_literal(unwrap_kotlin_expr(arg), source) {
            StringExpr::Literal(s) if is_safe_custom_settings_arg(&s) => string_args.push(s),
            _ => has_dynamic_arg = true,
        }
    }
    (string_args, has_dynamic_arg)
}

fn extract_groovy_custom_string_args(
    args: &[Node<'_>],
    source: &str,
    has_err: bool,
) -> (Vec<String>, bool) {
    let mut string_args = Vec::new();
    let mut has_dynamic_arg = has_err;
    if has_err {
        return (string_args, true);
    }
    for arg in args {
        match groovy_string_literal(*arg, source) {
            StringExpr::Literal(s) if is_safe_custom_settings_arg(&s) => string_args.push(s),
            _ => has_dynamic_arg = true,
        }
    }
    (string_args, has_dynamic_arg)
}

fn kotlin_subtree_has_settings_include_call(root: Node<'_>, source: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "call_expression"
            && let (Some(callee), _, _) = decompose_kotlin_call(node)
            && is_kotlin_bare_or_receiver(callee, source, "settings")
        {
            let name = callee_node_simple_name(callee, source);
            if matches!(name.as_str(), "include" | "includeFlat") {
                return true;
            }
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            if ch.is_named() {
                stack.push(ch);
            }
        }
    }
    false
}

fn groovy_subtree_has_settings_include_call(root: Node<'_>, source: &str) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "command_chain" | "method_invocation") {
            let (recv_opt, name, _, _) = decompose_groovy_call_with_receiver(node, source);
            if recv_opt.is_none_or(|r| r == "settings")
                && matches!(name.as_str(), "include" | "includeFlat")
            {
                return true;
            }
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            if ch.is_named() {
                stack.push(ch);
            }
        }
    }
    false
}

struct IncludeBuildWalker<'a> {
    source: &'a str,
    parsed: &'a ParsedSyntax,
    line_index: &'a LineIndex,
    explicit_name: Option<String>,
    substitutions: Vec<GradleSubstitutionSite>,
    limit_hit: bool,
}

impl<'a> IncludeBuildWalker<'a> {
    fn new(source: &'a str, parsed: &'a ParsedSyntax, line_index: &'a LineIndex) -> Self {
        Self {
            source,
            parsed,
            line_index,
            explicit_name: None,
            substitutions: Vec::new(),
            limit_hit: false,
        }
    }

    fn mark_limit_hit(&mut self, in_subst: bool) {
        if !in_subst {
            self.explicit_name = Some(String::new());
        }
        self.limit_hit = true;
    }

    fn walk_body(
        &mut self,
        container: Node<'_>,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
        in_subst: bool,
        is_kotlin: bool,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            self.mark_limit_hit(in_subst);
            return;
        }
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            if is_kotlin {
                self.walk_kotlin_entry(node, guards, owner_err, depth, in_subst);
            } else {
                self.walk_groovy_entry(node, guards, owner_err, depth, in_subst);
            }
        }
    }

    fn record_name_assignment(
        &mut self,
        node: Node<'_>,
        guards: &[Guard],
        owner_err: bool,
        is_kotlin: bool,
    ) {
        let named = semantic_named_children(node);
        if named.len() >= 2 && node_text(named[0], self.source).trim() == "name" {
            let literal = if is_kotlin {
                kotlin_string_literal(unwrap_kotlin_expr(named[1]), self.source)
            } else {
                groovy_string_literal(named[1], self.source)
            };
            if guards.is_empty()
                && !owner_err
                && !enclosing_has_error(node, self.parsed)
                && kotlin_assignment_is_plain_eq(node, self.source)
                && let StringExpr::Literal(s) = literal
                && is_valid_gradle_project_name(&s)
            {
                self.explicit_name = Some(s);
            } else {
                // Empty sentinel distinguishes invalidated `name = ...` from absent assignment,
                // suppressing bogus basename derivation in Phase B without leaking secrets.
                self.explicit_name = Some(String::new());
            }
        }
    }

    fn walk_if_branches(
        &mut self,
        node: Node<'_>,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
        in_subst: bool,
        is_kotlin: bool,
    ) {
        if guards.len() >= MAX_CONDITIONAL_DEPTH {
            self.mark_limit_hit(in_subst);
            return;
        }
        let named = semantic_named_children(node);
        if named.is_empty() {
            return;
        }
        let cond = named[0];
        let cond_err = owner_err || node_has_error(cond, self.parsed);
        for (idx, branch) in [(1, GuardBranch::Then), (2, GuardBranch::Else)] {
            if let Some(branch_node) = named.get(idx) {
                let mut bg = guards.to_vec();
                bg.push(if cond_err {
                    Guard {
                        expr_span: node_span(cond, self.line_index),
                        branch,
                        summary: "malformed_condition".to_string(),
                    }
                } else {
                    make_guard(cond, self.source, self.line_index, branch)
                });
                if is_kotlin {
                    self.walk_kotlin_entry(*branch_node, &bg, cond_err, depth + 1, in_subst);
                } else {
                    self.walk_groovy_entry(*branch_node, &bg, cond_err, depth + 1, in_subst);
                }
            }
        }
    }

    fn walk_kotlin_entry(
        &mut self,
        node: Node<'_>,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
        in_subst: bool,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            self.mark_limit_hit(in_subst);
            return;
        }
        match node.kind() {
            "assignment" => self.record_name_assignment(node, guards, owner_err, true),
            "if_expression" => {
                self.walk_if_branches(node, guards, owner_err, depth, in_subst, true);
            }
            "when_expression" => {
                if guards.len() >= MAX_CONDITIONAL_DEPTH {
                    self.mark_limit_hit(in_subst);
                    return;
                }
                let subj_err = owner_err
                    || node
                        .named_child(0)
                        .is_some_and(|c| c.kind() != "when_entry" && node_has_error(c, self.parsed));
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    if ch.kind() == "when_entry" {
                        let mut wg = guards.to_vec();
                        let entry_err = subj_err || node_has_error(ch, self.parsed);
                        let summary = if entry_err {
                            "when:malformed_condition".to_string()
                        } else {
                            ch.child_by_field_name("condition")
                                .map(|cc| redact_when_guard_ast(cc, self.source))
                                .unwrap_or_else(|| "when:else".to_string())
                        };
                        wg.push(Guard {
                            expr_span: node_span(ch, self.line_index),
                            branch: GuardBranch::Then,
                            summary,
                        });
                        if let Some(body) =
                            crate::gradle::convention::find_kotlin_when_entry_body(ch)
                        {
                            self.walk_kotlin_entry(body, &wg, entry_err, depth + 1, in_subst);
                        }
                    }
                }
            }
            "call_expression" => {
                let (callee, args_opt, lambda_opt) = decompose_kotlin_call(node);
                let Some(callee) = callee else {
                    return;
                };
                let cname = callee_node_simple_name(callee, self.source);
                let has_err = owner_err || enclosing_has_error(node, self.parsed);
                if cname == "dependencySubstitution" && is_kotlin_bare(callee) {
                    if let Some(body) = lambda_opt {
                        self.walk_body(body, guards, has_err, depth + 1, true, true);
                    }
                } else if cname == "using"
                    && callee.kind() == "navigation_expression"
                    && let Some((recv, _)) = split_kotlin_nav(callee)
                {
                    let (rcallee, rargs, _) = decompose_kotlin_call(recv);
                    if rcallee.is_some_and(|rc| {
                        is_kotlin_bare(rc) && callee_node_simple_name(rc, self.source) == "substitute"
                    }) {
                        let module_coord = if has_err {
                            None
                        } else {
                            rargs.and_then(|a| extract_kotlin_module_coord(a, self.source))
                        };
                        let target_project_path = if has_err {
                            None
                        } else {
                            args_opt.and_then(|a| {
                                kotlin_value_args(a)
                                    .into_iter()
                                    .next()
                                    .and_then(|arg| extract_kotlin_project_call_path(arg, self.source))
                            })
                        };
                        self.substitutions.push(GradleSubstitutionSite {
                            module_coord,
                            target_project_path,
                            guards: guards.to_vec(),
                            span: node_span(node, self.line_index),
                        });
                    }
                }
            }
            _ => self.walk_body(node, guards, owner_err, depth + 1, in_subst, true),
        }
    }

    fn walk_groovy_entry(
        &mut self,
        node: Node<'_>,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
        in_subst: bool,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            self.mark_limit_hit(in_subst);
            return;
        }
        match node.kind() {
            "assignment_expression" => self.record_name_assignment(node, guards, owner_err, false),
            "if_statement" => {
                self.walk_if_branches(node, guards, owner_err, depth, in_subst, false);
            }
            "command_chain" | "method_invocation" => {
                let (recv_opt, name, _args, cl) =
                    decompose_groovy_call_with_receiver(node, self.source);
                let has_err = owner_err || enclosing_has_error(node, self.parsed);
                if name == "dependencySubstitution" && recv_opt.is_none() {
                    if let Some(body) = cl {
                        self.walk_body(body, guards, has_err, depth + 1, true, false);
                    }
                } else if let Some((coord, proj)) =
                    parse_groovy_substitute_using_strict(node, self.source)
                {
                    self.substitutions.push(GradleSubstitutionSite {
                        module_coord: if has_err { None } else { coord },
                        target_project_path: if has_err { None } else { proj },
                        guards: guards.to_vec(),
                        span: node_span(node, self.line_index),
                    });
                }
            }
            _ => self.walk_body(node, guards, owner_err, depth + 1, in_subst, false),
        }
    }
}

fn find_kotlin_catalog_from_files(container: Node<'_>, source: &str) -> Option<DeclaredLiteral> {
    let mut found: Option<DeclaredLiteral> = None;
    let mut saw_from = false;
    for node in semantic_named_children(container) {
        if node.kind() != "call_expression" {
            // Any conditional or unrecognized statement (e.g. programmatic `version(...)` /
            // `library(...)` mutation) invalidates exact TOML-only catalog certainty!
            return None;
        }
        let (callee, args_opt, lambda_opt) = decompose_kotlin_call(node);
        let c = callee?;
        if !is_kotlin_bare(c) || callee_node_simple_name(c, source) != "from" {
            return None;
        }
        // Only a single unconditional `from(files("<single-literal>"))` is exact.
        if saw_from || lambda_opt.is_some() {
            return None;
        }
        saw_from = true;
        let args = args_opt?;
        let from_args = kotlin_value_args(args);
        if from_args.len() != 1 {
            return None;
        }
        let (fc, fargs, flambda) = decompose_kotlin_call(unwrap_kotlin_expr(from_args[0]));
        let fc = fc?;
        if !is_kotlin_bare(fc)
            || callee_node_simple_name(fc, source) != "files"
            || flambda.is_some()
        {
            return None;
        }
        let fargs = kotlin_value_args(fargs?);
        if fargs.len() != 1 {
            return None;
        }
        match kotlin_string_literal(unwrap_kotlin_expr(fargs[0]), source) {
            StringExpr::Literal(path_str) => {
                found = Some(DeclaredLiteral::from_source_literal(&path_str));
            }
            _ => return None,
        }
    }
    found
}

fn find_groovy_catalog_from_files(container: Node<'_>, source: &str) -> Option<DeclaredLiteral> {
    let mut found: Option<DeclaredLiteral> = None;
    let mut saw_from = false;
    for node in semantic_named_children(container) {
        let target = if node.kind() == "expression_statement" {
            semantic_named_children(node).into_iter().next()
        } else {
            Some(node)
        };
        let Some(n) = target else {
            continue;
        };
        if !matches!(n.kind(), "method_invocation" | "command_chain") {
            return None;
        }
        let (recv_opt, name, args, cl) = decompose_groovy_call_with_receiver(n, source);
        if recv_opt.is_some() || name != "from" {
            // Programmatic mutations like `version('v', '2.0')` invalidate exact TOML-only certainty!
            return None;
        }
        // Only a single unconditional `from(files('<single-literal>'))` is exact.
        if saw_from || cl.is_some() || args.len() != 1 {
            return None;
        }
        saw_from = true;
        let (frecv, fname, fargs, fcl) = decompose_groovy_call_with_receiver(args[0], source);
        if frecv.is_some() || fname != "files" || fcl.is_some() || fargs.len() != 1 {
            return None;
        }
        match groovy_string_literal(fargs[0], source) {
            StringExpr::Literal(path_str) => {
                found = Some(DeclaredLiteral::from_source_literal(&path_str));
            }
            _ => return None,
        }
    }
    found
}

fn extract_kotlin_module_coord(args_node: Node<'_>, source: &str) -> Option<String> {
    let first = kotlin_value_args(args_node).into_iter().next()?;
    let (callee, inner_args, _) = decompose_kotlin_call(unwrap_kotlin_expr(first));
    let callee = callee?;
    if !is_kotlin_bare(callee) || callee_node_simple_name(callee, source) != "module" {
        return None;
    }
    let inner_first = kotlin_value_args(inner_args?).into_iter().next()?;
    match kotlin_string_literal(unwrap_kotlin_expr(inner_first), source) {
        StringExpr::Literal(s) if is_valid_maven_module_coord(&s) => Some(s),
        _ => None,
    }
}

fn extract_kotlin_project_dir_rhs(
    rhs: Node<'_>,
    source: &str,
    root_dir_overridden: bool,
) -> Option<DeclaredLiteral> {
    if rhs.kind() != "call_expression" {
        return None;
    }
    let (callee, args_opt, _) = decompose_kotlin_call(rhs);
    let callee = callee?;
    if !is_kotlin_bare(callee) {
        return None;
    }
    let name = callee_node_simple_name(callee, source);
    let args = kotlin_value_args(args_opt?);
    match name.as_str() {
        "file" if args.len() == 1 => {
            match kotlin_string_literal(unwrap_kotlin_expr(args[0]), source) {
                StringExpr::Literal(s) => Some(DeclaredLiteral::from_source_literal(&s)),
                _ => None,
            }
        }
        "File" if args.len() == 2 => {
            let base = node_text(unwrap_kotlin_expr(args[0]), source).trim();
            // Reject `File(rootDir, ...)` after `rootProject.projectDir` mutation because
            // frozen `project_dir_overrides` lacks a base enum to replay rootDir separately.
            if base == "settingsDir" || (base == "rootDir" && !root_dir_overridden) {
                match kotlin_string_literal(unwrap_kotlin_expr(args[1]), source) {
                    StringExpr::Literal(s) => Some(DeclaredLiteral::from_source_literal(&s)),
                    _ => None,
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_groovy_project_dir_rhs(
    rhs: Node<'_>,
    source: &str,
    root_dir_overridden: bool,
) -> Option<DeclaredLiteral> {
    if !matches!(
        rhs.kind(),
        "method_invocation" | "command_chain" | "object_creation_expression"
    ) {
        return None;
    }
    if rhs.kind() == "object_creation_expression" {
        if let Some(arg_list) = first_child_by_kind(rhs, "argument_list") {
            let args = groovy_arg_list_children(arg_list);
            if args.len() == 2 {
                let base = node_text(args[0], source).trim();
                if (base == "settingsDir" || (base == "rootDir" && !root_dir_overridden))
                    && let StringExpr::Literal(s) = groovy_string_literal(args[1], source)
                {
                    return Some(DeclaredLiteral::from_source_literal(&s));
                }
            }
        }
        return None;
    }
    let (recv_opt, name, args, _) = decompose_groovy_call_with_receiver(rhs, source);
    if recv_opt.is_none() && name == "file" && args.len() == 1 {
        if let StringExpr::Literal(s) = groovy_string_literal(args[0], source) {
            return Some(DeclaredLiteral::from_source_literal(&s));
        }
    } else if recv_opt.is_none() && name == "File" && args.len() == 2 {
        let base = node_text(args[0], source).trim();
        if (base == "settingsDir" || (base == "rootDir" && !root_dir_overridden))
            && let StringExpr::Literal(s) = groovy_string_literal(args[1], source)
        {
            return Some(DeclaredLiteral::from_source_literal(&s));
        }
    }
    None
}

// --- Shared Kotlin / Groovy AST decomposition helpers ---

pub fn is_kotlin_bare(callee: Node<'_>) -> bool {
    matches!(callee.kind(), "identifier" | "string_literal")
}

pub fn is_kotlin_bare_or_receiver(callee: Node<'_>, source: &str, allowed_recv: &str) -> bool {
    if is_kotlin_bare(callee) {
        return true;
    }
    if callee.kind() == "navigation_expression"
        && let Some((recv, _)) = split_kotlin_nav(callee)
    {
        return recv.kind() == "identifier"
            && node_text(recv, source).trim() == allowed_recv;
    }
    false
}

/// Decomposes a Kotlin `call_expression` into `(callee, value_arguments, trailing_lambda_body)`.
pub fn decompose_kotlin_call(
    node: Node<'_>,
) -> (Option<Node<'_>>, Option<Node<'_>>, Option<Node<'_>>) {
    let mut cur = node;
    let mut lambda_body = None;
    if cur.kind() == "call_expression" {
        if let Some(ann) = first_child_by_kind(cur, "annotated_lambda") {
            lambda_body = first_child_by_kind(ann, "lambda_literal").or(Some(ann));
        }
        // Only flatten the inner `call_expression` when the OUTER node is purely a trailing-lambda
        // wrapper (`foo("a") { ... }`), NEVER when the outer call carries its own argument list
        // like `libs.core.get()("unexpected")`!
        if first_child_by_kind(cur, "value_arguments").is_none()
            && first_child_by_kind(cur, "type_arguments").is_none()
            && let Some(inner_call) = first_child_by_kind(cur, "call_expression")
        {
            cur = inner_call;
        }
    }
    if cur.kind() != "call_expression" {
        return (None, None, lambda_body);
    }
    let args = first_child_by_kind(cur, "value_arguments");
    if lambda_body.is_none()
        && let Some(ann) = first_child_by_kind(cur, "annotated_lambda")
    {
        lambda_body = first_child_by_kind(ann, "lambda_literal").or(Some(ann));
    }
    let mut cursor = cur.walk();
    let callee = cur.children(&mut cursor).find(|ch| {
        ch.is_named()
            && !is_extra_comment_node(*ch)
            && !matches!(
                ch.kind(),
                "value_arguments" | "annotated_lambda" | "type_arguments"
            )
    });
    (callee, args, lambda_body)
}

pub fn kotlin_value_args(args_node: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    for va in children_by_kind(args_node, "value_argument") {
        if let Some(expr) = semantic_named_children(va).last().copied() {
            out.push(expr);
        }
    }
    out
}

pub fn kotlin_named_value_args(args_node: Node<'_>) -> Vec<(Option<Node<'_>>, Node<'_>)> {
    let mut out = Vec::new();
    for va in children_by_kind(args_node, "value_argument") {
        let named = semantic_named_children(va);
        if named.len() >= 2 && named[0].kind() == "identifier" {
            out.push((Some(named[0]), named[named.len() - 1]));
        } else if let Some(last) = named.last() {
            out.push((None, *last));
        }
    }
    out
}

pub fn split_kotlin_nav(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    if node.kind() != "navigation_expression" {
        return None;
    }
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
    let has_dot = children.iter().any(|c| !c.is_named() && c.kind() == ".");
    let has_bad_op = children
        .iter()
        .any(|c| !c.is_named() && matches!(c.kind(), "?." | "::"));
    if !has_dot || has_bad_op {
        return None;
    }
    let named: Vec<Node<'_>> = children
        .into_iter()
        .filter(|c| c.is_named() && !is_extra_comment_node(*c))
        .collect();
    if named.len() == 2 {
        Some((named[0], named[1]))
    } else {
        None
    }
}

pub fn callee_node_simple_name(node: Node<'_>, source: &str) -> String {
    match node.kind() {
        "identifier" => node_text(node, source).trim_matches('`').to_string(),
        "string_literal" => match kotlin_string_literal(node, source) {
            StringExpr::Literal(s) => s,
            _ => String::new(),
        },
        "navigation_expression" => split_kotlin_nav(node)
            .map(|(_, last)| callee_node_simple_name(last, source))
            .unwrap_or_default(),
        _ => String::new(),
    }
}

pub fn extract_kotlin_project_call_path(node: Node<'_>, source: &str) -> Option<String> {
    let n = unwrap_kotlin_expr(node);
    if n.kind() != "call_expression" {
        return None;
    }
    let (callee, args_opt, _) = decompose_kotlin_call(n);
    let callee = callee?;
    if !is_kotlin_bare(callee) || callee_node_simple_name(callee, source) != "project" {
        return None;
    }
    let args = kotlin_named_value_args(args_opt?);
    let mut found = None;
    for (name_opt, val) in args {
        if let Some(name) = name_opt {
            if node_text(name, source).trim() == "path" {
                match kotlin_string_literal(unwrap_kotlin_expr(val), source) {
                    StringExpr::Literal(s)
                        if is_valid_gradle_project_path(&s, true) && found.is_none() =>
                    {
                        found = Some(s)
                    }
                    _ => return None,
                }
            }
        } else {
            match kotlin_string_literal(unwrap_kotlin_expr(val), source) {
                StringExpr::Literal(s)
                    if is_valid_gradle_project_path(&s, true) && found.is_none() =>
                {
                    found = Some(s)
                }
                _ => return None,
            }
        }
    }
    found
}

pub fn groovy_string_literal(node: Node<'_>, source: &str) -> StringExpr {
    match node.kind() {
        "string_literal" | "gstring" | "string" => {
            let mut cursor = node.walk();
            for ch in node.children(&mut cursor) {
                if matches!(
                    ch.kind(),
                    "interpolation"
                        | "gstring_expression"
                        | "string_interpolation"
                        | "gstring_dollar_interpolation"
                        | "gstring_brace_interpolation"
                ) {
                    return StringExpr::Template;
                }
            }
            parse_raw_quoted_string(node_text(node, source), true)
        }
        _ => StringExpr::Dynamic,
    }
}

/// Decomposes a Groovy call preserving optional receiver text.
pub fn decompose_groovy_call_with_receiver<'a>(
    node: Node<'a>,
    source: &'a str,
) -> (Option<&'a str>, String, Vec<Node<'a>>, Option<Node<'a>>) {
    let mut recv = None;
    let mut name = String::new();
    let mut args = Vec::new();
    let mut closure = None;

    let children = semantic_named_children(node);
    if children.is_empty() {
        return (None, name, args, closure);
    }

    match node.kind() {
        "method_invocation" => {
            let idx;
            if children.len() >= 2 && children[1].kind() == "identifier" {
                recv = Some(node_text(children[0], source).trim());
                name = node_text(children[1], source).to_string();
                idx = 2;
            } else if matches!(children[0].kind(), "field_access" | "member_access") {
                let full = node_text(children[0], source).trim();
                if !full.contains("?.") && !full.contains("*.")
                    && let Some((r, m)) = full.rsplit_once('.')
                {
                    recv = Some(r.trim());
                    name = m.trim().to_string();
                } else {
                    name = full.to_string();
                }
                idx = 1;
            } else {
                name = node_text(children[0], source)
                    .trim_matches(['\'', '"'])
                    .to_string();
                idx = 1;
            }
            for ch in &children[idx..] {
                match ch.kind() {
                    "argument_list" => args.extend(groovy_arg_list_children(*ch)),
                    "closure" => closure = Some(*ch),
                    _ => {}
                }
            }
        }
        "command_chain" => {
            let first = children[0];
            match first.kind() {
                "string_literal" | "gstring" | "string" => {
                    name = match groovy_string_literal(first, source) {
                        StringExpr::Literal(s) => s,
                        _ => String::new(),
                    };
                }
                "member_access" | "field_access" => {
                    let full = node_text(first, source).trim();
                    if let Some((r, m)) = full.rsplit_once('.') {
                        recv = Some(r);
                        name = m.to_string();
                    } else {
                        name = full.to_string();
                    }
                }
                _ => name = node_text(first, source).to_string(),
            }
            for ch in &children[1..] {
                if ch.kind() == "closure" {
                    closure = Some(*ch);
                } else {
                    args.push(*ch);
                }
            }
        }
        _ => {}
    }

    (recv, name, args, closure)
}

pub fn groovy_arg_list_children<'a>(arg_list: Node<'a>) -> Vec<Node<'a>> {
    semantic_named_children(arg_list)
}

/// Structurally parses `project(':app').projectDir` / `.name` / `.buildFileName` LHS nodes.
fn extract_groovy_settings_project_lhs(node: Node<'_>, source: &str) -> Option<(String, String)> {
    if !matches!(node.kind(), "member_access" | "field_access") {
        return None;
    }
    let named = semantic_named_children(node);
    if named.len() < 2 {
        return None;
    }
    let prop = node_text(named[named.len() - 1], source).trim().to_string();
    let recv = named[0];
    if !matches!(recv.kind(), "method_invocation" | "command_chain") {
        return None;
    }
    let (rrecv, rname, rargs, _) = decompose_groovy_call_with_receiver(recv, source);
    if rrecv.is_some() || rname != "project" || rargs.len() != 1 {
        return None;
    }
    match groovy_string_literal(rargs[0], source) {
        StringExpr::Literal(path) if is_valid_gradle_project_path(&path, true) => Some((path, prop)),
        _ => None,
    }
}

/// Structurally parses `substitute(module('g:a')).using(project(':p'))` in Groovy AST.
fn parse_groovy_substitute_using_strict(
    node: Node<'_>,
    source: &str,
) -> Option<(Option<String>, Option<String>)> {
    if node.kind() != "method_invocation" {
        return None;
    }
    let children = semantic_named_children(node);
    let (sub_node, using_args_node) = if children.len() == 2
        && matches!(children[0].kind(), "field_access" | "member_access")
        && children[1].kind() == "argument_list"
    {
        // Real `dekobon-tree-sitter-groovy-0.9.0` AST shape:
        // method_invocation { function: field_access(object: substitute(..), field: using), arguments: argument_list }
        let fa_children = semantic_named_children(children[0]);
        if fa_children.len() < 2
            || node_text(fa_children[fa_children.len() - 1], source).trim() != "using"
        {
            return None;
        }
        (fa_children[0], children[1])
    } else if children.len() >= 3
        && node_text(children[1], source).trim() == "using"
        && children[2].kind() == "argument_list"
    {
        (children[0], children[2])
    } else {
        return None;
    };
    let (sub_recv, sub_name, sub_args, _) = decompose_groovy_call_with_receiver(sub_node, source);
    if sub_recv.is_some() || sub_name != "substitute" || sub_args.len() != 1 {
        return None;
    }
    let module_coord = {
        let (mr, mn, ma, _) = decompose_groovy_call_with_receiver(sub_args[0], source);
        if mr.is_none()
            && mn == "module"
            && ma.len() == 1
            && let StringExpr::Literal(s) = groovy_string_literal(ma[0], source)
            && is_valid_maven_module_coord(&s)
        {
            Some(s)
        } else {
            None
        }
    };
    let using_args = groovy_arg_list_children(using_args_node);
    let target_project_path = if using_args.len() == 1 {
        let (pr, pn, pa, _) = decompose_groovy_call_with_receiver(using_args[0], source);
        if pr.is_none()
            && pn == "project"
            && pa.len() == 1
            && let StringExpr::Literal(s) = groovy_string_literal(pa[0], source)
            && is_valid_gradle_project_path(&s, true)
        {
            Some(s)
        } else {
            None
        }
    } else {
        None
    };
    Some((module_coord, target_project_path))
}
