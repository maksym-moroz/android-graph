//! Real `tree-sitter` Kotlin AST extractor for `build.gradle.kts` and precompiled `*.gradle.kts` scripts.

use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use crate::contracts::{ExtractionOutput, ParseStatus};
use crate::gradle::ast_util::{
    KotlinPackage, MAX_CONDITIONAL_DEPTH, StringExpr, call_header_has_error,
    collect_semantic_ident_segments, enclosing_has_error, extract_kotlin_package,
    extract_room_schema_dir_from_raw,
    first_child_by_kind, is_valid_gradle_configuration_name, is_valid_gradle_plugin_id,
    is_valid_gradle_project_path, is_valid_gradle_source_set_name, is_valid_jvm_class_name,
    is_valid_kotlin_plain_identifier, kotlin_assignment_is_plain_eq, kotlin_bool_literal,
    kotlin_string_literal, make_guard, match_kotlin_agp_configure,
    node_has_error, node_span, node_text, parse_validated_external_coord, redact_when_guard_ast,
    semantic_named_children, strict_ident_chain, unwrap_kotlin_expr,
};
use crate::gradle::settings::{
    callee_node_simple_name, decompose_kotlin_call, is_kotlin_bare, is_kotlin_bare_or_receiver,
    kotlin_named_value_args, kotlin_value_args, split_kotlin_nav,
};
use crate::model::gradle::{
    GradleBuildFileFacts, GradleDependencySite, GradlePluginApplySite, GradlePluginSourceFacts,
    GradleProjectRelationSite, GradleRawTargetKind, Guard, GuardBranch, ModifierKind,
    ProjectRelationKind, TargetRequest,
};
use crate::provenance::{
    Diagnostic, DiagnosticSeverity, LineIndex, ReasonCode, Span,
};
use crate::source::{DeclaredLiteral, DeclaredPathKind, DeclaredPathRef, RepoPath};
use crate::syntax::ParsedSyntax;

/// Known standard Gradle / AGP / Kotlin / lint dependency configuration names.
///
/// Note: `baselineProfile` is intentionally excluded here so it routes to [`ProjectRelationKind::ProfileProducer`]
/// instead of polluting ordinary dependency traversal.
pub fn is_known_config_callee(name: &str, local_configs: &BTreeMap<String, Option<String>>) -> bool {
    if matches!(local_configs.get(name), Some(Some(_))) {
        return true;
    }
    matches!(
        name,
        "api"
            | "implementation"
            | "compileOnly"
            | "compileOnlyApi"
            | "runtimeOnly"
            | "annotationProcessor"
            | "kapt"
            | "ksp"
            | "coreLibraryDesugaring"
            | "androidTestUtil"
            | "lintChecks"
            | "lintPublish"
            | "ktlintRuleset"
            | "detektPlugins"
            | "classpath"
    ) || name.ends_with("Implementation")
        || name.ends_with("Api")
        || name.ends_with("CompileOnly")
        || name.ends_with("CompileOnlyApi")
        || name.ends_with("RuntimeOnly")
        || name.ends_with("AnnotationProcessor")
        || name.ends_with("Kapt")
        || name.ends_with("Ksp")
        || name.ends_with("LintChecks")
        || name.ends_with("LintPublish")
        || (name.starts_with("ksp")
            && name
                .chars()
                .nth(3)
                .is_some_and(|c| c.is_ascii_uppercase()))
        || (name.starts_with("kapt")
            && name
                .chars()
                .nth(4)
                .is_some_and(|c| c.is_ascii_uppercase()))
        || (name.starts_with("annotationProcessor")
            && name
                .chars()
                .nth("annotationProcessor".len())
                .is_some_and(|c| c.is_ascii_uppercase()))
}

/// Safe structural target description (never persists raw paths, credentials, or host strings).
pub fn safe_target_expr_label(kind: &GradleRawTargetKind) -> &'static str {
    match kind {
        GradleRawTargetKind::ProjectPath { .. } => "project_call",
        GradleRawTargetKind::TypeSafeAccessor { .. } => "projects_accessor",
        GradleRawTargetKind::CatalogLibrary { .. } => "catalog_library",
        GradleRawTargetKind::CatalogBundle { .. } => "catalog_bundle",
        GradleRawTargetKind::ExternalCoord { .. } => "external_coord",
        GradleRawTargetKind::Unresolved { .. } => "unresolved_expr",
    }
}

/// Extracts [`GradleBuildFileFacts`] (and optional [`GradlePluginSourceFacts`]) from a Kotlin DSL AST.
pub fn extract_build_kts(
    path: &RepoPath,
    source: &str,
    parsed: &ParsedSyntax,
    is_precompiled_plugin: bool,
) -> ExtractionOutput<(GradleBuildFileFacts, Option<GradlePluginSourceFacts>)> {
    let (imports, aliased_orig_names, has_wildcard_import) =
        extract_kotlin_imports(parsed.tree().root_node(), source);
    let mut ctx = KtsBuildExtractor {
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
        plugin_facts: None,
        local_configs: BTreeMap::new(),
        local_config_undo: Vec::new(),
        local_source_sets: BTreeMap::new(),
        imports,
        aliased_orig_names,
        has_wildcard_import,
        in_top_level_walk: true,
        conditional_limit_hit: false,
        seen_registered_plugin_ids: BTreeSet::new(),
        diagnostics: Vec::new(),
        diag_ord: 0,
    };

    ctx.walk_top_level(parsed.tree().root_node(), &[], false);

    if is_precompiled_plugin {
        let mut pf = ctx.plugin_facts.take().unwrap_or_else(empty_plugin_facts);
        let stem = path
            .file_name()
            .and_then(|f| f.strip_suffix(".gradle.kts"))
            .unwrap_or("");
        let plugin_id = if stem.is_empty() {
            String::new()
        } else {
            match extract_kotlin_package(parsed.tree().root_node(), source) {
                KotlinPackage::Valid(pkg) => format!("{pkg}.{stem}"),
                KotlinPackage::Absent => stem.to_string(),
                KotlinPackage::Invalid => {
                    // Never register an unqualified stem ID when the package header is invalid!
                    pf.has_unresolved_effect = true;
                    String::new()
                }
            }
        };
        if !plugin_id.is_empty() && is_valid_gradle_plugin_id(&plugin_id) {
            pf.registered_plugin_ids
                .push((plugin_id, Span::point(1, 1).expect("1:1 is valid")));
        }
        pf.dependencies = ctx.facts.dependencies.clone();
        pf.applied_plugins = ctx.facts.applied_plugins.clone();
        pf.declared_refs = ctx.facts.declared_refs.clone();
        if ctx.conditional_limit_hit {
            pf.has_unresolved_effect = true;
        }
        ctx.plugin_facts = Some(pf);
    }

    ExtractionOutput {
        parse_status: if parsed.has_errors() {
            ParseStatus::Partial
        } else {
            ParseStatus::Ok
        },
        facts: (ctx.facts, ctx.plugin_facts),
        diagnostics: ctx.diagnostics,
    }
}

fn empty_plugin_facts() -> GradlePluginSourceFacts {
    GradlePluginSourceFacts {
        registered_plugin_ids: Vec::new(),
        string_constants: BTreeMap::new(),
        dependencies: Vec::new(),
        applied_plugins: Vec::new(),
        has_unresolved_effect: false,
        declared_refs: Vec::new(),
    }
}

struct KtsBuildExtractor<'a> {
    path: &'a RepoPath,
    source: &'a str,
    parsed: &'a ParsedSyntax,
    line_index: &'a LineIndex,
    facts: GradleBuildFileFacts,
    plugin_facts: Option<GradlePluginSourceFacts>,
    local_configs: BTreeMap<String, Option<String>>,
    local_config_undo: Vec<(String, Option<Option<String>>)>,
    local_source_sets: BTreeMap<String, Option<String>>,
    /// Explicit non-wildcard Kotlin imports (`simple_name_or_alias` -> `Some(fqn)` or `None` on conflict).
    imports: BTreeMap<String, Option<String>>,
    /// Original simple names hidden by explicit `import ... as ...` aliases (valid or rejected),
    /// blocking unqualified shorthand fallback unless another unaliased import binds the name.
    aliased_orig_names: BTreeSet<String>,
    /// True when any wildcard import (e.g. `import first.*` or `import café.*`) is present,
    /// blocking unqualified shorthand fallback unless an explicit import binds the identifier.
    has_wildcard_import: bool,
    in_top_level_walk: bool,
    conditional_limit_hit: bool,
    seen_registered_plugin_ids: BTreeSet<String>,
    diagnostics: Vec<Diagnostic>,
    diag_ord: usize,
}

impl<'a> KtsBuildExtractor<'a> {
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

    fn walk_top_level(&mut self, container: Node<'_>, guards: &[Guard], owner_err: bool) {
        // Scope local bindings to lexical containers so conditional/block declarations never leak!
        let undo_mark = matches!(
            container.kind(),
            "block" | "control_structure_body" | "lambda_literal" | "annotated_lambda"
        )
        .then_some(self.local_config_undo.len());
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            let node = unwrap_kotlin_expr(node);
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_top_level_branch(n, g, e)
                    })
                }
                "when_expression" => {
                    self.handle_when(node, guards, owner_err, |this, n, g, e| {
                        this.walk_top_level_branch(n, g, e)
                    })
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_top_level(node, guards, owner_err);
                }
                "property_declaration" => {
                    self.try_record_local_config(node);
                }
                "assignment" => {
                    self.handle_top_level_assignment(node, guards, owner_err);
                }
                "call_expression" => {
                    self.handle_top_level_call(node, guards, owner_err);
                }
                "binary_expression" => {
                    if let Some((_, body)) = match_kotlin_agp_configure(node, self.source) {
                        let header_err = owner_err || call_header_has_error(node, self.parsed);
                        let prev = self.in_top_level_walk;
                        self.in_top_level_walk = false;
                        self.walk_android_block(body, guards, header_err);
                        self.in_top_level_walk = prev;
                    }
                }
                "function_declaration" | "class_declaration" | "object_declaration" => {}
                _ => {}
            }
        }
        if let Some(mark) = undo_mark {
            self.unwind_local_configs(mark);
        }
    }

    fn set_local_config(&mut self, key: String, val: Option<String>) {
        let prev = self.local_configs.insert(key.clone(), val);
        self.local_config_undo.push((key, prev));
    }

    fn unwind_local_configs(&mut self, mark: usize) {
        while self.local_config_undo.len() > mark {
            if let Some((k, prev)) = self.local_config_undo.pop() {
                match prev {
                    Some(v) => {
                        self.local_configs.insert(k, v);
                    }
                    None => {
                        self.local_configs.remove(&k);
                    }
                }
            }
        }
    }

    fn handle_if<F>(&mut self, node: Node<'_>, outer_guards: &[Guard], owner_err: bool, mut walk: F)
    where
        F: FnMut(&mut Self, Node<'_>, &[Guard], bool),
    {
        if outer_guards.len() >= MAX_CONDITIONAL_DEPTH {
            self.conditional_limit_hit = true;
            if self.in_top_level_walk {
                let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
                pf.has_unresolved_effect = true;
                self.emit_diag(
                    ReasonCode::UnsupportedExpression,
                    DiagnosticSeverity::Warning,
                    "gradle_plugin_registration_incomplete",
                    node_span(node, self.line_index),
                );
            }
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                DiagnosticSeverity::Warning,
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
            walk(self, *then_node, &g, cond_err);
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
            walk(self, *else_node, &g, cond_err);
        }
    }

    fn walk_top_level_branch(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        let node = unwrap_kotlin_expr(node);
        match node.kind() {
            "call_expression" => self.handle_top_level_call(node, guards, owner_err),
            "binary_expression" => {
                if let Some((_, body)) = match_kotlin_agp_configure(node, self.source) {
                    let header_err = owner_err || call_header_has_error(node, self.parsed);
                    let prev = self.in_top_level_walk;
                    self.in_top_level_walk = false;
                    self.walk_android_block(body, guards, header_err);
                    self.in_top_level_walk = prev;
                }
            }
            "assignment" => self.handle_top_level_assignment(node, guards, owner_err),
            "if_expression" => self.handle_if(node, guards, owner_err, |this, n, g, e| {
                this.walk_top_level_branch(n, g, e)
            }),
            "when_expression" => self.handle_when(node, guards, owner_err, |this, n, g, e| {
                this.walk_top_level_branch(n, g, e)
            }),
            _ => self.walk_top_level(node, guards, owner_err),
        }
    }

    fn walk_deps_branch(
        &mut self,
        node: Node<'_>,
        source_set: Option<&str>,
        guards: &[Guard],
        owner_err: bool,
    ) {
        let node = unwrap_kotlin_expr(node);
        match node.kind() {
            "call_expression" => self.handle_dependency_call(node, source_set, guards, owner_err),
            "if_expression" => self.handle_if(node, guards, owner_err, |this, n, g, e| {
                this.walk_deps_branch(n, source_set, g, e)
            }),
            "when_expression" => self.handle_when(node, guards, owner_err, |this, n, g, e| {
                this.walk_deps_branch(n, source_set, g, e)
            }),
            _ => self.walk_dependencies_block(node, source_set, guards, owner_err),
        }
    }

    fn handle_when<F>(
        &mut self,
        node: Node<'_>,
        outer_guards: &[Guard],
        owner_err: bool,
        mut walk: F,
    ) where
        F: FnMut(&mut Self, Node<'_>, &[Guard], bool),
    {
        if outer_guards.len() >= MAX_CONDITIONAL_DEPTH {
            self.conditional_limit_hit = true;
            if self.in_top_level_walk {
                let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
                pf.has_unresolved_effect = true;
                self.emit_diag(
                    ReasonCode::UnsupportedExpression,
                    DiagnosticSeverity::Warning,
                    "gradle_plugin_registration_incomplete",
                    node_span(node, self.line_index),
                );
            }
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                DiagnosticSeverity::Warning,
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
                let summary = ch
                    .child_by_field_name("condition")
                    .map(|c| redact_when_guard_ast(c, self.source))
                    .unwrap_or_else(|| "when:else".to_string());
                g.push(Guard {
                    expr_span: node_span(ch, self.line_index),
                    branch: GuardBranch::Then,
                    summary,
                });
                let entry_err = subj_err || node_has_error(ch, self.parsed);
                if let Some(body) = crate::gradle::convention::find_kotlin_when_entry_body(ch) {
                    walk(self, body, &g, entry_err);
                }
            }
        }
    }

    fn handle_top_level_assignment(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        let named = semantic_named_children(node);
        if named.len() < 2 {
            return;
        }
        let Some(lhs_segs) = strict_ident_chain(named[0], self.source) else {
            return;
        };
        let rhs = unwrap_kotlin_expr(named[1]);
        if matches!(
            lhs_segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["targetProjectPath"] | ["android", "targetProjectPath"]
        ) {
            let has_err = owner_err || enclosing_has_error(node, self.parsed);
            let is_plain_eq = kotlin_assignment_is_plain_eq(node, self.source);
            let target_path = if has_err || !is_plain_eq {
                None
            } else if let StringExpr::Literal(s) = kotlin_string_literal(rhs, self.source)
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
        let header_err = owner_err || call_header_has_error(node, self.parsed);
        if let Some((_, body)) = match_kotlin_agp_configure(node, self.source) {
            let prev = self.in_top_level_walk;
            self.in_top_level_walk = false;
            self.walk_android_block(body, guards, header_err);
            self.in_top_level_walk = prev;
            return;
        }
        let (callee_opt, args_opt, lambda_opt) = decompose_kotlin_call(node);
        let Some(callee) = callee_opt else {
            return;
        };
        let cname = callee_node_simple_name(callee, self.source);
        let span = node_span(node, self.line_index);

        // Strict receiver matching: NEVER fall through on failed navigation decomposition
        // (e.g. `anotherProject().dependencies { ... }`!).
        if callee.kind() == "navigation_expression" {
            let Some(segments) = kotlin_nav_segments(callee, self.source) else {
                return;
            };
            if matches!(
                segments.as_slice(),
                ["dependencies", "apply"] | ["project", "dependencies", "apply"]
            ) && let Some(body) = lambda_opt
            {
                let prev = self.in_top_level_walk;
                self.in_top_level_walk = false;
                self.walk_dependencies_block(body, None, guards, header_err);
                self.in_top_level_walk = prev;
                return;
            }
            if matches!(
                segments.as_slice(),
                ["dependencies", "add"] | ["project", "dependencies", "add"]
            ) {
                let add_err = owner_err || enclosing_has_error(node, self.parsed);
                self.handle_add_call(args_opt, None, guards, span, add_err, lambda_opt);
                return;
            }
            if !is_kotlin_bare_or_receiver(callee, self.source, "project") {
                return;
            }
        } else if !is_kotlin_bare(callee) {
            return;
        }

        match cname.as_str() {
            "plugins" => {
                if let Some(body) = lambda_opt {
                    let prev = self.in_top_level_walk;
                    self.in_top_level_walk = false;
                    self.walk_plugins_block(body, guards, header_err);
                    self.in_top_level_walk = prev;
                }
            }
            "apply" => {
                if let Some(args) = args_opt {
                    let apply_err = owner_err || enclosing_has_error(node, self.parsed);
                    for (name_opt, val) in kotlin_named_value_args(args) {
                        let key = name_opt.map(|n| node_text(n, self.source).trim());
                        if key == Some("from") {
                            self.emit_diag(
                                ReasonCode::UnsupportedDsl,
                                DiagnosticSeverity::Warning,
                                "unsupported_script_plugin",
                                span,
                            );
                        } else if key == Some("plugin") {
                            self.record_plugin_apply_expr(val, false, guards, span, apply_err);
                        }
                    }
                }
            }
            "dependencies" => {
                if let Some(body) = lambda_opt {
                    let prev = self.in_top_level_walk;
                    self.in_top_level_walk = false;
                    self.walk_dependencies_block(body, None, guards, header_err);
                    self.in_top_level_walk = prev;
                }
            }
            "buildscript" => {
                if let Some(body) = lambda_opt
                    && ast_block_has_bare_call(body, self.source, "dependencies")
                {
                    self.facts.has_buildscript_deps = true;
                }
            }
            "subprojects" | "allprojects" => {
                if let Some(body) = lambda_opt
                    && ast_block_has_bare_call(body, self.source, "dependencies")
                {
                    self.facts.has_cross_project_block = true;
                }
            }
            "afterEvaluate" => {
                if let Some(body) = lambda_opt
                    && ast_block_has_bare_call(body, self.source, "dependencies")
                {
                    self.emit_diag(
                        ReasonCode::DynamicContextMutation,
                        DiagnosticSeverity::Warning,
                        "dynamic_after_evaluate_dependencies",
                        span,
                    );
                }
            }
            "kotlin" => {
                if let Some(body) = lambda_opt {
                    let prev = self.in_top_level_walk;
                    self.in_top_level_walk = false;
                    self.walk_kotlin_block(body, guards, header_err);
                    self.in_top_level_walk = prev;
                }
            }
            "android" => {
                if let Some(body) = lambda_opt {
                    let prev = self.in_top_level_walk;
                    self.in_top_level_walk = false;
                    self.walk_android_block(body, guards, header_err);
                    self.in_top_level_walk = prev;
                }
            }
            "baselineProfile" => {
                let bp_err = owner_err || enclosing_has_error(node, self.parsed);
                if let Some(args) = args_opt
                    && let Some(first) = kotlin_value_args(args).first()
                {
                    self.record_baseline_profile_relation(*first, None, guards, span, bp_err);
                }
                if let Some(body) = lambda_opt {
                    self.walk_baseline_profile_block(body, guards, header_err);
                }
            }
            "room" => {
                // Only export unconditional Room schema directories into shared context.
                if let Some(body) = lambda_opt {
                    if guards.is_empty() {
                        self.walk_room_block(body, header_err);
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
            "gradlePlugin" => {
                if let Some(body) = lambda_opt {
                    if guards.is_empty() {
                        self.walk_gradle_plugin_block(body, header_err, 0);
                    } else {
                        // Conditional gradlePlugin block: mark unresolved instead of promoting as unconditional!
                        let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
                        pf.has_unresolved_effect = true;
                        self.emit_diag(
                            ReasonCode::ConditionalRegistration,
                            DiagnosticSeverity::Warning,
                            "conditional_gradle_plugin_registration",
                            span,
                        );
                    }
                }
            }
            "tasks" => {}
            _ => {}
        }
    }

    fn walk_plugins_block(&mut self, container: Node<'_>, guards: &[Guard], owner_err: bool) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            let node = unwrap_kotlin_expr(node);
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_plugins_block(n, g, e)
                    })
                }
                "when_expression" => {
                    self.handle_when(node, guards, owner_err, |this, n, g, e| {
                        this.walk_plugins_block(n, g, e)
                    })
                }
                "infix_expression" => {
                    let (base_opt, apply_false, mod_err) =
                        unwrap_kotlin_plugin_infix(node, self.source);
                    if let Some(base) = base_opt
                        && base.kind() == "call_expression"
                    {
                        self.handle_plugin_entry_call(
                            base,
                            apply_false,
                            guards,
                            owner_err || mod_err,
                        );
                    }
                }
                "call_expression" => {
                    self.handle_plugin_entry_call(node, false, guards, owner_err);
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_plugins_block(node, guards, owner_err);
                }
                _ => {}
            }
        }
    }

    fn handle_plugin_entry_call(
        &mut self,
        node: Node<'_>,
        apply_false: bool,
        guards: &[Guard],
        owner_err: bool,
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
        let first_arg = args_opt.and_then(|a| kotlin_value_args(a).into_iter().next());

        match cname.as_str() {
            "id" => {
                if let Some(arg) = first_arg {
                    self.record_plugin_apply_expr(arg, apply_false, guards, span, has_err);
                }
            }
            "alias" => {
                if let Some(arg) = first_arg {
                    // Clean-room safety: ONLY persist structurally validated `<catalog>.plugins.<alias>`.
                    let validated = if !has_err {
                        let u = unwrap_kotlin_expr(arg);
                        kotlin_nav_segments(u, self.source).and_then(|segs| {
                            if segs.len() >= 3 && segs[1] == "plugins" {
                                Some(segs.join("."))
                            } else {
                                None
                            }
                        })
                    } else {
                        None
                    };
                    self.facts.applied_plugins.push(GradlePluginApplySite {
                        plugin_id: None,
                        catalog_alias: validated,
                        constant_ref: None,
                        apply_false,
                        guards: guards.to_vec(),
                        span,
                    });
                }
            }
            "kotlin" => {
                if let Some(arg) = first_arg
                    && let StringExpr::Literal(sub) =
                        kotlin_string_literal(unwrap_kotlin_expr(arg), self.source)
                {
                    let full_id = format!("org.jetbrains.kotlin.{sub}");
                    self.facts.applied_plugins.push(GradlePluginApplySite {
                        plugin_id: (!has_err && is_valid_gradle_plugin_id(&full_id))
                            .then_some(full_id),
                        catalog_alias: None,
                        constant_ref: None,
                        apply_false,
                        guards: guards.to_vec(),
                        span,
                    });
                }
            }
            _ => {}
        }
    }

    fn record_plugin_apply_expr(
        &mut self,
        expr: Node<'_>,
        apply_false: bool,
        guards: &[Guard],
        span: Span,
        has_err: bool,
    ) {
        let u = unwrap_kotlin_expr(expr);
        if has_err {
            self.facts.applied_plugins.push(GradlePluginApplySite {
                plugin_id: None,
                catalog_alias: None,
                constant_ref: None,
                apply_false,
                guards: guards.to_vec(),
                span,
            });
            return;
        }
        match kotlin_string_literal(u, self.source) {
            StringExpr::Literal(s) => {
                // Clean-room boundary: reject malformed plugin IDs (e.g. host paths) without retaining them!
                self.facts.applied_plugins.push(GradlePluginApplySite {
                    plugin_id: is_valid_gradle_plugin_id(&s).then_some(s),
                    catalog_alias: None,
                    constant_ref: None,
                    apply_false,
                    guards: guards.to_vec(),
                    span,
                });
            }
            _ if matches!(u.kind(), "navigation_expression" | "identifier") => {
                // Clean-room safety: ONLY persist pure dotted identifier chains (reject calls/strings/paths!),
                // resolving explicit non-wildcard Kotlin imports (e.g. `import first.PluginIds`).
                // Prefix `=` marks explicitly qualified / import-resolved references as exact-only in Phase B.
                let validated = if u.kind() == "identifier" {
                    let txt = node_text(u, self.source).trim().trim_matches('`');
                    if is_valid_kotlin_plain_identifier(txt) {
                        match self.imports.get(txt) {
                            Some(Some(imported)) => Some(format!("={imported}")),
                            Some(None) => {
                                self.emit_diag(
                                    ReasonCode::AmbiguousBinding,
                                    DiagnosticSeverity::Warning,
                                    "ambiguous_plugin_import",
                                    span,
                                );
                                None
                            }
                            None => {
                                if self.aliased_orig_names.contains(txt)
                                    || self.has_wildcard_import
                                {
                                    Some(format!("={txt}"))
                                } else {
                                    Some(txt.to_string())
                                }
                            }
                        }
                    } else {
                        None
                    }
                } else {
                    kotlin_nav_segments(u, self.source).and_then(|segs| {
                        match self.imports.get(segs[0]) {
                            Some(Some(imported)) => {
                                if segs.len() > 1 {
                                    Some(format!("={imported}.{}", segs[1..].join(".")))
                                } else {
                                    Some(format!("={imported}"))
                                }
                            }
                            Some(None) => {
                                self.emit_diag(
                                    ReasonCode::AmbiguousBinding,
                                    DiagnosticSeverity::Warning,
                                    "ambiguous_plugin_import",
                                    span,
                                );
                                None
                            }
                            None => {
                                let joined = segs.join(".");
                                if segs.len() >= 3
                                    || segs[0]
                                        .chars()
                                        .next()
                                        .is_some_and(|c| c.is_ascii_lowercase())
                                    || self.aliased_orig_names.contains(segs[0])
                                    || self.has_wildcard_import
                                {
                                    Some(format!("={joined}"))
                                } else {
                                    Some(joined)
                                }
                            }
                        }
                    })
                };
                self.facts.applied_plugins.push(GradlePluginApplySite {
                    plugin_id: None,
                    catalog_alias: None,
                    constant_ref: validated,
                    apply_false,
                    guards: guards.to_vec(),
                    span,
                });
            }
            _ => {
                self.facts.applied_plugins.push(GradlePluginApplySite {
                    plugin_id: None,
                    catalog_alias: None,
                    constant_ref: None,
                    apply_false,
                    guards: guards.to_vec(),
                    span,
                });
            }
        }
    }

    fn walk_kotlin_block(&mut self, container: Node<'_>, guards: &[Guard], owner_err: bool) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_kotlin_block(n, g, e)
                    })
                }
                "when_expression" => {
                    self.handle_when(node, guards, owner_err, |this, n, g, e| {
                        this.walk_kotlin_block(n, g, e)
                    })
                }
                "call_expression" => {
                    let (callee, _, lambda_opt) = decompose_kotlin_call(node);
                    let header_err = owner_err || call_header_has_error(node, self.parsed);
                    if let Some(callee) = callee
                        && is_kotlin_bare(callee)
                        && let Some(body) = lambda_opt
                    {
                        let name = callee_node_simple_name(callee, self.source);
                        if name == "sourceSets" {
                            self.walk_source_sets_block(body, guards, header_err);
                        } else if name == "android" {
                            self.walk_android_block(body, guards, header_err);
                        }
                    }
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_kotlin_block(node, guards, owner_err);
                }
                _ => {}
            }
        }
    }

    fn walk_source_sets_block(&mut self, container: Node<'_>, guards: &[Guard], owner_err: bool) {
        // Scope local source-set bindings to their lexical container so aliases never escape!
        let saved_ss = matches!(
            container.kind(),
            "block" | "control_structure_body" | "lambda_literal" | "annotated_lambda"
        )
        .then(|| self.local_source_sets.clone());
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_source_sets_block(n, g, e)
                    })
                }
                "when_expression" => {
                    self.handle_when(node, guards, owner_err, |this, n, g, e| {
                        this.walk_source_sets_block(n, g, e)
                    })
                }
                "property_declaration" => {
                    self.try_record_local_source_set(node);
                }
                "call_expression" => {
                    let (callee_opt, args_opt, lambda_opt) = decompose_kotlin_call(node);
                    let header_err = owner_err || call_header_has_error(node, self.parsed);
                    if let Some(callee) = callee_opt
                        && let Some(body) = lambda_opt
                    {
                        let cname = callee_node_simple_name(callee, self.source);
                        if cname == "dependencies" {
                            let ss_opt = if callee.kind() == "navigation_expression" {
                                split_kotlin_nav(callee)
                                    .and_then(|(recv, _)| self.resolve_source_set_receiver(recv))
                            } else {
                                None
                            };
                            if let Some(ss_name) = ss_opt {
                                self.walk_dependencies_block(
                                    body,
                                    Some(&ss_name),
                                    guards,
                                    header_err,
                                );
                            }
                        } else if is_kotlin_bare(callee)
                            && matches!(cname.as_str(), "getByName" | "named" | "creating" | "getting")
                        {
                            let ss_opt = args_opt
                                .and_then(|a| kotlin_value_args(a).into_iter().next())
                                .and_then(|arg| match kotlin_string_literal(unwrap_kotlin_expr(arg), self.source) {
                                    StringExpr::Literal(s) if is_valid_gradle_source_set_name(&s) => {
                                        Some(s)
                                    }
                                    _ => None,
                                });
                            // Preserve parsed targets independently of owner uncertainty: Phase B
                            // downgrades `?unresolved` (outside valid source-set names) without
                            // fabricating a syntax error or colliding with user source-set names!
                            let ss = ss_opt.unwrap_or_else(|| "?unresolved".to_string());
                            self.walk_source_set_body(body, &ss, guards, header_err);
                        } else if is_kotlin_bare(callee) {
                            // Require either an explicit local binding or a known standard source-set
                            // name; arbitrary helpers like `unrelatedHelper { dependencies { ... } }`
                            // MUST NOT fabricate authoritative source-set dependencies!
                            let ss_opt = if let Some(bound) = self.local_source_sets.get(&cname) {
                                match bound {
                                    Some(s) if is_valid_gradle_source_set_name(s) => Some(s.clone()),
                                    _ => Some("?unresolved".to_string()),
                                }
                            } else if is_known_source_set_block_name(&cname) {
                                Some(cname)
                            } else {
                                None
                            };
                            if let Some(ss) = ss_opt {
                                self.walk_source_set_body(body, &ss, guards, header_err);
                            }
                        }
                    }
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_source_sets_block(node, guards, owner_err);
                }
                _ => {}
            }
        }
        if let Some(prev) = saved_ss {
            self.local_source_sets = prev;
        }
    }

    fn walk_source_set_body(
        &mut self,
        container: Node<'_>,
        source_set: &str,
        guards: &[Guard],
        owner_err: bool,
    ) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_source_set_branch(n, source_set, g, e)
                    });
                }
                "when_expression" => {
                    self.handle_when(node, guards, owner_err, |this, n, g, e| {
                        this.walk_source_set_branch(n, source_set, g, e)
                    });
                }
                "call_expression" => {
                    let (callee_opt, _, lambda_opt) = decompose_kotlin_call(node);
                    // Only check the call header — never poison valid siblings inside `dependencies { ... }`
                    // when a separate sibling branch contains a syntax error!
                    let header_err = owner_err || call_header_has_error(node, self.parsed);
                    if let Some(callee) = callee_opt
                        && is_kotlin_bare(callee)
                        && callee_node_simple_name(callee, self.source) == "dependencies"
                        && let Some(body) = lambda_opt
                    {
                        self.walk_dependencies_block(body, Some(source_set), guards, header_err);
                    }
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_source_set_body(node, source_set, guards, owner_err);
                }
                _ => {}
            }
        }
    }

    fn walk_source_set_branch(
        &mut self,
        node: Node<'_>,
        source_set: &str,
        guards: &[Guard],
        owner_err: bool,
    ) {
        match node.kind() {
            "if_expression" => {
                self.handle_if(node, guards, owner_err, |this, n, g, e| {
                    this.walk_source_set_branch(n, source_set, g, e)
                });
            }
            "when_expression" => {
                self.handle_when(node, guards, owner_err, |this, n, g, e| {
                    this.walk_source_set_branch(n, source_set, g, e)
                });
            }
            "call_expression" => {
                let (callee_opt, _, lambda_opt) = decompose_kotlin_call(node);
                let header_err = owner_err || call_header_has_error(node, self.parsed);
                if let Some(callee) = callee_opt
                    && is_kotlin_bare(callee)
                    && callee_node_simple_name(callee, self.source) == "dependencies"
                    && let Some(body) = lambda_opt
                {
                    self.walk_dependencies_block(body, Some(source_set), guards, header_err);
                }
            }
            _ => self.walk_source_set_body(node, source_set, guards, owner_err),
        }
    }

    fn resolve_source_set_receiver(&self, recv: Node<'_>) -> Option<String> {
        let r = unwrap_kotlin_expr(recv);
        match r.kind() {
            "identifier" => {
                let name = node_text(r, self.source).trim().trim_matches('`');
                if let Some(bound) = self.local_source_sets.get(name) {
                    match bound {
                        Some(s) if is_valid_gradle_source_set_name(s) => Some(s.clone()),
                        _ => Some("?unresolved".to_string()),
                    }
                } else {
                    is_known_source_set_block_name(name).then(|| name.to_string())
                }
            }
            "call_expression" => {
                let (callee, args_opt, _) = decompose_kotlin_call(r);
                let callee = callee?;
                if !is_kotlin_bare(callee) {
                    return None;
                }
                let cname = callee_node_simple_name(callee, self.source);
                if matches!(cname.as_str(), "getByName" | "named" | "findByName") {
                    let first = kotlin_value_args(args_opt?).into_iter().next()?;
                    match kotlin_string_literal(unwrap_kotlin_expr(first), self.source) {
                        StringExpr::Literal(s) if is_valid_gradle_source_set_name(&s) => Some(s),
                        _ => Some("?unresolved".to_string()),
                    }
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn walk_dependencies_block(
        &mut self,
        container: Node<'_>,
        source_set: Option<&str>,
        guards: &[Guard],
        owner_err: bool,
    ) {
        // Scope local configuration bindings to their lexical container so declarations inside
        // one `dependencies { ... }` block or conditional branch never leak to siblings!
        let undo_mark = matches!(
            container.kind(),
            "block" | "control_structure_body" | "lambda_literal" | "annotated_lambda"
        )
        .then_some(self.local_config_undo.len());
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            let node = unwrap_kotlin_expr(node);
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_deps_branch(n, source_set, g, e)
                    });
                }
                "when_expression" => {
                    self.handle_when(node, guards, owner_err, |this, n, g, e| {
                        this.walk_deps_branch(n, source_set, g, e)
                    });
                }
                "property_declaration" => {
                    self.try_record_local_config(node);
                }
                "call_expression" => {
                    self.handle_dependency_call(node, source_set, guards, owner_err);
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_dependencies_block(node, source_set, guards, owner_err);
                }
                _ => {}
            }
        }
        if let Some(mark) = undo_mark {
            self.unwind_local_configs(mark);
        }
    }

    fn handle_dependency_call(
        &mut self,
        node: Node<'_>,
        source_set: Option<&str>,
        guards: &[Guard],
        owner_err: bool,
    ) {
        let (callee_opt, args_opt, lambda_opt) = decompose_kotlin_call(node);
        let Some(callee) = callee_opt else {
            return;
        };
        // Reject calls on unknown receivers (e.g. `helper.implementation(...)`).
        if !is_kotlin_bare(callee) {
            return;
        }
        let raw_cname = callee_node_simple_name(callee, self.source);
        let span = node_span(node, self.line_index);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);
        let is_quoted_callee = callee.kind() == "string_literal";

        // Resolve identifier bindings BEFORE dispatching special DSL keywords (`constraints`,
        // `baselineProfile`, `add`), and NEVER hijack quoted string callees like `"add"` or
        // `"constraints"` as DSL keywords or local variables!
        let resolved_config = if is_quoted_callee {
            raw_cname.clone()
        } else if let Some(bound) = self.local_configs.get(&raw_cname) {
            match bound {
                Some(cfg) => cfg.clone(),
                None => {
                    self.emit_diag(
                        ReasonCode::DynamicContextMutation,
                        DiagnosticSeverity::Warning,
                        "dynamic_local_config_binding",
                        span,
                    );
                    return;
                }
            }
        } else {
            if raw_cname == "constraints" {
                if let Some(body) = lambda_opt
                    && ast_block_has_project_ref(body, self.source)
                {
                    self.facts.has_constraints_project_ref = true;
                }
                return;
            }
            if raw_cname == "baselineProfile" {
                // Preserve parsed target `:bench` while tagging unresolved source-set owner separately!
                let qual = (source_set == Some("?unresolved")).then_some("?unresolved");
                if let Some(args) = args_opt {
                    for arg in kotlin_value_args(args) {
                        self.record_baseline_profile_relation(arg, qual, guards, span, has_err);
                    }
                }
                return;
            }
            if raw_cname == "add" {
                self.handle_add_call(args_opt, source_set, guards, span, has_err, lambda_opt);
                return;
            }
            raw_cname.clone()
        };

        let Some(args) = args_opt else {
            if let Some(body) = lambda_opt
                && ast_block_has_project_ref(body, self.source)
            {
                self.emit_diag(
                    ReasonCode::UnsupportedDsl,
                    DiagnosticSeverity::Warning,
                    "unknown_dependency_call",
                    span,
                );
            }
            return;
        };
        let arg_exprs = kotlin_value_args(args);
        if arg_exprs.is_empty() {
            if let Some(body) = lambda_opt
                && ast_block_has_project_ref(body, self.source)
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

        // Route `baselineProfile` (bare, quoted `"baselineProfile"`, or local binding) to ProjectRelation!
        if resolved_config == "baselineProfile" {
            let qual = (source_set == Some("?unresolved")).then_some("?unresolved");
            for arg in arg_exprs {
                self.record_baseline_profile_relation(arg, qual, guards, span, has_err);
            }
            return;
        }

        // Validate resolved configuration name regardless of whether written as quoted string,
        // bare callee, or local `configurations.create(...)` binding!
        if !is_valid_gradle_configuration_name(&resolved_config) {
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                DiagnosticSeverity::Warning,
                "invalid_configuration_name",
                span,
            );
            return;
        }
        let is_unverified_config_callee =
            !is_quoted_callee && !is_known_config_callee(&raw_cname, &self.local_configs);
        let has_project_ref_arg = ast_block_has_project_ref(args, self.source)
            || lambda_opt.is_some_and(|body| ast_block_has_project_ref(body, self.source));
        if is_unverified_config_callee && arg_exprs.is_empty() {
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

        let modifiers = lambda_opt
            .map(|body| extract_kotlin_modifiers(body, self.source))
            .unwrap_or_default();

        for arg in arg_exprs {
            self.record_dependency_target_ext(
                &resolved_config,
                source_set,
                arg,
                &modifiers,
                guards,
                span,
                has_err,
                is_unverified_config_callee,
                has_project_ref_arg,
            );
        }
    }

    fn handle_add_call(
        &mut self,
        args_opt: Option<Node<'_>>,
        source_set: Option<&str>,
        guards: &[Guard],
        span: Span,
        has_err: bool,
        lambda_opt: Option<Node<'_>>,
    ) {
        let Some(args) = args_opt else {
            return;
        };
        let arg_exprs = kotlin_value_args(args);
        if arg_exprs.len() < 2 {
            return;
        }
        let cfg = match kotlin_string_literal(unwrap_kotlin_expr(arg_exprs[0]), self.source) {
            StringExpr::Literal(s) if is_valid_gradle_configuration_name(&s) => s,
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
        if cfg == "baselineProfile" {
            let qual = (source_set == Some("?unresolved")).then_some("?unresolved");
            self.record_baseline_profile_relation(arg_exprs[1], qual, guards, span, has_err);
            return;
        }
        let modifiers = lambda_opt
            .map(|body| extract_kotlin_modifiers(body, self.source))
            .unwrap_or_default();
        self.record_dependency_target(&cfg, source_set, arg_exprs[1], &modifiers, guards, span, has_err);
    }

    #[allow(clippy::too_many_arguments)]
    fn record_dependency_target(
        &mut self,
        config: &str,
        source_set: Option<&str>,
        arg: Node<'_>,
        modifiers: &[ModifierKind],
        guards: &[Guard],
        span: Span,
        has_err: bool,
    ) {
        self.record_dependency_target_ext(
            config,
            source_set,
            arg,
            modifiers,
            guards,
            span,
            has_err,
            false,
            false,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_dependency_target_ext(
        &mut self,
        config: &str,
        source_set: Option<&str>,
        arg: Node<'_>,
        modifiers: &[ModifierKind],
        guards: &[Guard],
        span: Span,
        has_err: bool,
        is_unverified_config_callee: bool,
        has_project_ref_arg: bool,
    ) {
        let (target_kind, target_request) = if has_err {
            (
                GradleRawTargetKind::Unresolved {
                    reason: "syntax_error_region".to_string(),
                    callee: None,
                },
                TargetRequest::Default,
            )
        } else {
            parse_kotlin_target_expr(arg, self.source)
        };
        let target_expr = safe_target_expr_label(&target_kind).to_string();

        self.facts.dependencies.push(GradleDependencySite {
            configuration: config.to_string(),
            source_set: source_set.map(str::to_string),
            target_expr,
            target_kind,
            target_request,
            modifiers: modifiers.to_vec(),
            guards: guards.to_vec(),
            span,
            is_unverified_config_callee,
            has_project_ref_arg,
        });
    }

    fn walk_android_block(&mut self, container: Node<'_>, guards: &[Guard], owner_err: bool) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_android_branch(n, g, e)
                    })
                }
                "when_expression" => {
                    self.handle_when(node, guards, owner_err, |this, n, g, e| {
                        this.walk_android_branch(n, g, e)
                    })
                }
                "assignment" => self.handle_top_level_assignment(node, guards, owner_err),
                "call_expression" => {
                    let (callee, _, lambda_opt) = decompose_kotlin_call(node);
                    let has_err = owner_err || enclosing_has_error(node, self.parsed);
                    if let Some(callee) = callee
                        && is_kotlin_bare(callee)
                        && let Some(body) = lambda_opt
                        && callee_node_simple_name(callee, self.source) == "sourceSets"
                    {
                        self.walk_android_source_sets_for_manifests(body, has_err);
                    }
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_android_block(node, guards, owner_err);
                }
                _ => {}
            }
        }
    }

    fn walk_android_branch(&mut self, node: Node<'_>, guards: &[Guard], owner_err: bool) {
        match node.kind() {
            "if_expression" => {
                self.handle_if(node, guards, owner_err, |this, n, g, e| {
                    this.walk_android_branch(n, g, e)
                })
            }
            "when_expression" => {
                self.handle_when(node, guards, owner_err, |this, n, g, e| {
                    this.walk_android_branch(n, g, e)
                })
            }
            "assignment" => self.handle_top_level_assignment(node, guards, owner_err),
            "call_expression" => {
                let (callee, _, lambda_opt) = decompose_kotlin_call(node);
                let has_err = owner_err || enclosing_has_error(node, self.parsed);
                if let Some(callee) = callee
                    && is_kotlin_bare(callee)
                    && let Some(body) = lambda_opt
                    && callee_node_simple_name(callee, self.source) == "sourceSets"
                {
                    self.walk_android_source_sets_for_manifests(body, has_err);
                }
            }
            _ => self.walk_android_block(node, guards, owner_err),
        }
    }

    fn walk_android_source_sets_for_manifests(&mut self, container: Node<'_>, owner_err: bool) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            if node.kind() == "call_expression" {
                let (callee, args_opt, lambda_opt) = decompose_kotlin_call(node);
                let has_err = owner_err || enclosing_has_error(node, self.parsed);
                if let Some(callee) = callee {
                    if let Some(segs) = kotlin_nav_segments(callee, self.source)
                        && segs.last() == Some(&"srcFile")
                        && segs.len() >= 2
                        && segs[segs.len() - 2] == "manifest"
                        && !has_err
                        && let Some(args) = args_opt
                        && let Some(first) = kotlin_value_args(args).first()
                        && let StringExpr::Literal(raw) =
                            kotlin_string_literal(unwrap_kotlin_expr(*first), self.source)
                    {
                        self.facts.declared_refs.push(DeclaredPathRef::from_raw_literal(
                            self.path.clone(),
                            &raw,
                            DeclaredPathKind::ManifestSrcFile,
                        ));
                    } else if let Some(body) = lambda_opt {
                        self.walk_android_source_sets_for_manifests(body, has_err);
                    }
                }
            } else if matches!(
                node.kind(),
                "block" | "statements" | "lambda_literal" | "annotated_lambda"
            ) {
                self.walk_android_source_sets_for_manifests(node, owner_err);
            }
        }
    }

    fn walk_baseline_profile_block(
        &mut self,
        container: Node<'_>,
        guards: &[Guard],
        owner_err: bool,
    ) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_baseline_profile_block(n, g, e)
                    })
                }
                "call_expression" => {
                    let (callee, args_opt, lambda_opt) = decompose_kotlin_call(node);
                    let has_err = owner_err || enclosing_has_error(node, self.parsed);
                    if let Some(callee) = callee {
                        let name = callee_node_simple_name(callee, self.source);
                        let nav_segs = kotlin_nav_segments(callee, self.source);
                        let span = node_span(node, self.line_index);
                        let is_variants_block = is_kotlin_bare(callee) && name == "variants";
                        let is_variants_entry = nav_segs.as_deref().is_some_and(|s| {
                            matches!(s, ["variants", "create" | "named" | "register"])
                        });
                        if is_variants_block {
                            if let Some(body) = lambda_opt {
                                self.walk_baseline_profile_variants_block(body, guards, has_err);
                            }
                        } else if is_variants_entry {
                            let qualifier_opt = args_opt
                                .and_then(|a| kotlin_value_args(a).into_iter().next())
                                .and_then(|arg| match kotlin_string_literal(unwrap_kotlin_expr(arg), self.source) {
                                    StringExpr::Literal(s) if is_valid_gradle_source_set_name(&s) => {
                                        Some(s)
                                    }
                                    _ => None,
                                });
                            if let Some(body) = lambda_opt {
                                self.walk_baseline_profile_variant(
                                    body,
                                    qualifier_opt.as_deref(),
                                    guards,
                                    has_err || qualifier_opt.is_none(),
                                );
                            }
                        } else if name == "from"
                            && is_kotlin_bare(callee)
                            && let Some(args) = args_opt
                            && let Some(first) = kotlin_value_args(args).first()
                        {
                            self.record_baseline_profile_relation(
                                *first,
                                None,
                                guards,
                                span,
                                has_err,
                            );
                        }
                    }
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_baseline_profile_block(node, guards, owner_err);
                }
                _ => {}
            }
        }
    }

    fn walk_baseline_profile_variants_block(
        &mut self,
        container: Node<'_>,
        guards: &[Guard],
        owner_err: bool,
    ) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            match node.kind() {
                "if_expression" => {
                    self.handle_if(node, guards, owner_err, |this, n, g, e| {
                        this.walk_baseline_profile_variants_block(n, g, e)
                    })
                }
                "call_expression" => {
                    let (callee, args_opt, lambda_opt) = decompose_kotlin_call(node);
                    let has_err = owner_err || enclosing_has_error(node, self.parsed);
                    if let Some(callee) = callee
                        && is_kotlin_bare(callee)
                        && matches!(
                            callee_node_simple_name(callee, self.source).as_str(),
                            "create" | "named" | "register"
                        )
                        && let Some(body) = lambda_opt
                    {
                        let qualifier_opt = args_opt
                            .and_then(|a| kotlin_value_args(a).into_iter().next())
                            .and_then(|arg| match kotlin_string_literal(unwrap_kotlin_expr(arg), self.source) {
                                StringExpr::Literal(s) if is_valid_gradle_source_set_name(&s) => {
                                    Some(s)
                                }
                                _ => None,
                            });
                        self.walk_baseline_profile_variant(
                            body,
                            qualifier_opt.as_deref(),
                            guards,
                            has_err || qualifier_opt.is_none(),
                        );
                    }
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_baseline_profile_variants_block(node, guards, owner_err);
                }
                _ => {}
            }
        }
    }

    fn walk_baseline_profile_variant(
        &mut self,
        container: Node<'_>,
        qualifier: Option<&str>,
        guards: &[Guard],
        owner_err: bool,
    ) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            if node.kind() == "call_expression" {
                let (callee, args_opt, _) = decompose_kotlin_call(node);
                if let Some(callee) = callee
                    && is_kotlin_bare(callee)
                    && callee_node_simple_name(callee, self.source) == "from"
                    && let Some(args) = args_opt
                    && let Some(first) = kotlin_value_args(args).first()
                {
                    let span = node_span(node, self.line_index);
                    let has_err = owner_err || enclosing_has_error(node, self.parsed);
                    self.record_baseline_profile_relation(*first, qualifier, guards, span, has_err);
                }
            } else if matches!(
                node.kind(),
                "block" | "statements" | "lambda_literal" | "annotated_lambda"
            ) {
                self.walk_baseline_profile_variant(node, qualifier, guards, owner_err);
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
            match parse_kotlin_target_expr(expr, self.source).0 {
                GradleRawTargetKind::ProjectPath { path, .. } => {
                    ("project_call".to_string(), Some(path))
                }
                GradleRawTargetKind::TypeSafeAccessor { accessor } => {
                    // Tag accessor prefix so Phase B never confuses `projects.core` with relative `core`.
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

    fn walk_room_block(&mut self, container: Node<'_>, owner_err: bool) {
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            if node.kind() == "call_expression" {
                let (callee, args_opt, _) = decompose_kotlin_call(node);
                let has_err = owner_err || enclosing_has_error(node, self.parsed);
                if let Some(callee) = callee
                    && is_kotlin_bare(callee)
                    && callee_node_simple_name(callee, self.source) == "schemaDirectory"
                    && let Some(args) = args_opt
                    && !has_err
                {
                    let vargs = kotlin_value_args(args);
                    // Handle both `schemaDirectory(path)` and `schemaDirectory(variant, path)`.
                    let path_arg = match vargs.as_slice() {
                        [only] => Some(*only),
                        [_variant, path_node] => Some(*path_node),
                        _ => None,
                    };
                    if let Some(pa) = path_arg
                        && let Some(dir_str) = extract_room_schema_dir_literal(pa, self.source)
                    {
                        let lit = DeclaredLiteral::from_source_literal(&dir_str);
                        self.facts.declared_refs.push(DeclaredPathRef {
                            base: self.path.clone(),
                            literal: lit.clone(),
                            kind: DeclaredPathKind::RoomSchemaDir,
                        });
                        self.facts.room_schema_dirs.push(lit);
                    }
                }
            } else if matches!(
                node.kind(),
                "block" | "statements" | "lambda_literal" | "annotated_lambda"
            ) {
                self.walk_room_block(node, owner_err);
            }
        }
    }

    fn walk_gradle_plugin_block(&mut self, container: Node<'_>, owner_err: bool, depth: usize) {
        if owner_err {
            let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
            pf.has_unresolved_effect = true;
            self.emit_diag(
                ReasonCode::MalformedInput,
                DiagnosticSeverity::Warning,
                "gradle_plugin_registration_incomplete",
                node_span(container, self.line_index),
            );
            return;
        }
        if depth >= MAX_CONDITIONAL_DEPTH {
            let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
            pf.has_unresolved_effect = true;
            self.emit_diag(
                ReasonCode::UnsupportedExpression,
                DiagnosticSeverity::Warning,
                "gradle_plugin_registration_incomplete",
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
                "if_expression" | "when_expression" => {
                    let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
                    pf.has_unresolved_effect = true;
                    self.emit_diag(
                        ReasonCode::ConditionalRegistration,
                        DiagnosticSeverity::Warning,
                        "conditional_gradle_plugin_registration",
                        node_span(node, self.line_index),
                    );
                }
                "call_expression" => {
                    let (callee, args_opt, lambda_opt) = decompose_kotlin_call(node);
                    let has_err = owner_err || enclosing_has_error(node, self.parsed);
                    if let Some(callee) = callee
                        && is_kotlin_bare(callee)
                    {
                        let name = callee_node_simple_name(callee, self.source);
                        if name == "plugins" {
                            if let Some(body) = lambda_opt {
                                self.walk_gradle_plugin_block(body, has_err, depth + 1);
                            } else if has_err {
                                let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
                                pf.has_unresolved_effect = true;
                                self.emit_diag(
                                    ReasonCode::MalformedInput,
                                    DiagnosticSeverity::Warning,
                                    "gradle_plugin_registration_incomplete",
                                    node_span(node, self.line_index),
                                );
                            }
                        } else if matches!(name.as_str(), "register" | "create") {
                            if has_err {
                                let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
                                pf.has_unresolved_effect = true;
                                self.emit_diag(
                                    ReasonCode::MalformedInput,
                                    DiagnosticSeverity::Warning,
                                    "gradle_plugin_registration_incomplete",
                                    node_span(node, self.line_index),
                                );
                            } else if let Some(body) = lambda_opt {
                                let _ = args_opt;
                                self.extract_registered_plugin(
                                    body,
                                    node_span(node, self.line_index),
                                );
                            }
                        }
                    }
                }
                "block" | "statements" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_gradle_plugin_block(node, owner_err, depth + 1);
                }
                _ => {}
            }
        }
    }

    /// Walks ONLY direct statements of `register { ... }` in source order (later assignment wins).
    /// Tracks `id` and `implementationClass` certainty independently with full source-order recovery.
    fn extract_registered_plugin(&mut self, body: Node<'_>, span: Span) {
        let reg_prop = |lhs: Node<'_>, source: &str| -> Option<&'static str> {
            if lhs.kind() == "identifier" {
                match node_text(lhs, source).trim().trim_matches('`') {
                    "id" => Some("id"),
                    "implementationClass" => Some("implementationClass"),
                    _ => None,
                }
            } else if lhs.kind() == "navigation_expression"
                && let Some((recv, member)) = split_kotlin_nav(lhs)
                && unwrap_kotlin_expr(recv).kind() == "this_expression"
                && node_text(recv, source).trim() == "this"
            {
                match node_text(member, source).trim().trim_matches('`') {
                    "id" => Some("id"),
                    "implementationClass" => Some("implementationClass"),
                    _ => None,
                }
            } else {
                None
            }
        };

        let mut id_expr: Option<String> = None;
        let mut id_unresolved = false;
        let mut id_conditional = false;
        let mut impl_class: Option<String> = None;
        let mut impl_unresolved = false;

        let statements = collect_direct_kotlin_block_statements(body);
        for stmt in statements {
            if matches!(stmt.kind(), "if_expression" | "when_expression") {
                if node_has_error(stmt, self.parsed) {
                    id_expr = None;
                    id_unresolved = true;
                    id_conditional = true;
                    impl_class = None;
                    impl_unresolved = true;
                    continue;
                }
                // Inspect assignments inside the conditional branch iteratively so unrelated
                // metadata like `if (enabled) { description = "..." }` preserves both properties!
                let mut stack = vec![stmt];
                while let Some(cur) = stack.pop() {
                    if cur.kind() == "assignment" {
                        let named = semantic_named_children(cur);
                        if named.len() >= 2 {
                            match reg_prop(named[0], self.source) {
                                Some("id") => {
                                    id_expr = None;
                                    id_unresolved = true;
                                    id_conditional = true;
                                }
                                Some("implementationClass") => {
                                    impl_class = None;
                                    impl_unresolved = true;
                                }
                                _ => {}
                            }
                        }
                        continue;
                    }
                    let mut c = cur.walk();
                    for ch in cur.children(&mut c) {
                        if ch.is_named() {
                            stack.push(ch);
                        }
                    }
                }
                continue;
            }
            if stmt.kind() == "assignment" {
                let named = semantic_named_children(stmt);
                if named.len() >= 2 {
                    let lhs_prop = reg_prop(named[0], self.source);
                    let is_plain_eq = kotlin_assignment_is_plain_eq(stmt, self.source);
                    let rhs = unwrap_kotlin_expr(named[1]);
                    if lhs_prop == Some("id") {
                        if !is_plain_eq {
                            id_expr = None;
                            id_unresolved = true;
                            id_conditional = false;
                        } else {
                            match kotlin_string_literal(rhs, self.source) {
                                StringExpr::Literal(s) if is_valid_gradle_plugin_id(&s) => {
                                    id_expr = Some(s);
                                    id_unresolved = false;
                                    id_conditional = false;
                                }
                                StringExpr::Literal(_) => {
                                    id_expr = None;
                                    id_unresolved = true;
                                    id_conditional = false;
                                }
                                _ => {
                                    match extract_validated_plugin_id_catalog_expr(rhs, self.source)
                                    {
                                        Some(cat_expr) => {
                                            id_expr = Some(cat_expr);
                                            id_unresolved = false;
                                            id_conditional = false;
                                        }
                                        None => {
                                            id_expr = None;
                                            id_unresolved = true;
                                            id_conditional = false;
                                        }
                                    }
                                }
                            }
                        }
                    } else if lhs_prop == Some("implementationClass") {
                        if !is_plain_eq {
                            impl_class = None;
                            impl_unresolved = true;
                        } else {
                            match kotlin_string_literal(rhs, self.source) {
                                StringExpr::Literal(cls) if is_valid_jvm_class_name(&cls) => {
                                    impl_class = Some(cls);
                                    impl_unresolved = false;
                                }
                                _ => {
                                    impl_class = None;
                                    impl_unresolved = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if id_unresolved || id_expr.is_none() {
            let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
            pf.has_unresolved_effect = true;
            self.emit_diag(
                if id_conditional {
                    ReasonCode::ConditionalRegistration
                } else {
                    ReasonCode::UnsupportedExpression
                },
                DiagnosticSeverity::Warning,
                "gradle_plugin_registration_incomplete",
                span,
            );
            return;
        }
        if let Some(id_val) = id_expr {
            let pf = self.plugin_facts.get_or_insert_with(empty_plugin_facts);
            let key = format!("@plugin_impl:{id_val}");
            let is_dup = !self.seen_registered_plugin_ids.insert(id_val.clone());
            // Always preserve duplicate registration occurrences so Phase B applies identical
            // `duplicate_plugin_registration` -> `AmbiguousBinding` handling within and across files!
            pf.registered_plugin_ids.push((id_val, span));
            if is_dup {
                pf.string_constants.remove(&key);
                pf.has_unresolved_effect = true;
            } else if impl_unresolved {
                pf.has_unresolved_effect = true;
            } else if let Some(cls) = impl_class {
                pf.string_constants.insert(key, cls);
            }
        }
    }

    fn try_record_local_config(&mut self, prop_node: Node<'_>) {
        let Some(var_decl) = first_child_by_kind(prop_node, "variable_declaration") else {
            return;
        };
        let Some(ident) = first_child_by_kind(var_decl, "identifier") else {
            return;
        };
        let var_name = node_text(ident, self.source).trim().trim_matches('`').to_string();
        if var_name.is_empty() {
            return;
        }
        let mut cursor = prop_node.walk();
        for ch in prop_node.children(&mut cursor) {
            if ch.kind() == "call_expression" {
                let (callee, args_opt, _) = decompose_kotlin_call(ch);
                if let Some(callee) = callee
                    && let Some(segs) = kotlin_nav_segments(callee, self.source)
                    && matches!(
                        segs.as_slice(),
                        ["configurations", "create" | "register" | "maybeCreate" | "named"]
                            | ["project", "configurations", "create" | "register" | "maybeCreate" | "named"]
                    )
                {
                    let cfg_opt = args_opt
                        .and_then(|args| kotlin_value_args(args).into_iter().next())
                        .and_then(|first| match kotlin_string_literal(unwrap_kotlin_expr(first), self.source) {
                            StringExpr::Literal(cfg) if is_valid_gradle_configuration_name(&cfg) => {
                                Some(cfg)
                            }
                            _ => None,
                        });
                    // Store `None` for dynamic/invalid bindings so shadowing NEVER collides with
                    // any user config name or falls back to standard names like `implementation`!
                    self.set_local_config(var_name, cfg_opt);
                    return;
                }
            }
        }
        if let Some(delegate) = first_child_by_kind(prop_node, "property_delegate") {
            let expr = delegate.named_child(0);
            let is_cfg_delegate = expr.is_some_and(|e| match e.kind() {
                "navigation_expression" => matches!(
                    kotlin_nav_segments(e, self.source).as_deref(),
                    Some(["configurations", "creating" | "getting"])
                ),
                "call_expression" => decompose_kotlin_call(e).0.is_some_and(|c| {
                    matches!(
                        kotlin_nav_segments(c, self.source).as_deref(),
                        Some(["configurations", "creating" | "getting"])
                    )
                }),
                _ => false,
            });
            if is_cfg_delegate {
                let val = is_valid_gradle_configuration_name(&var_name).then(|| var_name.clone());
                self.set_local_config(var_name, val);
            }
        }
    }

    fn try_record_local_source_set(&mut self, prop_node: Node<'_>) {
        let Some(var_decl) = first_child_by_kind(prop_node, "variable_declaration") else {
            return;
        };
        let Some(ident) = first_child_by_kind(var_decl, "identifier") else {
            return;
        };
        let var_name = node_text(ident, self.source).trim().trim_matches('`').to_string();
        if var_name.is_empty() {
            return;
        }
        let mut cursor = prop_node.walk();
        for ch in prop_node.children(&mut cursor) {
            if ch.kind() == "call_expression" {
                let (callee, args_opt, _) = decompose_kotlin_call(ch);
                if let Some(callee) = callee
                    && is_kotlin_bare(callee)
                    && matches!(
                        callee_node_simple_name(callee, self.source).as_str(),
                        "getByName" | "named" | "findByName" | "creating" | "maybeCreate"
                    )
                {
                    let resolved_ss = args_opt
                        .and_then(|args| kotlin_value_args(args).into_iter().next())
                        .and_then(|first| match kotlin_string_literal(unwrap_kotlin_expr(first), self.source) {
                            StringExpr::Literal(ss) if is_valid_gradle_source_set_name(&ss) => {
                                Some(ss)
                            }
                            _ => None,
                        });
                    self.local_source_sets.insert(var_name, resolved_ss);
                    return;
                }
            }
        }
        if let Some(delegate) = first_child_by_kind(prop_node, "property_delegate") {
            let expr = delegate.named_child(0);
            let (matched, lambda_opt) = match expr {
                Some(e) if e.kind() == "identifier" => {
                    let id = node_text(e, self.source).trim();
                    (matches!(id, "getting" | "creating"), None)
                }
                Some(e) if e.kind() == "call_expression" => {
                    let (callee, _, lam) = decompose_kotlin_call(e);
                    let ok = callee.is_some_and(|c| {
                        is_kotlin_bare(c)
                            && matches!(
                                callee_node_simple_name(c, self.source).as_str(),
                                "getting" | "creating"
                            )
                    });
                    (ok, lam)
                }
                _ => (false, None),
            };
            if matched {
                // Validate delegated source-set value independently of the ephemeral lookup key!
                let ss_val = is_valid_gradle_source_set_name(&var_name).then(|| var_name.clone());
                self.local_source_sets.insert(var_name, ss_val.clone());
                if let Some(body) = lambda_opt {
                    let owner = ss_val.as_deref().unwrap_or("?unresolved");
                    self.walk_source_set_body(
                        body,
                        owner,
                        &[],
                        enclosing_has_error(prop_node, self.parsed),
                    );
                }
            }
        }
    }
}

/// Parses a Kotlin dependency target expression iteratively into `(GradleRawTargetKind, TargetRequest)`.
pub fn parse_kotlin_target_expr(expr: Node<'_>, source: &str) -> (GradleRawTargetKind, TargetRequest) {
    // Iterative wrapper unwrapping prevents stack overflow on deeply nested wrappers.
    let mut current = unwrap_kotlin_expr(expr);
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
            "call_expression" => {
                let (callee_opt, args_opt, lambda_opt) = decompose_kotlin_call(current);
                let Some(callee) = callee_opt else {
                    return (
                        GradleRawTargetKind::Unresolved {
                            reason: "unrecognized_call".to_string(),
                            callee: None,
                        },
                        outer_request.unwrap_or(TargetRequest::Default),
                    );
                };
                let nav_segs = kotlin_nav_segments(callee, source);
                let cname = callee_node_simple_name(callee, source);
                let args = args_opt.map(kotlin_named_value_args).unwrap_or_default();

                // Unwrap zero-arg, no-lambda provider suffix calls (`libs.core.get()`, `libs.core.asProvider().get()`)
                // STRICTLY when the underlying receiver is a validated catalog accessor!
                // Rejects `project(":core").get()` and arbitrary transformations.
                if lambda_opt.is_none()
                    && args.is_empty()
                    && callee.kind() == "navigation_expression"
                    && matches!(cname.as_str(), "get" | "asProvider")
                    && let Some(kind) = parse_catalog_provider_call(current, source)
                {
                    return (kind, outer_request.unwrap_or(TargetRequest::Default));
                }

                // Wrapper calls: allow ONLY bare calls or validated `[project.]dependencies.(platform|enforcedPlatform)`.
                let is_allowed_wrapper_recv = is_kotlin_bare(callee)
                    || nav_segs.as_deref().is_some_and(|s| {
                        matches!(
                            s,
                            ["dependencies", "platform" | "enforcedPlatform"]
                                | ["project", "dependencies", "platform" | "enforcedPlatform"]
                        )
                    });
                if is_allowed_wrapper_recv
                    && matches!(cname.as_str(), "testFixtures" | "platform" | "enforcedPlatform")
                {
                    let req = match cname.as_str() {
                        "testFixtures" => TargetRequest::TestFixtures,
                        "platform" => TargetRequest::Platform,
                        _ => TargetRequest::EnforcedPlatform,
                    };
                    if outer_request.is_none() {
                        outer_request = Some(req);
                    }
                    if let Some((_, inner)) = args.first() {
                        current = unwrap_kotlin_expr(*inner);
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

                // Gradle Kotlin DSL zero-arg built-in dependency helpers.
                if is_kotlin_bare(callee)
                    && lambda_opt.is_none()
                    && args.is_empty()
                    && matches!(cname.as_str(), "gradleApi" | "localGroovy" | "gradleTestKit")
                {
                    let artifact = match cname.as_str() {
                        "gradleApi" => "gradle-api",
                        "localGroovy" => "local-groovy",
                        _ => "gradle-test-kit",
                    };
                    return (
                        GradleRawTargetKind::ExternalCoord {
                            group: "org.gradle".to_string(),
                            artifact: artifact.to_string(),
                            version: None,
                        },
                        outer_request.unwrap_or(TargetRequest::Default),
                    );
                }

                // Gradle Kotlin DSL built-in `kotlin("<module>"[, "<version>"])` helper.
                let is_allowed_kotlin_recv = is_kotlin_bare(callee)
                    || nav_segs.as_deref().is_some_and(|s| {
                        matches!(
                            s,
                            ["dependencies", "kotlin"] | ["project", "dependencies", "kotlin"]
                        )
                    });
                if cname == "kotlin"
                    && is_allowed_kotlin_recv
                    && lambda_opt.is_none()
                    && let Some(kind) = parse_kotlin_stdlib_dep_helper(&args, source)
                {
                    return (kind, outer_request.unwrap_or(TargetRequest::Default));
                }

                // `project(...)` or `rootProject.project(...)` only — reject `other.project(...)`!
                let is_root_receiver = nav_segs
                    .as_deref()
                    .is_some_and(|s| s == ["rootProject", "project"]);
                if cname == "project" && (is_kotlin_bare(callee) || is_root_receiver) {
                    let kind = parse_kotlin_project_args(&args, is_root_receiver, source);
                    return (kind, outer_request.unwrap_or(TargetRequest::Default));
                }

                let helper_callee = (is_kotlin_bare(callee)
                    || nav_segs.as_deref().is_some_and(|s| s.len() == 2 && s[0] == "project"))
                .then(|| cname.clone());
                return (
                    GradleRawTargetKind::Unresolved {
                        reason: "unsupported_wrapper_or_call".to_string(),
                        callee: helper_callee,
                    },
                    outer_request.unwrap_or(TargetRequest::Default),
                );
            }
            "navigation_expression" => {
                if let Some(acc) = parse_projects_accessor(current, source) {
                    if acc.ends_with(".name") || acc.ends_with(".path") {
                        return (
                            GradleRawTargetKind::Unresolved {
                                reason: "non_path_project_accessor".to_string(),
                                callee: None,
                            },
                            outer_request.unwrap_or(TargetRequest::Default),
                        );
                    }
                    return (
                        GradleRawTargetKind::TypeSafeAccessor { accessor: acc },
                        outer_request.unwrap_or(TargetRequest::Default),
                    );
                }
                if let Some((catalog, is_bundle, alias)) = parse_catalog_accessor(current, source) {
                    let kind = if is_bundle {
                        GradleRawTargetKind::CatalogBundle { catalog, alias }
                    } else {
                        GradleRawTargetKind::CatalogLibrary { catalog, alias }
                    };
                    return (kind, outer_request.unwrap_or(TargetRequest::Default));
                }
                return (
                    GradleRawTargetKind::Unresolved {
                        reason: "unsupported_navigation_expr".to_string(),
                        callee: None,
                    },
                    outer_request.unwrap_or(TargetRequest::Default),
                );
            }
            "string_literal" | "multiline_string_literal" => {
                let kind = match kotlin_string_literal(current, source) {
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

fn parse_kotlin_stdlib_dep_helper(
    args: &[(Option<Node<'_>>, Node<'_>)],
    source: &str,
) -> Option<GradleRawTargetKind> {
    if args.is_empty() || args.len() > 2 {
        return None;
    }
    let mut module: Option<String> = None;
    let mut version: Option<Option<String>> = None;
    for (idx, (name_opt, val)) in args.iter().enumerate() {
        let key = name_opt.map(|k| node_text(k, source).trim());
        let v = unwrap_kotlin_expr(*val);
        match (key, idx) {
            (Some("module"), _) | (None, 0) => {
                if module.is_some() {
                    return None;
                }
                match kotlin_string_literal(v, source) {
                    StringExpr::Literal(m) if !m.is_empty() && !m.contains(':') => {
                        module = Some(m);
                    }
                    _ => return None,
                }
            }
            (Some("version"), _) | (None, 1) => {
                if version.is_some() {
                    return None;
                }
                if v.kind() == "identifier" && node_text(v, source).trim() == "null" {
                    version = Some(None);
                } else {
                    match kotlin_string_literal(v, source) {
                        StringExpr::Literal(ver) if !ver.contains(':') => {
                            version = Some(Some(ver));
                        }
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }
    let module = module?;
    let coord = match version.flatten() {
        Some(ver) => format!("org.jetbrains.kotlin:kotlin-{module}:{ver}"),
        None => format!("org.jetbrains.kotlin:kotlin-{module}"),
    };
    let (group, artifact, ver) = parse_validated_external_coord(&coord)?;
    Some(GradleRawTargetKind::ExternalCoord {
        group,
        artifact,
        version: ver,
    })
}

fn parse_kotlin_project_args(
    args: &[(Option<Node<'_>>, Node<'_>)],
    is_root_receiver: bool,
    source: &str,
) -> GradleRawTargetKind {
    let mut path: Option<String> = None;
    let mut path_accessor: Option<String> = None;
    let mut config: Option<String> = None;
    let mut dynamic = false;

    for (name_opt, val) in args {
        let key = name_opt.map(|k| node_text(k, source).trim());
        let v = unwrap_kotlin_expr(*val);
        match key {
            Some("configuration") => match kotlin_string_literal(v, source) {
                StringExpr::Literal(s)
                    if is_valid_gradle_configuration_name(&s) && config.is_none() =>
                {
                    config = Some(s)
                }
                _ => dynamic = true,
            },
            Some("path") | None => {
                if path.is_some() || path_accessor.is_some() {
                    dynamic = true;
                    continue;
                }
                match kotlin_string_literal(v, source) {
                    StringExpr::Literal(s) if is_valid_gradle_project_path(&s, true) => {
                        path = Some(s)
                    }
                    StringExpr::Literal(_) => dynamic = true,
                    _ => {
                        if let Some((mp, mc, mdyn)) = extract_map_of_project(v, source) {
                            if mdyn {
                                dynamic = true;
                            } else {
                                path = mp;
                                if mc.is_some() {
                                    config = mc;
                                }
                            }
                        } else if v.kind() == "navigation_expression"
                            && let Some(acc) = parse_projects_accessor(v, source)
                            && let Some(stripped) = acc.strip_suffix(".path")
                        {
                            path_accessor = Some(stripped.to_string());
                        } else {
                            dynamic = true;
                        }
                    }
                }
            }
            Some(_) => {
                dynamic = true;
            }
        }
    }

    if dynamic {
        return GradleRawTargetKind::Unresolved {
            reason: "dynamic_project_expr".to_string(),
            callee: None,
        };
    }
    if let Some(acc) = path_accessor {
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
        let final_path = if is_root_receiver && !p.starts_with(':') {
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

fn parse_projects_accessor(node: Node<'_>, source: &str) -> Option<String> {
    let segs = kotlin_nav_segments(node, source)?;
    if segs.first() != Some(&"projects") || segs.len() < 2 {
        return None;
    }
    let mut rest = &segs[1..];
    if rest.last() == Some(&"dependencyProject") && rest.len() > 1 {
        rest = &rest[..rest.len() - 1];
    }
    (!rest.is_empty()).then(|| rest.join("."))
}

/// Strictly validates `<catalog>.<alias>[.asProvider()][.get()]` with zero args and no trailing lambda.
fn parse_catalog_provider_call(node: Node<'_>, source: &str) -> Option<GradleRawTargetKind> {
    let (c1, a1, l1) = decompose_kotlin_call(node);
    if l1.is_some() || a1.is_some_and(|a| !kotlin_value_args(a).is_empty()) {
        return None;
    }
    let callee1 = c1?;
    if callee1.kind() != "navigation_expression" {
        return None;
    }
    let (recv1, last1) = split_kotlin_nav(callee1)?;
    let name1 = callee_node_simple_name(last1, source);
    let inner = match name1.as_str() {
        "get" => {
            let r1 = unwrap_kotlin_expr(recv1);
            if r1.kind() == "call_expression" {
                let (c2, a2, l2) = decompose_kotlin_call(r1);
                if l2.is_some() || a2.is_some_and(|a| !kotlin_value_args(a).is_empty()) {
                    return None;
                }
                let callee2 = c2?;
                if callee2.kind() != "navigation_expression" {
                    return None;
                }
                let (recv2, last2) = split_kotlin_nav(callee2)?;
                if callee_node_simple_name(last2, source) != "asProvider" {
                    return None;
                }
                unwrap_kotlin_expr(recv2)
            } else {
                r1
            }
        }
        "asProvider" => unwrap_kotlin_expr(recv1),
        _ => return None,
    };
    let (catalog, is_bundle, alias) = parse_catalog_accessor(inner, source)?;
    Some(if is_bundle {
        GradleRawTargetKind::CatalogBundle { catalog, alias }
    } else {
        GradleRawTargetKind::CatalogLibrary { catalog, alias }
    })
}

fn parse_catalog_accessor(node: Node<'_>, source: &str) -> Option<(String, bool, String)> {
    // Clean-room safety: ONLY accept pure dotted identifier chains (reject calls/strings/paths!).
    let segs = kotlin_nav_segments(node, source)?;
    if segs.len() < 2 {
        return None;
    }
    let catalog = segs[0];
    if matches!(
        catalog,
        "projects" | "project" | "rootProject" | "tasks" | "layout" | "providers" | "compose"
    ) {
        return None;
    }
    if matches!(segs[1], "versions" | "plugins") {
        return None;
    }
    if segs[1] == "bundles" {
        return (segs.len() >= 3).then(|| (catalog.to_string(), true, segs[2..].join(".")));
    }
    Some((catalog.to_string(), false, segs[1..].join(".")))
}

fn extract_map_of_project(node: Node<'_>, source: &str) -> Option<(Option<String>, Option<String>, bool)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let (callee, args_opt, _) = decompose_kotlin_call(node);
    let callee = callee?;
    if !is_kotlin_bare(callee) || callee_node_simple_name(callee, source) != "mapOf" {
        return None;
    }
    let mut path = None;
    let mut config = None;
    let mut dynamic = false;
    for arg in kotlin_value_args(args_opt?) {
        if arg.kind() == "infix_expression" {
            let named = semantic_named_children(arg);
            if named.len() >= 3
                && node_text(named[1], source).trim() == "to"
                && let StringExpr::Literal(k) = kotlin_string_literal(named[0], source)
            {
                match k.as_str() {
                    "path" => match kotlin_string_literal(named[2], source) {
                        StringExpr::Literal(v)
                            if is_valid_gradle_project_path(&v, true) && path.is_none() =>
                        {
                            path = Some(v)
                        }
                        _ => dynamic = true,
                    },
                    "configuration" => match kotlin_string_literal(named[2], source) {
                        StringExpr::Literal(v)
                            if is_valid_gradle_configuration_name(&v) && config.is_none() =>
                        {
                            config = Some(v)
                        }
                        _ => dynamic = true,
                    },
                    _ => dynamic = true,
                }
            } else {
                dynamic = true;
            }
        } else {
            dynamic = true;
        }
    }
    Some((path, config, dynamic))
}

/// Structurally extracts dependency modifiers from a Kotlin trailing lambda in source order.
///
/// Tracks the latest `isTransitive` / `transitive` assignment so a later `isTransitive = true`
/// clears an earlier `TransitiveFalse`, and a later conditional or dynamic statement invalidates
/// certainty (until superseded by a later unconditional literal assignment).
fn extract_kotlin_modifiers(lambda_body: Node<'_>, source: &str) -> Vec<ModifierKind> {
    let mut mods = Vec::new();
    let mut saw_known = false;
    let mut saw_stmt = false;
    let mut transitive_state: Option<bool> = None;
    let mut transitive_uncertain = false;
    for stmt in collect_direct_kotlin_block_statements(lambda_body) {
        saw_stmt = true;
        match stmt.kind() {
            "if_expression" | "when_expression" => {
                // Conditional branch inside dependency modifier closure may override transitivity!
                transitive_state = None;
                transitive_uncertain = true;
            }
            "assignment" => {
                let named = semantic_named_children(stmt);
                if named.len() >= 2 {
                    let lhs = node_text(named[0], source).trim();
                    let rhs = unwrap_kotlin_expr(named[1]);
                    if matches!(lhs, "isTransitive" | "transitive") {
                        match kotlin_bool_literal(rhs, source) {
                            Some(b) => {
                                transitive_state = Some(b);
                                transitive_uncertain = false;
                                saw_known = true;
                            }
                            None => {
                                transitive_state = None;
                                transitive_uncertain = true;
                            }
                        }
                    }
                }
            }
            "call_expression" => {
                let (callee, _, _) = decompose_kotlin_call(stmt);
                if let Some(c) = callee
                    && is_kotlin_bare(c)
                {
                    match callee_node_simple_name(c, source).as_str() {
                        "exclude" => {
                            if !mods.contains(&ModifierKind::Exclude) {
                                mods.push(ModifierKind::Exclude);
                            }
                            saw_known = true;
                        }
                        "capabilities" | "attributes" => {
                            if !mods.contains(&ModifierKind::CapabilityOrAttribute) {
                                mods.push(ModifierKind::CapabilityOrAttribute);
                            }
                            saw_known = true;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if transitive_state == Some(false) {
        mods.insert(0, ModifierKind::TransitiveFalse);
    }
    if transitive_uncertain || (saw_stmt && !saw_known) {
        mods.push(ModifierKind::UnknownLambda);
    }
    mods
}

/// Returns `true` for standard KMP / Android source-set block names.
fn is_known_source_set_block_name(name: &str) -> bool {
    matches!(
        name,
        "commonMain"
            | "commonTest"
            | "androidMain"
            | "androidTest"
            | "androidUnitTest"
            | "androidInstrumentedTest"
            | "jvmMain"
            | "jvmTest"
            | "jvmShared"
            | "desktopMain"
            | "desktopTest"
            | "iosMain"
            | "iosTest"
            | "iosX64Main"
            | "iosArm64Main"
            | "iosSimulatorArm64Main"
            | "iosX64Test"
            | "iosArm64Test"
            | "iosSimulatorArm64Test"
            | "nativeMain"
            | "nativeTest"
            | "appleMain"
            | "appleTest"
            | "jsMain"
            | "jsTest"
            | "wasmJsMain"
            | "wasmJsTest"
            | "linuxMain"
            | "linuxTest"
            | "macosMain"
            | "macosTest"
            | "mingwMain"
            | "mingwTest"
            | "main"
            | "test"
            | "debug"
            | "release"
    )
}

pub fn extract_room_schema_dir_literal(expr: Node<'_>, source: &str) -> Option<String> {
    let u = unwrap_kotlin_expr(expr);
    if matches!(u.kind(), "string_literal" | "multiline_string_literal") {
        return extract_room_schema_dir_from_raw(node_text(u, source));
    }
    None
}

/// Returns dotted navigation segments only when every segment is a plain identifier.
pub fn kotlin_nav_segments<'a>(node: Node<'_>, source: &'a str) -> Option<Vec<&'a str>> {
    if node.kind() != "navigation_expression" {
        return None;
    }
    let mut segs = Vec::new();
    let mut cur = node;
    loop {
        if cur.kind() == "navigation_expression" {
            let (recv, last) = split_kotlin_nav(cur)?;
            if last.kind() != "identifier" {
                return None;
            }
            let seg = node_text(last, source).trim();
            if !is_valid_kotlin_plain_identifier(seg) {
                return None;
            }
            segs.push(seg);
            cur = recv;
        } else if cur.kind() == "identifier" {
            let seg = node_text(cur, source).trim();
            if !is_valid_kotlin_plain_identifier(seg) {
                return None;
            }
            segs.push(seg);
            break;
        } else {
            return None;
        }
    }
    segs.reverse();
    Some(segs)
}

fn extract_validated_plugin_id_catalog_expr(node: Node<'_>, source: &str) -> Option<String> {
    let raw = node_text(node, source).trim();
    let without_pid = raw.strip_suffix(".pluginId")?;
    let without_get = without_pid.strip_suffix(".get()")?;
    let base = without_get
        .strip_suffix(".asProvider()")
        .unwrap_or(without_get);
    let (cat, rest) = base.split_once(".plugins.")?;
    if !cat.is_empty()
        && !rest.is_empty()
        && cat.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && rest
            .split('.')
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        Some(raw.to_string())
    } else {
        None
    }
}

/// Collects direct statements of a Kotlin block in **forward source order**.
fn collect_direct_kotlin_block_statements<'a>(container: Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut stack = vec![container];
    while let Some(cur) = stack.pop() {
        if matches!(
            cur.kind(),
            "block" | "statements" | "lambda_literal" | "annotated_lambda"
        ) {
            let children = semantic_named_children(cur);
            for ch in children.into_iter().rev() {
                stack.push(ch);
            }
        } else {
            out.push(cur);
        }
    }
    out
}

fn ast_block_has_bare_call(body: Node<'_>, source: &str, target: &str) -> bool {
    let mut stack = vec![body];
    while let Some(cur) = stack.pop() {
        if cur.kind() == "call_expression" {
            let (callee, _, _) = decompose_kotlin_call(cur);
            if callee.is_some_and(|c| is_kotlin_bare(c) && callee_node_simple_name(c, source) == target)
            {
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

fn ast_block_has_project_ref(node: Node<'_>, source: &str) -> bool {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if cur.kind() == "call_expression" {
            let (callee, _, _) = decompose_kotlin_call(cur);
            if let Some(c) = callee
                && is_kotlin_bare(c)
                && callee_node_simple_name(c, source) == "project"
            {
                return true;
            }
        } else if cur.kind() == "navigation_expression"
            && parse_projects_accessor(cur, source).is_some()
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

/// Unwraps left-associative Kotlin plugin modifier chains inside `plugins { ... }`, e.g.
/// `id("com.example.foo") version "1.2.3" apply false` or `id("com.example.foo") apply true`.
///
/// Returns `(base_call_node, apply_false, has_modifier_error)`.
fn unwrap_kotlin_plugin_infix<'a>(node: Node<'a>, source: &str) -> (Option<Node<'a>>, bool, bool) {
    let mut cur = node;
    let mut apply_false = false;
    let mut mod_err = false;
    let mut saw_apply = false;
    let mut saw_version = false;
    for _ in 0..8 {
        if cur.kind() == "call_expression" {
            return (Some(cur), apply_false, mod_err);
        }
        if cur.kind() != "infix_expression" {
            return (None, false, true);
        }
        let named = semantic_named_children(cur);
        if named.len() < 3 {
            return (None, false, true);
        }
        let op = node_text(named[1], source).trim();
        let rhs = unwrap_kotlin_expr(named[2]);
        match op {
            "apply" => {
                if saw_apply {
                    mod_err = true;
                }
                saw_apply = true;
                match kotlin_bool_literal(rhs, source) {
                    Some(false) => apply_false = true,
                    Some(true) => apply_false = false,
                    None => mod_err = true,
                }
            }
            "version" => {
                if saw_version {
                    mod_err = true;
                }
                saw_version = true;
                // `version` does not alter plugin identity or `apply_false`.
            }
            _ => {
                mod_err = true;
            }
        }
        cur = unwrap_kotlin_expr(named[0]);
    }
    (None, false, true)
}

/// Extracts explicit non-wildcard Kotlin imports (`import pkg.Obj` / `import pkg.Obj as Alias`)
/// using semantic identifier segments (immune to comments and backticked path literals).
/// Conflicting imports binding the same alias to different targets are stored as `None`.
/// Also returns:
/// - the set of original simple names seen in `as` imports (valid or rejected) so
///   unqualified shorthand fallback cannot revive an explicitly renamed holder;
/// - whether any wildcard import (e.g. `import first.*` or `import café.*`) was encountered.
fn extract_kotlin_imports(
    root: Node<'_>,
    source: &str,
) -> (BTreeMap<String, Option<String>>, BTreeSet<String>, bool) {
    let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut aliased_orig: BTreeSet<String> = BTreeSet::new();
    let mut has_wildcard_import = false;
    for ch in semantic_named_children(root) {
        if ch.kind() != "import" {
            continue;
        }
        let is_wildcard = {
            let mut cursor = ch.walk();
            ch.children(&mut cursor)
                .any(|t| !t.is_named() && t.kind() == "*")
        };
        if is_wildcard {
            // Any wildcard import (ASCII or Unicode) prevents proving ownership of an unimported
            // shorthand reference; explicit imports (`import pkg.Obj`) retain precedence.
            has_wildcard_import = true;
            continue;
        }
        let Some(qid) = first_child_by_kind(ch, "qualified_identifier") else {
            continue;
        };
        let parts = collect_semantic_ident_segments(qid, source);
        if parts.is_empty() {
            continue;
        }
        let target_valid = parts.iter().all(|p| is_valid_kotlin_plain_identifier(p));
        let has_as = {
            let mut cursor = ch.walk();
            ch.children(&mut cursor)
                .any(|t| !t.is_named() && t.kind() == "as")
        };
        let alias = if let Some(id) = first_child_by_kind(ch, "identifier") {
            if let Some(orig) = parts.last()
                && is_valid_kotlin_plain_identifier(orig)
            {
                aliased_orig.insert(orig.clone());
            }
            let a = node_text(id, source).trim().trim_matches('`').to_string();
            // Never fall back to the original simple name when an explicit alias fails validation!
            if !is_valid_kotlin_plain_identifier(&a) {
                continue;
            }
            a
        } else if has_as {
            if let Some(orig) = parts.last()
                && is_valid_kotlin_plain_identifier(orig)
            {
                aliased_orig.insert(orig.clone());
            }
            continue;
        } else {
            let Some(last) = parts.last() else {
                continue;
            };
            if !is_valid_kotlin_plain_identifier(last) {
                continue;
            }
            last.clone()
        };
        if !target_valid {
            // Preserve the validated local binding as blocked (`None`) without retaining any
            // unsupported/non-ASCII target text so shorthand fallback cannot hijack it!
            out.insert(alias, None);
            continue;
        }
        if !alias.is_empty() {
            let fqn = parts.join(".");
            out.entry(alias)
                .and_modify(|slot| {
                    if slot.as_deref() != Some(fqn.as_str()) {
                        *slot = None;
                    }
                })
                .or_insert(Some(fqn));
        }
    }
    (out, aliased_orig, has_wildcard_import)
}
