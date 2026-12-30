//! Convention plugin source extractor for Kotlin (`.kt`) and Java (`.java`) plugin builds.
//!
//! Performs bounded, execution-context-aware extraction:
//! - Literal-only `object` / nested `object` `const val` plugin ID constants.
//! - `class Foo : Plugin<Project>` `override fun apply(target: Project)` bodies.
//! - Multi-class files safely set `has_unresolved_effect = true` without conflating dependencies
//!   across classes (frozen `GradlePluginSourceFacts` holds one dependency vector per file).
//! - Follows `with(target)`, `target.dependencies { ... }`, `dependencies { ... }`,
//!   `target.dependencies.apply { add(...) }`, literal `apply(plugin = ...)` / `pluginManager.apply(...)`.
//! - Never emits edges from uncalled functions or task actions (`doLast`/`doFirst`).

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use tree_sitter::Node;

use crate::contracts::{ExtractionOutput, ParseStatus};
use crate::gradle::ast_util::{
    KotlinPackage, MAX_CONDITIONAL_DEPTH, StringExpr, call_header_has_error, collect_semantic_ident_segments,
    enclosing_has_error, extract_kotlin_package, first_child_by_kind, is_extra_comment_node,
    is_valid_gradle_configuration_name, is_valid_gradle_plugin_id,
    is_valid_kotlin_plain_identifier, kotlin_string_literal, make_guard, node_has_error,
    node_span, node_text, parse_raw_quoted_string, redact_when_guard_ast, semantic_named_children,
    unwrap_kotlin_expr,
};
use crate::gradle::build_kts::{
    is_known_config_callee, kotlin_nav_segments, parse_kotlin_target_expr, safe_target_expr_label,
};
use crate::gradle::settings::{
    callee_node_simple_name, decompose_kotlin_call, is_kotlin_bare, kotlin_named_value_args,
    kotlin_value_args,
};
use crate::model::gradle::{
    GradleDependencySite, GradlePluginApplySite, GradlePluginSourceFacts, Guard, GuardBranch,
    TargetRequest,
};
use crate::provenance::LineIndex;
use crate::source::RepoPath;
use crate::syntax::ParsedSyntax;

/// Extracts [`GradlePluginSourceFacts`] from a Kotlin `.kt` file inside a plugin build.
pub fn extract_kotlin_plugin_source(
    _path: &RepoPath,
    source: &str,
    parsed: &ParsedSyntax,
) -> ExtractionOutput<Option<GradlePluginSourceFacts>> {
    let mut ctx = KotlinPluginExtractor {
        source,
        parsed,
        line_index: parsed.line_index(),
        facts: GradlePluginSourceFacts {
            registered_plugin_ids: Vec::new(),
            string_constants: BTreeMap::new(),
            dependencies: Vec::new(),
            applied_plugins: Vec::new(),
            has_unresolved_effect: false,
            declared_refs: Vec::new(),
        },
        plugin_class_count: 0,
        any_relevant: false,
    };

    ctx.walk_declarations(parsed.tree().root_node(), &[]);

    // Frozen `GradlePluginSourceFacts` has a single file-level dependency list.
    // When >1 `Plugin<Project>` class lives in one file, refuse to cross-contaminate classes!
    if ctx.plugin_class_count > 1 {
        ctx.facts.dependencies.clear();
        ctx.facts.applied_plugins.clear();
        ctx.facts.has_unresolved_effect = true;
    }

    ExtractionOutput {
        parse_status: if parsed.has_errors() {
            ParseStatus::Partial
        } else {
            ParseStatus::Ok
        },
        facts: ctx.any_relevant.then_some(ctx.facts),
        diagnostics: Vec::new(),
    }
}

/// Extracts [`GradlePluginSourceFacts`] from a Java `.java` file inside a plugin build.
pub fn extract_java_plugin_source(
    _path: &RepoPath,
    source: &str,
    parsed: &ParsedSyntax,
) -> ExtractionOutput<Option<GradlePluginSourceFacts>> {
    let mut facts = GradlePluginSourceFacts {
        registered_plugin_ids: Vec::new(),
        string_constants: BTreeMap::new(),
        dependencies: Vec::new(),
        applied_plugins: Vec::new(),
        has_unresolved_effect: false,
        declared_refs: Vec::new(),
    };
    let mut any_relevant = false;
    let package = extract_java_package(parsed.tree().root_node(), source);

    const MAX_JAVA_CLASS_DEPTH: usize = 64;
    enum JavaWork<'t> {
        Enter(Node<'t>),
        ExitClass,
    }
    let mut scope: Vec<String> = Vec::new();
    let mut stack: Vec<JavaWork<'_>> = vec![JavaWork::Enter(parsed.tree().root_node())];
    while let Some(item) = stack.pop() {
        let node = match item {
            JavaWork::Enter(n) => n,
            JavaWork::ExitClass => {
                scope.pop();
                continue;
            }
        };
        if node.kind() == "class_declaration" {
            if scope.len() >= MAX_JAVA_CLASS_DEPTH {
                any_relevant = true;
                facts.has_unresolved_effect = true;
                continue;
            }
            let class_name = first_child_by_kind(node, "identifier")
                .map(|id| node_text(id, source).trim().to_string());
            let pushed_class = if let Some(name) = class_name.clone() {
                scope.push(name);
                stack.push(JavaWork::ExitClass);
                true
            } else {
                false
            };
            let implements_plugin = first_child_by_kind(node, "super_interfaces")
                .is_some_and(|si| is_java_plugin_of_project(si, source));
            if implements_plugin && let Some(ref name) = class_name {
                any_relevant = true;
                facts.has_unresolved_effect = true;
                let fqcn = qualify_name(package.as_deref(), &scope);
                facts
                    .string_constants
                    .insert(format!("@plugin_class:{fqcn}"), name.clone());
                facts
                    .string_constants
                    .insert(format!("@plugin_class_simple:{name}"), fqcn);
            }
            if let Some(body) = first_child_by_kind(node, "class_body") {
                let mut c = body.walk();
                let children: Vec<Node<'_>> = body.children(&mut c).filter(|ch| ch.is_named()).collect();
                for ch in children.into_iter().rev() {
                    stack.push(JavaWork::Enter(ch));
                }
            } else if !pushed_class {
                continue;
            }
        } else if node.kind() == "field_declaration" {
            // Structural Java AST check — never match `static` / `final` / `String` inside comments!
            let has_static_and_final = first_child_by_kind(node, "modifiers").is_some_and(|m| {
                let mut has_static = false;
                let mut has_final = false;
                let mut c = m.walk();
                for ch in m.children(&mut c) {
                    if is_extra_comment_node(ch) {
                        continue;
                    }
                    match node_text(ch, source).trim() {
                        "static" => has_static = true,
                        "final" => has_final = true,
                        _ => {}
                    }
                }
                has_static && has_final
            });
            let is_string_type = semantic_named_children(node).iter().any(|ch| {
                if ch.kind() == "type_identifier" {
                    node_text(*ch, source).trim() == "String"
                } else if ch.kind() == "scoped_type_identifier" {
                    collect_semantic_ident_segments(*ch, source)
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        == ["java", "lang", "String"]
                } else {
                    false
                }
            });
            if has_static_and_final
                && is_string_type
                && !enclosing_has_error(node, parsed)
            {
                for decl in semantic_named_children(node) {
                    if decl.kind() != "variable_declarator" {
                        continue;
                    }
                    let named = semantic_named_children(decl);
                    if named.len() >= 2
                        && named[1].kind() == "string_literal"
                        && let StringExpr::Literal(val) =
                            parse_raw_quoted_string(node_text(named[1], source), false)
                        && let name = node_text(named[0], source).trim()
                    {
                        let mut full = Vec::with_capacity(scope.len() + 1);
                        full.extend(scope.iter().cloned());
                        full.push(name.to_string());
                        let digest = plugin_id_digest(&val);
                        let fqcn = qualify_name(package.as_deref(), &full);
                        facts
                            .string_constants
                            .insert(fqcn, digest.clone());
                        // Only top-level packaged holder constants (`pkg.Holder.CONST`) qualify for
                        // unqualified shorthand lookup; NEVER strip enclosing outer classes!
                        if package.is_some() && full.len() == 2 {
                            facts
                                .string_constants
                                .insert(format!("@const_short:{}", full.join(".")), digest);
                        }
                        any_relevant = true;
                    }
                }
            }
        } else if matches!(node.kind(), "program" | "compilation_unit") {
            let mut c = node.walk();
            let children: Vec<Node<'_>> = node.children(&mut c).filter(|ch| ch.is_named()).collect();
            for ch in children.into_iter().rev() {
                stack.push(JavaWork::Enter(ch));
            }
        }
    }

    ExtractionOutput {
        parse_status: if parsed.has_errors() {
            ParseStatus::Partial
        } else {
            ParseStatus::Ok
        },
        facts: any_relevant.then_some(facts),
        diagnostics: Vec::new(),
    }
}

struct KotlinPluginExtractor<'a> {
    source: &'a str,
    parsed: &'a ParsedSyntax,
    line_index: &'a LineIndex,
    facts: GradlePluginSourceFacts,
    plugin_class_count: usize,
    any_relevant: bool,
}

impl<'a> KotlinPluginExtractor<'a> {
    fn walk_declarations(&mut self, container: Node<'_>, object_path: &[String]) {
        let package = if container.kind() == "source_file" {
            extract_kotlin_package(container, self.source)
        } else {
            KotlinPackage::Absent
        };
        let mut cursor = container.walk();
        for node in container.children(&mut cursor) {
            if !node.is_named() {
                continue;
            }
            let node = unwrap_kotlin_expr(node);
            match node.kind() {
                "object_declaration" => {
                    let pkg_opt = match package {
                        KotlinPackage::Valid(ref pkg) => Some(pkg.as_str()),
                        KotlinPackage::Absent => None,
                        // Never let constants inside an invalid package acquire unqualified identity!
                        KotlinPackage::Invalid => continue,
                    };
                    if let Some(id) = first_child_by_kind(node, "identifier") {
                        let name = node_text(id, self.source).trim().trim_matches('`');
                        if !is_valid_kotlin_plain_identifier(name) {
                            continue;
                        }
                        let mut next_path = object_path.to_vec();
                        next_path.push(name.to_string());
                        if let Some(body) = first_child_by_kind(node, "class_body") {
                            self.walk_object_body(body, pkg_opt, &next_path);
                        }
                    }
                }
                "class_declaration" => {
                    match package {
                        KotlinPackage::Valid(ref pkg) => {
                            self.handle_class_decl(node, Some(pkg.as_str()), object_path);
                        }
                        KotlinPackage::Absent => {
                            self.handle_class_decl(node, None, object_path);
                        }
                        KotlinPackage::Invalid => {
                            // Preserve partial-effect facts ONLY for recognized plugin classes,
                            // never collapsing an invalid package header to default-package identity!
                            let is_plugin_cls = first_child_by_kind(node, "delegation_specifiers")
                                .is_some_and(|d| {
                                    is_kotlin_plugin_of_project(d, self.source)
                                        || kotlin_delegates_contain_type_name(
                                            d,
                                            self.source,
                                            "KotlinCompilerPluginSupportPlugin",
                                        )
                                });
                            if is_plugin_cls {
                                self.any_relevant = true;
                                self.facts.has_unresolved_effect = true;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn walk_object_body<'t>(
        &mut self,
        root_body: Node<'t>,
        package: Option<&str>,
        root_object_path: &[String],
    ) {
        const MAX_OBJECT_NESTING_DEPTH: usize = 64;
        enum ObjWork<'t> {
            Enter { name: String, body: Node<'t> },
            Exit,
        }

        let mut path: Vec<String> = root_object_path.to_vec();
        let mut stack: Vec<ObjWork<'t>> = Vec::new();
        if path.len() > MAX_OBJECT_NESTING_DEPTH {
            self.facts.has_unresolved_effect = true;
            self.any_relevant = true;
            return;
        }
        let mut next_body = Some(root_body);
        loop {
            if let Some(body) = next_body.take() {
                let mut cursor = body.walk();
                let mut nested: Vec<(String, Node<'t>)> = Vec::new();
                for node in body.children(&mut cursor) {
                    if !node.is_named() {
                        continue;
                    }
                    match node.kind() {
                        "object_declaration" => {
                            if let Some(id) = first_child_by_kind(node, "identifier") {
                                let name = node_text(id, self.source).trim().trim_matches('`');
                                if is_valid_kotlin_plain_identifier(name)
                                    && let Some(inner_body) =
                                        first_child_by_kind(node, "class_body")
                                {
                                    nested.push((name.to_string(), inner_body));
                                }
                            }
                        }
                        "property_declaration" => {
                            if enclosing_has_error(node, self.parsed) {
                                continue;
                            }
                            let is_const = first_child_by_kind(node, "modifiers").is_some_and(|m| {
                                let mut c = m.walk();
                                m.children(&mut c)
                                    .any(|ch| node_text(ch, self.source).trim() == "const")
                            });
                            if !is_const {
                                continue;
                            }
                            let Some(var_decl) = first_child_by_kind(node, "variable_declaration")
                            else {
                                continue;
                            };
                            let Some(ident) = first_child_by_kind(var_decl, "identifier") else {
                                continue;
                            };
                            let Some(str_node) = first_child_by_kind(node, "string_literal")
                                .or_else(|| first_child_by_kind(node, "multiline_string_literal"))
                            else {
                                continue;
                            };
                            if let StringExpr::Literal(val) =
                                kotlin_string_literal(str_node, self.source)
                            {
                                let key_name =
                                    node_text(ident, self.source).trim().trim_matches('`');
                                if !is_valid_kotlin_plain_identifier(key_name) {
                                    continue;
                                }
                                let mut full = Vec::with_capacity(path.len() + 1);
                                full.extend(path.iter().cloned());
                                full.push(key_name.to_string());
                                let digest = plugin_id_digest(&val);
                                // Clean-room guarantee: NEVER persist raw plaintext constant values in Phase A!
                                // Phase B matches this SHA-256 digest solely against known registered plugin IDs.
                                self.facts
                                    .string_constants
                                    .insert(qualify_name(package, &full), digest.clone());
                                // Only top-level packaged object constants (`pkg.Object.CONST`) qualify for
                                // unqualified shorthand lookup; NEVER strip enclosing outer objects!
                                if package.is_some() && full.len() == 2 {
                                    self.facts
                                        .string_constants
                                        .insert(format!("@const_short:{}", full.join(".")), digest);
                                }
                                self.any_relevant = true;
                            }
                        }
                        _ => {}
                    }
                }
                for (name, inner) in nested.into_iter().rev() {
                    stack.push(ObjWork::Enter { name, body: inner });
                }
            }
            match stack.pop() {
                Some(ObjWork::Enter { name, body }) => {
                    if path.len() >= MAX_OBJECT_NESTING_DEPTH {
                        self.facts.has_unresolved_effect = true;
                        self.any_relevant = true;
                        continue;
                    }
                    path.push(name);
                    stack.push(ObjWork::Exit);
                    next_body = Some(body);
                }
                Some(ObjWork::Exit) => {
                    path.pop();
                }
                None => break,
            }
        }
    }

    fn handle_class_decl(
        &mut self,
        node: Node<'_>,
        package: Option<&str>,
        outer_path: &[String],
    ) {
        let class_name = first_child_by_kind(node, "identifier")
            .map(|id| node_text(id, self.source).trim().trim_matches('`').to_string())
            .filter(|n| is_valid_kotlin_plain_identifier(n));
        let is_gradle_plugin = first_child_by_kind(node, "delegation_specifiers")
            .is_some_and(|d| is_kotlin_plugin_of_project(d, self.source));
        let is_compiler_subplugin = first_child_by_kind(node, "delegation_specifiers")
            .is_some_and(|d| kotlin_delegates_contain_type_name(d, self.source, "KotlinCompilerPluginSupportPlugin"));

        if !is_gradle_plugin && !is_compiler_subplugin {
            return;
        }
        self.any_relevant = true;
        self.plugin_class_count += 1;
        if is_compiler_subplugin {
            self.facts.has_unresolved_effect = true;
        }

        if let Some(ref name) = class_name {
            let mut scope = outer_path.to_vec();
            scope.push(name.clone());
            let fqcn = qualify_name(package, &scope);
            self.facts
                .string_constants
                .insert(format!("@plugin_class:{fqcn}"), name.clone());
            self.facts
                .string_constants
                .insert(format!("@plugin_class_simple:{name}"), fqcn);
        }

        let Some(body) = first_child_by_kind(node, "class_body") else {
            return;
        };
        let mut cursor = body.walk();
        for member in body.children(&mut cursor) {
            if member.kind() != "function_declaration" {
                continue;
            }
            let fn_name = first_child_by_kind(member, "identifier")
                .map(|id| node_text(id, self.source).trim())
                .unwrap_or("");
            if fn_name == "applyToCompilation" {
                self.facts.has_unresolved_effect = true;
                continue;
            }
            if fn_name != "apply" {
                continue;
            }
            // Require `override` modifier AND single parameter typed `Project` / `org.gradle.api.Project`.
            let has_override = first_child_by_kind(member, "modifiers").is_some_and(|m| {
                let mut c = m.walk();
                m.children(&mut c)
                    .any(|ch| node_text(ch, self.source).trim() == "override")
            });
            if !has_override {
                continue;
            }
            let Some(params_node) = first_child_by_kind(member, "function_value_parameters") else {
                continue;
            };
            let mut pc = params_node.walk();
            let params: Vec<Node<'_>> = params_node
                .children(&mut pc)
                .filter(|c| c.kind() == "parameter")
                .collect();
            if params.len() != 1 {
                continue;
            }
            let ptype = first_child_by_kind(params[0], "user_type")
                .map(|t| node_text(t, self.source).trim())
                .unwrap_or("");
            if ptype != "Project" && ptype != "org.gradle.api.Project" {
                continue;
            }
            let param_name = first_child_by_kind(params[0], "identifier")
                .map(|id| node_text(id, self.source).trim().to_string())
                .unwrap_or_else(|| "target".to_string());
            if let Some(fn_body) = first_child_by_kind(member, "function_body") {
                self.walk_apply_body(fn_body, &param_name, false, &[], false, 0);
            }
        }
    }

    fn walk_apply_body(
        &mut self,
        container: Node<'_>,
        project_param: &str,
        in_deps: bool,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            self.facts.has_unresolved_effect = true;
            self.any_relevant = true;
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
                    self.handle_if(node, project_param, in_deps, guards, owner_err, depth + 1);
                }
                "when_expression" => {
                    self.handle_when(node, project_param, in_deps, guards, owner_err, depth + 1);
                }
                "call_expression" => {
                    self.handle_apply_call(node, project_param, in_deps, guards, owner_err, depth + 1);
                }
                "block" | "statements" | "control_structure_body" | "lambda_literal" | "annotated_lambda" => {
                    self.walk_apply_body(node, project_param, in_deps, guards, owner_err, depth + 1);
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_if(
        &mut self,
        node: Node<'_>,
        project_param: &str,
        in_deps: bool,
        outer_guards: &[Guard],
        owner_err: bool,
        depth: usize,
    ) {
        if outer_guards.len() >= MAX_CONDITIONAL_DEPTH || depth >= MAX_CONDITIONAL_DEPTH {
            self.facts.has_unresolved_effect = true;
            self.any_relevant = true;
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
            self.walk_apply_body_node(*then_node, project_param, in_deps, &g, cond_err, depth + 1);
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
            self.walk_apply_body_node(*else_node, project_param, in_deps, &g, cond_err, depth + 1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_apply_body_node(
        &mut self,
        node: Node<'_>,
        project_param: &str,
        in_deps: bool,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
    ) {
        if depth >= MAX_CONDITIONAL_DEPTH {
            self.facts.has_unresolved_effect = true;
            self.any_relevant = true;
            return;
        }
        let node = unwrap_kotlin_expr(node);
        match node.kind() {
            "call_expression" => {
                self.handle_apply_call(node, project_param, in_deps, guards, owner_err, depth + 1);
            }
            "if_expression" => self.handle_if(node, project_param, in_deps, guards, owner_err, depth + 1),
            "when_expression" => self.handle_when(node, project_param, in_deps, guards, owner_err, depth + 1),
            _ => self.walk_apply_body(node, project_param, in_deps, guards, owner_err, depth + 1),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_when(
        &mut self,
        node: Node<'_>,
        project_param: &str,
        in_deps: bool,
        outer_guards: &[Guard],
        owner_err: bool,
        depth: usize,
    ) {
        if outer_guards.len() >= MAX_CONDITIONAL_DEPTH || depth >= MAX_CONDITIONAL_DEPTH {
            self.facts.has_unresolved_effect = true;
            self.any_relevant = true;
            return;
        }
        let subj_err = owner_err
            || node
                .named_child(0)
                .is_some_and(|c| c.kind() != "when_entry" && node_has_error(c, self.parsed));
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            if ch.kind() == "when_entry" {
                let mut g = outer_guards.to_vec();
                let summary = ch
                    .child_by_field_name("condition")
                    .map(|cc| redact_when_guard_ast(cc, self.source))
                    .unwrap_or_else(|| "when:else".to_string());
                g.push(Guard {
                    expr_span: node_span(ch, self.line_index),
                    branch: GuardBranch::Then,
                    summary,
                });
                let entry_err = subj_err || node_has_error(ch, self.parsed);
                if let Some(body) = find_kotlin_when_entry_body(ch) {
                    self.walk_apply_body_node(body, project_param, in_deps, &g, entry_err, depth + 1);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_apply_call(
        &mut self,
        node: Node<'_>,
        project_param: &str,
        in_deps: bool,
        guards: &[Guard],
        owner_err: bool,
        depth: usize,
    ) {
        let (callee_opt, args_opt, lambda_opt) = decompose_kotlin_call(node);
        let Some(callee) = callee_opt else {
            return;
        };
        let cname = callee_node_simple_name(callee, self.source);
        let nav_segs = kotlin_nav_segments(callee, self.source);
        let span = node_span(node, self.line_index);
        let header_err = owner_err || call_header_has_error(node, self.parsed);
        let has_err = owner_err || enclosing_has_error(node, self.parsed);

        // Skip task actions (`tasks.register`, `doLast`, `doFirst`).
        if matches!(cname.as_str(), "doLast" | "doFirst")
            || nav_segs.as_deref().is_some_and(|s| s.first() == Some(&"tasks") || s.len() >= 2 && s[1] == "tasks")
        {
            return;
        }

        // Known dynamic / late-mutation hooks -> flag independently without dropping static facts!
        if matches!(
            cname.as_str(),
            "withPlugin" | "afterEvaluate" | "dependencySubstitution" | "allprojects" | "subprojects"
        ) {
            self.facts.has_unresolved_effect = true;
            return;
        }

        // `with(target) { ... }`
        if is_kotlin_bare(callee)
            && cname == "with"
            && let Some(body) = lambda_opt
            && args_opt
                .and_then(|a| kotlin_value_args(a).into_iter().next())
                .is_some_and(|arg| {
                    let u = unwrap_kotlin_expr(arg);
                    u.kind() == "identifier" && node_text(u, self.source).trim() == project_param
                })
        {
            self.walk_apply_body(body, project_param, false, guards, header_err, depth + 1);
            return;
        }

        // `dependencies { ... }`, `target.dependencies { ... }`, `target.dependencies.apply { ... }`
        let is_deps_block = (is_kotlin_bare(callee) && cname == "dependencies")
            || nav_segs.as_deref().is_some_and(|s| {
                (s.len() == 2 && s[0] == project_param && s[1] == "dependencies")
                    || (s.len() == 3 && s[0] == project_param && s[1] == "dependencies" && s[2] == "apply")
            });
        if is_deps_block && let Some(body) = lambda_opt {
            self.walk_apply_body(body, project_param, true, guards, header_err, depth + 1);
            return;
        }

        // Plugin application: `[target.]apply(plugin = "...")` or `[target.](pluginManager|plugins).apply("...")`
        let is_plugin_mgr_apply = nav_segs.as_deref().is_some_and(|s| {
            matches!(s, ["pluginManager" | "plugins", "apply"])
                || (s.len() == 3
                    && s[0] == project_param
                    && matches!(s[1], "pluginManager" | "plugins")
                    && s[2] == "apply")
        });
        let is_target_apply = (is_kotlin_bare(callee) && cname == "apply")
            || nav_segs
                .as_deref()
                .is_some_and(|s| s.len() == 2 && s[0] == project_param && s[1] == "apply");
        if !in_deps && (is_target_apply || is_plugin_mgr_apply) && lambda_opt.is_none() {
            if let Some(args) = args_opt {
                for (k_opt, val) in kotlin_named_value_args(args) {
                    let key = k_opt.map(|k| node_text(k, self.source).trim());
                    if key == Some("plugin") || (is_plugin_mgr_apply && key.is_none()) {
                        let u = unwrap_kotlin_expr(val);
                        if !has_err
                            && let StringExpr::Literal(pid) = kotlin_string_literal(u, self.source)
                            && is_valid_gradle_plugin_id(&pid)
                        {
                            self.facts.applied_plugins.push(GradlePluginApplySite {
                                plugin_id: Some(pid),
                                catalog_alias: None,
                                constant_ref: None,
                                apply_false: false,
                                guards: guards.to_vec(),
                                span,
                            });
                        } else {
                            self.facts.has_unresolved_effect = true;
                        }
                    } else if key == Some("from") {
                        self.facts.has_unresolved_effect = true;
                    }
                }
            }
            return;
        }

        // `with([target.]pluginManager) { apply("...") }`
        if !in_deps
            && is_kotlin_bare(callee)
            && cname == "with"
            && let Some(body) = lambda_opt
            && args_opt
                .and_then(|a| kotlin_value_args(a).into_iter().next())
                .is_some_and(|arg| {
                    let u = unwrap_kotlin_expr(arg);
                    (u.kind() == "identifier"
                        && node_text(u, self.source).trim() == "pluginManager")
                        || matches!(
                            kotlin_nav_segments(u, self.source).as_deref(),
                            Some([p, "pluginManager"]) if *p == project_param
                        )
                })
        {
            self.walk_apply_body(body, "pluginManager", false, guards, header_err, depth + 1);
            return;
        }

        // Direct `[target.]dependencies.add(...)` outside a `dependencies { ... }` block.
        let is_direct_deps_add = nav_segs.as_deref().is_some_and(|s| {
            matches!(s, ["dependencies", "add"])
                || (s.len() == 3
                    && s[0] == project_param
                    && s[1] == "dependencies"
                    && s[2] == "add")
        });
        if is_direct_deps_add && let Some(args) = args_opt {
            let arg_exprs = kotlin_value_args(args);
            if arg_exprs.len() >= 2 {
                match kotlin_string_literal(unwrap_kotlin_expr(arg_exprs[0]), self.source) {
                    StringExpr::Literal(cfg) if cfg == "baselineProfile" => {
                        self.facts.has_unresolved_effect = true;
                    }
                    StringExpr::Literal(cfg)
                        if !has_err && is_valid_gradle_configuration_name(&cfg) =>
                    {
                        let (tk, tr) = parse_kotlin_target_expr(arg_exprs[1], self.source);
                        self.facts.dependencies.push(GradleDependencySite {
                            configuration: cfg,
                            source_set: None,
                            target_expr: safe_target_expr_label(&tk).to_string(),
                            target_kind: tk,
                            target_request: tr,
                            modifiers: Vec::new(),
                            guards: guards.to_vec(),
                            span,
                            is_unverified_config_callee: false,
                            has_project_ref_arg: false,
                        });
                    }
                    _ => self.facts.has_unresolved_effect = true,
                }
            } else {
                self.facts.has_unresolved_effect = true;
            }
            return;
        }

        if in_deps && is_kotlin_bare(callee) {
            if cname == "add"
                && let Some(args) = args_opt
            {
                let arg_exprs = kotlin_value_args(args);
                if arg_exprs.len() >= 2 {
                    match kotlin_string_literal(unwrap_kotlin_expr(arg_exprs[0]), self.source) {
                        StringExpr::Literal(cfg) if cfg == "baselineProfile" => {
                            // `baselineProfile` is a ProjectRelation, never an ordinary dependency edge.
                            self.facts.has_unresolved_effect = true;
                        }
                        StringExpr::Literal(cfg) if !has_err && is_valid_gradle_configuration_name(&cfg) => {
                            let (tk, tr) = parse_kotlin_target_expr(arg_exprs[1], self.source);
                            self.facts.dependencies.push(GradleDependencySite {
                                configuration: cfg,
                                source_set: None,
                                target_expr: safe_target_expr_label(&tk).to_string(),
                                target_kind: tk,
                                target_request: tr,
                                modifiers: Vec::new(),
                                guards: guards.to_vec(),
                                span,
                                is_unverified_config_callee: false,
                                has_project_ref_arg: false,
                            });
                        }
                        _ => self.facts.has_unresolved_effect = true,
                    }
                }
                return;
            }

            if cname == "baselineProfile" {
                self.facts.has_unresolved_effect = true;
                return;
            }
            let is_quoted = callee.kind() == "string_literal";
            if (is_quoted || is_known_config_callee(&cname, &BTreeMap::new()))
                && is_valid_gradle_configuration_name(&cname)
                && let Some(args) = args_opt
            {
                for arg in kotlin_value_args(args) {
                    let (tk, tr) = if has_err {
                        (
                            crate::model::gradle::GradleRawTargetKind::Unresolved {
                                reason: "syntax_error_region".to_string(),
                                callee: None,
                            },
                            TargetRequest::Default,
                        )
                    } else {
                        parse_kotlin_target_expr(arg, self.source)
                    };
                    self.facts.dependencies.push(GradleDependencySite {
                        configuration: cname.clone(),
                        source_set: None,
                        target_expr: safe_target_expr_label(&tk).to_string(),
                        target_kind: tk,
                        target_request: tr,
                        modifiers: Vec::new(),
                        guards: guards.to_vec(),
                        span,
                        is_unverified_config_callee: false,
                        has_project_ref_arg: false,
                    });
                }
                return;
            }
        }

        // Also handle bare `dependencies.apply { ... }` inside `with(target) { ... }`.
        if nav_segs
            .as_deref()
            .is_some_and(|s| s == ["dependencies", "apply"])
            && let Some(body) = lambda_opt
        {
            self.walk_apply_body(body, project_param, true, guards, header_err, depth + 1);
            return;
        }

        // Flag arbitrary helper calls passing the `Project` parameter as an AST identifier argument
        // or calling unrecognized methods rooted on `project_param`/`pluginManager`/`plugins`/`dependencies`.
        if nav_segs.as_deref().is_some_and(|s| {
            matches!(
                s.first().copied(),
                Some(p) if p == project_param || matches!(p, "pluginManager" | "plugins" | "dependencies")
            )
        }) {
            self.facts.has_unresolved_effect = true;
            return;
        }
        if let Some(args) = args_opt
            && !(is_kotlin_bare(callee) && matches!(cname.as_str(), "with" | "configure"))
            && args_pass_identifier(args, self.source, project_param)
        {
            self.facts.has_unresolved_effect = true;
        }
    }
}

/// Structurally checks Kotlin `delegation_specifiers` for `Plugin<Project>` (qualified or unqualified).
///
/// Rejects substring matches like `CustomPlugin<Project>` and ignores comments inside supertypes.
fn is_kotlin_plugin_of_project(delegates: Node<'_>, source: &str) -> bool {
    for spec in semantic_named_children(delegates) {
        if spec.kind() != "delegation_specifier" {
            continue;
        }
        // Only direct supertype specs (ignore constructor invocations and `by` delegations).
        let Some(ut) = find_direct_user_type(spec) else {
            continue;
        };
        if kotlin_user_type_matches_plugin_of_project(ut, source) {
            return true;
        }
    }
    false
}

fn find_direct_user_type(node: Node<'_>) -> Option<Node<'_>> {
    for ch in semantic_named_children(node) {
        if ch.kind() == "user_type" {
            return Some(ch);
        }
        if ch.kind() == "type"
            && let Some(ut) = first_child_by_kind(ch, "user_type")
        {
            return Some(ut);
        }
    }
    None
}

fn kotlin_user_type_matches_plugin_of_project(ut: Node<'_>, source: &str) -> bool {
    let mut base_idents: Vec<String> = Vec::new();
    let mut type_args_node: Option<Node<'_>> = None;
    for ch in semantic_named_children(ut) {
        match ch.kind() {
            "identifier" | "simple_identifier" => {
                // Reject nested generic arguments before the final segment (e.g. `Foo<Bar>.Plugin<Project>`).
                if type_args_node.is_some() {
                    return false;
                }
                base_idents.push(node_text(ch, source).trim().trim_matches('`').to_string());
            }
            "type_arguments" => {
                if type_args_node.is_some() {
                    return false;
                }
                type_args_node = Some(ch);
            }
            _ => return false,
        }
    }
    let is_plugin_base = matches!(
        base_idents.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
        ["Plugin"] | ["org", "gradle", "api", "Plugin"]
    );
    if !is_plugin_base {
        return false;
    }
    let Some(ta) = type_args_node else {
        return false;
    };
    let projs = semantic_named_children(ta);
    if projs.len() != 1 || projs[0].kind() != "type_projection" {
        return false;
    }
    let proj_children = semantic_named_children(projs[0]);
    // Must be an exact invariant type (no variance modifier, no star projection).
    let arg_ut = if proj_children.len() == 1 && proj_children[0].kind() == "user_type" {
        proj_children[0]
    } else if proj_children.len() == 1 && proj_children[0].kind() == "type" {
        let Some(inner) = first_child_by_kind(proj_children[0], "user_type") else {
            return false;
        };
        inner
    } else {
        return false;
    };
    let arg_children = semantic_named_children(arg_ut);
    if arg_children.iter().any(|c| !matches!(c.kind(), "identifier" | "simple_identifier")) {
        return false;
    }
    let arg_idents: Vec<&str> = arg_children
        .iter()
        .map(|c| node_text(*c, source).trim().trim_matches('`'))
        .collect();
    matches!(
        arg_idents.as_slice(),
        ["Project"] | ["org", "gradle", "api", "Project"]
    )
}

fn kotlin_delegates_contain_type_name(delegates: Node<'_>, source: &str, target: &str) -> bool {
    for spec in semantic_named_children(delegates) {
        if spec.kind() != "delegation_specifier" {
            continue;
        }
        let Some(ut) = find_direct_user_type(spec) else {
            continue;
        };
        let idents = collect_semantic_ident_segments(ut, source);
        if idents.last().map(String::as_str) == Some(target) {
            return true;
        }
    }
    false
}

/// Structurally checks Java `super_interfaces` for `Plugin<Project>` (qualified or unqualified).
fn is_java_plugin_of_project(super_interfaces: Node<'_>, source: &str) -> bool {
    let Some(type_list) = first_child_by_kind(super_interfaces, "type_list") else {
        return false;
    };
    for ty in semantic_named_children(type_list) {
        if ty.kind() != "generic_type" {
            continue;
        }
        let children = semantic_named_children(ty);
        if children.len() != 2 || children[1].kind() != "type_arguments" {
            continue;
        }
        let base_segs = collect_semantic_ident_segments(children[0], source);
        let is_plugin_base = matches!(
            base_segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["Plugin"] | ["org", "gradle", "api", "Plugin"]
        );
        if !is_plugin_base {
            continue;
        }
        let targs = semantic_named_children(children[1]);
        if targs.len() != 1 || !matches!(targs[0].kind(), "type_identifier" | "scoped_type_identifier") {
            continue;
        }
        let arg_segs = collect_semantic_ident_segments(targs[0], source);
        if matches!(
            arg_segs.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["Project"] | ["org", "gradle", "api", "Project"]
        ) {
            return true;
        }
    }
    false
}

/// Returns a clean-room tagged SHA-256 digest for a literal constant value.
/// Zero plaintext secrets, tokens, hosts, or paths can ever enter serialized `IntrinsicFile` facts.
pub fn plugin_id_digest(val: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(val.as_bytes());
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for &b in digest.as_slice() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Extracts the semantic body node (after `->`, skipping comment extras!) of a `tree-sitter-kotlin-ng` `when_entry`.
pub fn find_kotlin_when_entry_body<'a>(entry: Node<'a>) -> Option<Node<'a>> {
    let mut cursor = entry.walk();
    let mut seen_arrow = false;
    for ch in entry.children(&mut cursor) {
        if ch.kind() == "->" {
            seen_arrow = true;
            continue;
        }
        if seen_arrow && ch.is_named() && !is_extra_comment_node(ch) {
            return Some(ch);
        }
    }
    None
}

fn args_pass_identifier(args_node: Node<'_>, source: &str, ident: &str) -> bool {
    for arg in kotlin_value_args(args_node) {
        let u = unwrap_kotlin_expr(arg);
        if u.kind() == "identifier" && node_text(u, source).trim() == ident {
            return true;
        }
    }
    false
}

fn extract_java_package(root: Node<'_>, source: &str) -> Option<String> {
    let pkg = first_child_by_kind(root, "package_declaration")?;
    let target = first_child_by_kind(pkg, "scoped_identifier")
        .or_else(|| first_child_by_kind(pkg, "identifier"))?;
    let parts = collect_semantic_ident_segments(target, source);
    (!parts.is_empty()).then(|| parts.join("."))
}

fn qualify_name(package: Option<&str>, scope: &[String]) -> String {
    match package {
        Some(pkg) if !pkg.is_empty() => format!("{pkg}.{}", scope.join(".")),
        _ => scope.join("."),
    }
}
