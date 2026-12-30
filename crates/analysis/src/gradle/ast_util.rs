//! Shared pure `tree-sitter` AST helpers for Kotlin, Groovy, and Java Gradle extractors.

use tree_sitter::Node;

use crate::model::gradle::{Guard, GuardBranch};
use crate::provenance::{LineIndex, Span};
use crate::syntax::ParsedSyntax;

/// Result of inspecting a string-literal-like AST node.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StringExpr {
    /// Static uninterpolated literal string.
    Literal(String),
    /// String containing template interpolation (`$foo`, `${expr}`).
    Template,
    /// Not a string literal.
    Dynamic,
}

/// Converts a `tree-sitter` node range into a 1-indexed [`Span`].
pub fn node_span(node: Node<'_>, line_index: &LineIndex) -> Span {
    line_index
        .span(node.start_byte(), node.end_byte())
        .or_else(|| {
            line_index
                .position(node.start_byte())
                .and_then(|(l, c)| Span::point(l, c).ok())
        })
        .unwrap_or_else(|| Span::point(1, 1).expect("1:1 is valid"))
}

/// Returns the UTF-8 slice for `node` inside `source`.
pub fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

/// Returns `true` when `node` intersects any `ERROR` or `MISSING` region in `parsed`.
pub fn node_has_error(node: Node<'_>, parsed: &ParsedSyntax) -> bool {
    node.has_error() || node.is_missing() || parsed.intersects_error(node.start_byte(), node.end_byte())
}

/// Returns `true` if a DSL call's own header (receiver, callee, arguments — NOT its trailing
/// lambda/closure body) intersects an `ERROR` or `MISSING` region.
///
/// Used when descending into block bodies so intact siblings inside `dependencies { ... }` are
/// NOT poisoned by an unrelated syntax error inside another statement of the same block.
pub fn call_header_has_error(call_node: Node<'_>, parsed: &ParsedSyntax) -> bool {
    if call_node.is_error() || call_node.is_missing() {
        return true;
    }
    let mut c = call_node.walk();
    for ch in call_node.children(&mut c) {
        if ch.is_error() || ch.is_missing() {
            return true;
        }
        if matches!(
            ch.kind(),
            "annotated_lambda" | "lambda_literal" | "closure"
        ) {
            continue;
        }
        if node_has_error(ch, parsed) {
            return true;
        }
    }
    false
}

/// Returns `true` if `node`, any error-bearing ancestor, or any malformed enclosing
/// control-flow / call-header boundary intersects an `ERROR` or `MISSING` region.
///
/// Intact sibling top-level blocks remain unaffected even when the root `source_file` has errors.
pub fn enclosing_has_error(node: Node<'_>, parsed: &ParsedSyntax) -> bool {
    if node_has_error(node, parsed) {
        return true;
    }
    let mut cur = node.parent();
    while let Some(p) = cur {
        let kind = p.kind();
        if matches!(kind, "source_file" | "program" | "compilation_unit") {
            break;
        }
        if p.is_error() || p.is_missing() {
            return true;
        }
        match kind {
            // Check enclosing control-flow headers (condition/subject) without poisoning intact
            // siblings solely because another branch contained an unrelated syntax error.
            "if_expression"
            | "if_statement"
            | "when_expression"
            | "when_entry"
            | "for_statement"
            | "while_statement"
            | "do_while_statement"
            | "switch_expression"
            | "switch_statement"
            | "try_expression"
            | "try_statement" => {
                if let Some(cond) = p.named_child(0)
                    && node_has_error(cond, parsed)
                {
                    return true;
                }
                if p.children(&mut p.walk())
                    .any(|ch| ch.is_error() || ch.is_missing())
                {
                    return true;
                }
            }
            // Check enclosing DSL call header (callee + value/arg list) so a malformed header
            // like `dependencies(broken { implementation(...) }` never promotes inner edges.
            "call_expression" | "command_chain" | "method_invocation" => {
                let mut c = p.walk();
                for ch in p.children(&mut c) {
                    if ch.is_error() || ch.is_missing() {
                        return true;
                    }
                    if matches!(
                        ch.kind(),
                        "annotated_lambda" | "lambda_literal" | "closure"
                    ) {
                        continue;
                    }
                    if node_has_error(ch, parsed) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        cur = p.parent();
    }
    false
}

/// Unescapes common Kotlin/Java/Groovy string escapes without losing valid Unicode.
fn unescape_basic(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('\'') => out.push('\''),
                Some('$') => out.push('$'),
                Some('u') => {
                    let code = read_u16_hex(&mut chars)?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        // High surrogate MUST be followed immediately by `\u` + low surrogate.
                        if chars.next() != Some('\\') || chars.next() != Some('u') {
                            return None;
                        }
                        let low = read_u16_hex(&mut chars)?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return None;
                        }
                        let scalar = 0x10000
                            + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                        out.push(char::from_u32(scalar)?);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        // Unpaired low surrogate -> reject string as dynamic.
                        return None;
                    } else {
                        out.push(char::from_u32(code as u32)?);
                    }
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn read_u16_hex(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<u16> {
    let mut val = 0u16;
    for _ in 0..4 {
        let digit = chars.next()?.to_digit(16)? as u16;
        val = (val << 4) | digit;
    }
    Some(val)
}

/// Validates a Gradle plugin ID strictly per `DefaultPluginId` syntax rules.
///
/// Rejects host paths (`/private/...`), whitespace, colons, quotes, empty segments, and
/// leading/trailing dots so invalid literals can NEVER be persisted in Phase A or `PluginId`.
pub fn is_valid_gradle_plugin_id(id: &str) -> bool {
    if id.is_empty() || id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return false;
    }
    id.split('.').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

/// Validates a JVM binary/qualified class name (for `gradlePlugin { implementationClass = ... }`).
///
/// Rejects host paths (`/private/...`), whitespace, quotes, empty segments, and leading/trailing dots.
pub fn is_valid_jvm_class_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        return false;
    }
    name.split('.').all(|seg| {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == '_' || first == '$')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
    })
}

/// Validates a Gradle project path literal (e.g. `:core`, `core:ui`, `:core😀`, or `:` when `allow_root`).
///
/// Rejects blank/whitespace-only strings, host paths containing `/` or `\`, traversal segments
/// (`.` / `..`), control characters, and empty intermediate segments (`:a::b`).
pub fn is_valid_gradle_project_path(raw: &str, allow_root: bool) -> bool {
    if raw.trim().is_empty() {
        return false;
    }
    if raw == ":" {
        return allow_root;
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\')) {
        return false;
    }
    let trimmed = raw.strip_prefix(':').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.ends_with(':') {
        return false;
    }
    trimmed
        .split(':')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Validates a single Gradle project name segment (for `rootProject.name` and `project(...).name`).
///
/// Rejects blank strings, path separators (`/`, `\`), hierarchy colons (`:`), traversal (`.`/`..`),
/// control chars, and whitespace so invalid renames cannot pollute module IDs or create phantom hierarchies.
pub fn is_valid_gradle_project_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | ':'))
}

/// Validates a Gradle configuration name (standard or custom, e.g. `implementation`, `fossApi`, `custom_cfg`).
///
/// Rejects host paths (`/private/...`), whitespace, colons, quotes, and control chars so invalid
/// strings cannot enter `DeclarationId` signatures, `semantic_json`, or `GradleContextFacts`.
pub fn is_valid_gradle_configuration_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$'))
}

/// Validates a Maven module coordinate `group:artifact` for `dependencySubstitution`.
///
/// Rejects host paths, whitespace, control chars, extra colons, and empty group/artifact segments.
pub fn is_valid_maven_module_coord(coord: &str) -> bool {
    let Some((group, artifact)) = coord.split_once(':') else {
        return false;
    };
    if artifact.contains(':') {
        return false;
    }
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    valid_part(group) && valid_part(artifact)
}

/// Validates a KMP/Gradle source-set name (e.g. `commonMain`, `jvmShared`, `androidTest`).
///
/// Rejects host paths, whitespace, colons, quotes, and control chars while preserving custom names.
pub fn is_valid_gradle_source_set_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Validates an external Maven/Gradle version string or rich constraint (e.g. `1.2.3`, `[1.0,2.0)`, `strictly 1.2`).
///
/// Rejects host paths (`/` / `\`), classifier/extension suffixes (`:` / `@`), control chars, quotes, and blanks.
pub fn is_valid_external_version(ver: &str) -> bool {
    let trimmed = ver.trim();
    !trimmed.is_empty()
        && !trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '"' | '\'' | ':' | '@'))
}

/// Parses and clean-room validates an external dependency coordinate `group:artifact[:version]`.
pub fn parse_validated_external_coord(s: &str) -> Option<(String, String, Option<String>)> {
    let mut parts = s.splitn(3, ':');
    let group = parts.next()?.trim();
    let artifact = parts.next()?.trim();
    if !is_valid_maven_module_coord(&format!("{group}:{artifact}")) {
        return None;
    }
    let version = match parts.next() {
        Some(raw) => {
            let v = raw.trim();
            // Reject explicitly supplied empty version component (e.g. `"org.demo:core:"`)!
            if is_valid_external_version(v) {
                Some(v.to_string())
            } else {
                return None;
            }
        }
        None => None,
    };
    Some((group.to_string(), artifact.to_string(), version))
}

/// Validates a Gradle version catalog alias, key, `version.ref`, or bundle member name.
///
/// Rejects host paths, whitespace, colons, quotes, control chars, and empty dot/dash/underscore segments.
pub fn is_valid_catalog_alias_key(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    raw.split(['-', '_', '.'])
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Validates a plain Kotlin identifier segment (rejects backtick-escaped paths like `` `/private/host/...` ``).
pub fn is_valid_kotlin_plain_identifier(raw: &str) -> bool {
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Extracts a clean relative Room `schemaDirectory(...)` path from a raw Kotlin/Groovy string literal.
///
/// Strips triple-quote delimiters BEFORE single-quote delimiters so `"""/private/host/..."""`
/// can never sneak past leading-slash rejection disguised inside residual quotes.
pub fn extract_room_schema_dir_from_raw(raw: &str) -> Option<String> {
    let txt = raw.trim();
    let (inner, allows_interpolation) = if let Some(s) =
        txt.strip_prefix("\"\"\"").and_then(|s| s.strip_suffix("\"\"\""))
    {
        (s, true)
    } else if let Some(s) = txt.strip_prefix("'''").and_then(|s| s.strip_suffix("'''")) {
        (s, false)
    } else if let Some(s) = txt.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        (s, true)
    } else {
        let s = txt.strip_prefix('\'').and_then(|s| s.strip_suffix('\''))?;
        (s, false)
    };
    let rel = if allows_interpolation {
        inner
            .strip_prefix("$projectDir/")
            .or_else(|| inner.strip_prefix("${projectDir}/"))
            .unwrap_or(inner)
    } else {
        // Single-quoted Groovy literals do NOT interpolate `$projectDir`!
        if inner.contains('$') {
            return None;
        }
        inner
    };
    if rel.is_empty()
        || rel.contains('$')
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.chars().any(char::is_control)
        || rel.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    Some(rel.to_string())
}

/// Parses a Kotlin boolean literal (`true` / `false`) from the pinned `tree-sitter-kotlin-ng-1.1.0`
/// grammar, where booleans are emitted as `identifier` tokens (no `boolean_literal` node kind exists).
pub fn kotlin_bool_literal(node: Node<'_>, source: &str) -> Option<bool> {
    let u = unwrap_kotlin_expr(node);
    if !matches!(u.kind(), "identifier" | "simple_identifier" | "boolean_literal") {
        return None;
    }
    match node_text(u, source).trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Result of extracting a Kotlin `package_header`, distinguishing absence from an invalid header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KotlinPackage {
    Absent,
    Valid(String),
    Invalid,
}

/// Extracts a Kotlin package name purely from semantic identifier nodes inside `package_header`.
///
/// Embedded comments (`package com./* secret */example`) are strictly excluded so comments can
/// never leak into serialized `IntrinsicFile` keys or corrupt FQCN resolution.
/// Present-but-invalid headers return [`KotlinPackage::Invalid`] so callers NEVER collapse them
/// to default-package identities.
pub fn extract_kotlin_package(root: Node<'_>, source: &str) -> KotlinPackage {
    let Some(hdr) = first_child_by_kind(root, "package_header") else {
        return KotlinPackage::Absent;
    };
    let Some(target) = first_child_by_kind(hdr, "qualified_identifier")
        .or_else(|| first_child_by_kind(hdr, "identifier"))
    else {
        return KotlinPackage::Invalid;
    };
    let parts = collect_semantic_ident_segments(target, source);
    if parts.is_empty() || parts.iter().any(|p| !is_valid_kotlin_plain_identifier(p)) {
        return KotlinPackage::Invalid;
    }
    KotlinPackage::Valid(parts.join("."))
}

/// Collects identifier leaf segments in source order, skipping comments and punctuation.
pub fn collect_semantic_ident_segments(node: Node<'_>, source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if is_extra_comment_node(cur) {
            continue;
        }
        if matches!(
            cur.kind(),
            "identifier" | "simple_identifier" | "type_identifier"
        ) {
            let txt = node_text(cur, source).trim().trim_matches('`');
            if !txt.is_empty() {
                out.push(txt.to_string());
            }
            continue;
        }
        let mut cursor = cur.walk();
        let children: Vec<Node<'_>> = cur.children(&mut cursor).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
    out
}

/// Strips outer quotes and detects unescaped `$` interpolation in a raw string literal.
pub fn parse_raw_quoted_string(text: &str, allow_interpolation: bool) -> StringExpr {
    let trimmed = text.trim();
    let (inner, is_triple, is_single) = if let Some(rest) = trimmed.strip_prefix("\"\"\"") {
        match rest.strip_suffix("\"\"\"") {
            Some(i) => (i, true, false),
            None => return StringExpr::Dynamic,
        }
    } else if let Some(rest) = trimmed.strip_prefix("'''") {
        match rest.strip_suffix("'''") {
            Some(i) => (i, true, true),
            None => return StringExpr::Dynamic,
        }
    } else if let Some(rest) = trimmed.strip_prefix('"') {
        match rest.strip_suffix('"') {
            Some(i) => (i, false, false),
            None => return StringExpr::Dynamic,
        }
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        match rest.strip_suffix('\'') {
            Some(i) => (i, false, true),
            None => return StringExpr::Dynamic,
        }
    } else {
        return StringExpr::Dynamic;
    };

    if allow_interpolation && !is_single && has_unescaped_interpolation(inner) {
        return StringExpr::Template;
    }

    if is_triple {
        StringExpr::Literal(inner.to_string())
    } else {
        match unescape_basic(inner) {
            Some(decoded) => StringExpr::Literal(decoded),
            None => StringExpr::Dynamic,
        }
    }
}

fn has_unescaped_interpolation(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'{' || next.is_ascii_alphabetic() || next == b'_' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` for comment / extra syntax nodes that must never be treated as semantic children.
pub fn is_extra_comment_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "line_comment"
            | "block_comment"
            | "groovydoc_comment"
            | "comment"
            | "multiline_comment"
            | "shebang_line"
    )
}

/// Returns named children of `node`, excluding comment/extra syntax nodes.
pub fn semantic_named_children<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .filter(|c| c.is_named() && !is_extra_comment_node(*c))
        .collect()
}

/// Builds a clean-room structural guard summary directly from the parsed `tree-sitter` AST.
///
/// Completely skips comment subtrees (`line_comment`, `block_comment`, `comment`) and replaces
/// complete string/template/slashy literal subtrees (including nested Kotlin interpolations!)
/// with `<str>`, guaranteeing zero secret literals or host paths can enter `Guard.summary`.
pub fn make_guard(
    expr_node: Node<'_>,
    source: &str,
    line_index: &LineIndex,
    branch: GuardBranch,
) -> Guard {
    let summary = redact_guard_ast(expr_node, source);
    Guard {
        expr_span: node_span(expr_node, line_index),
        branch,
        summary,
    }
}

/// Shared bound for recursive conditional traversal across Gradle & convention-plugin extractors.
pub const MAX_CONDITIONAL_DEPTH: usize = 64;

/// Returns true strictly when a `tree-sitter-kotlin-ng` or Groovy assignment uses plain `=` (not `+=`, `-=`, etc.).
pub fn kotlin_assignment_is_plain_eq(node: Node<'_>, source: &str) -> bool {
    node.child_by_field_name("operator")
        .is_some_and(|op| node_text(op, source).trim() == "=")
}

/// Strictly decomposes a bare identifier or pure `.`-separated identifier chain
/// (skipping comment extras), rejecting calls, indexing, `?.`, `::`, literals, and operators.
pub fn strict_ident_chain(root: Node<'_>, source: &str) -> Option<Vec<String>> {
    let mut rev = Vec::new();
    let mut cur = root;
    loop {
        match cur.kind() {
            "identifier" | "simple_identifier" => {
                let txt = node_text(cur, source).trim().trim_matches('`');
                if txt.is_empty() {
                    return None;
                }
                rev.push(txt.to_string());
                break;
            }
            "navigation_expression" | "field_access" | "property_expression" => {
                let mut cursor = cur.walk();
                let children: Vec<Node<'_>> = cur.children(&mut cursor).collect();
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
                if named.len() != 2
                    || !matches!(named[1].kind(), "identifier" | "simple_identifier")
                {
                    return None;
                }
                let member = node_text(named[1], source).trim().trim_matches('`');
                if member.is_empty() {
                    return None;
                }
                rev.push(member.to_string());
                cur = named[0];
            }
            _ => return None,
        }
    }
    rev.reverse();
    Some(rev)
}

/// AST-driven guard serializer: skips comments and replaces entire literal/template subtrees with `<str>`.
pub fn redact_guard_ast(root: Node<'_>, source: &str) -> String {
    redact_guard_ast_with_prefix(root, source, "")
}

/// AST-driven `when:` guard serializer enforcing the same final byte budget including prefix.
pub fn redact_when_guard_ast(root: Node<'_>, source: &str) -> String {
    redact_guard_ast_with_prefix(root, source, "when:")
}

/// AST-driven guard serializer enforcing `MAX_GUARD_LEN` + `"..."` (63 bytes max) on the final string.
fn redact_guard_ast_with_prefix(root: Node<'_>, source: &str, prefix: &str) -> String {
    const MAX_GUARD_LEN: usize = 60;
    let mut out = String::with_capacity(MAX_GUARD_LEN + 4);
    if prefix.len() > MAX_GUARD_LEN {
        let mut end = MAX_GUARD_LEN;
        while !prefix.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&prefix[..end]);
        out.push_str("...");
        return out;
    }
    out.push_str(prefix);
    let prefix_len = out.len();
    let mut stack = vec![root];
    let mut last_space = true;

    let push_bounded = |buf: &mut String, s: &str| -> bool {
        if buf.len() >= MAX_GUARD_LEN {
            buf.push_str("...");
            return false;
        }
        let rem = MAX_GUARD_LEN - buf.len();
        if s.len() > rem {
            buf.push_str(&s[..rem]);
            buf.push_str("...");
            return false;
        }
        buf.push_str(s);
        true
    };

    while let Some(node) = stack.pop() {
        if out.len() >= MAX_GUARD_LEN {
            out.push_str("...");
            break;
        }
        let kind = node.kind();
        if is_extra_comment_node(node) {
            continue;
        }
        // Replace entire literal/template/slashy subtrees atomically so nested interpolations
        // like `"${lookup("synthetic.secret.value")}"` or `/secret/` NEVER leak inner tokens!
        if matches!(
            kind,
            "string_literal"
                | "multiline_string_literal"
                | "character_literal"
                | "gstring"
                | "string"
                | "slashy_string"
                | "dollar_slashy_string"
                | "string_fragment"
                | "string_content"
                | "interpolation"
                | "gstring_dollar_interpolation"
                | "gstring_brace_interpolation"
                | "interpolated_expression"
                | "interpolated_identifier"
        ) {
            if !last_space && !push_bounded(&mut out, " ") {
                break;
            }
            if !push_bounded(&mut out, "<str>") {
                break;
            }
            last_space = false;
            continue;
        }
        if node.child_count() == 0 {
            let txt = node_text(node, source).trim();
            if txt.is_empty() {
                continue;
            }
            // Allow only clean ASCII structural tokens (identifiers, numbers, boolean/comparison ops).
            if txt.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '_' | '(' | ')' | '!' | '&' | '|' | '=' | '<' | '>' | '.' | ',' | ':')
            }) {
                let is_punct = matches!(txt, "(" | ")" | "." | "," | "!");
                if !last_space
                    && !is_punct
                    && !out.ends_with('(')
                    && !out.ends_with('.')
                    && !out.ends_with('!')
                    && !push_bounded(&mut out, " ")
                {
                    break;
                }
                if !push_bounded(&mut out, txt) {
                    break;
                }
                last_space = false;
            }
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }

    if out.len() == prefix_len || out[prefix_len..].trim().is_empty() {
        format!("{prefix}cond")
    } else {
        out.trim_end().to_string()
    }
}

/// Finds the first named child of `node` whose kind matches `kind`.
pub fn first_child_by_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|c| c.kind() == kind)
}

/// Collects all direct children of `node` whose kind matches `kind`.
pub fn children_by_kind<'a>(node: Node<'a>, kind: &str) -> Vec<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .filter(|c| c.kind() == kind)
        .collect()
}

/// Extracts string literal text from a Kotlin `string_literal` AST node (checks interpolation child nodes).
pub fn kotlin_string_literal(node: Node<'_>, source: &str) -> StringExpr {
    match node.kind() {
        "string_literal" | "multiline_string_literal" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if matches!(
                    child.kind(),
                    "interpolation" | "interpolated_identifier" | "interpolated_expression"
                ) {
                    return StringExpr::Template;
                }
            }
            parse_raw_quoted_string(node_text(node, source), true)
        }
        "character_literal" => StringExpr::Dynamic,
        _ => StringExpr::Dynamic,
    }
}

/// Strips outer parentheses / annotated-expression wrappers around a Kotlin expression node.
pub fn unwrap_kotlin_expr(mut node: Node<'_>) -> Node<'_> {
    loop {
        if node.kind() == "parenthesized_expression"
            && node.named_child_count() == 1
            && let Some(inner) = node.named_child(0)
        {
            node = inner;
            continue;
        }
        if node.kind() == "annotated_expression" {
            let mut cursor = node.walk();
            let inner_opt = node
                .children(&mut cursor)
                .filter(|ch| ch.is_named() && ch.kind() != "annotation")
                .last();
            if let Some(inner) = inner_opt {
                node = inner;
                continue;
            }
        }
        break;
    }
    node
}

/// Returns `true` when `raw_type` names a standard AGP DSL extension type (unqualified or under
/// `com.android.build.api.dsl.*` / `com.android.build.gradle.*`), ignoring any inner generic args
/// such as `CommonExtension<*, *, *, *, *, *>`.
pub(crate) fn is_agp_dsl_extension_type(raw_type: &str) -> bool {
    let trimmed = raw_type.trim();
    let base = trimmed
        .split_once('<')
        .map(|(head, _)| head.trim())
        .unwrap_or(trimmed);
    let simple = base
        .strip_prefix("com.android.build.api.dsl.")
        .or_else(|| base.strip_prefix("com.android.build.gradle."))
        .unwrap_or(base);
    matches!(
        simple,
        "TestExtension"
            | "ApplicationExtension"
            | "LibraryExtension"
            | "CommonExtension"
            | "DynamicFeatureExtension"
    )
}

/// Matches Kotlin `configure<AgpExt> { ... }`, `extensions.configure<AgpExt> { ... }`,
/// `project.extensions.configure<AgpExt> { ... }`, and `project.configure<AgpExt> { ... }`
/// in BOTH `tree-sitter-kotlin-ng-1.1.0` AST shapes:
/// - `binary_expression` (paren-less generic trailing lambda)
/// - `call_expression` (parenthesized generic or `T::class` / `T::class.java` arg)
///
/// Returns `(root_ident, lambda_literal)` when matched against the AGP allowlist.
pub(crate) fn match_kotlin_agp_configure<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Option<(&'static str, Node<'tree>)> {
    let is_allowed_callee = |s: &str| -> Option<&'static str> {
        match s.trim() {
            "configure" => Some("configure"),
            "extensions.configure" => Some("extensions"),
            "project.extensions.configure" => Some("project"),
            "project.configure" => Some("project"),
            _ => None,
        }
    };
    let extract_lambda = |n: Node<'tree>| -> Option<Node<'tree>> {
        if n.kind() == "lambda_literal" {
            Some(n)
        } else if n.kind() == "annotated_lambda" {
            first_child_by_kind(n, "lambda_literal").or(Some(n))
        } else {
            None
        }
    };

    if node.kind() == "binary_expression" {
        let left = node.child_by_field_name("left")?;
        let right = node.child_by_field_name("right")?;
        let lambda = extract_lambda(right)?;
        let left_txt = node_text(left, source).trim();
        let (callee_raw, rest) = left_txt.split_once('<')?;
        let root_ident = is_allowed_callee(callee_raw)?;
        if rest.contains("&&") || rest.contains("||") {
            return None;
        }
        let between = source.get(left.end_byte()..right.start_byte()).unwrap_or("");
        let combined = format!("{rest}{between}");
        let type_arg = combined.rfind('>').map(|gt| combined[..gt].trim())?;
        return is_agp_dsl_extension_type(type_arg).then_some((root_ident, lambda));
    }

    if node.kind() == "call_expression" {
        let mut cursor = node.walk();
        let children: Vec<Node<'tree>> = node
            .named_children(&mut cursor)
            .filter(|c| !is_extra_comment_node(*c))
            .collect();
        let lambda = children.iter().copied().find_map(extract_lambda)?;
        let target = if children.first().is_some_and(|c| c.kind() == "call_expression") {
            children[0]
        } else {
            node
        };
        let mut tcursor = target.walk();
        let tchildren: Vec<Node<'tree>> = target
            .named_children(&mut tcursor)
            .filter(|c| !is_extra_comment_node(*c))
            .collect();
        let callee_node = tchildren.first().copied()?;
        let callee_txt = node_text(callee_node, source).trim();
        let root_ident = is_allowed_callee(callee_txt)?;

        if let Some(targs) = tchildren.iter().copied().find(|c| c.kind() == "type_arguments") {
            let raw_targs = node_text(targs, source)
                .trim()
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))?;
            return is_agp_dsl_extension_type(raw_targs).then_some((root_ident, lambda));
        }

        if let Some(vargs) = tchildren.iter().copied().find(|c| c.kind() == "value_arguments") {
            let mut vc = vargs.walk();
            let args: Vec<Node<'_>> = vargs
                .named_children(&mut vc)
                .filter(|c| !is_extra_comment_node(*c))
                .collect();
            if args.len() == 1 {
                let raw_arg = node_text(args[0], source).trim();
                let cls = raw_arg
                    .strip_suffix("::class.java")
                    .or_else(|| raw_arg.strip_suffix("::class"))
                    .map(str::trim)?;
                return is_agp_dsl_extension_type(cls).then_some((root_ident, lambda));
            }
        }
    }
    None
}
