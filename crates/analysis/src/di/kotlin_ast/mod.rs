//! Shared Kotlin and Java `tree-sitter` AST helpers for DI extraction.

pub(super) mod annotations;
pub(super) mod decls;

pub(super) use annotations::{
    AnnotationOrigin, annotation_short_name, extract_annotations, extract_receiver_annotations,
    flatten_annotated_expression, parse_annotation_node, recover_annotated_type_decl,
    resolve_di_annotation, union_leading_span,
};
pub(super) use decls::{
    extract_file_declarations, extract_imports_and_package, extract_java_di_signals,
};

use sha2::{Digest, Sha256};
use tree_sitter::Node;

use crate::di::types::{node_text, split_top_level_commas};

fn hash_const_string(val: &str) -> String {
    let mut h = Sha256::new();
    h.update(val.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(super) fn is_safe_kotlin_ident(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('`') || trimmed.ends_with('`') {
        return None;
    }
    if !trimmed
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
    {
        return None;
    }
    Some(trimmed.to_string())
}

pub(super) fn extract_clean_ident_chain(node: Node<'_>, source: &str) -> Option<String> {
    let mut segments = Vec::new();
    let mut stack = vec![node];
    while let Some(curr) = stack.pop() {
        if is_kotlin_comment(curr) {
            continue;
        }
        match curr.kind() {
            "identifier" | "simple_identifier" => {
                segments.push(is_safe_kotlin_ident(node_text(curr, source))?);
            }
            "qualified_identifier" | "scoped_identifier" => {
                let mut children = Vec::new();
                let mut c = curr.walk();
                for ch in curr.children(&mut c) {
                    if !is_kotlin_comment(ch) && ch.kind() != "comment" && ch.kind() != "." {
                        children.push(ch);
                    }
                }
                for ch in children.into_iter().rev() {
                    stack.push(ch);
                }
            }
            _ => return None,
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("."))
    }
}

pub(super) fn normalize_whitespace(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub(super) fn first_child_of_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|c| c.kind() == kind)
}

pub(super) fn children_of_kind<'a>(node: Node<'a>, kind: &str) -> Vec<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .filter(|c| c.kind() == kind)
        .collect()
}

pub(super) fn unwrap_class_member(node: Node<'_>) -> Node<'_> {
    if node.kind() == "class_member_declaration" {
        let mut mc = node.walk();
        node.children(&mut mc).find(|x| x.is_named()).unwrap_or(node)
    } else {
        node
    }
}

pub(super) fn has_modifier(node: Node<'_>, source: &str, expected: &str) -> bool {
    let Some(mods) = first_child_of_kind(node, "modifiers") else {
        return false;
    };
    let mut cursor = mods.walk();
    mods.children(&mut cursor).any(|c| {
        if matches!(
            c.kind(),
            "class_modifier"
                | "member_modifier"
                | "function_modifier"
                | "property_modifier"
                | "platform_modifier"
                | "inheritance_modifier"
                | "visibility_modifier"
                | "parameter_modifier"
        ) {
            let txt = node_text(c, source).trim();
            txt == expected || txt.split_whitespace().any(|w| w == expected)
        } else {
            false
        }
    })
}

/// Resolves a companion object's owner segment consistently across DI walkers.
/// Returns `Some("Companion")` only when the companion name field is absent; returns `None`
/// when an explicit name is present but unsupported (never silently collapsing to `"Companion"`).
pub(super) fn companion_owner_name(node: Node<'_>, source: &str) -> Option<String> {
    match node
        .child_by_field_name("name")
        .or_else(|| first_child_of_kind(node, "identifier"))
    {
        None => Some("Companion".to_string()),
        Some(name_node) => is_safe_kotlin_ident(node_text(name_node, source)),
    }
}

/// Returns `true` for Kotlin trivia comment nodes per `tree-sitter-kotlin-ng-1.1.0/grammar.js:68-72`.
pub(super) fn is_kotlin_comment(node: Node<'_>) -> bool {
    matches!(node.kind(), "line_comment" | "block_comment")
}

/// Unwraps the final non-comment statement inside a `block` node for both `if` and `when` branches.
pub(super) fn unwrap_block_tail(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "block" {
        return Some(node);
    }
    let mut last = None;
    let mut bc = node.walk();
    for b in node.children(&mut bc) {
        if b.is_named() && !is_kotlin_comment(b) {
            last = Some(if b.kind() == "statement" {
                b.named_child(0).unwrap_or(b)
            } else {
                b
            });
        }
    }
    last
}

/// Collects unwrapped branch expression nodes from an `if_expression` or `when_expression`
/// in forward source order.
pub(super) fn collect_conditional_branches(expr: Node<'_>) -> Vec<Node<'_>> {
    let mut branches = Vec::new();
    match expr.kind() {
        "if_expression" => {
            let cond_range = expr
                .child_by_field_name("condition")
                .map(|c| (c.start_byte(), c.end_byte()));
            let mut c = expr.walk();
            for ch in expr.children(&mut c) {
                if ch.is_named()
                    && cond_range != Some((ch.start_byte(), ch.end_byte()))
                    && let Some(branch) = unwrap_block_tail(ch)
                {
                    branches.push(branch);
                }
            }
        }
        "when_expression" => {
            for entry in children_of_kind(expr, "when_entry") {
                if let Some(last) =
                    entry.named_child(entry.named_child_count().saturating_sub(1) as u32)
                    && let Some(branch) = unwrap_block_tail(last)
                {
                    branches.push(branch);
                }
            }
        }
        _ => {}
    }
    branches
}

/// Extracts a raw type string for a node, stripping redundant whitespace while preserving spaces
/// around variance modifiers (`in `, `out `).
pub(super) fn clean_type_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            if prev_space && matches!(ch, '<' | '>' | ',' | '.' | '?' | ')') {
                out.pop();
            }
            if matches!(ch, '<' | '.' | '(') && out.ends_with(' ') {
                out.pop();
            }
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim().to_string()
}

/// Splits a Kotlin named annotation argument (`name = value`) strictly outside quotes/brackets.
pub(super) fn split_named_arg(raw: &str) -> Option<(&str, &str)> {
    let bytes = raw.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' | b'[' | b'<' => depth += 1,
            b')' | b']' | b'>' => depth = depth.saturating_sub(1),
            b'=' if depth == 0 => {
                // Reject `==`.
                if bytes.get(i + 1) == Some(&b'=') || (i > 0 && bytes[i - 1] == b'=') {
                    return None;
                }
                let lhs = raw[..i].trim();
                let rhs = raw[i + 1..].trim();
                if !lhs.is_empty()
                    && lhs
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    return Some((lhs, rhs));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

/// Decodes standard Kotlin string escape sequences (including `\uXXXX`) uniformly for AST and raw paths.
pub(super) fn unescape_kotlin_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('b') => out.push('\x08'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('\'') => out.push('\''),
                Some('$') => out.push('$'),
                Some('u') => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        if let Some(h) = chars.next() {
                            hex.push(h);
                        }
                    }
                    if hex.len() == 4
                        && let Ok(code) = u32::from_str_radix(&hex, 16)
                    {
                        if (0xD800..=0xDBFF).contains(&code) {
                            // Combine adjacent UTF-16 surrogate pair (`\uD83D\uDE00` -> `😀`).
                            let saved = chars.clone();
                            if chars.next() == Some('\\') && chars.next() == Some('u') {
                                let mut lo_hex = String::with_capacity(4);
                                for _ in 0..4 {
                                    if let Some(h) = chars.next() {
                                        lo_hex.push(h);
                                    }
                                }
                                if lo_hex.len() == 4
                                    && let Ok(lo) = u32::from_str_radix(&lo_hex, 16)
                                    && (0xDC00..=0xDFFF).contains(&lo)
                                {
                                    let cp = 0x10000 + ((code - 0xD800) << 10) + (lo - 0xDC00);
                                    if let Some(decoded) = char::from_u32(cp) {
                                        out.push(decoded);
                                        continue;
                                    }
                                }
                            }
                            chars = saved;
                            out.push_str("\\u");
                            out.push_str(&hex);
                        } else if let Some(decoded) = char::from_u32(code) {
                            out.push(decoded);
                        } else {
                            out.push_str("\\u");
                            out.push_str(&hex);
                        }
                    } else {
                        out.push_str("\\u");
                        out.push_str(&hex);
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
    out
}

/// Extracts a non-interpolated Kotlin string literal (`"foo"` -> `Some("foo")`).
/// Returns `None` for interpolated strings (`"foo $bar"`) or non-literals.
pub(super) fn extract_simple_string_literal(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "string_literal" {
        return None;
    }
    let mut raw = String::new();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "interpolation" | "interpolated_expression" | "interpolated_identifier" => {
                return None;
            }
            "string_content" | "escape_sequence" => {
                raw.push_str(node_text(child, source));
            }
            _ => {
                let t = node_text(child, source);
                if t != "\"" && t != "\"\"\"" {
                    raw.push_str(t);
                }
            }
        }
    }
    Some(unescape_kotlin_string(&raw))
}

/// Parses a raw string literal text (e.g., `"foo"` or `key = "foo"`).
/// Only strips a leading named-argument prefix when `=` appears outside quotes/brackets.
pub(super) fn parse_simple_string_arg(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let val = if !trimmed.starts_with('"')
        && let Some((_, rhs)) = split_named_arg(trimmed)
    {
        rhs
    } else {
        trimmed
    };
    if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
        let inner = &val[1..val.len() - 1];
        // Reject unescaped `$` interpolation.
        let mut escaped = false;
        for ch in inner.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '$' || ch == '"' {
                return None;
            }
        }
        Some(unescape_kotlin_string(inner))
    } else {
        None
    }
}

/// Inspects a `value_argument` AST node and returns `(optional_arg_name, expr_node)`.
/// Distinguishes `qualifier = named("a=b")` from positional `named("a=b")`.
pub(super) fn split_value_arg<'a>(
    va: Node<'a>,
    source: &'a str,
) -> (Option<&'a str>, Option<Node<'a>>) {
    let mut name = None;
    let mut saw_eq = false;
    let mut expr = None;
    let mut c = va.walk();
    for ch in va.children(&mut c) {
        if ch.kind() == "=" && !saw_eq {
            saw_eq = true;
            continue;
        }
        if !ch.is_named() || is_kotlin_comment(ch) {
            continue;
        }
        if !saw_eq && name.is_none() && ch.kind() == "identifier" {
            name = Some(node_text(ch, source).trim());
        } else if saw_eq {
            expr = Some(ch);
            break;
        } else {
            // Positional argument with no `=` before it.
            return (None, Some(ch));
        }
    }
    if saw_eq {
        (name, expr)
    } else {
        let mut c = va.walk();
        let first = va
            .children(&mut c)
            .find(|ch| ch.is_named() && !is_kotlin_comment(*ch));
        (None, first)
    }
}

/// Extracts `Foo` from an exact `Foo::class` literal (rejects trailing suffixes like `.java`).
pub(super) fn parse_kclass_ref(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(',').trim();
    let lhs = trimmed.strip_suffix("::class")?.trim();
    let cleaned = clean_type_text(lhs);
    if cleaned.is_empty() { None } else { Some(cleaned) }
}

/// Extracts class references from `components = [A::class, B::class]` or bare `A::class`,
/// returning `(parsed_refs, has_unsupported)` when any non-empty element cannot be parsed.
pub(super) fn parse_kclass_list_arg_checked(raw: &str) -> (Vec<String>, bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (Vec::new(), false);
    }
    let val = split_named_arg(trimmed).map_or(trimmed, |(_, v)| v);
    let inner = val
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .or_else(|| {
            val.strip_prefix("arrayOf(")
                .and_then(|s| s.strip_suffix(')'))
        })
        .or_else(|| {
            val.strip_prefix("listOf(")
                .and_then(|s| s.strip_suffix(')'))
        })
        .unwrap_or(val);
    let mut out = Vec::new();
    let mut has_unsupported = false;
    for part in split_top_level_commas(inner) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(k) = parse_kclass_ref(p) {
            out.push(k);
        } else {
            has_unsupported = true;
        }
    }
    if out.is_empty() && !inner.trim().is_empty() {
        has_unsupported = true;
    }
    (out, has_unsupported)
}

/// Extracts generic type parameter names from `type_parameters` child (e.g. `<T, U : Any>` -> `["T", "U"]`).
pub(super) fn extract_type_param_names(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(tp) = first_child_of_kind(node, "type_parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = tp.walk();
    for child in tp.children(&mut cursor) {
        if child.kind() == "type_parameter"
            && let Some(id) = first_child_of_kind(child, "identifier")
        {
            out.push(node_text(id, source).trim().to_string());
        }
    }
    out
}

/// Extracts the receiver type of a `function_declaration` (type appearing before function name).
pub(super) fn function_receiver_type(fn_node: Node<'_>, source: &str) -> Option<String> {
    let name_node = fn_node.child_by_field_name("name")?;
    let name_start = name_node.start_byte();
    let mut cursor = fn_node.walk();
    let mut last_type_before_name = None;
    for child in fn_node.children(&mut cursor) {
        if child.start_byte() >= name_start {
            break;
        }
        if matches!(child.kind(), "user_type" | "nullable_type" | "type" | "parenthesized_type") {
            last_type_before_name = Some(clean_type_text(node_text(child, source)));
        }
    }
    last_type_before_name
}

/// Extracts the declared return type of a `function_declaration` (type appearing after parameters).
pub(super) fn function_return_type(fn_node: Node<'_>, source: &str) -> Option<String> {
    let params = first_child_of_kind(fn_node, "function_value_parameters")?;
    let params_end = params.end_byte();
    let body_start = first_child_of_kind(fn_node, "function_body")
        .map(|b| b.start_byte())
        .unwrap_or(fn_node.end_byte());
    let mut cursor = fn_node.walk();
    let mut saw_suspend = false;
    for child in fn_node.children(&mut cursor) {
        if child.start_byte() >= params_end && child.end_byte() <= body_start {
            if matches!(child.kind(), "type_modifiers" | "modifiers")
                && node_text(child, source)
                    .split_whitespace()
                    .any(|w| w == "suspend")
            {
                saw_suspend = true;
                continue;
            }
            if matches!(
                child.kind(),
                "user_type" | "nullable_type" | "type" | "function_type" | "parenthesized_type"
            ) {
                let ty = clean_type_text(node_text(child, source));
                return Some(if saw_suspend && !ty.starts_with("suspend") {
                    format!("suspend {ty}")
                } else {
                    ty
                });
            }
        }
    }
    None
}

/// Extracts the declared property type of a `property_declaration` (before `=` / `by` / getter).
pub(super) fn property_declared_type(prop_node: Node<'_>, source: &str) -> Option<String> {
    let var_decl = first_child_of_kind(prop_node, "variable_declaration")?;
    let mut cursor = var_decl.walk();
    let mut saw_suspend = false;
    for child in var_decl.children(&mut cursor) {
        if matches!(child.kind(), "type_modifiers" | "modifiers")
            && node_text(child, source)
                .split_whitespace()
                .any(|w| w == "suspend")
        {
            saw_suspend = true;
            continue;
        }
        if matches!(
            child.kind(),
            "user_type" | "nullable_type" | "type" | "function_type" | "parenthesized_type"
        ) {
            let ty = clean_type_text(node_text(child, source));
            return Some(if saw_suspend && !ty.starts_with("suspend") {
                format!("suspend {ty}")
            } else {
                ty
            });
        }
    }
    // Check sibling after variable_declaration (before `=` or `by`).
    let after = var_decl.end_byte();
    let mut prop_cursor = prop_node.walk();
    for child in prop_node.children(&mut prop_cursor) {
        if child.start_byte() < after {
            continue;
        }
        if matches!(child.kind(), "=" | "property_delegate" | "getter" | "setter") {
            break;
        }
        if matches!(
            child.kind(),
            "user_type" | "nullable_type" | "type" | "function_type" | "parenthesized_type"
        ) {
            return Some(clean_type_text(node_text(child, source)));
        }
    }
    None
}

/// Extracts the receiver type of a `property_declaration` (type appearing before `variable_declaration`).
pub(super) fn property_receiver_type(prop_node: Node<'_>, source: &str) -> Option<String> {
    let var_decl = first_child_of_kind(prop_node, "variable_declaration")?;
    let var_start = var_decl.start_byte();
    let mut cursor = prop_node.walk();
    let mut last_type = None;
    for child in prop_node.children(&mut cursor) {
        if child.start_byte() >= var_start {
            break;
        }
        if matches!(
            child.kind(),
            "user_type" | "nullable_type" | "type" | "parenthesized_type"
        ) {
            last_type = Some(clean_type_text(node_text(child, source)));
        }
    }
    last_type
}

/// Extracts direct supertype declarations from a Kotlin class/object/interface header.
pub(super) fn extract_class_supertypes(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(ds) = first_child_of_kind(node, "delegation_specifiers") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut c = ds.walk();
    for spec in ds.children(&mut c) {
        if spec.kind() != "delegation_specifier" {
            continue;
        }
        let mut sc = spec.walk();
        for ch in spec.children(&mut sc) {
            if !ch.is_named() || is_kotlin_comment(ch) {
                continue;
            }
            match ch.kind() {
                "constructor_invocation" | "explicit_delegation" => {
                    if let Some(ty) = ch.children(&mut ch.walk()).find(|t| {
                        matches!(t.kind(), "user_type" | "type" | "nullable_type")
                    }) {
                        let cleaned = clean_type_text(node_text(ty, source));
                        if !cleaned.is_empty() {
                            out.push(cleaned);
                        }
                    }
                }
                "user_type" | "type" | "nullable_type" => {
                    let cleaned = clean_type_text(node_text(ch, source));
                    if !cleaned.is_empty() {
                        out.push(cleaned);
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// Extracts property name from a `property_declaration`.
pub(super) fn property_name(prop_node: Node<'_>, source: &str) -> Option<String> {
    let var_decl = first_child_of_kind(prop_node, "variable_declaration")?;
    first_child_of_kind(var_decl, "identifier").map(|n| node_text(n, source).trim().to_string())
}

/// Returns the initializer expression node of a `property_declaration` (the `expression` child after `=`).
pub(super) fn property_initializer(prop_node: Node<'_>) -> Option<Node<'_>> {
    let mut seen_eq = false;
    let mut cursor = prop_node.walk();
    for child in prop_node.children(&mut cursor) {
        if child.kind() == "=" {
            seen_eq = true;
            continue;
        }
        if seen_eq && child.is_named() && !is_kotlin_comment(child) {
            return Some(child);
        }
    }
    None
}
