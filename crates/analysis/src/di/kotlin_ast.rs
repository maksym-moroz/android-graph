//! Shared Kotlin and Java `tree-sitter` AST helpers for DI extraction.

use sha2::{Digest, Sha256};
use tree_sitter::Node;

use crate::di::types::{
    META_DECL_TYPE, META_ENUM_DECL, META_GENERIC_TYPE_ALIAS, META_JAVA_BINDING_SIGNAL,
    META_JAVA_CONSUMER_SIGNAL, META_MAP_KEY_DECL, META_QUALIFIER_DECL, META_SCOPE_DECL, make_meta,
    node_span, node_text,
};
use crate::model::di::{DiConstFact, DiRawAnnotation, DiRawImport};
use crate::provenance::Span;
use crate::syntax::ParsedSyntax;

pub(super) fn hash_const_string(val: &str) -> String {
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

fn is_safe_kotlin_ident(raw: &str) -> Option<String> {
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

fn extract_clean_ident_chain(node: Node<'_>, source: &str) -> Option<String> {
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

/// Parsed Kotlin import statement.
pub fn extract_imports_and_package(
    syntax: &ParsedSyntax,
    source: &str,
) -> (Option<String>, Vec<DiRawImport>) {
    let root = syntax.tree().root_node();
    let mut package_name = None;
    let mut imports = Vec::new();
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "package_header" => {
                if let Some(q) = first_child_of_kind(child, "qualified_identifier") {
                    package_name = extract_clean_ident_chain(q, source);
                } else if let Some(id) = first_child_of_kind(child, "identifier") {
                    package_name = is_safe_kotlin_ident(node_text(id, source));
                }
            }
            "import" => {
                if let Some(imp) = parse_import_node(syntax, child, source) {
                    imports.push(imp);
                }
            }
            _ => {}
        }
    }
    (package_name, imports)
}

fn parse_import_node(syntax: &ParsedSyntax, node: Node<'_>, source: &str) -> Option<DiRawImport> {
    let raw = node_text(node, source).trim();
    let mut path = None;
    let mut alias = None;
    let mut is_wildcard = false;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "qualified_identifier" => {
                if path.is_none() {
                    path = extract_clean_ident_chain(child, source);
                }
            }
            "identifier" => {
                if path.is_none() {
                    path = is_safe_kotlin_ident(node_text(child, source));
                } else {
                    alias = is_safe_kotlin_ident(node_text(child, source));
                }
            }
            "*" | "wildcard_import" => {
                is_wildcard = true;
            }
            _ => {}
        }
    }
    if raw.ends_with(".*") {
        is_wildcard = true;
    }
    let path = path?;
    if path.is_empty() {
        return None;
    }
    Some(DiRawImport {
        path,
        alias,
        is_wildcard,
        span: node_span(syntax, node),
    })
}

pub fn normalize_whitespace(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

pub fn first_child_of_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|c| c.kind() == kind)
}

pub fn children_of_kind<'a>(node: Node<'a>, kind: &str) -> Vec<Node<'a>> {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .filter(|c| c.kind() == kind)
        .collect()
}

pub fn has_modifier(node: Node<'_>, source: &str, expected: &str) -> bool {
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

pub fn extract_annotations(
    syntax: &ParsedSyntax,
    node: Node<'_>,
    source: &str,
) -> Vec<DiRawAnnotation> {
    let Some(mods) = first_child_of_kind(node, "modifiers") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = mods.walk();
    for child in mods.children(&mut cursor) {
        if child.kind() == "annotation" {
            out.extend(parse_annotation_node(syntax, child, source));
        }
    }
    out
}

pub fn parse_annotation_node(
    syntax: &ParsedSyntax,
    ann: Node<'_>,
    source: &str,
) -> Vec<DiRawAnnotation> {
    let raw = node_text(ann, source).trim();
    let use_site_target = first_child_of_kind(ann, "use_site_target")
        .map(|u| node_text(u, source).trim().trim_end_matches(':').to_string());
    let span = node_span(syntax, ann);

    // Handle multi-annotation syntax `@[Foo Bar(x)]` and `@get:[Foo Bar(x)]`.
    let mut inner_trimmed = raw.trim_start_matches('@').trim();
    if let Some(ref target) = use_site_target
        && let Some(after_target) = inner_trimmed.strip_prefix(target.as_str())
    {
        let after_colon = after_target.trim_start().strip_prefix(':').unwrap_or(after_target);
        inner_trimmed = after_colon.trim_start();
    }
    if inner_trimmed.starts_with('[') && inner_trimmed.ends_with(']') {
        let mut out = Vec::new();
        let mut cursor = ann.walk();
        for child in ann.children(&mut cursor) {
            if matches!(child.kind(), "constructor_invocation" | "user_type" | "type")
                && let Some(parsed) =
                    parse_annotation_entry(child, use_site_target.clone(), span, source)
            {
                out.push(parsed);
            }
        }
        return out;
    }

    if let Some(ci) = first_child_of_kind(ann, "constructor_invocation")
        && let Some(parsed) = parse_annotation_entry(ci, use_site_target.clone(), span, source)
    {
        return vec![parsed];
    }
    let mut cursor = ann.walk();
    for child in ann.children(&mut cursor) {
        if matches!(
            child.kind(),
            "user_type" | "type" | "identifier" | "qualified_identifier"
        ) && let Some(parsed) =
            parse_annotation_entry(child, use_site_target.clone(), span, source)
        {
            return vec![parsed];
        }
    }

    // Fallback: parse name from raw text (e.g., `@get:Inject` when grammar wraps differently).
    let stripped = raw.trim_start_matches('@').trim();
    let (target, rest) = if let Some((t, r)) = stripped.split_once(':') {
        (Some(t.trim().to_string()), r.trim())
    } else {
        (use_site_target, stripped)
    };
    let name = rest
        .split('(')
        .next()
        .unwrap_or(rest)
        .trim()
        .to_string();
    if name.is_empty() {
        return Vec::new();
    }
    let args = rest
        .find('(')
        .and_then(|s| rest.rfind(')').map(|e| (s, e)))
        .filter(|(s, e)| e > s)
        .map(|(s, e)| {
            crate::di::types::split_top_level_commas(&rest[s + 1..e])
                .into_iter()
                .map(|a| a.to_string())
                .collect()
        })
        .unwrap_or_default();
    vec![DiRawAnnotation {
        name,
        use_site_target: target,
        args,
        span,
    }]
}

fn parse_annotation_entry(
    node: Node<'_>,
    use_site_target: Option<String>,
    span: Span,
    source: &str,
) -> Option<DiRawAnnotation> {
    if node.kind() == "constructor_invocation" {
        let name = node
            .children(&mut node.walk())
            .find(|c| matches!(c.kind(), "user_type" | "type" | "identifier" | "qualified_identifier"))
            .map(|c| normalize_whitespace(node_text(c, source)))
            .or_else(|| {
                let txt = node_text(node, source);
                Some(txt.split('(').next()?.trim().to_string())
            })?;
        let args = first_child_of_kind(node, "value_arguments")
            .map(|va| {
                children_of_kind(va, "value_argument")
                    .into_iter()
                    .map(|a| node_text(a, source).trim().to_string())
                    .collect()
            })
            .unwrap_or_default();
        Some(DiRawAnnotation {
            name,
            use_site_target,
            args,
            span,
        })
    } else {
        let name = normalize_whitespace(node_text(node, source));
        if name.is_empty() {
            None
        } else {
            Some(DiRawAnnotation {
                name,
                use_site_target,
                args: Vec::new(),
                span,
            })
        }
    }
}

pub fn annotation_short_name(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

/// Extracts a raw type string for a node, stripping redundant whitespace while preserving spaces
/// around variance modifiers (`in `, `out `).
pub fn clean_type_text(raw: &str) -> String {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnnotationOrigin {
    Metro,
    Hilt,
    Dagger,
    Jsr330,
    Unqualified,
    Contradicted,
}

impl AnnotationOrigin {
    pub const fn is_contradicted(self) -> bool {
        matches!(self, Self::Contradicted)
    }
}

fn origin_for_fqcn(fqcn: &str) -> AnnotationOrigin {
    if fqcn.starts_with("dev.zacsweers.metro.") {
        AnnotationOrigin::Metro
    } else if fqcn.starts_with("dagger.hilt.") || fqcn.starts_with("androidx.hilt.") {
        AnnotationOrigin::Hilt
    } else if fqcn.starts_with("dagger.") {
        AnnotationOrigin::Dagger
    } else if fqcn.starts_with("javax.inject.") || fqcn.starts_with("jakarta.inject.") {
        AnnotationOrigin::Jsr330
    } else {
        AnnotationOrigin::Contradicted
    }
}

fn is_known_metro_simple_name(name: &str) -> bool {
    matches!(
        name,
        "DependencyGraph"
            | "DependencyGraph.Factory"
            | "GraphExtension"
            | "GraphExtension.Factory"
            | "ContributesGraphExtension"
            | "ContributesGraphExtension.Factory"
            | "BindingContainer"
            | "ContributesTo"
            | "ContributesBinding"
            | "ContributesIntoSet"
            | "ContributesIntoMap"
            | "SingleIn"
            | "Includes"
            | "Origin"
            | "DefaultBinding"
            | "OptionalBinding"
            | "Provides"
            | "Binds"
            | "BindsOptionalOf"
            | "Multibinds"
            | "IntoSet"
            | "ElementsIntoSet"
            | "IntoMap"
            | "StringKey"
            | "IntKey"
            | "LongKey"
            | "ClassKey"
            | "MapKey"
            | "Inject"
            | "Assisted"
            | "AssistedInject"
            | "AssistedFactory"
            | "Qualifier"
            | "Scope"
            | "Named"
            | "Provider"
    )
}

/// Resolves a DI annotation name respecting explicit imports, import aliases, wildcards,
/// and nested annotation owners (e.g. `DependencyGraph.Factory` when `DependencyGraph` is imported).
pub fn resolve_di_annotation(imports: &[DiRawImport], ann_name: &str) -> (String, AnnotationOrigin) {
    if let Some((head, tail)) = ann_name.split_once('.') {
        // Check whether `head` is an explicit import/alias (e.g., `DependencyGraph.Factory`).
        for imp in imports {
            if imp.is_wildcard {
                continue;
            }
            let eff = imp
                .alias
                .as_deref()
                .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
            if eff == head {
                let target_head = imp.path.rsplit('.').next().unwrap_or(imp.path.as_str());
                let resolved = format!("{target_head}.{tail}");
                return (resolved, origin_for_fqcn(&imp.path));
            }
        }
        // Check whether this is a fully-qualified annotation path.
        let origin = origin_for_fqcn(ann_name);
        if origin != AnnotationOrigin::Contradicted {
            // Preserve nested names like `dev.zacsweers.metro.DependencyGraph.Factory`.
            let short = if tail.contains('.') {
                ann_name.rsplit_once('.').map_or(annotation_short_name(ann_name), |(p, last)| {
                    if let Some(prev) = p.rsplit('.').next()
                        && prev.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                        && last.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    {
                        let start = ann_name.len() - prev.len() - 1 - last.len();
                        &ann_name[start..]
                    } else {
                        last
                    }
                })
            } else {
                annotation_short_name(ann_name)
            };
            return (short.to_string(), origin);
        }
        // Handle bare nested annotation names under wildcard `import dev.zacsweers.metro.*`
        // (e.g., `DependencyGraph.Factory`).
        if is_known_metro_simple_name(ann_name) {
            let has_metro_wild = imports
                .iter()
                .any(|i| i.is_wildcard && i.path.trim_end_matches(".*") == "dev.zacsweers.metro");
            let has_dagger_wild = imports.iter().any(|i| {
                i.is_wildcard
                    && (i.path.starts_with("dagger.")
                        || i.path.starts_with("javax.inject")
                        || i.path.starts_with("jakarta.inject"))
            });
            if has_metro_wild && !has_dagger_wild {
                return (ann_name.to_string(), AnnotationOrigin::Metro);
            }
            if head.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && !tail.contains('.')
            {
                return (ann_name.to_string(), AnnotationOrigin::Unqualified);
            }
        }
        return (annotation_short_name(ann_name).to_string(), AnnotationOrigin::Contradicted);
    }

    for imp in imports {
        if imp.is_wildcard {
            continue;
        }
        let eff = imp
            .alias
            .as_deref()
            .unwrap_or_else(|| imp.path.rsplit('.').next().unwrap_or(imp.path.as_str()));
        if eff == ann_name {
            let target_short = imp
                .path
                .rsplit('.')
                .next()
                .unwrap_or(imp.path.as_str())
                .to_string();
            return (target_short, origin_for_fqcn(&imp.path));
        }
    }

    let has_metro_wild = imports
        .iter()
        .any(|i| i.is_wildcard && i.path.trim_end_matches(".*") == "dev.zacsweers.metro");
    let has_other_di_wild = imports.iter().any(|i| {
        i.is_wildcard
            && (i.path.starts_with("dagger.")
                || i.path.starts_with("javax.inject")
                || i.path.starts_with("jakarta.inject")
                || i.path.starts_with("androidx.hilt"))
    });
    if has_metro_wild && !has_other_di_wild && is_known_metro_simple_name(ann_name) {
        return (ann_name.to_string(), AnnotationOrigin::Metro);
    }

    (ann_name.to_string(), AnnotationOrigin::Unqualified)
}

/// Decodes standard Kotlin string escape sequences (including `\uXXXX`) uniformly for AST and raw paths.
pub fn unescape_kotlin_string(raw: &str) -> String {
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
pub fn extract_simple_string_literal(node: Node<'_>, source: &str) -> Option<String> {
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
/// Only strips a leading named-argument prefix when `=` appears outside quotes.
pub fn parse_simple_string_arg(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let val = if !trimmed.starts_with('"')
        && let Some((lhs, rhs)) = trimmed.split_once('=')
        && !lhs.trim().is_empty()
        && lhs
            .trim()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        rhs.trim()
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
pub fn split_value_arg<'a>(va: Node<'a>, source: &'a str) -> (Option<&'a str>, Option<Node<'a>>) {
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
        let first = va.children(&mut c).find(|ch| ch.is_named() && !is_kotlin_comment(*ch));
        (None, first)
    }
}

/// Extracts `Foo` from an exact `Foo::class` literal (rejects trailing suffixes like `.java`).
pub fn parse_kclass_ref(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(',').trim();
    let lhs = trimmed.strip_suffix("::class")?.trim();
    let cleaned = clean_type_text(lhs);
    if cleaned.is_empty() { None } else { Some(cleaned) }
}

/// Extracts class references from `components = [A::class, B::class]` or bare `A::class`,
/// returning `(parsed_refs, has_unsupported)` when any non-empty element cannot be parsed.
pub fn parse_kclass_list_arg_checked(raw: &str) -> (Vec<String>, bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (Vec::new(), false);
    }
    let val = if let Some((_k, v)) = trimmed.split_once('=') {
        v.trim()
    } else {
        trimmed
    };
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
    for part in crate::di::types::split_top_level_commas(inner) {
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
pub fn extract_type_param_names(node: Node<'_>, source: &str) -> Vec<String> {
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
pub fn function_receiver_type(fn_node: Node<'_>, source: &str) -> Option<String> {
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
pub fn function_return_type(fn_node: Node<'_>, source: &str) -> Option<String> {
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
pub fn property_declared_type(prop_node: Node<'_>, source: &str) -> Option<String> {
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
pub fn property_receiver_type(prop_node: Node<'_>, source: &str) -> Option<String> {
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

/// Extracts `@receiver:...` annotations and annotations attached to a member's receiver type node.
pub fn extract_receiver_annotations(
    syntax: &ParsedSyntax,
    decl_node: Node<'_>,
    source: &str,
) -> Vec<DiRawAnnotation> {
    let mut out: Vec<DiRawAnnotation> = extract_annotations(syntax, decl_node, source)
        .into_iter()
        .filter(|a| a.use_site_target.as_deref() == Some("receiver"))
        .collect();
    let boundary = decl_node
        .child_by_field_name("name")
        .or_else(|| first_child_of_kind(decl_node, "variable_declaration"))
        .map(|n| n.start_byte())
        .unwrap_or(0);
    let mut c = decl_node.walk();
    for ch in decl_node.children(&mut c) {
        if ch.start_byte() >= boundary {
            break;
        }
        if matches!(ch.kind(), "user_type" | "nullable_type" | "type" | "parenthesized_type") {
            let mut stack = vec![ch];
            while let Some(n) = stack.pop() {
                if n.kind() == "annotation" {
                    out.extend(parse_annotation_node(syntax, n, source));
                    continue;
                }
                let mut nc = n.walk();
                let kids: Vec<Node<'_>> = n.children(&mut nc).collect();
                for k in kids.into_iter().rev() {
                    stack.push(k);
                }
            }
        }
    }
    out
}

/// Extracts direct supertype declarations from a Kotlin class/object/interface header.
pub fn extract_class_supertypes(node: Node<'_>, source: &str) -> Vec<String> {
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
                "constructor_invocation" => {
                    if let Some(ty) = ch.children(&mut ch.walk()).find(|t| {
                        matches!(t.kind(), "user_type" | "type" | "nullable_type")
                    }) {
                        let cleaned = clean_type_text(node_text(ty, source));
                        if !cleaned.is_empty() {
                            out.push(cleaned);
                        }
                    }
                }
                "explicit_delegation" => {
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
pub fn property_name(prop_node: Node<'_>, source: &str) -> Option<String> {
    let var_decl = first_child_of_kind(prop_node, "variable_declaration")?;
    first_child_of_kind(var_decl, "identifier").map(|n| node_text(n, source).trim().to_string())
}

/// Returns the initializer expression node of a `property_declaration` (the `expression` child after `=`).
pub fn property_initializer(prop_node: Node<'_>) -> Option<Node<'_>> {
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

pub struct FileDeclarations {
    pub type_aliases: Vec<(String, String, Span)>,
    pub const_strings: Vec<DiConstFact>,
    pub meta_annotations: Vec<DiRawAnnotation>,
}

/// Extracts `typealias`, `const val` string literals, and declaration metadata (`META_DECL_TYPE`,
/// `META_QUALIFIER_DECL`, `META_SCOPE_DECL`, `META_MAP_KEY_DECL`, `META_ENUM_DECL`).
/// Extracts top-level and nested Kotlin type aliases, string constants, and declaration metadata
/// iteratively (safe against stack overflow on deeply nested Kotlin classes).
pub fn extract_file_declarations(
    syntax: &ParsedSyntax,
    source: &str,
    package_name: Option<&str>,
    imports: &[DiRawImport],
) -> FileDeclarations {
    enum DeclWork<'tree> {
        Node(Node<'tree>),
        EnterBody(Node<'tree>),
        EnterEnumBody {
            enum_body: Node<'tree>,
            fqcn: String,
            rel_name: String,
            span: Span,
        },
        ClearPending,
        ExitScope {
            prev_owner_len: usize,
            pop_pending: bool,
        },
    }

    let mut type_aliases = Vec::new();
    let mut const_strings = Vec::new();
    let mut meta_anns = Vec::new();
    let mut owner_chain: Vec<(String, bool)> = Vec::new();
    let mut pending_stack: Vec<Vec<DiRawAnnotation>> = vec![Vec::new()];

    let join_chain = |chain: &[(String, bool)], sep: &str| {
        chain
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>()
            .join(sep)
    };
    let const_owner_rel = |chain: &[(String, bool)]| {
        // Companion constants are lexically visible in the enclosing class scope (even when the
        // companion is named), while nested type declarations keep the full companion owner path.
        let end = chain
            .iter()
            .rposition(|(_, is_comp)| !*is_comp)
            .map_or(0, |i| i + 1);
        (end > 0).then(|| join_chain(&chain[..end], "."))
    };

    let root = syntax.tree().root_node();
    let mut stack: Vec<DeclWork<'_>> = Vec::new();
    {
        let mut cursor = root.walk();
        let children: Vec<Node<'_>> = root.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(DeclWork::Node(child));
        }
    }

    while let Some(work) = stack.pop() {
        match work {
            DeclWork::ClearPending => {
                if let Some(p) = pending_stack.last_mut() {
                    p.clear();
                }
            }
            DeclWork::ExitScope {
                prev_owner_len,
                pop_pending,
            } => {
                owner_chain.truncate(prev_owner_len);
                if pop_pending && pending_stack.len() > 1 {
                    pending_stack.pop();
                }
            }
            DeclWork::EnterBody(body) => {
                pending_stack.push(Vec::new());
                let mut c = body.walk();
                let children: Vec<Node<'_>> = body.children(&mut c).collect();
                for ch in children.into_iter().rev() {
                    stack.push(DeclWork::Node(ch));
                }
            }
            DeclWork::EnterEnumBody {
                enum_body,
                fqcn,
                rel_name,
                span,
            } => {
                pending_stack.push(Vec::new());
                let mut entries = Vec::new();
                let mut overrides_to_string = false;
                let mut deferred: Vec<DeclWork<'_>> = Vec::new();
                let mut c = enum_body.walk();
                for ch in enum_body.children(&mut c) {
                    if ch.kind() == "enum_entry" {
                        deferred.push(DeclWork::ClearPending);
                        if let Some(id) = first_child_of_kind(ch, "identifier") {
                            entries.push(node_text(id, source).trim().to_string());
                        }
                        if first_child_of_kind(ch, "class_body")
                            .is_some_and(|b| body_overrides_to_string(b, source))
                        {
                            overrides_to_string = true;
                        }
                    } else {
                        let fn_opt = if ch.kind() == "function_declaration" {
                            Some(ch)
                        } else if ch.kind() == "class_member_declaration" {
                            first_child_of_kind(ch, "function_declaration")
                        } else {
                            None
                        };
                        if let Some(fn_node) = fn_opt
                            && fn_node
                                .child_by_field_name("name")
                                .is_some_and(|n| node_text(n, source).trim() == "toString")
                            && has_modifier(fn_node, source, "override")
                        {
                            overrides_to_string = true;
                        }
                        if ch.kind() == "class_member_declaration"
                            || matches!(
                                ch.kind(),
                                "class_declaration"
                                    | "object_declaration"
                                    | "companion_object"
                                    | "annotated_expression"
                                    | "type_alias"
                                    | "property_declaration"
                            )
                            || is_kotlin_comment(ch)
                        {
                            deferred.push(DeclWork::Node(ch));
                        } else {
                            deferred.push(DeclWork::ClearPending);
                        }
                    }
                }
                let mut args = vec![
                    fqcn,
                    rel_name,
                    if overrides_to_string {
                        "overrides_to_string".to_string()
                    } else {
                        "default_to_string".to_string()
                    },
                ];
                args.extend(entries);
                meta_anns.push(make_meta(META_ENUM_DECL, args, span));
                for item in deferred.into_iter().rev() {
                    stack.push(item);
                }
            }
            DeclWork::Node(node) => {
                if matches!(node.kind(), "package_header" | "import") || is_kotlin_comment(node) {
                    continue;
                }
                let pending_anns = pending_stack.last_mut().expect("pending scope exists");
                match node.kind() {
                    "type_alias" => {
                        pending_anns.clear();
                        let name_node = node
                            .child_by_field_name("type")
                            .or_else(|| first_child_of_kind(node, "identifier"));
                        let mut saw_eq = false;
                        let mut target_node = None;
                        let mut c = node.walk();
                        for ch in node.children(&mut c) {
                            if ch.kind() == "=" {
                                saw_eq = true;
                                continue;
                            }
                            if saw_eq && ch.is_named() && !is_kotlin_comment(ch) {
                                target_node = Some(ch);
                                break;
                            }
                        }
                        if let (Some(name_n), Some(target_n)) = (name_node, target_node)
                            && let Some(name) = is_safe_kotlin_ident(node_text(name_n, source))
                        {
                            let target = clean_type_text(node_text(target_n, source));
                            let span = node_span(syntax, node);
                            if first_child_of_kind(node, "type_parameters").is_some() {
                                meta_anns.push(make_meta(
                                    META_GENERIC_TYPE_ALIAS,
                                    vec![name.clone()],
                                    span,
                                ));
                            }
                            type_aliases.push((name, target, span));
                        }
                    }
                    "property_declaration" => {
                        pending_anns.clear();
                        let owner_rel = const_owner_rel(&owner_chain);
                        record_const_string(syntax, node, source, owner_rel, &mut const_strings);
                    }
                    "class_declaration" => {
                        let extra_anns = std::mem::take(pending_anns);
                        let Some(name_node) = node.child_by_field_name("name") else {
                            continue;
                        };
                        let Some(name) = is_safe_kotlin_ident(node_text(name_node, source)) else {
                            continue;
                        };
                        let prev_owner_len = owner_chain.len();
                        owner_chain.push((name, false));
                        let rel_name = join_chain(&owner_chain, ".");
                        let rel_jvm = join_chain(&owner_chain, "$");
                        let (fqcn, fqcn_jvm) = match package_name {
                            Some(pkg) if !pkg.is_empty() => {
                                (format!("{pkg}.{rel_name}"), format!("{pkg}.{rel_jvm}"))
                            }
                            _ => (rel_name.clone(), rel_jvm),
                        };
                        let span = union_leading_span(&extra_anns, node_span(syntax, node));
                        let is_enum = has_modifier(node, source, "enum");
                        let is_annotation = has_modifier(node, source, "annotation");
                        let is_interface = {
                            let mut c = node.walk();
                            node.children(&mut c).any(|ch| ch.kind() == "interface")
                        };
                        let kind = if is_enum {
                            "enum"
                        } else if is_annotation {
                            "annotation"
                        } else if is_interface {
                            "interface"
                        } else {
                            "class"
                        };
                        meta_anns.push(make_meta(
                            META_DECL_TYPE,
                            vec![fqcn.clone(), rel_name.clone(), kind.to_string(), fqcn_jvm],
                            span,
                        ));

                        let mut anns = extra_anns;
                        anns.extend(extract_annotations(syntax, node, source));
                        if is_annotation {
                            record_meta_annotation_decls(
                                imports, &anns, &fqcn, &rel_name, span, &mut meta_anns,
                            );
                        }

                        if is_enum
                            && let Some(enum_body) = first_child_of_kind(node, "enum_class_body")
                        {
                            stack.push(DeclWork::ExitScope {
                                prev_owner_len,
                                pop_pending: true,
                            });
                            stack.push(DeclWork::EnterEnumBody {
                                enum_body,
                                fqcn,
                                rel_name,
                                span,
                            });
                        } else if let Some(body) = first_child_of_kind(node, "class_body") {
                            stack.push(DeclWork::ExitScope {
                                prev_owner_len,
                                pop_pending: true,
                            });
                            stack.push(DeclWork::EnterBody(body));
                        } else {
                            owner_chain.truncate(prev_owner_len);
                        }
                    }
                    "object_declaration" => {
                        let extra_anns = std::mem::take(pending_anns);
                        if let Some(name_node) = node.child_by_field_name("name")
                            && let Some(name) = is_safe_kotlin_ident(node_text(name_node, source))
                        {
                            let prev_owner_len = owner_chain.len();
                            owner_chain.push((name, false));
                            let rel_name = join_chain(&owner_chain, ".");
                            let rel_jvm = join_chain(&owner_chain, "$");
                            let (fqcn, fqcn_jvm) = match package_name {
                                Some(pkg) if !pkg.is_empty() => {
                                    (format!("{pkg}.{rel_name}"), format!("{pkg}.{rel_jvm}"))
                                }
                                _ => (rel_name.clone(), rel_jvm),
                            };
                            let span = union_leading_span(&extra_anns, node_span(syntax, node));
                            meta_anns.push(make_meta(
                                META_DECL_TYPE,
                                vec![fqcn, rel_name, "object".to_string(), fqcn_jvm],
                                span,
                            ));
                            if let Some(body) = first_child_of_kind(node, "class_body") {
                                stack.push(DeclWork::ExitScope {
                                    prev_owner_len,
                                    pop_pending: true,
                                });
                                stack.push(DeclWork::EnterBody(body));
                            } else {
                                owner_chain.truncate(prev_owner_len);
                            }
                        }
                    }
                    "companion_object" => {
                        pending_anns.clear();
                        if let Some(body) = first_child_of_kind(node, "class_body") {
                            let Some(comp_name) = companion_owner_name(node, source) else {
                                // Still collect direct `const val` declarations under the enclosing
                                // class's lexical owner so dagger companion providers never fall
                                // through to a package-level decoy, while suppressing unsupported
                                // nested type identities.
                                let owner_rel = const_owner_rel(&owner_chain);
                                let mut c = body.walk();
                                for ch in body.children(&mut c) {
                                    let member = if ch.kind() == "class_member_declaration" {
                                        first_child_of_kind(ch, "property_declaration")
                                    } else if ch.kind() == "property_declaration" {
                                        Some(ch)
                                    } else {
                                        None
                                    };
                                    if let Some(prop) = member {
                                        record_const_string(
                                            syntax,
                                            prop,
                                            source,
                                            owner_rel.clone(),
                                            &mut const_strings,
                                        );
                                    }
                                }
                                continue;
                            };
                            let prev_owner_len = owner_chain.len();
                            owner_chain.push((comp_name, true));
                            stack.push(DeclWork::ExitScope {
                                prev_owner_len,
                                pop_pending: true,
                            });
                            stack.push(DeclWork::EnterBody(body));
                        }
                    }
                    "annotated_expression" => {
                        let (mut anns, tail) = flatten_annotated_expression(syntax, node, source);
                        let Some(t) = tail else {
                            pending_anns.extend(anns);
                            continue;
                        };
                        let extra_anns = std::mem::take(pending_anns);
                        let span = union_leading_span(&extra_anns, node_span(syntax, node));
                        if !extra_anns.is_empty() {
                            let mut combined = extra_anns;
                            combined.append(&mut anns);
                            anns = combined;
                        }
                        if t.kind() == "infix_expression"
                            && let Some((lhs, op, rhs)) = {
                                let mut named = Vec::new();
                                let mut tc = t.walk();
                                for ch in t.children(&mut tc) {
                                    if ch.is_named() {
                                        named.push(ch);
                                    }
                                }
                                if named.len() == 3 {
                                    Some((
                                        node_text(named[0], source).trim(),
                                        node_text(named[1], source).trim(),
                                        node_text(named[2], source).trim(),
                                    ))
                                } else {
                                    None
                                }
                            }
                            && lhs == "annotation"
                            && op == "class"
                            && !rhs.is_empty()
                        {
                            let prev_owner_len = owner_chain.len();
                            owner_chain.push((rhs.to_string(), false));
                            let rel_name = join_chain(&owner_chain, ".");
                            let rel_jvm = join_chain(&owner_chain, "$");
                            let (fqcn, fqcn_jvm) = match package_name {
                                Some(pkg) if !pkg.is_empty() => {
                                    (format!("{pkg}.{rel_name}"), format!("{pkg}.{rel_jvm}"))
                                }
                                _ => (rel_name.clone(), rel_jvm),
                            };
                            meta_anns.push(make_meta(
                                META_DECL_TYPE,
                                vec![fqcn.clone(), rel_name.clone(), "annotation".to_string(), fqcn_jvm],
                                span,
                            ));
                            record_meta_annotation_decls(
                                imports, &anns, &fqcn, &rel_name, span, &mut meta_anns,
                            );
                            owner_chain.truncate(prev_owner_len);
                        } else if let Some(recovered) =
                            recover_annotated_type_decl(syntax, node, source)
                        {
                            let prev_owner_len = owner_chain.len();
                            owner_chain.push((recovered.name, false));
                            let rel_name = join_chain(&owner_chain, ".");
                            let rel_jvm = join_chain(&owner_chain, "$");
                            let (fqcn, fqcn_jvm) = match package_name {
                                Some(pkg) if !pkg.is_empty() => {
                                    (format!("{pkg}.{rel_name}"), format!("{pkg}.{rel_jvm}"))
                                }
                                _ => (rel_name.clone(), rel_jvm),
                            };
                            meta_anns.push(make_meta(
                                META_DECL_TYPE,
                                vec![fqcn, rel_name, recovered.kind.to_string(), fqcn_jvm],
                                span,
                            ));
                            stack.push(DeclWork::ExitScope {
                                prev_owner_len,
                                pop_pending: true,
                            });
                            stack.push(DeclWork::EnterBody(recovered.body));
                        }
                    }
                    "class_member_declaration" | "statements" => {
                        let mut c = node.walk();
                        let children: Vec<Node<'_>> = node.children(&mut c).collect();
                        for ch in children.into_iter().rev() {
                            stack.push(DeclWork::Node(ch));
                        }
                    }
                    _ => {
                        pending_anns.clear();
                    }
                }
            }
        }
    }

    FileDeclarations {
        type_aliases,
        const_strings,
        meta_annotations: meta_anns,
    }
}

fn record_const_string(
    syntax: &ParsedSyntax,
    node: Node<'_>,
    source: &str,
    owner_rel: Option<String>,
    const_strings: &mut Vec<DiConstFact>,
) {
    if has_modifier(node, source, "const")
        && let Some(raw_name) = property_name(node, source)
        && let Some(name) = is_safe_kotlin_ident(&raw_name)
    {
        let span = node_span(syntax, node);
        let (value_digest, has_colon) = property_initializer(node)
            .and_then(|init| extract_simple_string_literal(init, source))
            .map_or((None, false), |val| {
                (Some(hash_const_string(&val)), val.contains(':'))
            });
        let is_private = has_modifier(node, source, "private");
        const_strings.push(DiConstFact {
            name,
            value_digest,
            has_colon,
            owner_rel,
            is_private,
            span,
        });
    }
}

/// Resolves a companion object's owner segment consistently across DI walkers.
/// Returns `Some("Companion")` only when the companion name field is absent; returns `None`
/// when an explicit name is present but unsupported (never silently collapsing to `"Companion"`).
pub fn companion_owner_name(node: Node<'_>, source: &str) -> Option<String> {
    match node
        .child_by_field_name("name")
        .or_else(|| first_child_of_kind(node, "identifier"))
    {
        None => Some("Companion".to_string()),
        Some(name_node) => is_safe_kotlin_ident(node_text(name_node, source)),
    }
}

/// Extends the start position of `span` earlier to cover any detached leading annotations.
pub fn union_leading_span(leading_anns: &[DiRawAnnotation], span: Span) -> Span {
    let mut start_line = span.line();
    let mut start_col = span.col();
    for ann in leading_anns {
        if (ann.span.line(), ann.span.col()) < (start_line, start_col) {
            start_line = ann.span.line();
            start_col = ann.span.col();
        }
    }
    Span::new(start_line, start_col, span.end_line(), span.end_col()).unwrap_or(span)
}

fn record_meta_annotation_decls(
    imports: &[DiRawImport],
    anns: &[DiRawAnnotation],
    fqcn: &str,
    rel_name: &str,
    span: Span,
    meta_anns: &mut Vec<DiRawAnnotation>,
) {
    for ann in anns {
        let (resolved_short, origin) = resolve_di_annotation(imports, &ann.name);
        if origin.is_contradicted() {
            continue;
        }
        if resolved_short == "Qualifier" {
            meta_anns.push(make_meta(
                META_QUALIFIER_DECL,
                vec![fqcn.to_string(), rel_name.to_string()],
                span,
            ));
        } else if resolved_short == "Scope" {
            meta_anns.push(make_meta(
                META_SCOPE_DECL,
                vec![fqcn.to_string(), rel_name.to_string()],
                span,
            ));
        } else if resolved_short == "MapKey" {
            let unwrap_false = ann
                .args
                .iter()
                .any(|a| a.replace(' ', "").contains("unwrapValue=false"));
            meta_anns.push(make_meta(
                META_MAP_KEY_DECL,
                vec![
                    fqcn.to_string(),
                    rel_name.to_string(),
                    if unwrap_false {
                        "unwrap_false".to_string()
                    } else {
                        "unwrap_true".to_string()
                    },
                ],
                span,
            ));
        }
    }
}

fn body_overrides_to_string(body: Node<'_>, source: &str) -> bool {
    let mut c = body.walk();
    for ch in body.children(&mut c) {
        let fn_node = if ch.kind() == "function_declaration" {
            Some(ch)
        } else {
            first_child_of_kind(ch, "function_declaration")
        };
        if let Some(f) = fn_node
            && f.child_by_field_name("name")
                .is_some_and(|n| node_text(n, source).trim() == "toString")
            && has_modifier(f, source, "override")
        {
            return true;
        }
    }
    false
}

/// Returns `true` for Kotlin trivia comment nodes per `tree-sitter-kotlin-ng-1.1.0/grammar.js:68-72`.
pub fn is_kotlin_comment(node: Node<'_>) -> bool {
    matches!(node.kind(), "line_comment" | "block_comment")
}

/// Unwraps the final non-comment statement inside a `block` node for both `if` and `when` branches.
pub fn unwrap_block_tail(node: Node<'_>) -> Option<Node<'_>> {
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

/// Recovered single-line annotated `object` or `class` declaration misparsed by
/// `tree-sitter-kotlin-ng-1.1.0` as `(annotated_expression ... (infix_expression ...))`.
pub struct RecoveredAnnotatedDecl<'a> {
    pub anns: Vec<DiRawAnnotation>,
    pub kind: &'static str,
    pub name: String,
    pub body: Node<'a>,
}

fn extract_call_name_and_lambda<'a>(
    node: Node<'a>,
    source: &str,
) -> Option<(String, Node<'a>)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let mut name = None;
    let mut body = None;
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if name.is_none() && ch.kind() == "identifier" {
            name = is_safe_kotlin_ident(node_text(ch, source));
        } else if ch.kind() == "annotated_lambda" {
            body = first_child_of_kind(ch, "lambda_literal");
        } else if ch.kind() == "lambda_literal" {
            body = Some(ch);
        }
    }
    Some((name?, body?))
}

fn attach_paren_args_to_last_ann(
    syntax: &ParsedSyntax,
    anns: &mut [DiRawAnnotation],
    paren: Node<'_>,
    source: &str,
) {
    if let Some(last_ann) = anns.last_mut()
        && last_ann.args.is_empty()
    {
        let inner = node_text(paren, source)
            .trim()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or("");
        if !inner.trim().is_empty() {
            last_ann.args = crate::di::types::split_top_level_commas(inner)
                .into_iter()
                .map(|s| s.to_string())
                .collect();
        }
        let paren_span = node_span(syntax, paren);
        let p_end = (
            paren_span.end_line().unwrap_or(paren_span.line()),
            paren_span.end_col().unwrap_or(paren_span.col()),
        );
        let a_end = (
            last_ann.span.end_line().unwrap_or(last_ann.span.line()),
            last_ann.span.end_col().unwrap_or(last_ann.span.col()),
        );
        if p_end > a_end
            && let Ok(extended) = Span::new(
                last_ann.span.line(),
                last_ann.span.col(),
                Some(p_end.0),
                Some(p_end.1),
            )
        {
            last_ann.span = extended;
        }
    }
}

/// Recovers single-line `@Module @InstallIn(...) object M { ... }`,
/// `@Module @InstallIn(...) abstract class M { ... }`,
/// `@Module @InstallIn(...) class M { ... }`, and
/// `@EntryPoint @InstallIn(...) interface E { ... }` misparsed by `tree-sitter-kotlin-ng-1.1.0`.
/// Guards on Kotlin hard keywords (`object`, `class`, `interface`) so real infix expressions never match.
pub fn recover_annotated_type_decl<'a>(
    syntax: &ParsedSyntax,
    node: Node<'a>,
    source: &str,
) -> Option<RecoveredAnnotatedDecl<'a>> {
    let (mut anns, tail) = flatten_annotated_expression(syntax, node, source);
    let t = tail?;
    if t.kind() != "infix_expression" {
        return None;
    }
    let mut named = Vec::new();
    let mut tc = t.walk();
    for ch in t.children(&mut tc) {
        if ch.is_named() {
            named.push(ch);
        }
    }
    if named.len() != 3 {
        return None;
    }
    let (lhs, op, rhs) = (named[0], named[1], named[2]);
    let lhs_text = node_text(lhs, source).trim();
    let op_text = node_text(op, source).trim();

    if lhs.kind() == "parenthesized_expression"
        && op_text == "object"
        && let Some((name, body)) = extract_call_name_and_lambda(rhs, source)
    {
        attach_paren_args_to_last_ann(syntax, &mut anns, lhs, source);
        return Some(RecoveredAnnotatedDecl {
            anns,
            kind: "object",
            name,
            body,
        });
    }
    if lhs_text == "abstract"
        && op_text == "class"
        && let Some((name, body)) = extract_call_name_and_lambda(rhs, source)
    {
        return Some(RecoveredAnnotatedDecl {
            anns,
            kind: "class",
            name,
            body,
        });
    }
    if lhs_text == "fun"
        && op_text == "interface"
        && let Some((name, body)) = extract_call_name_and_lambda(rhs, source)
    {
        return Some(RecoveredAnnotatedDecl {
            anns,
            kind: "interface",
            name,
            body,
        });
    }
    if (lhs_text == "class" || lhs_text == "interface")
        && op.kind() == "identifier"
        && rhs.kind() == "lambda_literal"
        && let Some(name) = is_safe_kotlin_ident(op_text)
    {
        return Some(RecoveredAnnotatedDecl {
            anns,
            kind: if lhs_text == "interface" {
                "interface"
            } else {
                "class"
            },
            name,
            body: rhs,
        });
    }
    None
}

/// Flattens nested `annotated_expression` chains produced by `tree-sitter-kotlin-ng-1.1.0`
/// (e.g., `@Module\n@InstallIn(SingletonComponent::class)` or `@Qualifier annotation class Remote`).
/// If the tail is a `parenthesized_expression`, its inner text is attached as the last annotation's args.
pub fn flatten_annotated_expression<'a>(
    syntax: &ParsedSyntax,
    mut node: Node<'a>,
    source: &str,
) -> (Vec<DiRawAnnotation>, Option<Node<'a>>) {
    let mut anns = Vec::new();
    let mut tail = None;
    loop {
        if node.kind() != "annotated_expression" {
            tail = Some(node);
            break;
        }
        let mut next = None;
        let mut c = node.walk();
        for ch in node.children(&mut c) {
            if ch.kind() == "annotation" {
                anns.extend(parse_annotation_node(syntax, ch, source));
            } else if ch.is_named() {
                next = Some(ch);
            }
        }
        if let Some(n) = next {
            if n.kind() == "annotated_expression" {
                node = n;
                continue;
            }
            if n.kind() == "parenthesized_expression" {
                attach_paren_args_to_last_ann(syntax, &mut anns, n, source);
                break;
            }
            tail = Some(n);
            break;
        }
        break;
    }
    (anns, tail)
}

/// Inspects a parsed Java file for DI coverage-gap signals (without fabricating Java bindings).
pub fn extract_java_di_signals(
    syntax: &ParsedSyntax,
    source: &str,
) -> (Option<String>, Vec<DiRawImport>, Vec<DiRawAnnotation>, bool) {
    let root = syntax.tree().root_node();
    let mut package_name = None;
    let mut imports = Vec::new();
    let mut meta = Vec::new();
    let mut has_binding_signal = false;
    let mut has_consumer_signal = false;

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "package_declaration" => {
                if let Some(q) = first_child_of_kind(node, "scoped_identifier")
                    .or_else(|| first_child_of_kind(node, "identifier"))
                {
                    package_name = extract_clean_ident_chain(q, source);
                }
            }
            "import_declaration" => {
                let is_wildcard = first_child_of_kind(node, "asterisk").is_some();
                let ident_node = first_child_of_kind(node, "scoped_identifier")
                    .or_else(|| first_child_of_kind(node, "identifier"));
                let Some(base_path) = ident_node.and_then(|n| extract_clean_ident_chain(n, source)) else {
                    continue;
                };
                let path = if is_wildcard {
                    format!("{base_path}.*")
                } else {
                    base_path
                };
                if path.starts_with("javax.inject.")
                    || path.starts_with("jakarta.inject.")
                    || path.starts_with("dagger.")
                    || path.starts_with("org.koin.")
                {
                    if path.contains("KoinJavaComponent") || path.starts_with("org.koin.java.") {
                        has_consumer_signal = true;
                    } else {
                        has_binding_signal = true;
                    }
                }
                imports.push(DiRawImport {
                    path,
                    alias: None,
                    is_wildcard,
                    span: node_span(syntax, node),
                });
            }
            "marker_annotation" | "annotation" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let short = annotation_short_name(node_text(name_node, source).trim());
                    if matches!(
                        short,
                        "Module"
                            | "Provides"
                            | "Binds"
                            | "BindsInstance"
                            | "BindsOptionalOf"
                            | "Multibinds"
                            | "InstallIn"
                            | "TestInstallIn"
                            | "Inject"
                            | "AssistedInject"
                            | "HiltViewModel"
                            | "HiltWorker"
                            | "AndroidEntryPoint"
                            | "EntryPoint"
                    ) {
                        has_binding_signal = true;
                        meta.push(make_meta(
                            META_JAVA_BINDING_SIGNAL,
                            vec![short.to_string()],
                            node_span(syntax, node),
                        ));
                    }
                }
            }
            "method_invocation" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let mname = node_text(name_node, source).trim();
                    let obj = node
                        .child_by_field_name("object")
                        .map(|o| node_text(o, source).trim())
                        .unwrap_or("");
                    if (mname == "get" || mname == "getOrNull" || mname == "getAll" || mname == "inject")
                        && (obj == "DI"
                            || obj.ends_with(".DI")
                            || obj == "KoinJavaComponent"
                            || obj.ends_with(".KoinJavaComponent"))
                    {
                        has_consumer_signal = true;
                        meta.push(make_meta(
                            META_JAVA_CONSUMER_SIGNAL,
                            vec![format!("{obj}.{mname}")],
                            node_span(syntax, node),
                        ));
                    }
                }
            }
            _ => {}
        }

        let mut c = node.walk();
        for ch in node.children(&mut c) {
            stack.push(ch);
        }
    }

    let has_signal = has_binding_signal || has_consumer_signal;
    (package_name, imports, meta, has_signal)
}
