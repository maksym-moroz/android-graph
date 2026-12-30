//! Kotlin annotation parsing, use-site receiver resolution, and detached-annotation recovery.

use tree_sitter::Node;

use super::{
    first_child_of_kind, children_of_kind, is_safe_kotlin_ident, normalize_whitespace,
};
use crate::di::types::{node_span, node_text, split_top_level_commas};
use crate::model::di::{DiRawAnnotation, DiRawImport};
use crate::provenance::Span;
use crate::syntax::ParsedSyntax;

pub(in crate::di) fn extract_annotations(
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

pub(in crate::di) fn parse_annotation_node(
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
            split_top_level_commas(&rest[s + 1..e])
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

pub(in crate::di) fn annotation_short_name(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::di) enum AnnotationOrigin {
    Metro,
    Hilt,
    Dagger,
    Jsr330,
    Unqualified,
    Contradicted,
}

impl AnnotationOrigin {
    pub(in crate::di) const fn is_contradicted(self) -> bool {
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
pub(in crate::di) fn resolve_di_annotation(
    imports: &[DiRawImport],
    ann_name: &str,
) -> (String, AnnotationOrigin) {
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

/// Extracts `@receiver:...` annotations and annotations attached to a member's receiver type node.
pub(in crate::di) fn extract_receiver_annotations(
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

/// Extends the start position of `span` earlier to cover any detached leading annotations.
pub(in crate::di) fn union_leading_span(leading_anns: &[DiRawAnnotation], span: Span) -> Span {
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

/// Recovered single-line annotated `object` or `class` declaration misparsed by
/// `tree-sitter-kotlin-ng-1.1.0` as `(annotated_expression ... (infix_expression ...))`.
pub(in crate::di) struct RecoveredAnnotatedDecl<'a> {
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
            last_ann.args = split_top_level_commas(inner)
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
pub(in crate::di) fn recover_annotated_type_decl<'a>(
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
pub(in crate::di) fn flatten_annotated_expression<'a>(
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
