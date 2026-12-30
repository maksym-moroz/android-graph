//! Metro-specific annotation parsing and contribution helpers shared with `annotation_di.rs`.

use crate::di::kotlin_ast::{
    clean_type_text, parse_kclass_list_arg_checked, parse_kclass_ref,
};
use crate::di::types::split_top_level_commas;
use crate::model::di::{DiRawAnnotation, Lifetime};

#[derive(Clone, Debug, Default)]
pub(super) struct MetroGraphSpec {
    pub scopes: Vec<String>,
    pub binding_containers: Vec<String>,
    pub excludes: Vec<String>,
    pub has_unsupported: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct MetroContributesToSpec {
    pub scopes: Vec<String>,
    pub replaces: Vec<String>,
    pub has_unsupported: bool,
}

#[derive(Clone, Debug)]
pub(super) struct MetroContributionBindingSpec {
    pub kind_label: &'static str,
    pub multibinding_kind: Option<&'static str>,
    pub scope: Option<String>,
    pub explicit_binding_type: Option<String>,
    pub binding_arg_malformed: bool,
    pub replaces: Vec<String>,
    pub ignore_qualifier: bool,
    pub has_unsupported: bool,
    pub span: crate::provenance::Span,
}

/// Parses `@DependencyGraph(...)`, `@GraphExtension(...)`, or `@ContributesGraphExtension(...)`.
pub(super) fn parse_graph_ann(ann: &DiRawAnnotation) -> MetroGraphSpec {
    let mut spec = MetroGraphSpec::default();
    for (idx, raw) in ann.args.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = split_named_arg(trimmed) {
            match k {
                "scope" => {
                    if let Some(sc) = parse_kclass_ref(v) {
                        push_unique(&mut spec.scopes, sc);
                    } else {
                        spec.has_unsupported = true;
                    }
                }
                "additionalScopes" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    for s in parsed {
                        push_unique(&mut spec.scopes, s);
                    }
                    spec.has_unsupported |= bad;
                }
                "bindingContainers" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    for bc in parsed {
                        push_unique(&mut spec.binding_containers, bc);
                    }
                    spec.has_unsupported |= bad;
                }
                "excludes" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    for ex in parsed {
                        push_unique(&mut spec.excludes, ex);
                    }
                    spec.has_unsupported |= bad;
                }
                _ => {}
            }
        } else if idx == 0 {
            if let Some(sc) = parse_kclass_ref(trimmed) {
                push_unique(&mut spec.scopes, sc);
            } else {
                spec.has_unsupported = true;
            }
        }
    }
    spec
}

/// Parses `@ContributesTo(scope, replaces = [...])` or `@ContributesGraphExtension.Factory(scope, replaces = [...])`.
pub(super) fn parse_contributes_to_ann(ann: &DiRawAnnotation) -> MetroContributesToSpec {
    let mut spec = MetroContributesToSpec::default();
    for (idx, raw) in ann.args.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = split_named_arg(trimmed) {
            match k {
                "scope" => {
                    if let Some(sc) = parse_kclass_ref(v) {
                        push_unique(&mut spec.scopes, sc);
                    } else {
                        spec.has_unsupported = true;
                    }
                }
                "replaces" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    for r in parsed {
                        push_unique(&mut spec.replaces, r);
                    }
                    spec.has_unsupported |= bad;
                }
                _ => {}
            }
        } else if idx == 0 {
            if let Some(sc) = parse_kclass_ref(trimmed) {
                push_unique(&mut spec.scopes, sc);
            } else {
                spec.has_unsupported = true;
            }
        }
    }
    spec
}

/// Parses `@BindingContainer(includes = [...])`.
pub(super) fn parse_binding_container_includes(ann: &DiRawAnnotation) -> (Vec<String>, bool) {
    let mut includes = Vec::new();
    let mut bad = false;
    for raw in &ann.args {
        let trimmed = raw.trim();
        if let Some((k, _)) = split_named_arg(trimmed)
            && k == "includes"
        {
            let (parsed, arg_bad) = parse_kclass_list_arg_checked(trimmed);
            includes.extend(parsed);
            bad |= arg_bad;
        }
    }
    (includes, bad)
}

/// Parses `@ContributesBinding`, `@ContributesIntoSet`, or `@ContributesIntoMap`.
pub(super) fn parse_contribution_ann(
    ann: &DiRawAnnotation,
    short_name: &str,
) -> MetroContributionBindingSpec {
    let (kind_label, multibinding_kind) = match short_name {
        "ContributesIntoSet" => ("into_set", Some("into_set")),
        "ContributesIntoMap" => ("into_map", Some("into_map")),
        _ => ("binding", None),
    };
    let mut spec = MetroContributionBindingSpec {
        kind_label,
        multibinding_kind,
        scope: None,
        explicit_binding_type: None,
        binding_arg_malformed: false,
        replaces: Vec::new(),
        ignore_qualifier: false,
        has_unsupported: false,
        span: ann.span,
    };

    for (idx, raw) in ann.args.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = split_named_arg(trimmed) {
            match k {
                "scope" => {
                    if let Some(sc) = parse_kclass_ref(v) {
                        spec.scope = Some(sc);
                    } else {
                        spec.has_unsupported = true;
                    }
                }
                "binding" => match parse_metro_binding_arg(v) {
                    Some(ty) => spec.explicit_binding_type = Some(ty),
                    None => {
                        spec.binding_arg_malformed = true;
                        spec.has_unsupported = true;
                    }
                },
                "replaces" => {
                    let (parsed, bad) = parse_kclass_list_arg_checked(trimmed);
                    spec.replaces.extend(parsed);
                    spec.has_unsupported |= bad;
                }
                "ignoreQualifier" => {
                    if v.trim() == "true" {
                        spec.ignore_qualifier = true;
                    }
                }
                _ => {}
            }
        } else if idx == 0 {
            if let Some(sc) = parse_kclass_ref(trimmed) {
                spec.scope = Some(sc);
            } else {
                spec.has_unsupported = true;
            }
        }
    }

    spec
}

/// Strictly parses Metro `binding<T>()` (including `dev.zacsweers.metro.binding<T>()`).
/// Returns `None` for any malformed or dynamic binding expression.
pub(super) fn parse_metro_binding_arg(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let without_call = trimmed.strip_suffix("()")?.trim();
    let lt = without_call.find('<')?;
    let gt = without_call.rfind('>')?;
    if gt <= lt + 1 || gt + 1 != without_call.len() {
        return None;
    }
    let callee = without_call[..lt].trim();
    if callee != "binding" && callee != "dev.zacsweers.metro.binding" {
        return None;
    }
    let inner = without_call[lt + 1..gt].trim();
    let args = split_top_level_commas(inner);
    if args.len() != 1 {
        return None;
    }
    let cleaned = clean_type_text(args[0]);
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Extracts `@SingleIn(AppScope::class)` -> `(Some(Lifetime::Scoped), Some("SingleIn(AppScope)"))`.
pub(super) fn parse_single_in(ann: &DiRawAnnotation) -> (Option<Lifetime>, Option<String>) {
    let scope = ann
        .args
        .first()
        .and_then(|a| {
            let trimmed = a.trim();
            let val = split_named_arg(trimmed).map_or(trimmed, |(_, v)| v);
            parse_kclass_ref(val)
        })
        .map(|sc| {
            let short = sc.rsplit('.').next().unwrap_or(&sc);
            format!("SingleIn({short})")
        })
        .unwrap_or_else(|| "SingleIn".to_string());
    (Some(Lifetime::Scoped), Some(scope))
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

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}
