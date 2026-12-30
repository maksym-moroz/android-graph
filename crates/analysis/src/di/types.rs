//! Internal helpers, wrapper unwrapping, and Kotlin default-import tables for DI extraction.

use std::collections::BTreeMap;

use tree_sitter::Node;

use crate::id::{BuildId, DiagnosticId, ModuleId};
use crate::model::di::RequestKind;
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, DiagnosticValue,
    ReasonCode, Span,
};
use crate::source::RepoPath;
use crate::syntax::ParsedSyntax;

pub(super) const MAX_REASON_DETAIL_BYTES: usize = 128;

pub(super) fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

pub(super) fn node_span(syntax: &ParsedSyntax, node: Node<'_>) -> Span {
    syntax
        .line_index()
        .span(node.start_byte(), node.end_byte())
        .unwrap_or_else(|| Span::point(1, 1).expect("1:1 is valid"))
}

pub(super) fn point_span(line: u32, col: u32) -> Span {
    Span::point(line.max(1), col.max(1)).expect("line/col >= 1")
}

/// Sanitizes `reason_detail` to satisfy `contracts::validate_reason_detail` (`[A-Za-z0-9._:,-]`, <= 128 bytes).
pub(super) fn sanitize_reason_detail(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(MAX_REASON_DETAIL_BYTES));
    for b in raw.bytes() {
        let ch = if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-' | b',') {
            b as char
        } else {
            '_'
        };
        if out.len() >= MAX_REASON_DETAIL_BYTES {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() { None } else { Some(out) }
}

pub(super) fn make_di_diagnostic(
    reason_code: ReasonCode,
    severity: DiagnosticSeverity,
    message_key: &str,
    owner_key: &str,
    ordinal: usize,
    location: DiagnosticLocation,
    params: BTreeMap<String, DiagnosticValue>,
) -> Diagnostic {
    Diagnostic {
        id: DiagnosticId::new("di", reason_code.as_str(), owner_key, ordinal),
        domain: DiagnosticScope::Di,
        severity,
        reason_code,
        message_key: message_key.to_string(),
        params,
        location,
        related_node_id: None,
    }
}

/// Fallback physical source-set extraction from a repo-relative POSIX path (`.../src/<sourceSet>/...`).
pub(super) fn extract_source_set_from_path(path: &RepoPath) -> String {
    let segments: Vec<&str> = path.as_str().split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "src"
            && let Some(ss) = segments.get(idx + 1)
            && !matches!(*ss, "kotlin" | "java" | "resources" | "res")
            && !ss.is_empty()
        {
            return (*ss).to_string();
        }
    }
    "unknown".to_string()
}

/// Positive-evidence test source-set classification (avoids false positives like `latest`).
pub(super) fn is_test_source_set(source_set: &str) -> bool {
    matches!(
        source_set,
        "test"
            | "androidTest"
            | "commonTest"
            | "jvmTest"
            | "unitTest"
            | "screenshotTest"
            | "testFixtures"
    ) || source_set.starts_with("androidTest")
        || (source_set.starts_with("test")
            && source_set
                .as_bytes()
                .get(4)
                .is_some_and(|b| b.is_ascii_uppercase()))
        || source_set.ends_with("Test")
        || source_set.ends_with("Tests")
        || source_set.ends_with("TestFixtures")
}

/// Heuristic fallback for Gradle build-logic paths when `GradleContextFacts.plugin_build_roots` is empty.
pub(super) fn is_gradle_build_logic_path(path: &RepoPath) -> bool {
    let s = path.as_str();
    s.starts_with("build-logic/")
        || s.starts_with("build-plugin/")
        || s.starts_with("buildSrc/")
        || s.contains("/build-logic/")
        || s.contains("/build-plugin/")
        || s.contains("/buildSrc/")
}

/// Extracts the root Gradle `BuildId` fallback when a file is not owned by any Gradle module.
pub(super) fn fallback_build_id() -> BuildId {
    BuildId::root()
}

/// Extracts optional Gradle module label string from `ModuleId`.
pub(super) fn module_or_root_key(module_id: Option<&ModuleId>, fallback_path: &RepoPath) -> String {
    match module_id {
        Some(m) => m.as_str().to_string(),
        None => fallback_path
            .as_str()
            .split('/')
            .next()
            .unwrap_or("root")
            .to_string(),
    }
}

/// Splits top-level generic arguments `Foo<A, Map<B, C>>` -> `("Foo", vec!["A", "Map<B, C>"])`.
pub(super) fn split_type_and_args(raw: &str) -> (&str, Vec<&str>) {
    let (base, args, _suffix) = split_type_and_args_with_suffix(raw);
    (base, args)
}

/// Splits top-level generic arguments while preserving any trailing nested classifier suffix
/// (e.g., `example.Outer<app.T>.Inner` -> `("example.Outer", vec!["app.T"], ".Inner")`).
/// Ignores Kotlin function-type arrows (`->`) when matching angle brackets.
pub(super) fn split_type_and_args_with_suffix(raw: &str) -> (&str, Vec<&str>, &str) {
    let trimmed = raw.trim();
    let without_ann = strip_leading_type_annotations(trimmed);
    let Some(lt) = without_ann.find('<') else {
        return (without_ann.trim(), Vec::new(), "");
    };
    let bytes = without_ann.as_bytes();
    let mut depth = 0usize;
    let mut gt_opt = None;
    for (idx, &b) in bytes.iter().enumerate().skip(lt) {
        if b == b'<' {
            depth += 1;
        } else if b == b'>' && (idx == 0 || bytes[idx - 1] != b'-') {
            if depth == 0 {
                return (without_ann.trim(), Vec::new(), "");
            }
            depth -= 1;
            if depth == 0 {
                gt_opt = Some(idx);
                break;
            }
        }
    }
    let Some(gt) = gt_opt else {
        return (without_ann.trim(), Vec::new(), "");
    };
    let base = without_ann[..lt].trim();
    let inner = &without_ann[lt + 1..gt];
    let suffix = without_ann[gt + 1..].trim();
    let args = split_top_level_commas(inner);
    (base, args, suffix)
}

/// Strips all balanced `<...>` generic argument lists (ignoring Kotlin `->` arrows) while
/// preserving nested classifier suffixes (e.g., `example.Outer<app.T>.Inner<U>` ->
/// `example.Outer.Inner`). Leaves unbalanced strings untouched.
pub(super) fn strip_balanced_generics(raw: &str) -> String {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let mut out = String::with_capacity(trimmed.len());
    let mut depth = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' if idx > 0 && bytes[idx - 1] == b'-' && depth > 0 => {}
            '>' => {
                if depth == 0 {
                    return trimmed.to_string();
                }
                depth -= 1;
            }
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    if depth != 0 {
        return trimmed.to_string();
    }
    out.trim().to_string()
}

pub(super) fn strip_leading_type_annotations(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        if let Some(rest) = trimmed.strip_prefix('@') {
            let bytes = rest.as_bytes();
            let mut i = 0;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'_' | b'.' | b':'))
            {
                i += 1;
            }
            let after_name = &rest[i..];
            let after_args = if after_name.starts_with('(') {
                let mut depth = 0usize;
                let mut end = after_name.len();
                for (idx, ch) in after_name.char_indices() {
                    match ch {
                        '(' => depth += 1,
                        ')' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                end = idx + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                &after_name[end..]
            } else {
                after_name
            };
            s = after_args;
        } else {
            return trimmed;
        }
    }
}

pub(super) fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    for (idx, ch) in s.char_indices() {
        match ch {
            '<' => angle += 1,
            '>' if idx > 0 && bytes[idx - 1] == b'-' => {}
            '>' => angle = angle.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            ',' if angle == 0 && paren == 0 && bracket == 0 => {
                let part = s[start..idx].trim();
                if !part.is_empty() {
                    out.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Strips leading type annotations and Kotlin variance (`out `, `in `) until fixed point,
/// then strips trailing nullability `?`.
pub(super) fn normalize_type_arg(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        let next = strip_leading_type_annotations(s);
        let next = next
            .strip_prefix("out ")
            .or_else(|| next.strip_prefix("in "))
            .unwrap_or(next)
            .trim();
        if next == s {
            break;
        }
        s = next;
    }
    s.strip_suffix('?').unwrap_or(s).trim()
}

pub(super) struct ParsedFunctionType<'a> {
    pub is_suspend: bool,
    pub receiver: Option<&'a str>,
    pub params: Vec<&'a str>,
    pub ret: &'a str,
}

/// Parses a Kotlin function type such as `() -> T`, `(id: String) -> R`, `suspend () -> R`,
/// or `Recv.(A, B) -> R`. Returns `None` for non-function types.
pub(super) fn parse_kotlin_function_type(raw: &str) -> Option<ParsedFunctionType<'_>> {
    let mut s = unwrap_outer_parens(raw.trim());
    let mut is_suspend = false;
    if let Some(rest) = s.strip_prefix("suspend")
        && rest
            .chars()
            .next()
            .is_some_and(|c| c.is_whitespace() || c == '(')
    {
        is_suspend = true;
        s = unwrap_outer_parens(rest.trim_start());
    }
    let arrow_idx = find_top_level_arrow(s)?;
    let lhs = s[..arrow_idx].trim();
    let ret = s[arrow_idx + 2..].trim();
    if ret.is_empty() {
        return None;
    }
    let (receiver, params_inner) = if let Some(inner) = lhs.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        if parens_wrap_entire(lhs) {
            (None, inner)
        } else {
            return None;
        }
    } else {
        let close = lhs.strip_suffix(')')?;
        let open_idx = find_matching_open_paren(lhs, lhs.len() - 1)?;
        let recv_raw = lhs[..open_idx].trim().strip_suffix('.')?.trim();
        if recv_raw.is_empty() {
            return None;
        }
        (Some(recv_raw), &close[open_idx + 1..])
    };
    let params = split_top_level_commas(params_inner)
        .into_iter()
        .map(strip_kotlin_param_name)
        .filter(|p| !p.is_empty())
        .collect();
    Some(ParsedFunctionType {
        is_suspend,
        receiver,
        params,
        ret,
    })
}

fn unwrap_outer_parens(mut s: &str) -> &str {
    while let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        if parens_wrap_entire(s) {
            s = inner.trim();
        } else {
            break;
        }
    }
    s
}

fn parens_wrap_entire(s: &str) -> bool {
    if !s.starts_with('(') || !s.ends_with(')') {
        return false;
    }
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && i + 1 < s.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn find_matching_open_paren(s: &str, close_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, ch) in s[..=close_idx].char_indices().rev() {
        match ch {
            ')' => depth += 1,
            '(' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_top_level_arrow(s: &str) -> Option<usize> {
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let bytes = s.as_bytes();
    for (idx, ch) in s.char_indices() {
        match ch {
            '<' => angle += 1,
            '>' if idx > 0 && bytes[idx - 1] == b'-' => {
                if angle == 0 && paren == 0 && bracket == 0 {
                    return Some(idx - 1);
                }
            }
            '>' => angle = angle.saturating_sub(1),
            '(' => paren += 1,
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket += 1,
            ']' => bracket = bracket.saturating_sub(1),
            _ => {}
        }
    }
    None
}

fn strip_kotlin_param_name(param: &str) -> &str {
    let p = param.trim();
    if let Some((lhs, rhs)) = p.split_once(':') {
        let name = lhs.trim();
        let valid_ident = !name.is_empty()
            && name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid_ident {
            return rhs.trim();
        }
    }
    p
}

/// Unwraps verified DI wrappers (`dagger.Lazy<T>`, `javax/jakarta/metro.inject.Provider<T>`,
/// `Provider<Lazy<T>>`, and — when enabled for Metro — `kotlin.Lazy<T>` and `() -> T` /
/// `() -> Lazy<T>`), while preserving `java.util.Optional<T>` with `is_optional_lookup = true`.
///
/// Never unwraps `kotlin.Lazy` for Dagger/Hilt, never unwraps `(A) -> R` or `suspend () -> R`,
/// and never unwraps `Result`, `Flow`, or arbitrary `Provider` classes.
pub(super) fn unwrap_di_wrapper(
    raw_type: &str,
    allow_kotlin_lazy: bool,
    allow_fn_provider: bool,
    resolve_wrapper_fqcn: impl Fn(&str) -> Option<String>,
) -> (RequestKind, String, bool) {
    let cleaned = normalize_type_arg(raw_type);
    if allow_fn_provider && let Some(ret) = strip_zero_arg_fn_type(cleaned) {
        let inner = normalize_type_arg(ret);
        let (inner_base, inner_args) = split_type_and_args(inner);
        if inner_args.len() == 1 {
            let inner_fq = resolve_wrapper_fqcn(inner_base);
            if inner_fq.as_deref() == Some("dagger.Lazy")
                || (allow_kotlin_lazy && inner_fq.as_deref() == Some("kotlin.Lazy"))
            {
                return (
                    RequestKind::ProviderOfLazy,
                    normalize_type_arg(inner_args[0]).to_string(),
                    false,
                );
            }
        }
        return (RequestKind::Provider, inner.to_string(), false);
    }
    let (base, args) = split_type_and_args(cleaned);
    if args.len() != 1 {
        return (RequestKind::Direct, cleaned.to_string(), false);
    }
    let Some(fqcn) = resolve_wrapper_fqcn(base) else {
        return (RequestKind::Direct, cleaned.to_string(), false);
    };
    let inner = normalize_type_arg(args[0]);
    match fqcn.as_str() {
        "dagger.Lazy" => (RequestKind::Lazy, inner.to_string(), false),
        "kotlin.Lazy" if allow_kotlin_lazy => (RequestKind::Lazy, inner.to_string(), false),
        "javax.inject.Provider"
        | "jakarta.inject.Provider"
        | "dagger.internal.Provider"
        | "dev.zacsweers.metro.Provider" => {
            let (inner_base, inner_args) = split_type_and_args(inner);
            if inner_args.len() == 1 {
                let inner_fq = resolve_wrapper_fqcn(inner_base);
                if inner_fq.as_deref() == Some("dagger.Lazy")
                    || (allow_kotlin_lazy && inner_fq.as_deref() == Some("kotlin.Lazy"))
                {
                    let nested = normalize_type_arg(inner_args[0]);
                    return (RequestKind::ProviderOfLazy, nested.to_string(), false);
                }
            }
            (RequestKind::Provider, inner.to_string(), false)
        }
        "java.util.Optional" | "com.google.common.base.Optional" => {
            // Preserve Optional<T> itself as the requested type, tagged optional_lookup = true.
            (RequestKind::Optional, cleaned.to_string(), true)
        }
        _ => (RequestKind::Direct, cleaned.to_string(), false),
    }
}

/// Strips a top-level zero-arg non-suspend Kotlin function type `() -> R` (including outer parens).
/// Rejects `(A) -> R`, `Receiver.() -> R`, and `suspend () -> R`.
pub(super) fn strip_zero_arg_fn_type(raw: &str) -> Option<&str> {
    let mut s = raw.trim();
    loop {
        if let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            // Only strip if the opening `(` matches the final `)` (not `() -> (A)`).
            let mut depth = 0usize;
            let mut wraps_all = true;
            for (i, ch) in s.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 && i + 1 < s.len() {
                            wraps_all = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if wraps_all {
                s = inner.trim();
                continue;
            }
        }
        break;
    }
    if s.starts_with("suspend") {
        return None;
    }
    let after_empty_params = s.strip_prefix("()")?.trim_start();
    let ret = after_empty_params.strip_prefix("->")?.trim();
    (!ret.is_empty()).then_some(ret)
}

/// Kotlin specification default imports (never hardcode Android types like Context/Activity/CoroutineDispatcher).
pub(super) fn kotlin_default_import_fqcn(short_name: &str) -> Option<&'static str> {
    match short_name {
        // kotlin.*
        "Any" => Some("kotlin.Any"),
        "Unit" => Some("kotlin.Unit"),
        "Nothing" => Some("kotlin.Nothing"),
        "Boolean" => Some("kotlin.Boolean"),
        "Byte" => Some("kotlin.Byte"),
        "Short" => Some("kotlin.Short"),
        "Int" => Some("kotlin.Int"),
        "Long" => Some("kotlin.Long"),
        "Float" => Some("kotlin.Float"),
        "Double" => Some("kotlin.Double"),
        "Char" => Some("kotlin.Char"),
        "String" => Some("kotlin.String"),
        "CharSequence" => Some("kotlin.CharSequence"),
        "Comparable" => Some("kotlin.Comparable"),
        "Number" => Some("kotlin.Number"),
        "Throwable" => Some("kotlin.Throwable"),
        "Exception" => Some("kotlin.Exception"),
        "Error" => Some("kotlin.Error"),
        "Array" => Some("kotlin.Array"),
        "BooleanArray" => Some("kotlin.BooleanArray"),
        "ByteArray" => Some("kotlin.ByteArray"),
        "ShortArray" => Some("kotlin.ShortArray"),
        "IntArray" => Some("kotlin.IntArray"),
        "LongArray" => Some("kotlin.LongArray"),
        "FloatArray" => Some("kotlin.FloatArray"),
        "DoubleArray" => Some("kotlin.DoubleArray"),
        "CharArray" => Some("kotlin.CharArray"),
        "Pair" => Some("kotlin.Pair"),
        "Triple" => Some("kotlin.Triple"),
        "Lazy" => Some("kotlin.Lazy"),
        "Result" => Some("kotlin.Result"),
        "Annotation" => Some("kotlin.Annotation"),
        "Enum" => Some("kotlin.Enum"),
        "Function" => Some("kotlin.Function"),
        "AutoCloseable" => Some("kotlin.AutoCloseable"),
        "RuntimeException" => Some("kotlin.RuntimeException"),
        "IllegalArgumentException" => Some("kotlin.IllegalArgumentException"),
        "IllegalStateException" => Some("kotlin.IllegalStateException"),
        "UnsupportedOperationException" => Some("kotlin.UnsupportedOperationException"),
        "IndexOutOfBoundsException" => Some("kotlin.IndexOutOfBoundsException"),
        "NoSuchElementException" => Some("kotlin.NoSuchElementException"),
        "NullPointerException" => Some("kotlin.NullPointerException"),
        "ClassCastException" => Some("kotlin.ClassCastException"),
        "AssertionError" => Some("kotlin.AssertionError"),
        "NumberFormatException" => Some("kotlin.NumberFormatException"),
        "ArithmeticException" => Some("kotlin.ArithmeticException"),
        "ConcurrentModificationException" => Some("kotlin.ConcurrentModificationException"),
        "UByte" => Some("kotlin.UByte"),
        "UShort" => Some("kotlin.UShort"),
        "UInt" => Some("kotlin.UInt"),
        "ULong" => Some("kotlin.ULong"),
        "UByteArray" => Some("kotlin.UByteArray"),
        "UShortArray" => Some("kotlin.UShortArray"),
        "UIntArray" => Some("kotlin.UIntArray"),
        "ULongArray" => Some("kotlin.ULongArray"),
        "Comparator" => Some("kotlin.Comparator"),
        // kotlin.collections.*
        "Iterable" => Some("kotlin.collections.Iterable"),
        "MutableIterable" => Some("kotlin.collections.MutableIterable"),
        "Collection" => Some("kotlin.collections.Collection"),
        "MutableCollection" => Some("kotlin.collections.MutableCollection"),
        "Iterator" => Some("kotlin.collections.Iterator"),
        "MutableIterator" => Some("kotlin.collections.MutableIterator"),
        "ListIterator" => Some("kotlin.collections.ListIterator"),
        "MutableListIterator" => Some("kotlin.collections.MutableListIterator"),
        "List" => Some("kotlin.collections.List"),
        "MutableList" => Some("kotlin.collections.MutableList"),
        "Set" => Some("kotlin.collections.Set"),
        "MutableSet" => Some("kotlin.collections.MutableSet"),
        "Map" => Some("kotlin.collections.Map"),
        "MutableMap" => Some("kotlin.collections.MutableMap"),
        "HashMap" => Some("kotlin.collections.HashMap"),
        "LinkedHashMap" => Some("kotlin.collections.LinkedHashMap"),
        "HashSet" => Some("kotlin.collections.HashSet"),
        "LinkedHashSet" => Some("kotlin.collections.LinkedHashSet"),
        "ArrayList" => Some("kotlin.collections.ArrayList"),
        "ArrayDeque" => Some("kotlin.collections.ArrayDeque"),
        "Sequence" => Some("kotlin.sequences.Sequence"),
        // kotlin.text.*
        "Regex" => Some("kotlin.text.Regex"),
        "StringBuilder" => Some("kotlin.text.StringBuilder"),
        "Appendable" => Some("kotlin.text.Appendable"),
        // java.lang.* (JVM default imports)
        "Object" => Some("java.lang.Object"),
        "Class" => Some("java.lang.Class"),
        "Runnable" => Some("java.lang.Runnable"),
        "Thread" => Some("java.lang.Thread"),
        _ => None,
    }
}

/// Maps Kotlin stdlib FQCNs to JVM binary names used by Koin 4.x `KClass.getFullName()`.
pub(super) fn koin_jvm_classifier_name(kotlin_fqcn: &str) -> String {
    match kotlin_fqcn {
        "kotlin.Any" => "java.lang.Object".to_string(),
        "kotlin.String" => "java.lang.String".to_string(),
        "kotlin.CharSequence" => "java.lang.CharSequence".to_string(),
        "kotlin.Comparable" => "java.lang.Comparable".to_string(),
        "kotlin.Number" => "java.lang.Number".to_string(),
        "kotlin.Throwable" => "java.lang.Throwable".to_string(),
        "kotlin.Exception" => "java.lang.Exception".to_string(),
        "kotlin.Error" => "java.lang.Error".to_string(),
        "kotlin.Boolean" => "boolean".to_string(),
        "kotlin.Byte" => "byte".to_string(),
        "kotlin.Short" => "short".to_string(),
        "kotlin.Int" => "int".to_string(),
        "kotlin.Long" => "long".to_string(),
        "kotlin.Float" => "float".to_string(),
        "kotlin.Double" => "double".to_string(),
        "kotlin.Char" => "char".to_string(),
        "kotlin.collections.Iterable" | "kotlin.collections.MutableIterable" => {
            "java.lang.Iterable".to_string()
        }
        "kotlin.collections.Collection" | "kotlin.collections.MutableCollection" => {
            "java.util.Collection".to_string()
        }
        "kotlin.collections.List" | "kotlin.collections.MutableList" => {
            "java.util.List".to_string()
        }
        "kotlin.collections.Set" | "kotlin.collections.MutableSet" => {
            "java.util.Set".to_string()
        }
        "kotlin.collections.Map" | "kotlin.collections.MutableMap" => {
            "java.util.Map".to_string()
        }
        other => other.to_string(),
    }
}

/// Returns `true` for well-known non-DI Kotlin/Android/nullability annotations that cannot conceal `@Qualifier`/`@Scope`.
pub(super) fn is_known_non_di_annotation(simple_or_fqcn: &str) -> bool {
    let short = simple_or_fqcn.rsplit('.').next().unwrap_or(simple_or_fqcn);
    matches!(
        short,
        "Suppress"
            | "SuppressWarnings"
            | "Deprecated"
            | "VisibleForTesting"
            | "OptIn"
            | "ExperimentalCoroutinesApi"
            | "ExperimentalSerializationApi"
            | "RequiresApi"
            | "RequiresPermission"
            | "MainThread"
            | "WorkerThread"
            | "UiThread"
            | "AnyThread"
            | "NonNull"
            | "Nullable"
            | "NotNull"
            | "JvmStatic"
            | "JvmOverloads"
            | "JvmField"
            | "JvmName"
            | "JvmSuppressWildcards"
            | "JvmWildcard"
            | "Keep"
            | "Stable"
            | "Immutable"
            | "Composable"
            | "Override"
            | "Retention"
            | "Target"
            | "Documented"
            | "Inherited"
            | "MustBeDocumented"
            | "Repeatable"
            | "DslMarker"
            | "StringRes"
            | "DrawableRes"
            | "ColorRes"
            | "IdRes"
            | "LayoutRes"
            | "CheckResult"
            | "CallSuper"
            | "RestrictTo"
            | "TestOnly"
            | "VisibleForTest"
            | "Generated"
            | "DoNotInline"
            | "Throws"
            | "Transient"
            | "Volatile"
            | "Synchronized"
            | "SerialName"
            | "Serializable"
            | "Assisted"
            | "RequiresOptIn"
            | "PublishedApi"
            | "SinceKotlin"
            | "UnsafeVariance"
            | "ExtensionFunctionType"
            | "ContextFunctionTypeParams"
            | "BuilderInference"
            | "OverloadResolutionByLambdaReturnType"
            | "ExperimentalTime"
            | "ExperimentalStdlibApi"
            | "ExperimentalUnsignedTypes"
            | "ExperimentalContracts"
            | "ExperimentalForeignApi"
            | "FlowPreview"
            | "DelicateCoroutinesApi"
            | "InternalCoroutinesApi"
            | "ExperimentalMaterial3Api"
            | "ExperimentalFoundationApi"
            | "ExperimentalLayoutApi"
            | "ExperimentalAnimationApi"
            | "ExperimentalComposeUiApi"
            | "ReadOnlyComposable"
            | "NonRestartableComposable"
            | "DisallowComposableCalls"
            | "UnstableApi"
            | "SuppressLint"
            | "TargetApi"
            | "Px"
            | "Dimension"
            | "IntRange"
            | "FloatRange"
            | "Size"
            | "ColorInt"
            | "AttrRes"
            | "DimenRes"
            | "BoolRes"
            | "IntegerRes"
            | "ArrayRes"
            | "RawRes"
            | "XmlRes"
            | "FontRes"
            | "AnimRes"
            | "AnimatorRes"
            | "PluralsRes"
            | "MenuRes"
            | "StyleRes"
            | "StyleableRes"
            | "NavigationRes"
            | "IntDef"
            | "StringDef"
            | "GuardedBy"
            | "BinderThread"
            | "DiskIoThread"
            | "Discouraged"
            | "KeepName"
            | "SafeVarargs"
            | "FunctionalInterface"
    )
}

/// Returns `true` for known Metro structural annotations handled directly.
pub(super) fn is_known_metro_structural_annotation(simple_or_fqcn: &str) -> bool {
    let short = simple_or_fqcn.rsplit('.').next().unwrap_or(simple_or_fqcn);
    matches!(
        simple_or_fqcn,
        "DependencyGraph.Factory" | "GraphExtension.Factory" | "ContributesGraphExtension.Factory"
    ) || matches!(
        short,
        "DependencyGraph"
            | "GraphExtension"
            | "ContributesGraphExtension"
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
    )
}

/// Returns `true` for known Dagger/Hilt structural annotations handled directly.
pub(super) fn is_known_dagger_structural_annotation(simple_or_fqcn: &str) -> bool {
    let short = simple_or_fqcn.rsplit('.').next().unwrap_or(simple_or_fqcn);
    matches!(
        short,
        "Inject"
            | "Module"
            | "InstallIn"
            | "TestInstallIn"
            | "UninstallModules"
            | "Provides"
            | "Binds"
            | "BindsInstance"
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
            | "Singleton"
            | "Reusable"
            | "Scope"
            | "Qualifier"
            | "Named"
            | "HiltViewModel"
            | "HiltWorker"
            | "HiltAndroidApp"
            | "HiltAndroidTest"
            | "AndroidEntryPoint"
            | "EntryPoint"
            | "AssistedInject"
            | "AssistedFactory"
            | "ActivityScoped"
            | "ActivityRetainedScoped"
            | "FragmentScoped"
            | "ViewScoped"
            | "ViewModelScoped"
            | "ServiceScoped"
            | "ApplicationContext"
            | "ActivityContext"
            | "Component"
            | "Subcomponent"
            | "ContributesAndroidInjector"
    )
}
