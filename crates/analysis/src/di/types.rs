//! Internal helpers, metadata tags, wrapper unwrapping, and Kotlin default-import tables for DI extraction.

use std::collections::BTreeMap;

use tree_sitter::Node;

use crate::id::{BuildId, DiagnosticId, ModuleId};
use crate::model::di::{DiRawAnnotation, RequestKind};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, DiagnosticValue,
    ReasonCode, Span,
};
use crate::source::RepoPath;
use crate::syntax::ParsedSyntax;

/// Internal metadata tags stored in `DiFileFacts.annotations` to avoid changing frozen `model::di` contracts.
pub const META_DECL_TYPE: &str = "__di_meta:decl_type";
pub const META_GENERIC_TYPE_ALIAS: &str = "__di_meta:generic_type_alias";
pub const META_VARARG_ELEM: &str = "__di_meta:vararg_elem";
pub const META_QUALIFIER_DECL: &str = "__di_meta:qualifier_decl";
pub const META_SCOPE_DECL: &str = "__di_meta:scope_decl";
pub const META_MAP_KEY_DECL: &str = "__di_meta:map_key_decl";
pub const META_ENUM_DECL: &str = "__di_meta:enum_decl";
pub const META_MAP_KEY: &str = "__di_meta:map_key";
pub const META_DEFERRED_CALLABLE: &str = "__di_meta:deferred_callable";
pub const META_FORWARDING_FACTORY: &str = "__di_meta:forwarding_factory";
pub const META_PROPERTY_PROJECTION: &str = "__di_meta:property_projection";
pub const META_CONDITIONAL_RETURN: &str = "__di_meta:conditional_return";
pub const META_KOIN_SERVICE_LOCATOR: &str = "__di_meta:koin_service_locator";
pub const META_KOIN_CUSTOM_DSL: &str = "__di_meta:koin_custom_dsl";
pub const META_NON_REG_TARGET: &str = "__di_meta:non_reg_target";
pub const META_SYNTAX_ERROR: &str = "__di_meta:syntax_error";
pub const META_BINDING_HEURISTIC_TYPE: &str = "__di_meta:binding_heuristic_type";
pub const META_BINDING_UNRESOLVED_ANN: &str = "__di_meta:binding_unresolved_ann";
pub const META_BINDING_TYPE_PARAMS: &str = "__di_meta:binding_type_params";
pub const META_OWNER_TYPE_PARAMS: &str = "__di_meta:owner_type_params";
pub const META_MODULE_TEST_INSTALL_IN: &str = "__di_meta:module_test_install_in";
pub const META_JAVA_BINDING_SIGNAL: &str = "__di_meta:java_binding_signal";
pub const META_JAVA_CONSUMER_SIGNAL: &str = "__di_meta:java_consumer_signal";
pub const META_KOIN_BINDING_PRIMARY_HEURISTIC: &str = "__di_meta:koin_primary_heuristic";
pub const META_DAGGER_BINDING_ALIAS_QUALIFIER_RAW: &str = "__di_meta:dagger_alias_qualifier";
pub const META_DAGGER_PROVIDES_BODY_RETURN: &str = "__di_meta:dagger_provides_body_return";
pub const META_KOIN_IMPL_EXPR_KIND: &str = "__di_meta:koin_impl_expr_kind";

/// Tagged qualifier encodings stored in `DiRawExposureFact.raw_qualifier` / `DiRawRequestFact.raw_qualifier`.
pub const QUAL_NAMED_STR_PREFIX: &str = "named_str:";
pub const QUAL_NAMED_CONST_PREFIX: &str = "named_const:";
pub const QUAL_NAMED_ENUM_PREFIX: &str = "named_enum:";
pub const QUAL_NAMED_TYPE_PREFIX: &str = "named_type:";
pub const QUAL_NAMED_DYNAMIC_PREFIX: &str = "named_dyn:";
pub const QUAL_CAND_ANN_PREFIX: &str = "cand_ann:";

/// Encodes multiple candidate annotations (`(name, args)`) into a single `raw_qualifier` string
/// without delimiter collisions.
pub fn encode_candidate_anns(cands: &[(String, Vec<String>)]) -> String {
    let json = serde_json::to_string(cands).unwrap_or_else(|_| "[]".to_string());
    format!("{QUAL_CAND_ANN_PREFIX}{json}")
}

/// Decodes candidate annotations encoded by [`encode_candidate_anns`].
pub fn decode_candidate_anns(encoded: &str) -> Vec<(String, Vec<String>)> {
    serde_json::from_str(encoded).unwrap_or_default()
}

pub const MAX_REASON_DETAIL_BYTES: usize = 128;

pub fn make_meta(name: &str, args: Vec<String>, span: Span) -> DiRawAnnotation {
    DiRawAnnotation {
        name: name.to_string(),
        use_site_target: None,
        args,
        span,
    }
}

pub fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    source.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

pub fn node_span(syntax: &ParsedSyntax, node: Node<'_>) -> Span {
    syntax
        .line_index()
        .span(node.start_byte(), node.end_byte())
        .unwrap_or_else(|| Span::point(1, 1).expect("1:1 is valid"))
}

pub fn point_span(line: u32, col: u32) -> Span {
    Span::point(line.max(1), col.max(1)).expect("line/col >= 1")
}

/// Sanitizes `reason_detail` to satisfy `contracts::validate_reason_detail` (`[A-Za-z0-9._:,-]`, <= 128 bytes).
pub fn sanitize_reason_detail(raw: &str) -> Option<String> {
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

pub fn make_di_diagnostic(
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
pub fn extract_source_set_from_path(path: &RepoPath) -> String {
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
pub fn is_test_source_set(source_set: &str) -> bool {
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
pub fn is_gradle_build_logic_path(path: &RepoPath) -> bool {
    let s = path.as_str();
    s.starts_with("build-logic/")
        || s.starts_with("build-plugin/")
        || s.starts_with("buildSrc/")
        || s.contains("/build-logic/")
        || s.contains("/build-plugin/")
        || s.contains("/buildSrc/")
}

/// Extracts the root Gradle `BuildId` fallback when a file is not owned by any Gradle module.
pub fn fallback_build_id() -> BuildId {
    BuildId::root()
}

/// Extracts optional Gradle module label string from `ModuleId`.
pub fn module_or_root_key(module_id: Option<&ModuleId>, fallback_path: &RepoPath) -> String {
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
pub fn split_type_and_args(raw: &str) -> (&str, Vec<&str>) {
    let (base, args, _suffix) = split_type_and_args_with_suffix(raw);
    (base, args)
}

/// Splits top-level generic arguments while preserving any trailing nested classifier suffix
/// (e.g., `example.Outer<app.T>.Inner` -> `("example.Outer", vec!["app.T"], ".Inner")`).
/// Ignores Kotlin function-type arrows (`->`) when matching angle brackets.
pub fn split_type_and_args_with_suffix(raw: &str) -> (&str, Vec<&str>, &str) {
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
pub fn strip_balanced_generics(raw: &str) -> String {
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

pub fn strip_leading_type_annotations(mut s: &str) -> &str {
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

pub fn split_top_level_commas(s: &str) -> Vec<&str> {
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

/// Strips trailing nullability `?` and leading Kotlin variance (`out `, `in `) from a type argument.
pub fn normalize_type_arg(raw: &str) -> &str {
    let s = strip_leading_type_annotations(raw.trim());
    let s = s
        .strip_prefix("out ")
        .or_else(|| s.strip_prefix("in "))
        .unwrap_or(s)
        .trim();
    s.strip_suffix('?').unwrap_or(s).trim()
}

/// Unwraps verified DI wrappers (`dagger.Lazy<T>`, `javax/jakarta/metro.inject.Provider<T>`,
/// `Provider<Lazy<T>>`, and — when enabled for Metro — `kotlin.Lazy<T>` and `() -> T` /
/// `() -> Lazy<T>`), while preserving `java.util.Optional<T>` with `is_optional_lookup = true`.
///
/// Never unwraps `kotlin.Lazy` for Dagger/Hilt, never unwraps `(A) -> R` or `suspend () -> R`,
/// and never unwraps `Result`, `Flow`, or arbitrary `Provider` classes.
pub fn unwrap_di_wrapper(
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
pub fn strip_zero_arg_fn_type(raw: &str) -> Option<&str> {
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
pub fn kotlin_default_import_fqcn(short_name: &str) -> Option<&'static str> {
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
        // kotlin.collections.*
        "Iterable" => Some("kotlin.collections.Iterable"),
        "MutableIterable" => Some("kotlin.collections.MutableIterable"),
        "Collection" => Some("kotlin.collections.Collection"),
        "MutableCollection" => Some("kotlin.collections.MutableCollection"),
        "List" => Some("kotlin.collections.List"),
        "MutableList" => Some("kotlin.collections.MutableList"),
        "Set" => Some("kotlin.collections.Set"),
        "MutableSet" => Some("kotlin.collections.MutableSet"),
        "Map" => Some("kotlin.collections.Map"),
        "MutableMap" => Some("kotlin.collections.MutableMap"),
        "Sequence" => Some("kotlin.sequences.Sequence"),
        // kotlin.text.*
        "Regex" => Some("kotlin.text.Regex"),
        // java.lang.* (JVM default imports)
        "Object" => Some("java.lang.Object"),
        "Class" => Some("java.lang.Class"),
        "Runnable" => Some("java.lang.Runnable"),
        "Thread" => Some("java.lang.Thread"),
        _ => None,
    }
}

/// Maps Kotlin stdlib FQCNs to JVM binary names used by Koin 4.x `KClass.getFullName()`.
pub fn koin_jvm_classifier_name(kotlin_fqcn: &str) -> String {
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
pub fn is_known_non_di_annotation(simple_or_fqcn: &str) -> bool {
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
    )
}

/// Returns `true` for known Metro structural annotations handled directly.
pub fn is_known_metro_structural_annotation(simple_or_fqcn: &str) -> bool {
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
pub fn is_known_dagger_structural_annotation(simple_or_fqcn: &str) -> bool {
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

