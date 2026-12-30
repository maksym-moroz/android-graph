//! Gradle configuration name classification (`ConfigurationInterpretation`).
//!
//! Raw `configuration` and `source_set` remain authoritative facts; this module derives
//! syntactic hints with strict token boundaries, longest-match priority, overlapping
//! processor+base rejection, and source-set conflict detection.

use crate::contracts::CustomConfigRole;
use crate::model::gradle::{
    ApplicabilityKind, ComponentKind, ConfigurationInterpretation, DepRole, TargetRequest,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScopeInfo {
    Main,
    UnitTest,
    AndroidTest,
    TestFixtures,
    ScreenshotTest,
    Lint,
    BaselineProfile,
    NonRuntime,
    Unknown,
}

impl ScopeInfo {
    const fn component_kind(self) -> ComponentKind {
        match self {
            Self::Main => ComponentKind::Main,
            Self::UnitTest => ComponentKind::UnitTest,
            Self::AndroidTest => ComponentKind::AndroidTest,
            Self::TestFixtures => ComponentKind::TestFixtures,
            Self::ScreenshotTest => ComponentKind::ScreenshotTest,
            Self::Lint => ComponentKind::Lint,
            Self::BaselineProfile => ComponentKind::BaselineProfile,
            Self::NonRuntime => ComponentKind::NonRuntime,
            Self::Unknown => ComponentKind::Unknown,
        }
    }

    const fn applicability_kind(self, has_variant: bool) -> ApplicabilityKind {
        if has_variant {
            return ApplicabilityKind::VariantScoped;
        }
        match self {
            Self::Main => ApplicabilityKind::Main,
            Self::UnitTest => ApplicabilityKind::Test,
            Self::AndroidTest => ApplicabilityKind::AndroidTest,
            Self::TestFixtures => ApplicabilityKind::TestFixtures,
            Self::ScreenshotTest => ApplicabilityKind::ScreenshotTest,
            Self::Lint | Self::BaselineProfile | Self::NonRuntime => ApplicabilityKind::Global,
            Self::Unknown => ApplicabilityKind::Unknown,
        }
    }
}

/// Ordered base role suffixes (longest first so `CompileOnlyApi` beats `Api` and `CompileOnly`).
/// Includes optional dedicated component scope (e.g. `LintChecks` -> `Lint`).
const BASE_SUFFIXES: &[(&str, DepRole, Option<ScopeInfo>)] = &[
    ("AnnotationProcessor", DepRole::Processor, None),
    ("BaselineProfile", DepRole::BaselineProfile, Some(ScopeInfo::BaselineProfile)),
    ("CompileOnlyApi", DepRole::CompileOnlyApi, None),
    ("Implementation", DepRole::Implementation, None),
    ("CompileOnly", DepRole::CompileOnly, None),
    ("RuntimeOnly", DepRole::RuntimeOnly, None),
    ("LintPublish", DepRole::LintPublish, Some(ScopeInfo::Lint)),
    ("LintChecks", DepRole::LintChecks, Some(ScopeInfo::Lint)),
    ("Kapt", DepRole::Processor, None),
    ("Ksp", DepRole::Processor, None),
    ("Api", DepRole::Api, None),
];

/// Ordered exact (no-prefix) base names.
const EXACT_BASES: &[(&str, DepRole, ScopeInfo)] = &[
    ("androidTestUtil", DepRole::AndroidTestUtil, ScopeInfo::AndroidTest),
    ("ktlintRuleset", DepRole::KtlintRuleset, ScopeInfo::Lint),
    ("detektPlugins", DepRole::DetektPlugins, ScopeInfo::Lint),
    ("coreLibraryDesugaring", DepRole::Desugaring, ScopeInfo::Main),
    ("lintChecks", DepRole::LintChecks, ScopeInfo::Lint),
    ("lintPublish", DepRole::LintPublish, ScopeInfo::Lint),
    ("baselineProfile", DepRole::BaselineProfile, ScopeInfo::BaselineProfile),
    ("compileOnlyApi", DepRole::CompileOnlyApi, ScopeInfo::Main),
    ("implementation", DepRole::Implementation, ScopeInfo::Main),
    ("compileOnly", DepRole::CompileOnly, ScopeInfo::Main),
    ("runtimeOnly", DepRole::RuntimeOnly, ScopeInfo::Main),
    ("annotationProcessor", DepRole::Processor, ScopeInfo::Main),
    ("kapt", DepRole::Processor, ScopeInfo::Main),
    ("ksp", DepRole::Processor, ScopeInfo::Main),
    ("api", DepRole::Api, ScopeInfo::Main),
];

/// Ordered scope prefixes (longest first).
const SCOPE_PREFIXES: &[(&str, ScopeInfo)] = &[
    ("screenshotTest", ScopeInfo::ScreenshotTest),
    ("testFixtures", ScopeInfo::TestFixtures),
    ("androidTest", ScopeInfo::AndroidTest),
    ("test", ScopeInfo::UnitTest),
];

/// Ordered processor prefixes (e.g., `kspTest`, `kspDebug`, `kaptAndroidTest`, `annotationProcessorTest`).
const PROCESSOR_PREFIXES: &[&str] = &["annotationProcessor", "kapt", "ksp"];

/// Classifies a raw Gradle configuration name together with an optional KMP `source_set` name
/// and the declaration's [`TargetRequest`].
pub fn classify_configuration(
    config: &str,
    source_set: Option<&str>,
    target_request: TargetRequest,
) -> ConfigurationInterpretation {
    // Distinguish absent source_set (`None`) from present unrecognized source_set (`Some(unknown)`).
    let (has_source_set, source_set_scope) = match source_set {
        None => (false, None),
        Some(ss) => (true, classify_source_set_scope(ss)),
    };

    // 1. Exact dedicated/base names (zero prefix parsing needed).
    for &(name, role, base_scope) in EXACT_BASES {
        if config == name {
            let is_dedicated_non_main = matches!(
                role,
                DepRole::LintChecks
                    | DepRole::LintPublish
                    | DepRole::BaselineProfile
                    | DepRole::KtlintRuleset
                    | DepRole::DetektPlugins
                    | DepRole::AndroidTestUtil
            );
            let final_scope = if is_dedicated_non_main {
                match (base_scope, has_source_set, source_set_scope) {
                    (s, false, _) => s,
                    (s, true, Some(ss)) if ss == s || ss == ScopeInfo::Main => s,
                    _ => ScopeInfo::Unknown,
                }
            } else {
                resolve_scope_with_source_set(
                    if matches!(base_scope, ScopeInfo::Main) {
                        None
                    } else {
                        Some(base_scope)
                    },
                    has_source_set,
                    source_set_scope,
                )
            };
            let applicability_kind = if is_dedicated_non_main && final_scope != ScopeInfo::Unknown {
                if role == DepRole::AndroidTestUtil {
                    ApplicabilityKind::AndroidTest
                } else {
                    ApplicabilityKind::Global
                }
            } else {
                final_scope.applicability_kind(false)
            };
            return ConfigurationInterpretation {
                component_kind: final_scope.component_kind(),
                dep_role: role,
                target_request,
                applicability_kind,
                variant_hint: None,
            };
        }
    }

    // 2. Reject overlapping ambiguous processor + base suffix configs (e.g., `kspTestImplementation`).
    if has_processor_prefix(config).is_some() && match_base_suffix(config).is_some() {
        return unknown_interp(target_request);
    }

    // 3. Check processor prefix family (`kspTest`, `kspDebug`, `kaptTest`, `kspAndroidTest`, etc.).
    if let Some((_proc_prefix, rest)) = has_processor_prefix(config) {
        if !rest.is_empty() && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            let decap = decapitalize_first(rest);
            // Conservative unknowns for compound processor metadata/unitTest suffixes like `kspDebugUnitTest`, `kspCommonTestMetadata`.
            if decap.ends_with("UnitTest")
                || decap.ends_with("Metadata")
                || (decap.ends_with("AndroidTest") && decap != "androidTest")
            {
                return unknown_interp(target_request);
            }
            let (explicit_scope, variant_hint) = parse_scope_and_variant(&decap);
            let final_scope =
                resolve_scope_with_source_set(explicit_scope, has_source_set, source_set_scope);
            let has_variant = variant_hint.is_some();
            return ConfigurationInterpretation {
                component_kind: final_scope.component_kind(),
                dep_role: DepRole::Processor,
                target_request,
                applicability_kind: final_scope.applicability_kind(has_variant),
                variant_hint,
            };
        }
        return unknown_interp(target_request);
    }

    // 4. Match longest base suffix with strict camelCase alphanumeric token boundary.
    if let Some((prefix, role, dedicated_scope)) = match_base_suffix(config) {
        let (explicit_scope, variant_hint) = parse_scope_and_variant(prefix);
        let final_scope = match dedicated_scope {
            Some(ded) => {
                // Variant-prefixed dedicated tool configs (`demoLintChecks`, `mockedBaselineProfile`)
                // preserve their dedicated component scope unless conflicting with explicit/source-set scope.
                match (explicit_scope, has_source_set, source_set_scope) {
                    (None, false, _) => ded,
                    (None, true, Some(ss)) if ss == ded || ss == ScopeInfo::Main => ded,
                    (Some(es), false, _) if es == ded => ded,
                    _ => ScopeInfo::Unknown,
                }
            }
            None => resolve_scope_with_source_set(explicit_scope, has_source_set, source_set_scope),
        };
        let has_variant = variant_hint.is_some();
        return ConfigurationInterpretation {
            component_kind: final_scope.component_kind(),
            dep_role: role,
            target_request,
            applicability_kind: final_scope.applicability_kind(has_variant),
            variant_hint,
        };
    }

    unknown_interp(target_request)
}

/// Classifies a user-declared custom Gradle configuration using its configured [`CustomConfigRole`].
pub fn classify_custom_configuration(
    role: CustomConfigRole,
    source_set: Option<&str>,
    target_request: TargetRequest,
) -> ConfigurationInterpretation {
    let (dep_role, scope) = match role {
        CustomConfigRole::CompileAbi => (DepRole::Api, ScopeInfo::Main),
        CustomConfigRole::Runtime => (DepRole::Implementation, ScopeInfo::Main),
        CustomConfigRole::UnitTest => (DepRole::Implementation, ScopeInfo::UnitTest),
        CustomConfigRole::AndroidTest => (DepRole::Implementation, ScopeInfo::AndroidTest),
        CustomConfigRole::TestFixtures => (DepRole::Implementation, ScopeInfo::TestFixtures),
        CustomConfigRole::ScreenshotTest => (DepRole::Implementation, ScopeInfo::ScreenshotTest),
        CustomConfigRole::Processor => (DepRole::Processor, ScopeInfo::Main),
        CustomConfigRole::Lint => (DepRole::LintChecks, ScopeInfo::Lint),
        CustomConfigRole::NonRuntime => (DepRole::NonRuntime, ScopeInfo::NonRuntime),
    };
    let final_scope = if source_set.is_some() {
        resolve_scope_with_source_set(
            (scope != ScopeInfo::Main).then_some(scope),
            true,
            source_set.and_then(classify_source_set_scope),
        )
    } else {
        scope
    };
    ConfigurationInterpretation {
        component_kind: final_scope.component_kind(),
        dep_role,
        target_request,
        applicability_kind: final_scope.applicability_kind(false),
        variant_hint: None,
    }
}

fn unknown_interp(target_request: TargetRequest) -> ConfigurationInterpretation {
    ConfigurationInterpretation {
        component_kind: ComponentKind::Unknown,
        dep_role: DepRole::Unknown,
        target_request,
        applicability_kind: ApplicabilityKind::Unknown,
        variant_hint: None,
    }
}

fn has_processor_prefix(config: &str) -> Option<(&'static str, &str)> {
    for &proc in PROCESSOR_PREFIXES {
        if let Some(rest) = config.strip_prefix(proc)
            && !rest.is_empty()
            && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            return Some((proc, rest));
        }
    }
    None
}

fn match_base_suffix(config: &str) -> Option<(&str, DepRole, Option<ScopeInfo>)> {
    for &(suffix, role, dedicated_scope) in BASE_SUFFIXES {
        if let Some(prefix) = config.strip_suffix(suffix)
            && !prefix.is_empty()
            && prefix.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && prefix.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Some((prefix, role, dedicated_scope));
        }
    }
    None
}

/// Parses an optional scope prefix (enforcing token boundary!) and residual `variant_hint`.
fn parse_scope_and_variant(prefix: &str) -> (Option<ScopeInfo>, Option<String>) {
    if prefix.is_empty() {
        return (None, None);
    }

    for &(scope_tok, scope) in SCOPE_PREFIXES {
        if prefix == scope_tok {
            return (Some(scope), None);
        }
        if let Some(rest) = prefix.strip_prefix(scope_tok)
            && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            return (Some(scope), Some(decapitalize_first(rest)));
        }
    }

    for &(scope_tok, scope) in SCOPE_PREFIXES {
        let cap = capitalize_first(scope_tok);
        if let Some(variant) = prefix.strip_suffix(&cap)
            && !variant.is_empty()
        {
            return (Some(scope), Some(variant.to_string()));
        }
    }

    (None, Some(prefix.to_string()))
}

fn resolve_scope_with_source_set(
    explicit_config_scope: Option<ScopeInfo>,
    has_source_set: bool,
    source_set_scope: Option<ScopeInfo>,
) -> ScopeInfo {
    match (explicit_config_scope, has_source_set, source_set_scope) {
        (None, false, _) => ScopeInfo::Main,
        // Present unrecognized source set (e.g. `jvmShared`) MUST stay Unknown!
        (None, true, None) => ScopeInfo::Unknown,
        (None, true, Some(ss)) => ss,
        (Some(cs), false, _) => cs,
        // Explicit config scope + unrecognized custom source set stays Unknown (cannot prove agreement).
        (Some(_), true, None) => ScopeInfo::Unknown,
        (Some(cs), true, Some(ss)) if cs == ss => cs,
        // Conflict (e.g. `commonTest` + `testFixturesImplementation`) -> Unknown!
        (Some(_), true, Some(_)) => ScopeInfo::Unknown,
    }
}

/// Conservative KMP source-set scope inference (preserves unknown custom source sets like `jvmShared`).
fn classify_source_set_scope(source_set: &str) -> Option<ScopeInfo> {
    if matches!(
        source_set,
        "commonMain" | "androidMain" | "jvmMain" | "iosMain" | "nativeMain" | "desktopMain" | "commonJvmMain"
    ) {
        return Some(ScopeInfo::Main);
    }
    if matches!(
        source_set,
        "commonTest" | "androidHostTest" | "androidUnitTest" | "jvmTest" | "iosTest" | "nativeTest" | "desktopTest" | "commonJvmTest"
    ) {
        return Some(ScopeInfo::UnitTest);
    }
    if matches!(source_set, "androidInstrumentedTest" | "androidDeviceTest" | "androidTest") {
        return Some(ScopeInfo::AndroidTest);
    }
    if source_set == "testFixtures" {
        return Some(ScopeInfo::TestFixtures);
    }
    if source_set == "screenshotTest" {
        return Some(ScopeInfo::ScreenshotTest);
    }
    if source_set.ends_with("Main") {
        return Some(ScopeInfo::Main);
    }
    if source_set.ends_with("HostTest") || source_set.ends_with("UnitTest") {
        return Some(ScopeInfo::UnitTest);
    }
    if source_set.ends_with("InstrumentedTest") || source_set.ends_with("DeviceTest") {
        return Some(ScopeInfo::AndroidTest);
    }
    if source_set.ends_with("Test") && source_set != "Test" {
        return Some(ScopeInfo::UnitTest);
    }
    None
}

fn decapitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = String::with_capacity(s.len());
            out.push(first.to_ascii_lowercase());
            out.push_str(chars.as_str());
            out
        }
    }
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = String::with_capacity(s.len());
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
            out
        }
    }
}
