//! Clean-room synthetic unit tests for Gradle Phase A extraction and Phase B resolution.

use std::collections::BTreeSet;

use crate::contracts::{
    DomainOutput, DomainProjections, ExtractionInput, IntrinsicFile, ParseStatus, ParserKind,
    ResolutionOptions, SyntaxInput,
};
use crate::dispatch::extract_intrinsic;
use crate::gradle::catalog::normalize_catalog_alias;
use crate::gradle::classify::classify_configuration;
use crate::gradle::resolve::{gradle_segment_to_camel_case, is_valid_gradle_accessor_segment};
use crate::gradle::extract_file;
use crate::id::{BuildId, ModuleId};
use crate::provenance::DiagnosticLocation;
use crate::model::gradle::{
    ApplicabilityKind, BuildRole, ComponentKind, DepOrigin, DepRole, GradleContextFacts,
    GradleFileFacts, TargetRequest,
};
use crate::provenance::{Knowledge, ReasonCode};
use crate::source::{
    DeclaredPathKind, DeclaredPathResolution, DeclaredResolutionOutcome, DiscoveredFile,
    RepoInventory, RepoPath, ResolutionOutcome, ResolvedTargetKind, SourceFile,
};

fn resolve_checked(
    input_digest: [u8; 32],
    facts: &[(&IntrinsicFile, &GradleFileFacts)],
    inv: &RepoInventory,
    opts: &ResolutionOptions,
) -> (DomainOutput, GradleContextFacts) {
    let (out, ctx) = crate::gradle::resolve(input_digest, facts, inv, opts);
    out.validate().expect("DomainOutput must validate");
    (out, ctx)
}

fn parse_file(path: &str, kind: ParserKind, text: &str) -> IntrinsicFile {
    let rpath = RepoPath::new_non_empty(path).expect("valid repo path");
    extract_intrinsic(
        SourceFile {
            path: &rpath,
            bytes: text.as_bytes(),
        },
        kind,
    )
    .expect("extract_intrinsic succeeds")
}

fn inv_from_files(files: &[IntrinsicFile]) -> RepoInventory {
    let mut disc: Vec<DiscoveredFile> = files
        .iter()
        .map(|f| DiscoveredFile {
            path: f.path.clone(),
            parser_kind: f.parser_kind,
            content_sha256: f.content_sha256,
            byte_len: f.byte_len,
        })
        .collect();
    disc.sort();
    RepoInventory {
        files: disc,
        resolutions: Vec::new(),
        declared_resolutions: Vec::new(),
        room_schema_roots: Vec::new(),
        referenced_missing_paths: Vec::new(),
    }
}

/// Independent strict referential-integrity and declaration-uniqueness verifier.
fn assert_output_integrity(out: &DomainOutput) {
    out.validate().expect("DomainOutput::validate must pass");
    let node_ids: BTreeSet<&str> = out.nodes.iter().map(|n| n.id().as_str()).collect();
    for e in &out.edges {
        assert!(
            node_ids.contains(e.from_id().as_str()),
            "dangling edge from_id {} on edge {}",
            e.from_id(),
            e.id()
        );
        assert!(
            node_ids.contains(e.to_id().as_str()),
            "dangling edge to_id {} on edge {}",
            e.to_id(),
            e.id()
        );
    }
    for d in &out.diagnostics {
        if let Some(ref rel) = d.related_node_id {
            assert!(
                node_ids.contains(rel.as_str()),
                "dangling diagnostic related_node_id {} on diag {}",
                rel,
                d.id
            );
        }
    }
    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    let mut decl_ids = BTreeSet::new();
    for (did, _, _) in &gp.declarations {
        assert!(
            decl_ids.insert(did.as_str()),
            "duplicate DeclarationId {}",
            did
        );
    }
    let edge_ids: BTreeSet<&str> = out.edges.iter().map(|e| e.id().as_str()).collect();
    for dep in &gp.deps {
        assert!(
            edge_ids.contains(dep.edge_id.as_str()),
            "gradle_deps projection references missing edge {}",
            dep.edge_id
        );
    }
}

fn run_resolve(files: &[IntrinsicFile], inv: &RepoInventory) -> (DomainOutput, GradleContextFacts) {
    let pairs: Vec<(&IntrinsicFile, &GradleFileFacts)> = files
        .iter()
        .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
        .collect();
    let (out, ctx) = resolve_checked([0u8; 32], &pairs, inv, &ResolutionOptions::v1_default());
    assert_output_integrity(&out);
    (out, ctx)
}

#[test]
fn classify_configuration_enforces_token_boundaries_processors_and_conflicts() {
    let c = classify_configuration("implementation", None, TargetRequest::Default);
    assert_eq!(
        (c.component_kind, c.dep_role, c.applicability_kind, c.variant_hint),
        (ComponentKind::Main, DepRole::Implementation, ApplicabilityKind::Main, None)
    );

    let testing = classify_configuration("testingImplementation", None, TargetRequest::Default);
    assert_eq!(testing.component_kind, ComponentKind::Main);
    assert_eq!(testing.dep_role, DepRole::Implementation);
    assert_eq!(testing.variant_hint.as_deref(), Some("testing"));
    assert_eq!(testing.applicability_kind, ApplicabilityKind::VariantScoped);

    // Overlapping processor + base suffix stays Unknown.
    let overlap = classify_configuration("kspTestImplementation", None, TargetRequest::Default);
    assert_eq!(overlap.component_kind, ComponentKind::Unknown);
    assert_eq!(overlap.dep_role, DepRole::Unknown);

    // Dedicated tool configs.
    for (cfg, role, scope) in [
        ("androidTestUtil", DepRole::AndroidTestUtil, ComponentKind::AndroidTest),
        ("ktlintRuleset", DepRole::KtlintRuleset, ComponentKind::Lint),
        ("detektPlugins", DepRole::DetektPlugins, ComponentKind::Lint),
        ("lintChecks", DepRole::LintChecks, ComponentKind::Lint),
        ("lintPublish", DepRole::LintPublish, ComponentKind::Lint),
        ("baselineProfile", DepRole::BaselineProfile, ComponentKind::BaselineProfile),
        ("coreLibraryDesugaring", DepRole::Desugaring, ComponentKind::Main),
    ] {
        let got = classify_configuration(cfg, None, TargetRequest::Default);
        assert_eq!(got.dep_role, role, "{cfg}");
        assert_eq!(got.component_kind, scope, "{cfg}");
    }

    // Variant-prefixed dedicated tool configs preserve their dedicated component scope!
    let demo_lint = classify_configuration("demoLintChecks", None, TargetRequest::Default);
    assert_eq!(demo_lint.dep_role, DepRole::LintChecks);
    assert_eq!(demo_lint.component_kind, ComponentKind::Lint);
    assert_eq!(demo_lint.variant_hint.as_deref(), Some("demo"));

    let mock_bp = classify_configuration("mockedBaselineProfile", None, TargetRequest::Default);
    assert_eq!(mock_bp.dep_role, DepRole::BaselineProfile);
    assert_eq!(mock_bp.component_kind, ComponentKind::BaselineProfile);

    // Unknown custom KMP source set MUST stay Unknown (never silently become Main!).
    let jvm_shared = classify_configuration("implementation", Some("jvmShared"), TargetRequest::Default);
    assert_eq!(jvm_shared.component_kind, ComponentKind::Unknown);
    assert_eq!(jvm_shared.applicability_kind, ApplicabilityKind::Unknown);

    // Conservative unknowns.
    for unk in ["kspDebugUnitTest", "kspCommonTestMetadata", "implementationWithExcludes", "foo-barImplementation"] {
        let got = classify_configuration(unk, None, TargetRequest::Default);
        assert_eq!(got.component_kind, ComponentKind::Unknown, "{unk}");
    }

    // Source-set conflict rejection.
    let conflict = classify_configuration("testFixturesImplementation", Some("commonTest"), TargetRequest::Default);
    assert_eq!(conflict.component_kind, ComponentKind::Unknown);

    let full_dbg = classify_configuration("fullDebugImplementation", None, TargetRequest::Default);
    assert_eq!(full_dbg.component_kind, ComponentKind::Main);
    assert_eq!(full_dbg.variant_hint.as_deref(), Some("fullDebug"));

    let dcoa = classify_configuration("demoCompileOnlyApi", None, TargetRequest::Default);
    assert_eq!(dcoa.dep_role, DepRole::CompileOnlyApi);
    assert_eq!(dcoa.variant_hint.as_deref(), Some("demo"));
}

#[test]
fn clean_room_redaction_properties_continuations_and_unresolved_ids() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "CleanRoom"
include(":app", ":core")
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    alias(resolvePlugin("/private/host/plugin-path"))
    id(resolvePlugin("/private/host/const-path").pluginId)
}
dependencies {
    if (System.getenv("TOKEN") == "synthetic-secret-value" /* outer /* inner */ outer-secret */) {
        implementation(project(":core"))
    }
    implementation(libs.lookup("/private/host/lookup-path").dependency)
    implementation(files("/private/host/path/secret.jar"))
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "app/src/main/kotlin/AppConfig.kt",
            ParserKind::Kotlin,
            r#"
object AppConfig {
    const val API_TOKEN = "synthetic.kotlin.secret"
    const val LOCAL_PATH = "/private/kotlin/path"
    const val PRIVATE_HOST = "internal.example.local"
}
"#,
        ),
        parse_file(
            "app/src/main/java/JavaConfig.java",
            ParserKind::Java,
            r#"
class JavaConfig {
    static final String TOKEN = "synthetic.java.secret";
    static final String PATH = "/private/java/path";
}
"#,
        ),
        parse_file(
            "gradle.properties",
            ParserKind::Properties,
            "token=prefix\\\n  syntheticSecret=value\nrealKey:val\n",
        ),
    ];

    let serialized_intrinsic = serde_json::to_string(&files).unwrap();
    for forbidden in [
        "synthetic-secret-value",
        "outer-secret",
        "/private/host/path",
        "/private/host/plugin-path",
        "/private/host/const-path",
        "/private/host/lookup-path",
        "secret.jar",
        "synthetic.kotlin.secret",
        "/private/kotlin/path",
        "internal.example.local",
        "synthetic.java.secret",
        "/private/java/path",
    ] {
        assert!(!serialized_intrinsic.contains(forbidden), "leaked {forbidden} in intrinsic facts");
    }

    let props = files[5].facts.gradle.as_ref().unwrap().properties.as_ref().unwrap();
    assert_eq!(props.keys, vec!["token".to_string(), "realKey".to_string()]);

    let inv = inv_from_files(&files);
    let (out, _) = run_resolve(&files, &inv);
    let serialized_out = serde_json::to_string(&out).unwrap();
    for forbidden in [
        "synthetic-secret-value",
        "outer-secret",
        "/private/host/path",
        "/private/host/const-path",
        "/private/host/lookup-path",
    ] {
        assert!(!serialized_out.contains(forbidden), "leaked {forbidden} in DomainOutput");
    }
}

#[test]
fn script_precedence_prefers_groovy_over_kts_and_detects_dcl() {
    let files = vec![
        parse_file(
            "settings.gradle",
            ParserKind::GradleGroovy,
            "rootProject.name = 'GroovyWins'\ninclude ':app', ':groovy-target'\n",
        ),
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"KtsLoses\"\ninclude(\":app\", \":kts-target\")\n",
        ),
        parse_file(
            "app/build.gradle",
            ParserKind::GradleGroovy,
            "dependencies { implementation project(':groovy-target') }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":kts-target\")) }\n",
        ),
        parse_file("groovy-target/build.gradle", ParserKind::GradleGroovy, ""),
    ];

    let inv = inv_from_files(&files);
    let (_, ctx) = run_resolve(&files, &inv);
    assert_eq!(ctx.root_project_name.as_deref(), Some("GroovyWins"));
    assert_eq!(ctx.settings_path.as_ref().map(|p| p.as_str()), Some("settings.gradle"));
    let app = ModuleId::new(&BuildId::root(), ":app");
    assert_eq!(ctx.modules[&app].build_script.as_ref().map(|p| p.as_str()), Some("app/build.gradle"));
    assert!(ctx.dep_edges.iter().any(|e| e.target_project == ModuleId::new(&BuildId::root(), ":groovy-target")));
}

#[test]
fn settings_rename_collision_conditional_invalidation_and_recovery() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Sample"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")
include(":app", ":a", ":b", ":c", ":core:ui", ":core:data-test")
if (includeOptional) {
    include(":optional:feature")
}
if (condDir) {
    project(":c").projectDir = file("alt-c")
}
project(":c").projectDir = file("real-c")
project(":a").name = "b"
project(":app").name = "Sample-App"
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
dependencies {
    implementation(projects.core.dataTest)
    implementation(project(":app"))
}
"#,
        ),
        parse_file("real-c/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("a/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("b/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("core/ui/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("core/data-test/build.gradle.kts", ParserKind::GradleKts, ""),
    ];

    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let root_bid = BuildId::root();

    // Subsequent unconditional `projectDir` restores `:c`'s build script!
    assert_eq!(
        ctx.modules[&ModuleId::new(&root_bid, ":c")]
            .build_script
            .as_ref()
            .map(|p| p.as_str()),
        Some("real-c/build.gradle.kts")
    );
    // Rename collision `:a -> :b` MUST NOT destroy `:b` and emits DuplicateDeclaration error!
    assert!(ctx.modules.contains_key(&ModuleId::new(&root_bid, ":a")));
    assert!(ctx.modules.contains_key(&ModuleId::new(&root_bid, ":b")));
    assert!(out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::DuplicateDeclaration));

    // `:app` renamed to `:Sample-App` with NO alias at `:app`.
    assert!(ctx.modules.contains_key(&ModuleId::new(&root_bid, ":Sample-App")));
    assert!(!ctx.modules.contains_key(&ModuleId::new(&root_bid, ":app")));
    assert!(ctx.modules.contains_key(&ModuleId::new(&root_bid, ":core")));
    assert!(!ctx.modules.contains_key(&ModuleId::new(&root_bid, ":optional:feature")));
}

#[test]
fn groovy_parenthesis_less_multi_arg_gstring_and_modifier_precision() {
    let files = vec![
        parse_file(
            "settings.gradle",
            ParserKind::GradleGroovy,
            "rootProject.name = 'GroovySample'\ninclude ':app', ':core:util', ':core:db'\n",
        ),
        parse_file(
            "app/build.gradle",
            ParserKind::GradleGroovy,
            r#"
dependencies {
    implementation project(':core:util'), project(':core:db')
    api "com.example:lib:$version"
    implementation(project(path: ':core:util', configuration: 'default')) {
        because 'transitive = false'
    }
    implementation(project(':core:db')) {
        transitive = false
        exclude group: 'org.foo', module: 'bar'
    }
}
"#,
        ),
        parse_file("core/util/build.gradle", ParserKind::GradleGroovy, ""),
        parse_file("core/db/build.gradle", ParserKind::GradleGroovy, ""),
    ];

    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let root_bid = BuildId::root();
    let app_id = ModuleId::new(&root_bid, ":app");

    assert!(ctx.dep_edges.iter().any(|e| {
        e.owning_project == app_id && e.target_project == ModuleId::new(&root_bid, ":core:util")
    }));
    assert!(ctx.dep_edges.iter().any(|e| {
        e.owning_project == app_id && e.target_project == ModuleId::new(&root_bid, ":core:db")
    }));
    assert!(out.edges.iter().any(|e| e.knowledge() == Knowledge::Unresolved));

    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    // `because 'transitive = false'` MUST NOT be misclassified as TransitiveFalse!
    let util_deps: Vec<_> = gp
        .deps
        .iter()
        .filter(|d| {
            d.modifiers.contains(&crate::model::gradle::ModifierKind::TransitiveFalse)
        })
        .collect();
    assert_eq!(util_deps.len(), 1);
}

#[test]
fn receivers_modifiers_and_baseline_profile_exclusion() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"RecvDemo\"\ninclude(\":app\", \":core\", \":benchmark\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
other.dependencies {
    implementation(project(":core"))
}
dependencies {
    implementation(other.project(":core"))
    implementation(project(":core")) {
        isTransitive = !false
    }
    baselineProfile(project(":benchmark"))
}
room {
    schemaDirectory("debug", "$projectDir/schemas/debug")
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("benchmark/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("app/schemas/debug/1.json", ParserKind::Json, "{}"),
    ];

    let mut inv = inv_from_files(&files);
    inv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/schemas/debug").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/schemas/debug").unwrap()),
        outcome: ResolutionOutcome::Directory,
    });
    let (out, ctx) = run_resolve(&files, &inv);
    let bid = BuildId::root();
    let app = ModuleId::new(&bid, ":app");
    let core = ModuleId::new(&bid, ":core");
    let bench = ModuleId::new(&bid, ":benchmark");

    // Only the single valid `implementation(project(":core"))` edge exists (NOT `other.dependencies` or `other.project`).
    assert_eq!(
        ctx.dep_edges.iter().filter(|e| e.owning_project == app && e.target_project == core).count(),
        1
    );
    // `isTransitive = !false` MUST NOT record TransitiveFalse!
    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    assert!(!gp.deps.iter().any(|d| d.modifiers.contains(&crate::model::gradle::ModifierKind::TransitiveFalse)));
    // `dependencies { baselineProfile(project(":benchmark")) }` routes to ProfileProducer relation, NOT dep_edges!
    assert!(!ctx.dep_edges.iter().any(|e| e.target_project == bench));
    assert!(out.edges.iter().any(|e| e.kind() == "profile_producer" && e.to_id() == &bench.as_node_id()));
    // 2-arg Room `schemaDirectory("debug", "$projectDir/schemas/debug")` takes the path argument!
    assert_eq!(ctx.room_schema_dirs, vec![RepoPath::new_non_empty("app/schemas/debug").unwrap()]);
}

#[test]
fn multi_catalog_versionless_coords_and_large_bundle_unique_decl_ids() {
    let mut libs_toml = String::from("[versions]\ncore = \"1.0.0\"\n[libraries]\n");
    let mut bundle_members = Vec::new();
    let mut subst_lines = String::new();
    let mut comp_includes = Vec::new();
    let mut files = Vec::new();

    for i in 0..18 {
        libs_toml.push_str(&format!("comp-m{i} = {{ module = \"org.example.comp:m{i}\" }}\n"));
        bundle_members.push(format!("\"comp-m{i}\""));
        subst_lines.push_str(&format!(
            "        substitute(module(\"org.example.comp:m{i}\")).using(project(\":comp:m{i}\"))\n"
        ));
        comp_includes.push(format!("\":comp:m{i}\""));
        files.push(parse_file(
            &format!("components/comp/m{i}/build.gradle.kts"),
            ParserKind::GradleKts,
            "",
        ));
    }
    libs_toml.push_str(&format!("[bundles]\nbig-bundle = [{}]\n", bundle_members.join(", ")));

    files.push(parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        &format!(
            "rootProject.name = \"BigBundle\"\ndependencyResolutionManagement {{\n    versionCatalogs {{\n        create(\"testLibs\") {{\n            from(files(\"gradle/test-libs.versions.toml\"))\n        }}\n    }}\n}}\ninclude(\":app\")\nincludeBuild(\"components\") {{\n    dependencySubstitution {{\n{subst_lines}        substitute(module(\"org.example.test:helper\")).using(project(\":comp:m0\"))\n    }}\n}}\n"
        ),
    ));
    files.push(parse_file("gradle/libs.versions.toml", ParserKind::Toml, &libs_toml));
    files.push(parse_file(
        "gradle/test-libs.versions.toml",
        ParserKind::Toml,
        "[libraries]\nhelper = { module = \"org.example.test:helper\" }\n",
    ));
    files.push(parse_file(
        "app/build.gradle.kts",
        ParserKind::GradleKts,
        "dependencies {\n    implementation(libs.bundles.big.bundle)\n    implementation(libs.comp.m0)\n    testImplementation(testLibs.helper)\n}\n",
    ));
    files.push(parse_file(
        "components/settings.gradle.kts",
        ParserKind::GradleKts,
        &format!("rootProject.name = \"components\"\ninclude({})\n", comp_includes.join(", ")),
    ));

    let inv = inv_from_files(&files);
    // assert_output_integrity asserts ZERO duplicate DeclarationIds across all 18 bundle members + next decl + second catalog!
    let (out, _) = run_resolve(&files, &inv);
    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    assert_eq!(gp.deps.iter().filter(|d| d.substitution_rule_id.is_some()).count(), 20);
    assert_eq!(normalize_catalog_alias("comp-alpha_v1.core"), "comp.alpha.v1.core");
}

#[test]
fn supported_plus_dynamic_substitution_is_ambiguous() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "DynSub"
include(":app")
includeBuild("comp") {
    dependencySubstitution {
        substitute(module("org.demo:lib")).using(project(":lib"))
        substitute(module("org.demo:lib")).using(project(dynamicTarget))
    }
}
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"dependencies { implementation("org.demo:lib:1.0.0") }"#,
        ),
        parse_file("comp/settings.gradle.kts", ParserKind::GradleKts, r#"include(":lib")"#),
        parse_file("comp/lib/build.gradle.kts", ParserKind::GradleKts, ""),
    ];

    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    // Second dynamic rule MUST be counted in cardinality -> AmbiguousBinding!
    assert!(ctx.dep_edges.is_empty());
    assert!(out.edges.iter().any(|e| {
        e.kind() == "dep"
            && e.knowledge() == Knowledge::Unresolved
            && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
    }));
}

#[test]
fn projects_accessor_feature_gate_and_collision_ambiguity() {
    assert!(is_valid_gradle_accessor_segment("data-test"));
    assert!(!is_valid_gradle_accessor_segment("bad.segment"));
    assert_eq!(gradle_segment_to_camel_case("data-test"), "dataTest");

    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "DisabledAcc"
include(":app", ":core")
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(projects.core) }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    // Without TYPESAFE_PROJECT_ACCESSORS enabled, `projects.core` MUST NOT resolve!
    assert!(ctx.dep_edges.is_empty());
    assert!(out.edges.iter().any(|e| e.kind() == "dep" && e.knowledge() == Knowledge::Unresolved));
}

#[test]
fn shared_plugin_build_dedup_dual_origin_and_conditional_plugin_visibility() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Root"
pluginManagement {
    if (usePlugins) {
        includeBuild("build-plugin")
    }
}
if (useLocalComponents) {
    includeBuild("components") {
        dependencySubstitution {
            if (useTesting) {
                substitute(module("org.demo.ui:testing")).using(project(":ui:testing"))
            }
        }
    }
}
include(":feature:demo")
"#,
        ),
        parse_file(
            "components/settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "components"
pluginManagement {
    includeBuild("../build-plugin")
}
include(":ui:testing", ":ui:bolt")
"#,
        ),
        parse_file("build-plugin/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-plugin\""),
        parse_file(
            "build-plugin/src/main/kotlin/demo.library.kmp.gradle.kts",
            ParserKind::GradleKts,
            r#"
kotlin {
    sourceSets {
        commonTest.dependencies {
            if (!isComponentsBuild) {
                implementation(libs.demo.ui.testing)
            }
        }
    }
}
"#,
        ),
        parse_file(
            "build-plugin/src/main/kotlin/DemoPlugins.kt",
            ParserKind::Kotlin,
            "object DemoPlugins {\n    object Library {\n        const val kmp = \"demo.library.kmp\"\n    }\n}\n",
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            "[libraries]\ndemo-ui-testing = { module = \"org.demo.ui:testing\" }\n",
        ),
        parse_file(
            "feature/demo/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    id(DemoPlugins.Library.kmp)
}
kotlin {
    sourceSets {
        commonTest.dependencies {
            implementation(libs.demo.ui.testing)
        }
    }
}
"#,
        ),
        parse_file("components/ui/testing/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "components/ui/bolt/build.gradle.kts",
            ParserKind::GradleKts,
            "kotlin { sourceSets { commonTest.dependencies { implementation(project(\":ui:testing\")) } } }\n",
        ),
    ];

    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };

    let plugin_bid = BuildId::try_new("build-plugin").unwrap();
    assert_eq!(
        gp.inclusions
            .iter()
            .filter(|(_, role, target)| *role == BuildRole::PluginBuild && target.as_ref() == Some(&plugin_bid))
            .count(),
        2
    );
    assert_eq!(ctx.plugin_build_roots.len(), 1);

    // Conditional substitution edges stay in `out.edges` / `gp.deps` as Unresolved(ConditionalSubstitution)
    // and are NOT falsely exported into authoritative `ctx.dep_edges`!
    let demo = ModuleId::new(&BuildId::root(), ":feature:demo");
    let comp_testing = ModuleId::new(&BuildId::try_new("components").unwrap(), ":ui:testing");
    let dual_edges: Vec<_> = out
        .edges
        .iter()
        .filter(|e| e.kind() == "dep" && e.from_id() == &demo.as_node_id() && e.to_id() == &comp_testing.as_node_id())
        .collect();
    assert_eq!(dual_edges.len(), 2);
    assert!(dual_edges.iter().all(|e| e.knowledge() == Knowledge::Unresolved && e.reason_code() == Some(ReasonCode::ConditionalSubstitution)));
    assert!(ctx.dep_edges.iter().all(|e| !(e.owning_project == demo && e.target_project == comp_testing)));

    let dual_projs: Vec<_> = gp
        .deps
        .iter()
        .filter(|d| dual_edges.iter().any(|e| e.id() == &d.edge_id))
        .collect();
    assert!(dual_projs.iter().any(|d| matches!(d.origin, DepOrigin::Direct)));
    assert!(dual_projs.iter().any(|d| matches!(d.origin, DepOrigin::ConventionPlugin { .. })));
    assert!(dual_projs.iter().all(|d| d.substitution_rule_id.is_some() && !d.guards.is_empty()));

    // Plugin inclusion guard propagated onto convention plugin projection ONCE (no duplicate `usePlugins`!).
    let conv_proj = dual_projs
        .iter()
        .find(|d| matches!(d.origin, DepOrigin::ConventionPlugin { .. }))
        .expect("expected ConventionPlugin projection");
    assert_eq!(
        conv_proj
            .guards
            .iter()
            .filter(|g| g.summary.contains("usePlugins"))
            .count(),
        1,
        "duplicate usePlugins guards: {:#?}",
        conv_proj.guards
    );

    // Local edge inside `components` stays unconditional.
    let bolt = ModuleId::new(&BuildId::try_new("components").unwrap(), ":ui:bolt");
    assert!(ctx.dep_edges.iter().any(|e| {
        e.owning_project == bolt && e.target_project == comp_testing && !e.is_conditional && !e.is_substitution
    }));
}

#[test]
fn multi_class_plugin_file_does_not_cross_contaminate_and_parse_failed_returns_error() {
    let multi = parse_file(
        "build-logic/src/main/kotlin/MultiPlugins.kt",
        ParserKind::Kotlin,
        r#"
class PluginA : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":a")) }
    }
}
class PluginB : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":b")) }
    }
}
"#,
    );
    let pf = multi.facts.gradle.as_ref().unwrap().plugin_source.as_ref().unwrap();
    assert!(pf.has_unresolved_effect);
    assert!(pf.dependencies.is_empty());

    // Kotlin AND Java ParseFailed MUST return ParseStatus::Error (not Ok!).
    for (fname, kind) in [("Bad.kt", ParserKind::Kotlin), ("Bad.java", ParserKind::Java)] {
        let p = RepoPath::new_non_empty(fname).unwrap();
        let inp = ExtractionInput::new(
            SourceFile { path: &p, bytes: b"class Bad" },
            kind,
            SyntaxInput::ParseFailed,
        )
        .unwrap();
        let out = extract_file(&inp).unwrap();
        assert_eq!(out.parse_status, ParseStatus::Error, "{fname}");
    }
}

#[test]
fn declared_resolution_blocks_symlink_escape_and_settingsless_build_has_no_dangling_edge() {
    let settings = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        "rootProject.name = \"Escape\"\nincludeBuild(\"../external-repo\")\nincludeBuild(\"no-settings-dir\")\n",
    );
    let incs = &settings.facts.gradle.as_ref().unwrap().settings.as_ref().unwrap().build_inclusions;
    let ext_sha = incs[0].target_literal.as_ref().unwrap().literal_sha256();
    let noset_sha = incs[1].target_literal.as_ref().unwrap().literal_sha256();
    let mut inv = inv_from_files(&[
        settings.clone(),
        parse_file("no-settings-dir/README.md", ParserKind::Properties, "x=1\n"),
    ]);
    inv.declared_resolutions.push(DeclaredPathResolution {
        base: settings.path.clone(),
        kind: DeclaredPathKind::BuildInclusion,
        literal_sha256: ext_sha,
        resolved_path: None,
        target_kind: Some(ResolvedTargetKind::Directory),
        outcome: DeclaredResolutionOutcome::Resolved(ResolutionOutcome::SymlinkOutsideRepo),
    });
    // Explicitly resolve `no-settings-dir` as an existing directory so the settings-less check runs!
    inv.declared_resolutions.push(DeclaredPathResolution {
        base: settings.path.clone(),
        kind: DeclaredPathKind::BuildInclusion,
        literal_sha256: noset_sha,
        resolved_path: Some(RepoPath::new_non_empty("no-settings-dir").unwrap()),
        target_kind: Some(ResolvedTargetKind::Directory),
        outcome: DeclaredResolutionOutcome::Resolved(ResolutionOutcome::Directory),
    });

    let (out, _) = run_resolve(std::slice::from_ref(&settings), &inv);
    assert!(out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::PathOutsideRepo));
    assert!(out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::ExternalBuildUnavailable));
    assert!(out.edges.iter().all(|e| e.kind() != "includes_build" || e.knowledge() == Knowledge::Unresolved));
}

#[test]
fn heuristic_target_uncertain_descendant_and_syntax_sibling_preservation() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn2Regressions"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")
include(":app", ":valid", ":core", ":benchmark", ":parent:child", ":dclmod")
if (renameFlag) {
    project(":parent").name = "renamed"
}
project(":dclmod").buildFileName = "build.gradle.dcl"
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
anotherProject().dependencies {
    implementation(project(":core"))
}
dependencies {
    implementation(project(":valid"))
    implementation(project(path = ":core", configuration = "custom"))
    implementation(projects.parent.child)
    add("baselineProfile", project(":benchmark"))
    if (enabled) implementation(project(":valid"))
    if (broken == ) {
        implementation(project(":core"))
    }
}
"#,
        ),
        parse_file("valid/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("benchmark/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("parent/child/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let bid = BuildId::root();
    let app = ModuleId::new(&bid, ":app");
    let valid = ModuleId::new(&bid, ":valid");
    let core = ModuleId::new(&bid, ":core");
    let bench = ModuleId::new(&bid, ":benchmark");

    // Valid sibling inside block with a malformed `if` stays Declared!
    assert!(out.edges.iter().any(|e| {
        e.kind() == "dep" && e.from_id() == &app.as_node_id() && e.to_id() == &valid.as_node_id() && e.knowledge() == Knowledge::Declared
    }));
    // Single-expression `if (enabled) implementation(project(":valid"))` captured as Heuristic!
    assert!(out.edges.iter().any(|e| {
        e.kind() == "dep" && e.from_id() == &app.as_node_id() && e.to_id() == &valid.as_node_id() && e.knowledge() == Knowledge::Heuristic && e.reason_code() == Some(ReasonCode::ConditionalBranch)
    }));
    // Custom target configuration retains Heuristic(VariantApplicabilityUnknown) — NOT upgraded to Declared!
    // AND assert EXACTLY 1 dep edge to :core (no fabricated edge from `anotherProject().dependencies` or broken `if`!).
    let core_dep_edges: Vec<_> = out
        .edges
        .iter()
        .filter(|e| e.kind() == "dep" && e.from_id() == &app.as_node_id() && e.to_id() == &core.as_node_id())
        .collect();
    assert_eq!(core_dep_edges.len(), 1, "unexpected extra edges to :core: {core_dep_edges:#?}");
    assert_eq!(core_dep_edges[0].knowledge(), Knowledge::Heuristic);
    assert_eq!(core_dep_edges[0].reason_code(), Some(ReasonCode::VariantApplicabilityUnknown));
    // `add("baselineProfile", project(":benchmark"))` routed to `profile_producer`, NOT `dep_edges`!
    assert!(!ctx.dep_edges.iter().any(|e| e.target_project == bench));
    assert!(out.edges.iter().any(|e| e.kind() == "profile_producer" && e.to_id() == &bench.as_node_id()));
    // Descendant `:parent:child` of conditionally renamed `:parent` MUST NOT resolve unconditionally!
    let pchild = ModuleId::new(&bid, ":parent:child");
    assert!(!ctx.dep_edges.iter().any(|e| e.target_project == pchild));
    // Explicit `.gradle.dcl` override is marked `unresolved`, NOT `present`!
    let dcl_node = out.nodes.iter().find(|n| n.id() == &ModuleId::new(&bid, ":dclmod").as_node_id()).unwrap();
    assert!(dcl_node.semantic_json().contains("\"build_script_state\":\"unresolved\""));
}

#[test]
fn literal_plugin_id_with_plugins_segment_and_default_pkg_and_unrelated_nested_ignored() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"PluginEdge\"\npluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\")\n",
        ),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-logic\""),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("lib") {
            id = "com.example.plugins.library"
            implementationClass = "OldPlugin"
            implementationClass = "DefaultPkgPlugin"
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/DefaultPkgPlugin.kt",
            ParserKind::Kotlin,
            r#"
class DefaultPkgPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
        ),
        // Un-included nested plugin build MUST be ignored!
        parse_file("build-logic/unrelated/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"unrelated\""),
        parse_file(
            "build-logic/unrelated/build.gradle.kts",
            ParserKind::GradleKts,
            "gradlePlugin { plugins { register(\"bad\") { id = \"com.example.plugins.library\"; implementationClass = \"BadPlugin\" } } }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"com.example.plugins.library\") }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let bid = BuildId::root();
    assert!(ctx.dep_edges.iter().any(|e| {
        e.owning_project == ModuleId::new(&bid, ":app")
            && e.target_project == ModuleId::new(&bid, ":core")
            && e.origin == DepOrigin::ConventionPlugin { plugin_id: "com.example.plugins.library".to_string() }
    }));
    assert!(!out.diagnostics.iter().any(|d| d.message_key == "duplicate_plugin_registration"));
}

#[test]
fn version_constraints_preserve_rich_and_missing_ref_states() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Constraints"
include(":app")
includeBuild("comp") {
    dependencySubstitution {
        substitute(module("org.demo:rich")).using(project(":rich"))
        substitute(module("org.demo:missing")).using(project(":missing"))
        substitute(module("org.demo:dyn")).using(project(":dyn"))
    }
}
"#,
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            r#"
[versions]
richref = { prefer = "1.0" }

[libraries]
rich-lib = { module = "org.demo:rich", version.ref = "richref" }
missing-ref = { module = "org.demo:missing", version.ref = "absent" }
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
dependencies {
    implementation(libs.rich.lib)
    implementation(libs.missing.ref)
    implementation("org.demo:dyn:latest.release")
}
"#,
        ),
        parse_file("comp/settings.gradle.kts", ParserKind::GradleKts, "include(\":rich\", \":missing\", \":dyn\")"),
        parse_file("comp/rich/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("comp/missing/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("comp/dyn/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, _) = run_resolve(&files, &inv);
    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    assert_eq!(
        gp.deps.iter().filter(|d| d.version_constraint_kind == crate::model::gradle::VersionConstraintKind::RichConstraint).count(),
        2
    );
    assert_eq!(
        gp.deps.iter().filter(|d| d.version_constraint_kind == crate::model::gradle::VersionConstraintKind::Unresolved).count(),
        1
    );
}

#[test]
fn kotlin_when_branches_and_relocated_plugin_module_and_root_name_invalidation() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Initial"
if (envFlag) {
    rootProject.name = "Overridden"
}
pluginManagement {
    includeBuild("build-logic")
}
include(":app", ":consumer", ":demo", ":prod", ":conv-target")
when (env) {
    "demo" -> project(":app").projectDir = file("demo-app")
}
"#,
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "build-logic"
include(":conventions")
project(":conventions").projectDir = file("../shared-conventions")
"#,
        ),
        parse_file(
            "shared-conventions/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("reloc") {
            id = "org.example.reloc"
            implementationClass = "RelocPlugin"
        }
    }
}
"#,
        ),
        // Adjacent `kotlin-extra/` sorts BEFORE `kotlin/` in ASCII ('-' < '/')!
        parse_file(
            "shared-conventions/src/main/kotlin-extra/Other.kt",
            ParserKind::Kotlin,
            "class Other\n",
        ),
        parse_file(
            "shared-conventions/src/main/kotlin/RelocPlugin.kt",
            ParserKind::Kotlin,
            r#"
class RelocPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":conv-target")) }
    }
}
"#,
        ),
        parse_file(
            "consumer/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"org.example.reloc\") }\n",
        ),
        parse_file(
            "demo-app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins { id("org.example.reloc") }
dependencies {
    when (flavor) {
        "demo" -> implementation(project(":demo"))
        else -> implementation(project(":prod"))
    }
}
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins { id("org.example.reloc") }
dependencies {
    when (flavor) {
        "demo" -> implementation(project(":demo"))
        else -> implementation(project(":prod"))
    }
}
"#,
        ),
        parse_file("demo/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("prod/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("conv-target/build.gradle.kts", ParserKind::GradleKts, ""),
    ];

    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let bid = BuildId::root();

    // Conditional `rootProject.name` clears stale `"Initial"` literal!
    assert_eq!(ctx.root_project_name, None);
    // `when` in settings.gradle.kts invalidates `:app` projectDir (NOT left as default `app`!).
    assert_eq!(ctx.modules[&ModuleId::new(&bid, ":app")].project_dir, None);

    // Check `when` in `demo-app/build.gradle.kts` directly extracted BOTH `:demo` and `:prod` branches!
    let demo_bf = files[6].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
    assert_eq!(demo_bf.dependencies.len(), 2);
    assert!(demo_bf.dependencies.iter().all(|d| !d.guards.is_empty()));

    // Positively assert relocated plugin `:consumer -> :conv-target` edge AND its evidence path
    // (proving both `../shared-conventions` AND ASCII `kotlin-extra/` adjacency work!).
    let consumer = ModuleId::new(&bid, ":consumer");
    let conv_target = ModuleId::new(&bid, ":conv-target");
    assert!(ctx.dep_edges.iter().any(|e| {
        e.owning_project == consumer
            && e.target_project == conv_target
            && e.origin == DepOrigin::ConventionPlugin { plugin_id: "org.example.reloc".to_string() }
    }));
    assert!(out.edges.iter().any(|e| {
        e.kind() == "dep"
            && e.from_id() == &consumer.as_node_id()
            && e.to_id() == &conv_target.as_node_id()
            && e.evidence().iter().any(|ev| ev.path.as_str() == "shared-conventions/src/main/kotlin/RelocPlugin.kt")
    }));
}

#[test]
fn malformed_include_and_nested_error_do_not_create_exact_edges() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Err\"\ninclude(\":app\", \":bad\" \n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    if (flag == ) {\n        implementation(project(\":core\"))\n    }\n}\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (_, ctx) = run_resolve(&files, &inv);
    // Malformed `include` MUST NOT materialize `:app` or `:bad`!
    assert!(!ctx.modules.contains_key(&ModuleId::new(&BuildId::root(), ":bad")));
    assert!(!ctx.modules.contains_key(&ModuleId::new(&BuildId::root(), ":app")));
    assert!(ctx.dep_edges.is_empty());

    // Independently check Phase A on `app/build.gradle.kts`: broken `if` header preserves entry as Unresolved (not empty, not exact)!
    let app_bf = files[1].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
    assert!(!app_bf.dependencies.is_empty());
    assert!(app_bf.dependencies.iter().all(|d| matches!(d.target_kind, crate::model::gradle::GradleRawTargetKind::Unresolved { .. })));
}

#[test]
fn turn4_groovy_nav_redaction_plugin_const_single_expr_subst_and_provider_get() {
    // 1. Groovy raw navigation leak blocked.
    let g_build = parse_file(
        "app/build.gradle",
        ParserKind::GradleGroovy,
        "dependencies {\n    implementation(libs.lookup('/private/host/groovy-path').dependency)\n}\n",
    );
    let g_json = serde_json::to_string(&g_build).unwrap();
    assert!(!g_json.contains("/private/host/groovy-path"));

    // 2. Clean-room Phase A plugin constants: ZERO plaintext constant values ever persisted!
    // Even under `DemoPlugins`, both secrets and plugin IDs are stored solely as `sha256:` digests.
    let p_consts = parse_file(
        "build-logic/src/main/kotlin/Consts.kt",
        ParserKind::Kotlin,
        r#"
object DemoPlugins {
    const val CLIENT_SECRET = "synthetic.secret.value"
    const val authentication = "demo.authentication"
}
"#,
    );
    let p_json = serde_json::to_string(&p_consts).unwrap();
    assert!(!p_json.contains("synthetic.secret.value"));
    assert!(!p_json.contains("demo.authentication"));
    assert!(p_json.contains("sha256:"));

    // 3. Single-expression conditional substitution participates in cardinality -> AmbiguousBinding!
    // 4. `implementation(libs.core.get())` unwraps cleanly at call_expression boundary!
    // 5. Missing catalog plugin alias emits MissingCatalogEntry diagnostic!
    // 6. Conditional `gradlePlugin { plugins { if (enabled) { register(...) } } }` emits ConditionalRegistration!
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn4"
include(":app")
includeBuild("comp") {
    dependencySubstitution {
        substitute(module("org.demo:lib")).using(project(":one"))
        if (flag) substitute(module("org.demo:lib")).using(project(":two"))
    }
}
"#,
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            "[libraries]\ncore = { module = \"org.demo:lib\" }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    alias(libs.plugins.missing)
}
dependencies {
    implementation(libs.core.get())
}
"#,
        ),
        parse_file("comp/settings.gradle.kts", ParserKind::GradleKts, "include(\":one\", \":two\")"),
        parse_file("comp/one/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("comp/two/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    assert!(ctx.dep_edges.is_empty());
    assert!(out.edges.iter().any(|e| {
        e.kind() == "dep" && e.knowledge() == Knowledge::Unresolved && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
    }));
    assert!(out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::MissingCatalogEntry));

    // Conditional register inside gradlePlugin { plugins { if (...) { ... } } } emits ConditionalRegistration!
    let cond_reg = parse_file(
        "build-logic/build.gradle.kts",
        ParserKind::GradleKts,
        r#"
gradlePlugin {
    plugins {
        if (enabled) {
            register("demo") {
                id = "example.demo"
                implementationClass = "DemoPlugin"
            }
        }
    }
}
"#,
    );
    assert!(cond_reg.file_diagnostics.iter().any(|d| d.reason_code == ReasonCode::ConditionalRegistration));
}

#[test]
fn turn5_digest_join_guard_ast_comments_provider_receiver_and_budget() {
    // 1. AST-driven guard redaction: Kotlin string interpolation AND Groovy slashy strings never leak.
    let kt_guard_file = parse_file(
        "app/build.gradle.kts",
        ParserKind::GradleKts,
        r#"
dependencies {
    if ("${lookup("synthetic.interp.secret")}" == expected) {
        implementation(project(":core"))
    }
    implementation(libs.core)
    implementation(libs.other)
    implementation(project(":core").get())
    implementation(project(":core").asProvider())
    implementation(libs.bundles.get())
}
"#,
    );
    let kt_json = serde_json::to_string(&kt_guard_file).unwrap();
    let kt_deps = &kt_guard_file.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert!(
        kt_deps.iter().any(|d| !d.guards.is_empty() && d.span.line() == 4),
        "expected guarded Kotlin dependency to be extracted on line 4: {kt_deps:?}"
    );
    assert!(!kt_json.contains("synthetic.interp.secret"), "leaked Kotlin interpolated guard secret: {kt_json}");

    let gr_guard_file = parse_file(
        "app-groovy/build.gradle",
        ParserKind::GradleGroovy,
        r#"
dependencies {
    if (value == /synthetic.slashy.secret/) {
        implementation project(':core')
    }
}
"#,
    );
    let gr_json = serde_json::to_string(&gr_guard_file).unwrap();
    let gr_deps = &gr_guard_file.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert!(
        gr_deps.iter().any(|d| !d.guards.is_empty() && d.span.line() == 4),
        "expected guarded Groovy dependency to be extracted on line 4: {gr_deps:?}"
    );
    assert!(!gr_json.contains("synthetic.slashy.secret"), "leaked Groovy slashy guard secret: {gr_json}");

    // 2. Comments after `->` in `when` and before `if` branches must NOT drop substitution rules,
    //    `project(":core").get()` / `.asProvider()` / `libs.bundles.get()` must stay Unresolved,
    //    `object PluginIds` resolves via SHA-256 digest join, and unresolved `id(PluginIds.missing)`
    //    emits `UnresolvedSymbol`.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn5"
pluginManagement {
    includeBuild("build-logic")
}
include(":app", ":core")
includeBuild("comp") {
    dependencySubstitution {
        substitute(module("org.demo:lib")).using(project(":one"))
        when (mode) {
            "local" -> /* comment must not hide rule */
                substitute(module("org.demo:lib")).using(project(":two"))
        }
        if (flag) /* then comment */ substitute(module("org.demo:other")).using(project(":one"))
        else /* else comment */ substitute(module("org.demo:other")).using(project(":two"))
    }
}
"#,
        ),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-logic\"\n"),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("auth") {
            id = "demo.authentication"
            implementationClass = "com.example.AuthPlugin"
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/PluginIds.kt",
            ParserKind::Kotlin,
            r#"
object PluginIds {
    const val authentication = "demo.authentication"
    const val missing = "demo.missing"
    const val secret = "synthetic.const.secret"
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/AuthPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class AuthPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            "[libraries]\ncore = { module = \"org.demo:lib\" }\nother = { module = \"org.demo:other\" }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    id(PluginIds.authentication)
    id(PluginIds.missing)
}
dependencies {
    if ("${lookup("synthetic.interp.secret")}" == expected) {
        implementation(project(":core"))
    }
    implementation(libs.core)
    implementation(libs.other)
    implementation(project(":core").get())
    implementation(project(":core").asProvider())
    implementation(libs.bundles.get())
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("comp/settings.gradle.kts", ParserKind::GradleKts, "include(\":one\", \":two\")"),
        parse_file("comp/one/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("comp/two/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let out_json = serde_json::to_string(&out).unwrap();
    assert!(!out_json.contains("synthetic.interp.secret"));
    assert!(!out_json.contains("synthetic.const.secret"));

    // Commented `when` and `if/else` substitution rules kept cardinality > 1 -> AmbiguousBinding!
    let ambig_subst_count = out
        .edges
        .iter()
        .filter(|e| e.kind() == "dep" && e.knowledge() == Knowledge::Unresolved && e.reason_code() == Some(ReasonCode::AmbiguousBinding))
        .count();
    assert_eq!(ambig_subst_count, 2, "expected AmbiguousBinding for both commented when and if/else substitutions");

    // `PluginIds.authentication` resolved via SHA-256 digest join!
    let app_ctx = ctx
        .modules
        .values()
        .find(|m| m.gradle_path == ":app")
        .expect("app module");
    assert!(
        app_ctx.applied_plugins.iter().any(|p| p.as_str() == "gradle.plugin:demo.authentication"),
        "expected PluginIds.authentication to resolve via digest join: {:?}",
        app_ctx.applied_plugins
    );
    // Unresolved `id(PluginIds.missing)` emitted UnresolvedSymbol diagnostic!
    assert!(
        out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::UnresolvedSymbol && d.message_key == "unresolved_or_ambiguous_plugin_apply"),
        "expected UnresolvedSymbol diagnostic for PluginIds.missing"
    );
    // Assert EACH invalid provider expression independently by its exact source line!
    // Line 12: project(":core").get()
    // Line 13: project(":core").asProvider()
    // Line 14: libs.bundles.get()
    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    let unresolved_direct_lines: BTreeSet<u32> = gp
        .deps
        .iter()
        .filter(|d| d.origin == DepOrigin::Direct)
        .filter_map(|d| {
            let edge = out.edges.iter().find(|e| *e.id() == d.edge_id)?;
            (edge.knowledge() == Knowledge::Unresolved)
                .then(|| edge.evidence().first().map(|ev| ev.span.line()))
                .flatten()
        })
        .collect();
    for line in [12u32, 13, 14] {
        assert!(
            unresolved_direct_lines.contains(&line),
            "expected invalid provider call on line {line} to remain Unresolved; unresolved lines={unresolved_direct_lines:?}"
        );
    }
    // Positive check: guarded Kotlin interpolated dependency on line 8 was emitted with a redacted guard.
    assert!(
        gp.deps.iter().any(|d| d.origin == DepOrigin::Direct && !d.guards.is_empty()),
        "expected guarded Kotlin dependency projection to be emitted"
    );
    // Only the convention plugin edge (`AuthPlugin -> :core`) is exact in `ctx.dep_edges`.
    let core_id = ModuleId::new(&BuildId::root(), ":core");
    let conv_exact = ctx
        .dep_edges
        .iter()
        .filter(|d| {
            d.origin == DepOrigin::ConventionPlugin { plugin_id: "demo.authentication".to_string() }
                && d.target_project == core_id
        })
        .count();
    assert_eq!(conv_exact, 1, "expected exactly 1 exact convention edge from AuthPlugin");

    // 3. Expansion budget exhaustion keeps later directly applied plugin IDs in `ctx.modules[...].applied_plugins`.
    let mut budget_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Budget\"\npluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
    ];
    let mut apply_lines = String::new();
    for i in 0..260usize {
        let pname = format!("p{i:03}");
        budget_files.push(parse_file(
            &format!("build-logic/src/main/kotlin/demo.{pname}.gradle.kts"),
            ParserKind::GradleKts,
            "",
        ));
        apply_lines.push_str(&format!("    id(\"demo.{pname}\")\n"));
    }
    apply_lines.push_str("    id(\"com.example.late\")\n");
    budget_files.push(parse_file(
        "app/build.gradle.kts",
        ParserKind::GradleKts,
        &format!("plugins {{\n{apply_lines}}}\n"),
    ));
    let budget_inv = inv_from_files(&budget_files);
    let (budget_out, budget_ctx) = run_resolve(&budget_files, &budget_inv);
    assert!(
        budget_out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::ConventionPluginPartial && d.message_key == "convention_plugin_expansion_limit"),
        "expected convention_plugin_expansion_limit diagnostic"
    );
    let b_app = budget_ctx
        .modules
        .values()
        .find(|m| m.gradle_path == ":app")
        .expect("app module");
    assert!(
        b_app.applied_plugins.iter().any(|p| p.as_str() == "gradle.plugin:com.example.late"),
        "late directly applied plugin must be preserved after expansion budget exhaustion: {:?}",
        b_app.applied_plugins
    );
}

#[test]
fn turn6_clean_room_nested_calls_groovy_comments_catalog_cardinality_surrogates_and_supertypes() {
    // 1. Package comments stripped cleanly in BOTH Kotlin and Java; class still resolves!
    let kt_pkg_file = parse_file(
        "build-logic/src/main/kotlin/CommentedPlugin.kt",
        ParserKind::Kotlin,
        r#"
package com./* synthetic.pkg.secret */example
import org.gradle.api.Plugin
import org.gradle.api.Project
class CommentedPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        apply(plugin = "/private/conv-secret")
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
    );
    let kt_pkg_json = serde_json::to_string(&kt_pkg_file).unwrap();
    assert!(!kt_pkg_json.contains("synthetic.pkg.secret"));
    assert!(!kt_pkg_json.contains("/private/conv-secret"));
    let kt_pf = kt_pkg_file.facts.gradle.as_ref().unwrap().plugin_source.as_ref().unwrap();
    assert!(kt_pf.string_constants.contains_key("@plugin_class:com.example.CommentedPlugin"));

    let java_pkg_file = parse_file(
        "build-logic/src/main/java/JavaPlugin.java",
        ParserKind::Java,
        r#"
package com./* synthetic.java.secret */example;
class JavaPlugin implements org.gradle.api.Plugin<org.gradle.api.Project> {
    public void apply(org.gradle.api.Project target) {}
}
"#,
    );
    let java_pkg_json = serde_json::to_string(&java_pkg_file).unwrap();
    assert!(!java_pkg_json.contains("synthetic.java.secret"));
    let java_pf = java_pkg_file.facts.gradle.as_ref().unwrap().plugin_source.as_ref().unwrap();
    assert!(java_pf.string_constants.contains_key("@plugin_class:com.example.JavaPlugin"));

    // 7. Structural supertype check rejects `CustomPlugin<Project>`!
    let fake_super = parse_file(
        "build-logic/src/main/kotlin/FakePlugin.kt",
        ParserKind::Kotlin,
        r#"
class FakePlugin : CustomPlugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
    );
    assert!(
        fake_super.facts.gradle.as_ref().is_none_or(|g| g.plugin_source.is_none()),
        "CustomPlugin<Project> must NOT be scanned as org.gradle.api.Plugin<Project>"
    );

    // 5. Multiple catalog inputs rejected (file_literal = None) in BOTH Kotlin and Groovy!
    let multi_cat_kt = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        r#"
dependencyResolutionManagement {
    versionCatalogs {
        create("shared") {
            from(files("gradle/a.versions.toml", "gradle/b.versions.toml"))
        }
        create("dup") {
            from(files("gradle/a.versions.toml"))
            from(files("gradle/b.versions.toml"))
        }
    }
}
"#,
    );
    let cat_decls_kt = &multi_cat_kt.facts.gradle.as_ref().unwrap().settings.as_ref().unwrap().catalog_decls;
    assert_eq!(cat_decls_kt.len(), 2);
    assert!(cat_decls_kt.iter().all(|c| c.file_literal.is_none()), "multi-file/multi-from Kotlin catalogs must not pick first file: {cat_decls_kt:?}");

    let multi_cat_gr = parse_file(
        "settings.gradle",
        ParserKind::GradleGroovy,
        r#"
dependencyResolutionManagement {
    versionCatalogs {
        create('shared') {
            from(files('gradle/a.versions.toml', 'gradle/b.versions.toml'))
        }
    }
}
"#,
    );
    let cat_decls_gr = &multi_cat_gr.facts.gradle.as_ref().unwrap().settings.as_ref().unwrap().catalog_decls;
    assert_eq!(cat_decls_gr.len(), 1);
    assert!(cat_decls_gr[0].file_literal.is_none(), "multi-file Groovy catalog must not pick first file");

    // 2, 3, 4, 6, 8, 9 end-to-end Phase A + Phase B verification!
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn6"
pluginManagement {
    includeBuild("build-logic")
}
include(":app", ":app-groovy", ":core")
"#,
        ),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-logic\"\n"),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("commented") {
            id = "demo.commented"
            implementationClass = "com.example.CommentedPlugin"
        }
        register("java") {
            id = "demo.java"
            implementationClass = "com.example.JavaPlugin"
        }
    }
}
"#,
        ),
        kt_pkg_file,
        java_pkg_file,
        // 8. Precompiled script plugin with `package demo` registers as `demo.checks`, NOT `checks`!
        parse_file(
            "build-logic/src/main/kotlin/checks.gradle.kts",
            ParserKind::GradleKts,
            "package demo\ndependencies { implementation(project(\":core\")) }\n",
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            r#"
[libraries]
core = { module = "org.demo:lib", version = "1.0" }
[plugins]
bad = "/private/host/toml-secret"
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    id("/private/host/kt-secret")
    kotlin("/private/host/kotlin-sub")
    id("demo.checks")
}
dependencies {
    implementation(libs.core.get()("unexpected"))
    implementation(project(":core\uD83D"))
    implementation(project(":core\uD83D\uDE00"))
}
"#,
        ),
        // 4 & 9. Groovy `apply /* comment */ false`, named arg comment, invalid plugin ID, AND slashy guard through Phase B!
        parse_file(
            "app-groovy/build.gradle",
            ParserKind::GradleGroovy,
            r#"
plugins {
    id 'demo.commented' apply /* disabled */ false
    id '/private/host/groovy-id-secret'
}
apply plugin: '/private/host/groovy-apply-secret'
dependencies {
    implementation project(path: /* comment */ ':core')
    if (value == /synthetic.slashy.secret/) {
        implementation project(':core')
    }
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    for secret in [
        "/private/host/kt-secret",
        "/private/host/kotlin-sub",
        "/private/host/reg-secret",
        "/private/host/toml-secret",
        "/private/host/groovy-id-secret",
        "/private/host/groovy-apply-secret",
        "/private/conv-secret",
        "synthetic.pkg.secret",
        "synthetic.java.secret",
        "synthetic.slashy.secret",
    ] {
        let encoded = secret.replace('/', "%2F");
        assert!(!all_json.contains(secret), "leaked raw secret `{secret}`");
        assert!(!all_json.contains(&encoded), "leaked percent-encoded secret `{encoded}`");
    }

    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    let app_gr_id = ModuleId::new(&BuildId::root(), ":app-groovy");
    let core_id = ModuleId::new(&BuildId::root(), ":core");

    // Verify invalid plugin registration IDs are never retained in clean-room facts.
    let bad_reg_file = parse_file(
        "bad-logic/build.gradle.kts",
        ParserKind::GradleKts,
        "gradlePlugin {\n    plugins {\n        register(\"bad\") {\n            id = \"/private/host/reg-secret\"\n            implementationClass = \"com.example.Missing\"\n        }\n    }\n}\n",
    );
    let bad_reg_json = serde_json::to_string(&bad_reg_file).unwrap();
    assert!(!bad_reg_json.contains("reg-secret"), "invalid registration id must be redacted");
    assert!(
        bad_reg_file
            .file_diagnostics
            .iter()
            .any(|d| d.message_key == "gradle_plugin_registration_incomplete"),
        "invalid registration id must emit gradle_plugin_registration_incomplete"
    );

    // 8. `demo.checks` (package-qualified precompiled script) resolved and expanded to :core!
    assert!(
        ctx.dep_edges.iter().any(|e| {
            e.owning_project == app_id
                && e.target_project == core_id
                && e.origin == DepOrigin::ConventionPlugin { plugin_id: "demo.checks".to_string() }
        }),
        "expected package-qualified precompiled script `demo.checks` to expand to :core"
    );

    // 3 & 6. `libs.core.get()("unexpected")`, unpaired surrogate `:core\uD83D`, and valid surrogate pair `:core😀`
    // NONE of them may emit an exact edge to `:core`!
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.origin == DepOrigin::Direct && e.target_project == core_id),
        "nested call or surrogate project path must NEVER collapse to exact :core edge"
    );
    let unresolved_app_lines: BTreeSet<u32> = gp
        .deps
        .iter()
        .filter(|d| d.origin == DepOrigin::Direct)
        .filter_map(|d| {
            let edge = out.edges.iter().find(|e| *e.id() == d.edge_id)?;
            (edge.from_id() == &app_id.as_node_id() && edge.knowledge() == Knowledge::Unresolved)
                .then(|| edge.evidence().first().map(|ev| ev.span.line()))
                .flatten()
        })
        .collect();
    for line in [8u32, 9, 10] {
        assert!(
            unresolved_app_lines.contains(&line),
            "expected line {line} in :app to stay Unresolved; got {unresolved_app_lines:?}"
        );
    }

    // 4. Disabled Groovy `id 'demo.commented' apply /* disabled */ false` contributes NO convention edge!
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_gr_id && matches!(e.origin, DepOrigin::ConventionPlugin { .. })),
        "disabled Groovy plugin with comment before `false` MUST NOT expand"
    );
    // 4 & 9. Groovy commented named arg AND slashy-guarded dependency both resolved to `:core`!
    let gr_direct_core = ctx
        .dep_edges
        .iter()
        .filter(|e| e.owning_project == app_gr_id && e.origin == DepOrigin::Direct && e.target_project == core_id)
        .count();
    assert_eq!(gr_direct_core, 2, "expected both Groovy commented named-arg and slashy-guarded :core edges");

    // 9. Positively assert Phase A decoded paired surrogate to `:core😀` and rejected unpaired `\uD83D`.
    let app_deps = &files
        .iter()
        .find(|f| f.path.as_str() == "app/build.gradle.kts")
        .unwrap()
        .facts
        .gradle
        .as_ref()
        .unwrap()
        .build_file
        .as_ref()
        .unwrap()
        .dependencies;
    assert!(
        matches!(
            &app_deps.iter().find(|d| d.span.line() == 9).unwrap().target_kind,
            crate::model::gradle::GradleRawTargetKind::Unresolved { .. }
        ),
        "unpaired high surrogate must be Unresolved"
    );
    assert!(
        matches!(
            &app_deps.iter().find(|d| d.span.line() == 10).unwrap().target_kind,
            crate::model::gradle::GradleRawTargetKind::ProjectPath { path, .. } if path == ":core😀"
        ),
        "paired surrogate must decode to exact `:core😀`, got {:?}",
        app_deps.iter().find(|d| d.span.line() == 10).map(|d| &d.target_kind)
    );
}

#[test]
fn turn7_impl_class_project_path_dynamic_apply_exact_class_catalog_mutation_blank_path_and_diag() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn7"
pluginManagement {
    includeBuild("build-logic")
}
include("/private/host/module-secret", ":app", ":core")
dependencyResolutionManagement {
    versionCatalogs {
        create("shared") {
            from(files("gradle/shared.versions.toml"))
            version("sharedVersion", "2.0")
        }
    }
}
"#,
        ),
        parse_file("gradle/shared.versions.toml", ParserKind::Toml, "[versions]\nsharedVersion = \"1.0\"\n[libraries]\nfoo = { module = \"org.demo:foo\", version.ref = \"sharedVersion\" }\n"),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-logic\"\n"),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("badImpl") {
            id = "demo.badimpl"
            implementationClass = "/private/host/impl-secret"
        }
        register("wrongPkg") {
            id = "demo.wrongpkg"
            implementationClass = "DemoPlugin"
        }
        register("good") {
            id = "demo.good"
            implementationClass = "com.example.GoodPlugin"
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/Unrelated.kt",
            ParserKind::Kotlin,
            r#"
package unrelated
import org.gradle.api.Plugin
import org.gradle.api.Project
class DemoPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/GoodPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class GoodPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    id("demo.good") apply enabled
    id("demo.badimpl")
    id("demo.wrongpkg")
    id("/private/host/kt-secret")
}
dependencies {
    implementation(project("   "))
    implementation(project(":"))
    implementation(project(":core"))
    implementation(shared.foo)
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    for secret in [
        "/private/host/impl-secret",
        "/private/host/module-secret",
        "/private/host/kt-secret",
    ] {
        let encoded = secret.replace('/', "%2F");
        assert!(!all_json.contains(secret), "leaked raw secret `{secret}`");
        assert!(!all_json.contains(&encoded), "leaked encoded secret `{encoded}`");
    }

    let app_id = ModuleId::new(&BuildId::root(), ":app");
    let root_id = ModuleId::new(&BuildId::root(), ":");
    let core_id = ModuleId::new(&BuildId::root(), ":core");

    // 2. Invalid include did NOT materialize a module with the host path.
    assert!(!ctx.modules.values().any(|m| m.gradle_path.contains("module-secret")));

    // 3. `id("demo.good") apply enabled` did NOT expand unconditionally.
    assert!(
        !ctx.dep_edges.iter().any(|e| {
            e.owning_project == app_id
                && e.origin == DepOrigin::ConventionPlugin { plugin_id: "demo.good".to_string() }
        }),
        "dynamic Kotlin `apply enabled` MUST NOT expand unconditionally"
    );

    // 4. `implementationClass = "DemoPlugin"` did NOT bind to `unrelated.DemoPlugin`.
    assert!(
        !ctx.dep_edges.iter().any(|e| {
            e.owning_project == app_id
                && e.origin == DepOrigin::ConventionPlugin { plugin_id: "demo.wrongpkg".to_string() }
        }),
        "simple-name `DemoPlugin` MUST NOT bind to `unrelated.DemoPlugin`"
    );

    // 5. Programmatic catalog mutation marked `shared` unavailable (MissingCatalogEntry),
    //    while direct `project(":core")` still resolved cleanly!
    assert!(
        out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::MissingCatalogEntry && d.message_key == "catalog_unavailable"),
        "expected catalog_unavailable diagnostic for programmatic version(...) override"
    );
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.origin == DepOrigin::Direct && e.target_project == core_id),
        "direct project(:core) dependency must remain intact"
    );

    // 6. Blank `project("   ")` did NOT resolve to root `:`, whereas explicit `project(":")` DID!
    let root_edges = ctx
        .dep_edges
        .iter()
        .filter(|e| e.owning_project == app_id && e.target_project == root_id)
        .count();
    assert_eq!(root_edges, 1, "only explicit project(\":\") may resolve to root; blank must stay Unresolved");
    let blank_edge_unresolved = out.edges.iter().any(|e| {
        e.from_id() == &app_id.as_node_id()
            && e.knowledge() == Knowledge::Unresolved
            && e.evidence().first().is_some_and(|ev| ev.span.line() == 9)
    });
    assert!(blank_edge_unresolved, "blank project(\"   \") on line 9 must stay Unresolved");

    // 7. Assert UnsupportedExpression independently by exact source path & line!
    // Line 3: id("demo.good") apply enabled
    // Line 6: id("/private/host/kt-secret")
    let diag_lines_for = |reason: ReasonCode| -> BTreeSet<u32> {
        out.diagnostics
            .iter()
            .filter(|d| d.reason_code == reason)
            .filter_map(|d| match &d.location {
                crate::provenance::DiagnosticLocation::Source { path, span }
                    if path.as_str() == "app/build.gradle.kts" =>
                {
                    Some(span.line())
                }
                _ => None,
            })
            .collect()
    };
    let unsup_lines = diag_lines_for(ReasonCode::UnsupportedExpression);
    for line in [3u32, 6] {
        assert!(
            unsup_lines.contains(&line),
            "expected UnsupportedExpression diagnostic on app/build.gradle.kts line {line}; got {unsup_lines:?}"
        );
    }

    // 1. Assert ConventionPluginPartial independently for BOTH `demo.badimpl` (line 4) AND `demo.wrongpkg` (line 5)!
    let partial_lines = diag_lines_for(ReasonCode::ConventionPluginPartial);
    for line in [4u32, 5] {
        assert!(
            partial_lines.contains(&line),
            "expected ConventionPluginPartial diagnostic on app/build.gradle.kts line {line}; got {partial_lines:?}"
        );
    }
}

#[test]
fn turn8_map_of_settings_names_subst_relation_and_kotlin_plugin_modifiers() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "/private/host/root-secret"
pluginManagement {
    includeBuild("build-logic")
}
include(":app", ":core", ":renamed", ":colon")
project(":renamed").name = "/private/host/rename-secret"
project(":colon").name = "nested:child"
includeBuild("comp") {
    dependencySubstitution {
        substitute(module("org.demo:blank")).using(project("   "))
    }
}
"#,
        ),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-logic\"\n"),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("good") {
            id = "demo.good"
            implementationClass = "com.example.GoodPlugin"
        }
        register("disabled") {
            id = "demo.disabled"
            implementationClass = "com.example.GoodPlugin"
        }
        register("chained") {
            id = "demo.chained"
            implementationClass = "com.example.GoodPlugin"
        }
        register("dynamic") {
            id = "demo.dynamic"
            implementationClass = "com.example.GoodPlugin"
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/GoodPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class GoodPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            "[libraries]\nblank = { module = \"org.demo:blank\", version = \"1.0\" }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    id("demo.good") apply true
    id("demo.disabled") apply false
    id("com.example.ver") version "1.2.3"
    id("demo.chained") version "1.2.3" apply false
    id("demo.dynamic") apply enabled
}
android {
    targetProjectPath = "/private/host/relation-secret"
}
dependencies {
    implementation(project(mapOf("path" to "/private/host/map-secret")))
    implementation(project(mapOf("path" to "   ")))
    implementation(libs.blank)
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("renamed/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("colon/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("comp/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"comp\"\n"),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    for secret in [
        "/private/host/map-secret",
        "/private/host/root-secret",
        "/private/host/rename-secret",
        "/private/host/relation-secret",
    ] {
        let encoded = secret.replace('/', "%2F");
        assert!(!all_json.contains(secret), "leaked raw secret `{secret}`");
        assert!(!all_json.contains(&encoded), "leaked encoded secret `{encoded}`");
    }

    // 2. No phantom `:nested:child` module created from colon rename!
    assert!(!ctx.modules.values().any(|m| m.gradle_path.contains("nested:child")));

    let app_id = ModuleId::new(&BuildId::root(), ":app");
    let core_id = ModuleId::new(&BuildId::root(), ":core");
    let root_id = ModuleId::new(&BuildId::root(), ":");

    // 1 & 3. Neither `mapOf("path" to "   ")` nor blank substitution resolved to any root!
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == root_id),
        "blank mapOf or blank substitution must NOT resolve to root"
    );
    assert!(
        !out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.from_id() == &app_id.as_node_id()
                && e.knowledge() == Knowledge::Derived
                && e.evidence().first().is_some_and(|ev| ev.span.line() == 15)
        }),
        "blank substitution on line 15 must NOT emit a Derived edge"
    );
    let app_unresolved_lines: BTreeSet<u32> = out
        .edges
        .iter()
        .filter(|e| e.kind() == "dep" && e.from_id() == &app_id.as_node_id() && e.knowledge() == Knowledge::Unresolved)
        .filter_map(|e| e.evidence().first().map(|ev| ev.span.line()))
        .collect();
    for line in [13u32, 14, 15] {
        assert!(
            app_unresolved_lines.contains(&line),
            "expected line {line} in :app to remain Unresolved; got {app_unresolved_lines:?}"
        );
    }

    // 4 & 5. Positive `apply true` expanded; `apply false` & chained `version ... apply false` did NOT expand;
    // `version "1.2.3"` retained in applied_plugins; ONLY `apply enabled` (line 7) emitted UnsupportedExpression!
    assert!(
        ctx.dep_edges.iter().any(|e| {
            e.owning_project == app_id
                && e.target_project == core_id
                && e.origin == DepOrigin::ConventionPlugin { plugin_id: "demo.good".to_string() }
        }),
        "Kotlin `id(\"demo.good\") apply true` MUST expand"
    );
    for disabled_id in ["demo.disabled", "demo.chained", "demo.dynamic"] {
        assert!(
            !ctx.dep_edges.iter().any(|e| {
                e.owning_project == app_id
                    && e.origin == DepOrigin::ConventionPlugin { plugin_id: disabled_id.to_string() }
            }),
            "`{disabled_id}` MUST NOT expand"
        );
    }
    let app_ctx = ctx.modules.values().find(|m| m.gradle_path == ":app").expect("app module");
    assert!(
        app_ctx.applied_plugins.iter().any(|p| p.as_str() == "gradle.plugin:com.example.ver"),
        "Kotlin `id(\"com.example.ver\") version \"1.2.3\"` must be preserved in applied_plugins: {:?}",
        app_ctx.applied_plugins
    );
    let unsup_plugin_lines: BTreeSet<u32> = out
        .diagnostics
        .iter()
        .filter(|d| d.reason_code == ReasonCode::UnsupportedExpression && d.message_key == "unresolved_or_ambiguous_plugin_apply")
        .filter_map(|d| match &d.location {
            crate::provenance::DiagnosticLocation::Source { path, span }
                if path.as_str() == "app/build.gradle.kts" =>
            {
                Some(span.line())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        unsup_plugin_lines,
        BTreeSet::from([7u32]),
        "ONLY dynamic `apply enabled` on line 7 should emit UnsupportedExpression for plugin apply; got {unsup_plugin_lines:?}"
    );
}

#[test]
fn turn9_groovy_lookup_config_coord_root_rename_relation_and_modifier_override() {
    // 1. Groovy settings project lookup rejects invalid host paths!
    let gr_settings = parse_file(
        "settings.gradle",
        ParserKind::GradleGroovy,
        r#"
rootProject.name = 'Turn9Groovy'
include ':app'
project('/private/host/lookup-secret').name = 'renamed'
project('/private/host/dir-secret').projectDir = file('shared')
includeBuild('comp') {
    dependencySubstitution {
        substitute(module('/private/host/gr-coord-secret')).using(project(':app'))
    }
}
"#,
    );
    let gr_substs = &gr_settings.facts.gradle.as_ref().unwrap().settings.as_ref().unwrap().build_inclusions[0].substitutions;
    assert_eq!(gr_substs.len(), 1, "expected Groovy substitution site to be parsed inside includeBuild");
    assert!(gr_substs[0].module_coord.is_none(), "invalid Groovy module coord must be cleared");
    let gr_settings_json = serde_json::to_string(&gr_settings).unwrap();
    for secret in [
        "/private/host/lookup-secret",
        "/private/host/dir-secret",
        "/private/host/gr-coord-secret",
    ] {
        assert!(!gr_settings_json.contains(secret), "leaked Groovy settings secret `{secret}`");
    }

    // 2, 3, 4, 5, 6 end-to-end Kotlin + Phase B verification!
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")
include(":app", ":core")
project(":").name = "DemoRoot"
includeBuild("comp") {
    dependencySubstitution {
        substitute(module("/private/host/coord-secret")).using(project(":one"))
    }
}
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
dependencies {
    add("/private/host/config-secret", project(":core"))
    implementation(project(path = ":core", configuration = "/private/host/target-secret"))
    implementation(project(":"))
    implementation(project(":core")) {
        isTransitive = false
        isTransitive = true
    }
    implementation(project(":core")) {
        isTransitive = false
        isTransitive = dynamicFlag
    }
    baselineProfile(project("projects.core"))
}
"#,
        ),
        parse_file(
            "app-groovy/build.gradle",
            ParserKind::GradleGroovy,
            r#"
dependencies {
    add('/private/host/gr-config-secret', project(':core'))
    implementation(project(':core')) {
        transitive = false
        transitive = true
    }
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("comp/settings.gradle.kts", ParserKind::GradleKts, "include(\":one\")"),
        parse_file("comp/one/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    for secret in [
        "/private/host/config-secret",
        "/private/host/target-secret",
        "/private/host/coord-secret",
        "/private/host/gr-config-secret",
    ] {
        let encoded = secret.replace('/', "%2F");
        assert!(!all_json.contains(secret), "leaked raw secret `{secret}`");
        assert!(!all_json.contains(&encoded), "leaked encoded secret `{encoded}`");
    }

    // 4. `project(":").name = "DemoRoot"` preserved root module path `":"` (did NOT rename it to `:DemoRoot`)!
    let root_id = ModuleId::new(&BuildId::root(), ":");
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    assert!(ctx.modules.contains_key(&root_id), "root module `:` must be preserved");
    assert!(
        !ctx.modules.values().any(|m| m.gradle_path == ":DemoRoot"),
        "project(\":\").name MUST NOT move root module to :DemoRoot"
    );
    assert_eq!(ctx.root_project_name.as_deref(), Some("DemoRoot"));
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == root_id),
        "explicit project(\":\") must still resolve to root module `:`"
    );

    // 5. `baselineProfile(project("projects.core"))` MUST NOT resolve as accessor `:core`!
    let core_id = ModuleId::new(&BuildId::root(), ":core");
    assert!(
        !out.edges.iter().any(|e| {
            e.kind() == "profile_producer"
                && e.from_id() == &app_id.as_node_id()
                && e.to_id() == &core_id.as_node_id()
        }),
        "literal project(\"projects.core\") must NOT be misinterpreted as typesafe accessor `projects.core`"
    );

    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "profile_producer"
                && e.from_id() == &app_id.as_node_id()
                && e.knowledge() == Knowledge::Unresolved
        }),
        "expected unresolved profile_producer edge for literal project(\"projects.core\")"
    );

    // 6. Later `isTransitive = true` / `isTransitive = dynamicFlag` cleared stale `TransitiveFalse`!
    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    let app_core_mods = |line: u32| -> Vec<crate::model::gradle::ModifierKind> {
        gp.deps
            .iter()
            .find(|d| {
                out.edges.iter().any(|e| {
                    *e.id() == d.edge_id
                        && e.from_id() == &app_id.as_node_id()
                        && e.evidence().first().is_some_and(|ev| ev.span.line() == line)
                })
            })
            .map(|d| d.modifiers.clone())
            .unwrap_or_else(|| panic!("expected dep projection on app/build.gradle.kts line {line}"))
    };
    let m_true = app_core_mods(6);
    assert!(!m_true.contains(&crate::model::gradle::ModifierKind::TransitiveFalse), "stale TransitiveFalse after `isTransitive = true`: {m_true:?}");
    let m_dyn = app_core_mods(10);
    assert!(!m_dyn.contains(&crate::model::gradle::ModifierKind::TransitiveFalse), "stale TransitiveFalse after dynamic assignment: {m_dyn:?}");
    assert!(m_dyn.contains(&crate::model::gradle::ModifierKind::UnknownLambda), "expected UnknownLambda after dynamic assignment: {m_dyn:?}");

    let gr_deps = &files
        .iter()
        .find(|f| f.path.as_str() == "app-groovy/build.gradle")
        .unwrap()
        .facts
        .gradle
        .as_ref()
        .unwrap()
        .build_file
        .as_ref()
        .unwrap()
        .dependencies;
    assert_eq!(gr_deps.len(), 1, "invalid Groovy add() config must not emit dependency site");
    assert!(
        !gr_deps[0].modifiers.contains(&crate::model::gradle::ModifierKind::TransitiveFalse),
        "Groovy `transitive = true` must clear stale TransitiveFalse: {:?}",
        gr_deps[0].modifiers
    );
}

#[test]
fn turn10_local_config_source_set_inc_name_ext_coord_root_order_and_cond_modifiers() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
project(":").name = "First"
rootProject.name = "Second"
include(":app", ":core")
includeBuild("comp") {
    name = "EarlierName"
    name = "/private/host/inclusion-secret"
}
includeBuild("comp2") {
    name = "KeepBase"
    if (cond) {
        name = "CondOverride"
    }
}
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
val custom = configurations.create("/private/host/local-config-secret")
kotlin {
    sourceSets {
        getByName("/private/host/source-set-secret") {
            dependencies {
                implementation(project(":core"))
            }
        }
    }
}
dependencies {
    custom(project(":core"))
    implementation("/private/host/group-secret:artifact")
    implementation("org.demo:lib:/private/host/version-secret")
    implementation(project(":core")) {
        isTransitive = false
        if (enableTransitivity) {
            isTransitive = true
        }
    }
}
"#,
        ),
        parse_file(
            "app-groovy/build.gradle",
            ParserKind::GradleGroovy,
            r#"
dependencies {
    implementation(project(':core')) {
        transitive false
        transitive true
    }
    implementation(project(':core')) {
        transitive false
        if (flag) {
            transitive true
        }
    }
}
"#,
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            r#"
[libraries]
bad_coord = "/private/host/toml-group:art"
bad_ver = { module = "org.demo:good", version = "/private/host/toml-ver" }
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("comp/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"comp\"\n"),
        parse_file("comp2/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"comp2\"\n"),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    for secret in [
        "/private/host/local-config-secret",
        "/private/host/source-set-secret",
        "/private/host/inclusion-secret",
        "/private/host/group-secret",
        "/private/host/version-secret",
        "/private/host/toml-group",
        "/private/host/toml-ver",
    ] {
        let encoded = secret.replace('/', "%2F");
        assert!(!all_json.contains(secret), "leaked raw secret `{secret}`");
        assert!(!all_json.contains(&encoded), "leaked encoded secret `{encoded}`");
    }

    // 3. Invalid & conditional later `name` assignments marked invalidated (Some("")),
    //    AND Phase B suppressed basename fallback (`comp`/`comp2`) on `includes_build` edges!
    let incs = &files[0].facts.gradle.as_ref().unwrap().settings.as_ref().unwrap().build_inclusions;
    assert_eq!(incs.len(), 2);
    assert_eq!(incs[0].explicit_name.as_deref(), Some(""), "invalid later name must invalidate EarlierName");
    assert_eq!(incs[1].explicit_name.as_deref(), Some(""), "conditional later name must invalidate KeepBase");
    let inc_edges_json: String = out
        .edges
        .iter()
        .filter(|e| e.kind() == "includes_build")
        .map(|e| e.semantic_json().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!inc_edges_json.contains("\"comp\""), "invalidated included build must NOT fall back to basename `comp`: {inc_edges_json}");
    assert!(!inc_edges_json.contains("\"comp2\""), "conditional included build must NOT fall back to basename `comp2`: {inc_edges_json}");
    assert!(
        out.diagnostics.iter().any(|d| d.message_key == "uncertain_included_build_name"),
        "expected uncertain_included_build_name diagnostic"
    );

    // 4. Invalid explicit version in TOML was rejected (NOT silently kept as versionless library)!
    let cat = files[3].facts.gradle.as_ref().unwrap().catalog.as_ref().unwrap();
    assert!(!cat.libraries.contains_key("bad.ver"), "library with invalid explicit version must be rejected, not kept versionless");
    assert!(!cat.libraries.contains_key("bad.coord"), "library with invalid coord must be rejected");
    assert!(
        files[3].file_diagnostics.iter().any(|d| d.message_key == "catalog_library_entry_unsupported"),
        "expected catalog_library_entry_unsupported diagnostic"
    );

    // 2/6. Dependency inside invalid source-set lookup (line 7) stays Unresolved (NOT in ctx.dep_edges)!
    // Only the legitimate direct dependency on line 16 enters ctx.dep_edges.
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.from_id() == &app_id.as_node_id()
                && e.knowledge() == Knowledge::Unresolved
                && e.evidence().first().is_some_and(|ev| ev.span.line() == 7)
        }),
        "dependency inside invalid source-set block on line 7 must be Unresolved"
    );
    assert_eq!(
        ctx.dep_edges
            .iter()
            .filter(|e| e.owning_project == app_id && e.origin == DepOrigin::Direct)
            .count(),
        1,
        "only line 16 (not invalid source-set line 7) should enter ctx.dep_edges"
    );

    // 5. Mixed `project(":").name = "First"` followed by `rootProject.name = "Second"` respects source order!
    assert_eq!(ctx.root_project_name.as_deref(), Some("Second"));

    // 6. Conditional `if (enableTransitivity)` after `isTransitive = false` cleared TransitiveFalse & set UnknownLambda!
    let DomainProjections::Gradle(ref gp) = out.projections else {
        panic!("expected Gradle projections");
    };
    let kt_cond_mods = gp
        .deps
        .iter()
        .find(|d| {
            out.edges.iter().any(|e| {
                *e.id() == d.edge_id
                    && e.from_id() == &app_id.as_node_id()
                    && e.evidence().first().is_some_and(|ev| ev.span.line() == 16)
            })
        })
        .map(|d| d.modifiers.clone())
        .expect("expected dependency projection on line 16");
    assert!(!kt_cond_mods.contains(&crate::model::gradle::ModifierKind::TransitiveFalse), "conditional override must clear TransitiveFalse: {kt_cond_mods:?}");
    assert!(kt_cond_mods.contains(&crate::model::gradle::ModifierKind::UnknownLambda), "conditional override must emit UnknownLambda: {kt_cond_mods:?}");

    // 7. Groovy direct command_chain siblings (`transitive false; transitive true`) processed in forward order!
    let gr_deps = &files
        .iter()
        .find(|f| f.path.as_str() == "app-groovy/build.gradle")
        .unwrap()
        .facts
        .gradle
        .as_ref()
        .unwrap()
        .build_file
        .as_ref()
        .unwrap()
        .dependencies;
    assert_eq!(gr_deps.len(), 2);
    assert!(!gr_deps[0].modifiers.contains(&crate::model::gradle::ModifierKind::TransitiveFalse), "Groovy `transitive false; transitive true` must clear TransitiveFalse: {:?}", gr_deps[0].modifiers);
    assert!(!gr_deps[1].modifiers.contains(&crate::model::gradle::ModifierKind::TransitiveFalse), "Groovy conditional `if (flag) transitive true` must clear TransitiveFalse: {:?}", gr_deps[1].modifiers);
    assert!(gr_deps[1].modifiers.contains(&crate::model::gradle::ModifierKind::UnknownLambda), "Groovy conditional override must set UnknownLambda: {:?}", gr_deps[1].modifiers);
}

#[test]
fn turn11_catalog_keys_plugin_shorthand_backtick_receiver_and_dynamic_source_set() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn11"
include(":app", ":core")
dependencyResolutionManagement {
    versionCatalogs {
        create("/private/host/catalogsecret") {
            from(files("gradle/shared.versions.toml"))
        }
    }
}
"#,
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            r#"
[versions]
"/private/host/versionkey" = "1.0"
[libraries]
bad_ref = { module = "org.demo:core", version.ref = "/private/host/refsecret" }
bad_num = { module = "org.demo:num", version = 123 }
[plugins]
demo = "com.example.demo:/private/host/plugin-version-secret"
[bundles]
demo = ["/private/host/membersecret"]
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
kotlin {
    sourceSets {
        `/private/host/receiversecret`.dependencies {
            implementation(project(":core"))
        }
        getByName(selectedSourceSet) {
            dependencies {
                implementation(project(":core"))
            }
        }
    }
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    for secret in [
        "/private/host/catalogsecret",
        "/private/host/versionkey",
        "/private/host/refsecret",
        "/private/host/plugin-version-secret",
        "/private/host/membersecret",
        "/private/host/receiversecret",
    ] {
        let encoded = secret.replace('/', "%2F");
        assert!(!all_json.contains(secret), "leaked raw secret `{secret}`");
        assert!(!all_json.contains(&encoded), "leaked encoded secret `{encoded}`");
    }

    // Rejected plugin shorthand, numeric version, and bad ref must NOT enter catalog facts!
    let cat = files[1].facts.gradle.as_ref().unwrap().catalog.as_ref().unwrap();
    assert!(!cat.plugins.contains_key("demo"));
    assert!(!cat.libraries.contains_key("bad.ref"));
    assert!(!cat.libraries.contains_key("bad.num"));

    // Assert invalid settings catalog declaration emitted a sanitized, file-scoped diagnostic!
    assert!(
        files[0].file_diagnostics.iter().any(|d| d.message_key == "invalid_or_dynamic_catalog_declaration"),
        "expected invalid_or_dynamic_catalog_declaration diagnostic for rejected catalog alias"
    );
    assert!(
        files[0]
            .file_diagnostics
            .iter()
            .all(|d| d.domain == crate::provenance::DiagnosticScope::File),
        "settings file_diagnostics must use DiagnosticScope::File for safe index publication"
    );

    // Assert BOTH escaped receiver (line 5) AND dynamic getByName (line 9) independently!
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id),
        "dependency inside dynamic KMP sourceSet MUST NOT become authoritative in ctx.dep_edges"
    );
    // Line 5 (escaped unrecognized receiver) is cleanly skipped; line 9 (dynamic getByName)
    // emits an explicit Unresolved DynamicContextMutation edge!
    assert!(
        !out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.from_id() == &app_id.as_node_id()
                && e.evidence().first().is_some_and(|ev| ev.span.line() == 5)
        }),
        "unrecognized escaped receiver on line 5 must not fabricate a dep edge"
    );
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.from_id() == &app_id.as_node_id()
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                && e.evidence().first().is_some_and(|ev| ev.span.line() == 9)
        }),
        "expected Unresolved DynamicContextMutation dep edge on line 9"
    );
    // Dynamic lookup MUST preserve real parsed target `:core` (no fabricated syntax_error_region!).
    let app_deps = &files[2].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert!(
        app_deps.iter().any(|d| {
            d.span.line() == 9
                && matches!(&d.target_kind, crate::model::gradle::GradleRawTargetKind::ProjectPath { path, .. } if path == ":core")
        }),
        "dynamic sourceSet lookup must preserve parsed target `:core` (not fabricate syntax_error_region): {app_deps:?}"
    );
    assert!(
        !out.diagnostics.iter().any(|d| d.message_key == "unresolved_target_expr"),
        "syntactically valid dynamic sourceSet lookup must not emit unresolved_target_expr"
    );
}

#[test]
fn turn12_backtick_convention_decls_local_ss_binding_and_empty_shorthand_versions() {
    let conv_file = parse_file(
        "build-logic/src/main/kotlin/Escaped.kt",
        ParserKind::Kotlin,
        r#"
package com.`/private/host/pkgsecret`.example
object PluginIds {
    const val `/private/host/constantsecret` = "demo.library"
}
object `/private/host/objsecret` {
    const val ok = "demo.ok"
}
class `/private/host/clssecret` : Plugin<Project> {
    override fun apply(target: Project) {}
}
"#,
    );
    let conv_json = serde_json::to_string(&conv_file).unwrap();
    for secret in [
        "/private/host/pkgsecret",
        "/private/host/constantsecret",
        "/private/host/objsecret",
        "/private/host/clssecret",
    ] {
        assert!(!conv_json.contains(secret), "leaked escaped Kotlin decl secret `{secret}`");
    }
    if let Some(pf) = conv_file.facts.gradle.as_ref().and_then(|g| g.plugin_source.as_ref()) {
        assert!(
            !pf.string_constants.keys().any(|k| k.contains("com.example.")),
            "invalid package segment must fail atomically instead of collapsing to com.example: {:?}",
            pf.string_constants
        );
    }

    let invalid_pkg_valid_cls = parse_file(
        "build-logic/src/main/kotlin/InvalidPkgDemo.kt",
        ParserKind::Kotlin,
        r#"
package com.`/private/host/pkgsecret2`.example
class DemoPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
    );
    let ip_json = serde_json::to_string(&invalid_pkg_valid_cls).unwrap();
    assert!(!ip_json.contains("/private/host/pkgsecret2"));
    let pf = invalid_pkg_valid_cls
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.plugin_source.as_ref())
        .expect("recognized plugin class with invalid package must preserve partial-effect facts");
    assert!(
        !pf.string_constants.contains_key("@plugin_class:DemoPlugin"),
        "invalid package with valid class MUST NOT collapse to default-package DemoPlugin: {:?}",
        pf.string_constants
    );
    assert!(pf.has_unresolved_effect);

    let precompiled_invalid_pkg = parse_file(
        "build-logic/src/main/kotlin/checks.gradle.kts",
        ParserKind::GradleKts,
        "package com.`/private/host/precompsecret`.demo\n",
    );
    let pc_json = serde_json::to_string(&precompiled_invalid_pkg).unwrap();
    assert!(!pc_json.contains("/private/host/precompsecret"));
    let pc_pf = precompiled_invalid_pkg.facts.gradle.as_ref().unwrap().plugin_source.as_ref().unwrap();
    assert!(
        pc_pf.registered_plugin_ids.is_empty(),
        "precompiled script with invalid package MUST NOT register unqualified `checks`: {:?}",
        pc_pf.registered_plugin_ids
    );
    assert!(pc_pf.has_unresolved_effect);

    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Turn12\"\npluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\", \":benchmark\")\n",
        ),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-logic\"\n"),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("badpkg") {
            id = "demo.badpkg"
            implementationClass = "DemoPlugin"
        }
    }
}
"#,
        ),
        invalid_pkg_valid_cls,
        precompiled_invalid_pkg,
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            r#"
[libraries]
empty_lib = "org.demo:core:"
[plugins]
empty_plugin = "com.example.demo:"
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    id("demo.badpkg")
}
kotlin {
    sourceSets {
        val selected = getByName(selectedSourceSet)
        selected.dependencies {
            implementation(project(":core"))
        }
        val `escaped` = getByName(otherSourceSet)
        `escaped`.dependencies {
            implementation(project(":core"))
        }
    }
}
baselineProfile {
    variants.create("/private/host/qualifiersecret") {
        from(project(":benchmark"))
    }
    unrelated.create("release") {
        from(project(":core"))
    }
    unrelatedHelper {
        from(project(":core"))
    }
}
dependencies {
    implementation("org.demo:core:")
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("benchmark/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    assert!(!all_json.contains("/private/host/qualifiersecret"), "leaked baselineProfile qualifier secret");

    // Explicitly empty shorthand versions rejected in TOML AND Kotlin!
    let cat = files
        .iter()
        .find(|f| f.path.as_str() == "gradle/libs.versions.toml")
        .unwrap()
        .facts
        .gradle
        .as_ref()
        .unwrap()
        .catalog
        .as_ref()
        .unwrap();
    assert!(!cat.libraries.contains_key("empty.lib"), "empty shorthand library version must be rejected");
    assert!(!cat.plugins.contains_key("empty.plugin"), "empty shorthand plugin version must be rejected");
    let app_deps = &files
        .iter()
        .find(|f| f.path.as_str() == "app/build.gradle.kts")
        .unwrap()
        .facts
        .gradle
        .as_ref()
        .unwrap()
        .build_file
        .as_ref()
        .unwrap()
        .dependencies;
    assert!(
        matches!(
            &app_deps.iter().find(|d| d.span.line() == 29).unwrap().target_kind,
            crate::model::gradle::GradleRawTargetKind::Unresolved { .. }
        ),
        "implementation(\"org.demo:core:\") must be Unresolved, not versionless ExternalCoord"
    );

    // Neither `selected` nor backticked `escaped` local sourceSet bindings nor `demo.badpkg` may enter ctx.dep_edges!
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id),
        "dynamic local sourceSet bindings and invalid-package DemoPlugin MUST NOT enter ctx.dep_edges: {:?}",
        ctx.dep_edges
    );
    for expected_line in [9u32, 13] {
        assert!(
            out.edges.iter().any(|e| {
                e.kind() == "dep"
                    && e.from_id() == &app_id.as_node_id()
                    && e.knowledge() == Knowledge::Unresolved
                    && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                    && e.evidence().first().is_some_and(|ev| ev.span.line() == expected_line)
            }),
            "expected Unresolved DynamicContextMutation edge for dynamic local sourceSet binding on line {expected_line}"
        );
    }

    // No Declared profile_producer edge from invalid qualifier, unrelated.create, or unrelatedHelper!
    assert!(
        !out.edges.iter().any(|e| {
            e.kind() == "profile_producer"
                && e.from_id() == &app_id.as_node_id()
                && e.knowledge() == Knowledge::Declared
        }),
        "invalid qualifier / unrelated receiver / unrelated helper must NOT produce Declared profile_producer edges"
    );
}

#[test]
fn turn14_room_triple_quote_groovy_callee_lexical_configs_and_hyphen_ss_binding() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Turn14\"\ninclude(\":app\", \":app-groovy\", \":first\", \":second\", \":core\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
room {
    schemaDirectory("""/private/host/roomschemasecret""")
    schemaDirectory("""$projectDir/schemas""")
}
dependencies {
    val implementation = configurations.create("custom")
    implementation(project(":first"))
}
dependencies {
    implementation(project(":second"))
}
kotlin {
    sourceSets {
        val `selected-set` = getByName(selectedSourceSet)
        `selected-set`.dependencies {
            implementation(project(":core"))
        }
    }
}
"#,
        ),
        parse_file(
            "app-groovy/build.gradle",
            ParserKind::GradleGroovy,
            r#"
dependencies {
    '/private/host/secretImplementation'(project(':core'))
}
room {
    schemaDirectory('''/private/host/grroomsecret''')
}
"#,
        ),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("second/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    for secret in [
        "/private/host/roomschemasecret",
        "/private/host/secretImplementation",
        "/private/host/grroomsecret",
    ] {
        let encoded = secret.replace('/', "%2F");
        assert!(!all_json.contains(secret), "leaked raw secret `{secret}`");
        assert!(!all_json.contains(&encoded), "leaked encoded secret `{encoded}`");
    }

    // Legitimate triple-quoted relative schema path decoded cleanly (without residual quotes)!
    let app_bf = files[1].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
    assert_eq!(app_bf.room_schema_dirs.len(), 1, "expected only legitimate triple-quoted schema dir: {:?}", app_bf.room_schema_dirs);
    assert!(
        matches!(&app_bf.room_schema_dirs[0], crate::source::DeclaredLiteral::Relative(r) if r.as_str() == "schemas"),
        "expected Relative(\"schemas\"), got {:?}",
        app_bf.room_schema_dirs[0]
    );

    // Lexical scoping: `val implementation = configurations.create("custom")` in first block MUST NOT
    // leak into second `dependencies { implementation(project(":second")) }`!
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    let first_id = ModuleId::new(&BuildId::root(), ":first");
    let second_id = ModuleId::new(&BuildId::root(), ":second");
    let core_id = ModuleId::new(&BuildId::root(), ":core");
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == first_id && e.config_name == "custom"),
        "expected first block dep to use local config `custom`"
    );
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == second_id && e.config_name == "implementation"),
        "second block `implementation` MUST NOT be shadowed by out-of-scope local binding from first block"
    );

    // Backticked hyphenated dynamic binding `selected-set` MUST NOT fall back or enter ctx.dep_edges!
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == core_id),
        "dynamic backticked `selected-set` binding MUST NOT enter ctx.dep_edges"
    );
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.from_id() == &app_id.as_node_id()
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                && e.evidence().first().is_some_and(|ev| ev.span.line() == 17)
        }),
        "expected Unresolved DynamicContextMutation edge for backticked `selected-set` on line 17"
    );

    // Groovy invalid quoted callee emitted invalid_configuration_name diagnostic!
    assert!(
        files[2].file_diagnostics.iter().any(|d| d.message_key == "invalid_configuration_name"),
        "expected invalid_configuration_name diagnostic for Groovy quoted host-path callee"
    );
}

#[test]
fn turn15_delegated_ss_top_level_cfg_scope_ss_scope_single_quote_room_and_nested_err_recovery() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Turn15\"\ninclude(\":app\", \":app-groovy\", \":core\", \":valid\", \":broken\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
if (flag) {
    val implementation = configurations.create("custom")
}
dependencies {
    implementation(project(":core"))
}
kotlin {
    sourceSets {
        val `/private/host/delegatedsecret` by getting
        `/private/host/delegatedsecret`.dependencies {
            implementation(project(":core"))
        }
        val commonMain = getByName("commonTest")
    }
    sourceSets {
        commonMain.dependencies {
            implementation(project(":core"))
        }
        getByName("commonMain") {
            dependencies {
                implementation(project(":valid"))
                if (broken == ) {
                    implementation(project(":broken"))
                }
            }
        }
    }
}
"#,
        ),
        parse_file(
            "app-groovy/build.gradle",
            ParserKind::GradleGroovy,
            "room {\n    schemaDirectory('$projectDir/schemas')\n}\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("valid/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("broken/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let all_json = serde_json::to_string(&(&files, &out, &ctx)).unwrap();
    assert!(!all_json.contains("/private/host/delegatedsecret"), "leaked delegated source-set secret");

    // 4. Single-quoted Groovy Room schema dir MUST NOT interpolate `$projectDir`!
    let gr_bf = files[2].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
    assert!(
        gr_bf.room_schema_dirs.is_empty(),
        "single-quoted Groovy '$projectDir/schemas' must NOT interpolate: {:?}",
        gr_bf.room_schema_dirs
    );

    let app_id = ModuleId::new(&BuildId::root(), ":app");
    let core_id = ModuleId::new(&BuildId::root(), ":core");
    let valid_id = ModuleId::new(&BuildId::root(), ":valid");
    let broken_id = ModuleId::new(&BuildId::root(), ":broken");

    // 2. Top-level conditional `val implementation = configurations.create("custom")` did NOT leak!
    let app_deps = &files[1].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert_eq!(
        app_deps.iter().find(|d| d.span.line() == 6).unwrap().configuration,
        "implementation",
        "top-level conditional config binding MUST NOT leak into later dependencies block"
    );

    // 3. `val commonMain = getByName("commonTest")` did NOT leak into second `sourceSets { ... }` block!
    assert_eq!(
        app_deps.iter().find(|d| d.span.line() == 18).unwrap().source_set.as_deref(),
        Some("commonMain"),
        "local sourceSet alias MUST NOT escape its sourceSets lexical container"
    );

    // 1. Delegated invalid backtick sourceSet stays Unresolved (not in ctx.dep_edges)!
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.from_id() == &app_id.as_node_id()
                && e.to_id() == &core_id.as_node_id()
                && e.knowledge() == Knowledge::Unresolved
                && e.evidence().first().is_some_and(|ev| ev.span.line() == 12)
        }),
        "delegated backtick host-path sourceSet dependency on line 12 must stay Unresolved"
    );

    // 5. Valid sibling `:valid` inside nested KMP `dependencies { ... }` survived syntax error on `:broken`!
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == valid_id),
        "valid sibling :valid inside nested KMP dependencies must survive sibling syntax error"
    );
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == broken_id),
        "malformed sibling :broken must NOT enter ctx.dep_edges"
    );
}

#[test]
fn turn16_property_key_validation_dynamic_cfg_shadow_quoted_callee_and_unrelated_ss_helper() {
    let props = parse_file(
        "gradle.properties",
        ParserKind::Properties,
        "/private/host/propertysecret=ignored\norg.gradle.jvmargs=-Xmx2g\n",
    );
    let props_json = serde_json::to_string(&props).unwrap();
    assert!(!props_json.contains("/private/host/propertysecret"));
    let pkeys = &props.facts.gradle.as_ref().unwrap().properties.as_ref().unwrap().keys;
    assert_eq!(pkeys, &vec!["org.gradle.jvmargs".to_string()]);

    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Turn16\"\ninclude(\":app\", \":core\", \":quoted\", \":helper\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
dependencies {
    val implementation = configurations.create(selectedConfig)
    implementation(project(":core"))
}
dependencies {
    val implementation = configurations.create("custom")
    "implementation"(project(":quoted"))
}
kotlin {
    sourceSets {
        unrelatedHelper {
            dependencies {
                implementation(project(":helper"))
            }
        }
    }
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("quoted/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("helper/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (_out, ctx) = run_resolve(&files, &inv);
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    let core_id = ModuleId::new(&BuildId::root(), ":core");
    let quoted_id = ModuleId::new(&BuildId::root(), ":quoted");
    let helper_id = ModuleId::new(&BuildId::root(), ":helper");

    // 2. Dynamic `val implementation = configurations.create(selectedConfig)` must NOT fall back to `implementation`!
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == core_id),
        "dynamic local config binding MUST NOT emit authoritative edge to :core"
    );
    assert!(
        files[1].file_diagnostics.iter().any(|d| d.message_key == "dynamic_local_config_binding"),
        "expected dynamic_local_config_binding file diagnostic: {:?}",
        files[1].file_diagnostics
    );

    // 3. Quoted `"implementation"(project(":quoted"))` MUST keep `implementation`, NOT local var `custom`!
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == quoted_id && e.config_name == "implementation"),
        "quoted \"implementation\" callee must bypass local variable binding"
    );

    // 4. `unrelatedHelper { dependencies { implementation(project(":helper")) } }` MUST NOT emit dep edge!
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == helper_id),
        "unrecognized sourceSet helper MUST NOT fabricate authoritative dependency edge"
    );
}

#[test]
fn turn17_special_callees_quoted_dsl_names_nav_ss_receiver_sentinel_collision_and_prop_unicode() {
    // 5. Unicode escape in `.properties` key decoded before validation!
    let props = parse_file(
        "gradle.properties",
        ParserKind::Properties,
        "org\\u002egradle\\u002ejvmargs=-Xmx2g\nbad\\uZZZZkey=1\n",
    );
    let pkeys = &props.facts.gradle.as_ref().unwrap().properties.as_ref().unwrap().keys;
    assert_eq!(pkeys, &vec!["org.gradle.jvmargs".to_string()]);

    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Turn17\"\ninclude(\":app\", \":core\", \":first\", \":second\", \":sent\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
dependencies {
    val baselineProfile = configurations.create(selectedConfig)
    baselineProfile(project(":core"))
    "add"(project(":first"))
    "constraints"(project(":second"))
    "__unresolved_config__"(project(":sent"))
}
kotlin {
    sourceSets {
        unrelatedHelper.dependencies {
            implementation(project(":core"))
        }
    }
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("second/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("sent/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    let core_id = ModuleId::new(&BuildId::root(), ":core");
    let first_id = ModuleId::new(&BuildId::root(), ":first");
    let second_id = ModuleId::new(&BuildId::root(), ":second");
    let sent_id = ModuleId::new(&BuildId::root(), ":sent");

    // 1. Dynamic local `val baselineProfile = configurations.create(selectedConfig)` must NOT
    //    emit a profile_producer relation!
    assert!(
        !out.edges.iter().any(|e| e.kind() == "profile_producer" && e.from_id() == &app_id.as_node_id()),
        "dynamic local baselineProfile binding must NOT produce profile_producer relation"
    );
    assert!(
        files[1].file_diagnostics.iter().any(|d| d.message_key == "dynamic_local_config_binding"),
        "expected dynamic_local_config_binding diagnostic for shadowed baselineProfile"
    );

    // 2. Quoted `"add"` and `"constraints"` survive as literal configuration names!
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == first_id && e.config_name == "add"),
        "quoted \"add\" configuration must be preserved"
    );
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == second_id && e.config_name == "constraints"),
        "quoted \"constraints\" configuration must be preserved"
    );

    // 3. `unrelatedHelper.dependencies { ... }` must NOT emit dep edge to `:core`!
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == core_id),
        "unrecognized navigation sourceSet receiver MUST NOT emit dep edge"
    );

    // 4. User quoted configuration `"__unresolved_config__"` MUST NOT collide with internal state!
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == sent_id && e.config_name == "__unresolved_config__"),
        "literal configuration named `__unresolved_config__` must not collide with internal state"
    );
}

#[test]
fn turn18_quoted_baseline_profile_backtick_cfg_shadow_ss_sentinel_and_compound_version() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Turn18\"\ninclude(\":app\", \":bench\", \":core\", \":lit\")\n",
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            "[versions]\nshared = { strictly = \"[1.0,2.0)\", prefer = \"1.5\" }\nmixed = { ref = \"shared\", prefer = \"1.5\" }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
dependencies {
    "baselineProfile"(project(":bench"))
    val `demo-Implementation` = configurations.create(selectedConfig)
    `demo-Implementation`(project(":core"))
}
kotlin {
    sourceSets {
        getByName("__unresolved_source_set__") {
            dependencies {
                implementation(project(":lit"))
            }
        }
        getByName(dynamicSet) {
            dependencies {
                implementation(project(":core"))
            }
        }
    }
}
"#,
        ),
        parse_file("bench/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("lit/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    let bench_id = ModuleId::new(&BuildId::root(), ":bench");
    let core_id = ModuleId::new(&BuildId::root(), ":core");
    let lit_id = ModuleId::new(&BuildId::root(), ":lit");

    // 1. Quoted `"baselineProfile"` routes to profile_producer, NOT dep_edges!
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "profile_producer"
                && e.from_id() == &app_id.as_node_id()
                && e.to_id() == &bench_id.as_node_id()
        }),
        "quoted \"baselineProfile\" must produce profile_producer relation"
    );
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == bench_id),
        "quoted \"baselineProfile\" MUST NOT enter ctx.dep_edges"
    );

    // 2. Backticked hyphenated dynamic config binding `demo-Implementation` blocks fallback AND emits diagnostic!
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id && e.target_project == core_id),
        "backticked dynamic `demo-Implementation` and dynamic sourceSet MUST NOT enter ctx.dep_edges"
    );
    assert!(
        files[2].file_diagnostics.iter().any(|d| {
            d.message_key == "dynamic_local_config_binding"
                && matches!(&d.location, crate::provenance::DiagnosticLocation::Source { span, .. } if span.line() == 5)
        }),
        "expected dynamic_local_config_binding diagnostic on line 5 for backticked `demo-Implementation`"
    );

    // 3. Literal source-set named `__unresolved_source_set__` does NOT collide with `?unresolved`!
    assert!(
        ctx.dep_edges.iter().any(|e| {
            e.owning_project == app_id
                && e.target_project == lit_id
                && e.config_name == "implementation"
        }),
        "literal sourceSet named `__unresolved_source_set__` must not collide with internal unresolved token"
    );
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.from_id() == &app_id.as_node_id()
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                && e.evidence().first().is_some_and(|ev| ev.span.line() == 16)
        }),
        "dynamic sourceSet on line 16 must stay Unresolved DynamicContextMutation"
    );

    // 4. Compound rich version constraint preserved; mixed ref+prefer rejected!
    let cat = files[1].facts.gradle.as_ref().unwrap().catalog.as_ref().unwrap();
    assert_eq!(
        cat.versions.get("shared").map(String::as_str),
        Some("strictly [1.0,2.0), prefer 1.5"),
        "compound rich version constraint must preserve all fields"
    );
    assert!(!cat.versions.contains_key("mixed"), "ref mixed with other constraint keys must be rejected");
}

#[test]
fn turn19_dynamic_ss_baseline_profile_malformed_module_and_coord_suffixes() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Turn19\"\ninclude(\":app\", \":bench\")\n",
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            r#"
[libraries]
bad_mod = { module = 123, group = "org.demo", name = "core", version = "1.0" }
both = { module = "org.demo:a", group = "org.demo", name = "b", version = "1.0" }
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
kotlin {
    sourceSets {
        getByName(dynamicSet) {
            dependencies {
                "baselineProfile"(project(":bench"))
            }
        }
    }
}
dependencies {
    implementation("org.demo:core:1.2:tests")
    implementation("org.demo:core:1.2@aar")
}
"#,
        ),
        parse_file("bench/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, _ctx) = run_resolve(&files, &inv);
    let app_id = ModuleId::new(&BuildId::root(), ":app");

    // 1. `"baselineProfile"` inside dynamic `getByName(dynamicSet)` preserves target `:bench`
    //    AND emits Unresolved DynamicContextMutation (without leaking internal `?unresolved` token)!
    let bench_id = ModuleId::new(&BuildId::root(), ":bench");
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "profile_producer"
                && e.from_id() == &app_id.as_node_id()
                && e.to_id() == &bench_id.as_node_id()
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                && e.evidence().first().is_some_and(|ev| ev.span.line() == 6)
        }),
        "baselineProfile inside unresolved sourceSet must preserve target :bench as Unresolved DynamicContextMutation"
    );
    assert!(
        !serde_json::to_string(&out).unwrap().contains("?unresolved"),
        "internal `?unresolved` handoff token MUST NOT leak into public DomainOutput"
    );

    // 2. Non-string `module = 123` (and mixed module+group/name) MUST NOT fall back to group/name!
    let cat = files[1].facts.gradle.as_ref().unwrap().catalog.as_ref().unwrap();
    assert!(!cat.libraries.contains_key("bad.mod"), "malformed module=123 must not fall back to group/name");
    assert!(!cat.libraries.contains_key("both"), "module combined with group/name must be rejected");

    // 3. Classifier (`:tests`) and extension (`@aar`) suffixes MUST NOT become InlineLiteral versions!
    let app_deps = &files[2].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    for line in [12u32, 13] {
        assert!(
            matches!(
                &app_deps.iter().find(|d| d.span.line() == line).unwrap().target_kind,
                crate::model::gradle::GradleRawTargetKind::Unresolved { .. }
            ),
            "coordinate with classifier/extension suffix on line {line} must be Unresolved"
        );
    }
}

#[test]
fn turn20_cross_build_ambiguous_plugin_multiline_coord_and_no_public_unresolved_token() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn20"
pluginManagement {
    includeBuild("build-a")
    includeBuild("build-b")
}
include(":app", ":core")
"#,
        ),
        parse_file("build-a/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-a\"\n"),
        parse_file(
            "build-a/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("dup1") {
            id = "demo.library"
            implementationClass = "com.example.Impl1"
        }
        register("dup2") {
            id = "demo.library"
            implementationClass = "com.example.Impl2"
        }
    }
}
"#,
        ),
        parse_file("build-b/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-b\"\n"),
        parse_file(
            "build-b/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("single") {
            id = "demo.library"
            implementationClass = "com.example.GoodPlugin"
        }
    }
}
"#,
        ),
        parse_file(
            "build-b/src/main/kotlin/GoodPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class GoodPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    id("demo.library")
}
dependencies {
    implementation("""org.demo:core:1.2""")
}
kotlin {
    sourceSets {
        getByName(dynamicSet) {
            dependencies {
                implementation(project(":core"))
            }
        }
    }
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_id = ModuleId::new(&BuildId::root(), ":app");

    // 1. Ambiguous `demo.library` inside build-a MUST block exact selection of build-b!
    assert!(
        !ctx.dep_edges.iter().any(|e| {
            e.owning_project == app_id
                && e.origin == DepOrigin::ConventionPlugin { plugin_id: "demo.library".to_string() }
        }),
        "ambiguous registration in build-a must prevent expanding build-b's demo.library"
    );
    assert!(
        out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::AmbiguousBinding && d.message_key == "ambiguous_visible_plugin"),
        "expected ambiguous_visible_plugin diagnostic"
    );

    // 3. Raw triple-quoted external coordinate parsed cleanly!
    let app_deps = &files[6].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert!(
        matches!(
            &app_deps.iter().find(|d| d.span.line() == 6).unwrap().target_kind,
            crate::model::gradle::GradleRawTargetKind::ExternalCoord { group, artifact, version }
                if group == "org.demo" && artifact == "core" && version.as_deref() == Some("1.2")
        ),
        "triple-quoted external coord must parse cleanly: {:?}",
        app_deps.iter().find(|d| d.span.line() == 6)
    );

    // 4. Internal `?unresolved` token MUST NOT appear raw OR percent-encoded anywhere in DomainOutput!
    let out_json = serde_json::to_string(&out).unwrap();
    for tok in ["?unresolved", "%3Funresolved", "%253Funresolved"] {
        assert!(!out_json.contains(tok), "internal token `{tok}` leaked into DomainOutput: {out_json}");
    }
}

#[test]
fn turn21_cross_build_ambiguous_constant_and_java_comment_modifier() {
    // 2. Java mutable field with `/* final */` comment MUST NOT be extracted as a plugin constant!
    let java_const = parse_file(
        "build-logic/src/main/java/PluginIds.java",
        ParserKind::Java,
        "class PluginIds { public static /* final */ String library = \"demo.library\"; }\n",
    );
    assert!(
        java_const.facts.gradle.as_ref().is_none_or(|g| g.plugin_source.is_none()),
        "mutable Java field with /* final */ comment MUST NOT be extracted as plugin constant"
    );

    // 1. Conflicting `PluginIds.library` inside build-a MUST block build-b's single candidate!
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn21"
pluginManagement {
    includeBuild("build-a")
    includeBuild("build-b")
}
include(":app", ":core")
"#,
        ),
        parse_file("build-a/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-a\"\n"),
        parse_file(
            "build-a/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("one") { id = "demo.one"; implementationClass = "com.example.P1" }
        register("two") { id = "demo.two"; implementationClass = "com.example.P2" }
    }
}
"#,
        ),
        parse_file(
            "build-a/src/main/kotlin/Consts1.kt",
            ParserKind::Kotlin,
            "object PluginIds {\n    const val library = \"demo.one\"\n}\n",
        ),
        parse_file(
            "build-a/src/main/kotlin/Consts2.kt",
            ParserKind::Kotlin,
            "object PluginIds {\n    const val library = \"demo.two\"\n}\n",
        ),
        parse_file("build-b/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-b\"\n"),
        parse_file(
            "build-b/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("three") { id = "demo.three"; implementationClass = "com.example.GoodPlugin" }
    }
}
"#,
        ),
        parse_file(
            "build-b/src/main/kotlin/Consts.kt",
            ParserKind::Kotlin,
            "object PluginIds {\n    const val library = \"demo.three\"\n}\n",
        ),
        parse_file(
            "build-b/src/main/kotlin/GoodPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class GoodPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id),
        "ambiguous constant in build-a must prevent expanding build-b's PluginIds.library"
    );
    assert!(
        out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::AmbiguousBinding && d.message_key == "unresolved_or_ambiguous_plugin_apply"),
        "expected AmbiguousBinding diagnostic for cross-build ambiguous constant"
    );
}

#[test]
fn turn22_unmatched_constant_digest_ambiguity_java_multi_decl_and_kotlin_raw_const() {
    // 2. Java comma-separated `static final String` declarators extract ALL entries!
    let java_multi = parse_file(
        "build-logic/src/main/java/PluginIds.java",
        ParserKind::Java,
        "class PluginIds { static final String first = \"demo.first\", second = \"demo.second\"; }\n",
    );
    let jpf = java_multi.facts.gradle.as_ref().unwrap().plugin_source.as_ref().unwrap();
    assert!(jpf.string_constants.contains_key("PluginIds.first"));
    assert!(jpf.string_constants.contains_key("PluginIds.second"));

    // 3. Kotlin triple-quoted `const val` extracted (digest only, zero plaintext)!
    let kt_raw = parse_file(
        "build-b/src/main/kotlin/RawConsts.kt",
        ParserKind::Kotlin,
        "object PluginIds {\n    const val library = \"\"\"demo.library\"\"\"\n}\n",
    );
    let kpf = kt_raw.facts.gradle.as_ref().unwrap().plugin_source.as_ref().unwrap();
    assert!(kpf.string_constants.contains_key("PluginIds.library"));
    assert!(!serde_json::to_string(&kt_raw).unwrap().contains("demo.library"));

    // 1. Unmatched external constant digest in build-a MUST block registered build-b constant!
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
rootProject.name = "Turn22"
pluginManagement {
    includeBuild("build-a")
    includeBuild("build-b")
}
include(":app", ":core")
"#,
        ),
        parse_file("build-a/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-a\"\n"),
        parse_file(
            "build-a/src/main/kotlin/Consts.kt",
            ParserKind::Kotlin,
            "object PluginIds {\n    const val library = \"external.library\"\n}\n",
        ),
        parse_file("build-b/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-b\"\n"),
        parse_file(
            "build-b/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("lib") { id = "demo.library"; implementationClass = "com.example.GoodPlugin" }
    }
}
"#,
        ),
        kt_raw,
        parse_file(
            "build-b/src/main/kotlin/GoodPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class GoodPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply { add("implementation", project(":core")) }
    }
}
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_id = ModuleId::new(&BuildId::root(), ":app");
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_id),
        "unmatched constant digest in build-a MUST prevent expanding build-b's PluginIds.library"
    );
    assert!(
        out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::AmbiguousBinding && d.message_key == "unresolved_or_ambiguous_plugin_apply"),
        "expected AmbiguousBinding diagnostic for unmatched competing constant digest"
    );
}

#[test]
fn turn23_qualified_plugin_constants_import_disambiguation_and_bounded_guard_summary() {
    // 2. Huge 10,000-char ASCII identifier in a guard MUST be truncated cleanly to <= 63 bytes!
    let huge_ident = "a".repeat(10_000);
    let huge_file = parse_file(
        "huge/build.gradle.kts",
        ParserKind::GradleKts,
        &format!("dependencies {{\n    if ({huge_ident}) {{\n        implementation(project(\":core\"))\n    }}\n}}\n"),
    );
    let hdep = &huge_file.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies[0];
    assert!(hdep.guards[0].summary.len() <= 63, "guard summary exceeded bound: {}", hdep.guards[0].summary.len());
    assert!(hdep.guards[0].summary.ends_with("..."));

    // 1. Two packaged `PluginIds` objects in same build: explicit `import first.PluginIds` resolves
    //    `demo.first`, fully qualified `second.PluginIds.library` resolves `demo.second`, and
    //    invalid-package constants are NOT indexed as unqualified!
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Turn23\"\npluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app-imp\", \":app-fq\", \":app-ambig\", \":first\", \":second\")\n",
        ),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "rootProject.name = \"build-logic\"\n"),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
gradlePlugin {
    plugins {
        register("first") { id = "demo.first"; implementationClass = "com.example.FirstPlugin" }
        register("second") { id = "demo.second"; implementationClass = "com.example.SecondPlugin" }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/first/PluginIds.kt",
            ParserKind::Kotlin,
            "package first\nobject PluginIds {\n    const val library = \"demo.first\"\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/second/PluginIds.kt",
            ParserKind::Kotlin,
            "package second\nobject PluginIds {\n    const val library = \"demo.second\"\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/bad/BadPkgIds.kt",
            ParserKind::Kotlin,
            "package bad.`/private/host/pkgsecret`\nobject BadIds {\n    const val leak = \"demo.first\"\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/FirstPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass FirstPlugin : Plugin<Project> {\n    override fun apply(target: Project) {\n        target.dependencies.apply { add(\"implementation\", project(\":first\")) }\n    }\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/SecondPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass SecondPlugin : Plugin<Project> {\n    override fun apply(target: Project) {\n        target.dependencies.apply { add(\"implementation\", project(\":second\")) }\n    }\n}\n",
        ),
        parse_file(
            "app-imp/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.PluginIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-fq/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(second.PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-ambig/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("second/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_imp = ModuleId::new(&BuildId::root(), ":app-imp");
    let app_fq = ModuleId::new(&BuildId::root(), ":app-fq");
    let app_ambig = ModuleId::new(&BuildId::root(), ":app-ambig");
    let first_id = ModuleId::new(&BuildId::root(), ":first");
    let second_id = ModuleId::new(&BuildId::root(), ":second");

    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_imp && e.target_project == first_id),
        "explicit `import first.PluginIds` must resolve `demo.first`"
    );
    assert!(
        ctx.dep_edges.iter().any(|e| e.owning_project == app_fq && e.target_project == second_id),
        "fully qualified `second.PluginIds.library` must resolve `demo.second`"
    );
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_ambig),
        "unqualified `PluginIds.library` with two conflicting packages MUST stay ambiguous"
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::AmbiguousBinding
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-ambig/build.gradle.kts")
        }),
        "expected AmbiguousBinding diagnostic on app-ambig/build.gradle.kts, got: {:?}",
        out.diagnostics
    );
    assert!(
        files[5].facts.gradle.as_ref().is_none_or(|g| g.plugin_source.is_none()),
        "constants inside invalid Kotlin package MUST NOT acquire unqualified identity"
    );
}

#[test]
fn turn24_qualified_fail_closed_commented_import_conflicting_import_and_when_guard_bound() {
    // 1. Explicitly qualified `import first.PluginIds; id(PluginIds.library)` must NOT suffix-match
    //    `unrelated.first.PluginIds.library`.
    // 2. Commented import `import first./* selected */PluginIds` must NOT be discarded as wildcard.
    // 3. Conflicting `import first.PluginIds; import second.PluginIds` must emit AmbiguousBinding
    //    and NOT resolve to `second.PluginIds.library`.
    // 4. Oversized `when` guard summary must stay <= 63 bytes INCLUDING the `"when:"` prefix.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
pluginManagement { includeBuild("build-logic") }
include(":app-fail-closed", ":app-ok", ":first")
"#,
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins { `kotlin-dsl` }
gradlePlugin {
    plugins {
        register("first") {
            id = "demo.first"
            implementationClass = "com.example.FirstPlugin"
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/FirstPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class FirstPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply {
            add("implementation", project(":first"))
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/PluginIds.kt",
            ParserKind::Kotlin,
            "package unrelated.first\nobject PluginIds {\n    const val library = \"demo.first\"\n}\n",
        ),
        parse_file(
            "app-fail-closed/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.PluginIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-ok/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(unrelated.first.PluginIds.library)\n}\n",
        ),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_fc = ModuleId::new(&BuildId::root(), ":app-fail-closed");
    let app_ok = ModuleId::new(&BuildId::root(), ":app-ok");
    let first_id_fc = ModuleId::new(&BuildId::root(), ":first");
    assert!(
        ctx.dep_edges
            .iter()
            .any(|e| e.owning_project == app_ok && e.target_project == first_id_fc),
        "positive control `unrelated.first.PluginIds.library` must resolve `demo.first`"
    );
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_fc),
        "qualified `first.PluginIds.library` MUST NOT suffix-match `unrelated.first.PluginIds.library`"
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::UnresolvedSymbol
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-fail-closed/build.gradle.kts")
        }),
        "expected UnresolvedSymbol on app-fail-closed/build.gradle.kts, got: {:?}",
        out.diagnostics
    );

    // Cases 2 & 3: commented valid import + conflicting explicit imports
    let files2 = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
pluginManagement { includeBuild("build-logic") }
include(":app-comment", ":app-conflict", ":first", ":second")
"#,
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins { `kotlin-dsl` }
gradlePlugin {
    plugins {
        register("first") {
            id = "demo.first"
            implementationClass = "com.example.FirstPlugin"
        }
        register("second") {
            id = "demo.second"
            implementationClass = "com.example.SecondPlugin"
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/FirstPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class FirstPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply {
            add("implementation", project(":first"))
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/SecondPlugin.kt",
            ParserKind::Kotlin,
            r#"
package com.example
import org.gradle.api.Plugin
import org.gradle.api.Project
class SecondPlugin : Plugin<Project> {
    override fun apply(target: Project) {
        target.dependencies.apply {
            add("implementation", project(":second"))
        }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/first/PluginIds.kt",
            ParserKind::Kotlin,
            "package first\nobject PluginIds {\n    const val library = \"demo.first\"\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/second/PluginIds.kt",
            ParserKind::Kotlin,
            "package second\nobject PluginIds {\n    const val library = \"demo.second\"\n}\n",
        ),
        parse_file(
            "app-comment/build.gradle.kts",
            ParserKind::GradleKts,
            "import first./* selected */PluginIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-conflict/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.PluginIds\nimport second.PluginIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("second/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv2 = inv_from_files(&files2);
    let (_out2, ctx2) = run_resolve(&files2, &inv2);
    let app_comment = ModuleId::new(&BuildId::root(), ":app-comment");
    let app_conflict = ModuleId::new(&BuildId::root(), ":app-conflict");
    let first_id = ModuleId::new(&BuildId::root(), ":first");
    assert!(
        ctx2.dep_edges
            .iter()
            .any(|e| e.owning_project == app_comment && e.target_project == first_id),
        "commented import `import first./* selected */PluginIds` must resolve `demo.first`"
    );
    assert!(
        !ctx2.dep_edges.iter().any(|e| e.owning_project == app_conflict),
        "conflicting explicit imports MUST NOT resolve to `second.PluginIds.library`"
    );
    assert!(
        files2[8]
            .file_diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::AmbiguousBinding && d.message_key == "ambiguous_plugin_import"),
        "expected AmbiguousBinding diagnostic for conflicting imports, got: {:?}",
        files2[8].file_diagnostics
    );

    // Case 4: oversized `when` guard summary capped at <= 63 bytes including `"when:"` prefix
    let long_ident = "a".repeat(10_000);
    let kts_src = format!(
        "dependencies {{\n    when ({long_ident}) {{\n        {long_ident} -> implementation(project(\":first\"))\n    }}\n}}\n"
    );
    let parsed_kts = parse_file("app/build.gradle.kts", ParserKind::GradleKts, &kts_src);
    let bf = parsed_kts
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.build_file.as_ref())
        .expect("build_file facts");
    let dep = bf.dependencies.first().expect("guarded dependency");
    let guard_summary = &dep.guards.first().expect("when guard").summary;
    assert!(
        guard_summary.starts_with("when:") && guard_summary.len() <= 63,
        "when guard summary must start with `when:` and be <= 63 bytes, got len={}: {guard_summary}",
        guard_summary.len()
    );
    let settings_src = format!(
        "when ({long_ident}) {{\n    {long_ident} -> includeBuild(\"build-logic\")\n}}\n"
    );
    let parsed_settings = parse_file("settings.gradle.kts", ParserKind::GradleKts, &settings_src);
    let sf = parsed_settings
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.settings.as_ref())
        .expect("settings facts");
    let inc_guard = &sf
        .build_inclusions
        .first()
        .expect("guarded includeBuild")
        .guards
        .first()
        .expect("when guard")
        .summary;
    assert!(
        inc_guard.starts_with("when:") && inc_guard.len() <= 63,
        "settings when guard summary must start with `when:` and be <= 63 bytes, got len={}: {inc_guard}",
        inc_guard.len()
    );
}

#[test]
fn turn25_rejected_import_alias_and_nested_object_boundary() {
    // 1. `import first.PluginIds as \`first-ids\`` must NOT fall back to unaliased `PluginIds`,
    //    so a subsequent `import second.PluginIds` resolves cleanly to `demo.second`.
    // 2. Alone, `import first.PluginIds as \`first-ids\`` must NOT bind `PluginIds`.
    // 3. Nested `object Outer { object PluginIds { const val library = "demo.nested" } }` must NOT
    //    strip `Outer` to satisfy an unimported `id(PluginIds.library)` (only `Outer.PluginIds.library`).
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
pluginManagement { includeBuild("build-logic") }
include(":app-second", ":app-nested-fail", ":app-nested-ok", ":first", ":second", ":nested")
"#,
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins { `kotlin-dsl` }
gradlePlugin {
    plugins {
        register("first") { id = "demo.first"; implementationClass = "com.example.FirstPlugin" }
        register("second") { id = "demo.second"; implementationClass = "com.example.SecondPlugin" }
        register("nested") { id = "demo.nested"; implementationClass = "com.example.NestedPlugin" }
    }
}
"#,
        ),
        parse_file(
            "build-logic/src/main/kotlin/FirstPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass FirstPlugin : Plugin<Project> { override fun apply(target: Project) { target.dependencies.apply { add(\"implementation\", project(\":first\")) } } }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/SecondPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass SecondPlugin : Plugin<Project> { override fun apply(target: Project) { target.dependencies.apply { add(\"implementation\", project(\":second\")) } } }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/NestedPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass NestedPlugin : Plugin<Project> { override fun apply(target: Project) { target.dependencies.apply { add(\"implementation\", project(\":nested\")) } } }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/first/PluginIds.kt",
            ParserKind::Kotlin,
            "package first\nobject PluginIds { const val library = \"demo.first\" }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/second/PluginIds.kt",
            ParserKind::Kotlin,
            "package second\nobject PluginIds { const val library = \"demo.second\" }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/nested/Outer.kt",
            ParserKind::Kotlin,
            "package nested\nobject Outer {\n    object NestedIds {\n        const val library = \"demo.nested\"\n    }\n}\n",
        ),
        parse_file(
            "app-second/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.PluginIds as `first-ids`\nimport second.PluginIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-nested-fail/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(NestedIds.library)\n}\n",
        ),
        parse_file(
            "app-nested-ok/build.gradle.kts",
            ParserKind::GradleKts,
            "import nested.Outer\nplugins {\n    id(Outer.NestedIds.library)\n}\n",
        ),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("second/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("nested/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_second = ModuleId::new(&BuildId::root(), ":app-second");
    let app_nested_fail = ModuleId::new(&BuildId::root(), ":app-nested-fail");
    let app_nested_ok = ModuleId::new(&BuildId::root(), ":app-nested-ok");
    let second_id = ModuleId::new(&BuildId::root(), ":second");
    let nested_id = ModuleId::new(&BuildId::root(), ":nested");

    assert!(
        ctx.dep_edges
            .iter()
            .any(|e| e.owning_project == app_second && e.target_project == second_id),
        "rejected alias `as \\`first-ids\\`` must NOT pollute unaliased `PluginIds`; diags={:?}",
        out.diagnostics
    );
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_nested_fail),
        "nested `Outer.NestedIds.library` MUST NOT resolve via stripped `NestedIds.library`"
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::UnresolvedSymbol
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-nested-fail/build.gradle.kts")
        }),
        "expected UnresolvedSymbol on app-nested-fail/build.gradle.kts"
    );
    assert!(
        ctx.dep_edges
            .iter()
            .any(|e| e.owning_project == app_nested_ok && e.target_project == nested_id),
        "explicit `import nested.Outer; id(Outer.NestedIds.library)` must resolve `demo.nested`"
    );

    // Phase A contract check: nested Java/Kotlin constants never emit `@const_short:`,
    // while top-level packaged holders do.
    let nested_kt = files[8]
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.plugin_source.as_ref())
        .expect("nested kt plugin_source");
    assert!(
        nested_kt.string_constants.contains_key("nested.Outer.NestedIds.library")
            && !nested_kt.string_constants.contains_key("@const_short:NestedIds.library"),
        "nested Kotlin constant must NOT emit @const_short: {:?}",
        nested_kt.string_constants
    );
    let java_nested = parse_file(
        "build-logic/src/main/java/nested/Outer.java",
        ParserKind::Java,
        "package nested;\nclass Outer { static class NestedIds { static final String library = \"demo.nested\"; } }\n",
    );
    let jpf_nested = java_nested
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.plugin_source.as_ref())
        .expect("nested java plugin_source");
    assert!(
        jpf_nested.string_constants.contains_key("nested.Outer.NestedIds.library")
            && !jpf_nested.string_constants.contains_key("@const_short:NestedIds.library"),
        "nested Java constant must NOT emit @const_short: {:?}",
        jpf_nested.string_constants
    );
    let java_top = parse_file(
        "build-logic/src/main/java/first/TopIds.java",
        ParserKind::Java,
        "package first;\nclass TopIds { static final String library = \"demo.first\"; }\n",
    );
    let jpf_top = java_top
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.plugin_source.as_ref())
        .expect("top java plugin_source");
    assert!(
        jpf_top.string_constants.contains_key("first.TopIds.library")
            && jpf_top.string_constants.contains_key("@const_short:TopIds.library"),
        "top-level packaged Java constant must emit @const_short: {:?}",
        jpf_top.string_constants
    );

    // 4. Alias-only negative cases: neither a rejected alias (`as \`first-ids\``) nor a valid
    //    rename (`as FirstIds`) may revive the original name `PluginIds` via `@const_short:`.
    let alias_only_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app-rejected-only\", \":app-renamed-orig\", \":app-renamed-ok\", \":first\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\ngradlePlugin {\n    plugins {\n        register(\"first\") { id = \"demo.first\"; implementationClass = \"com.example.FirstPlugin\" }\n    }\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/FirstPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass FirstPlugin : Plugin<Project> { override fun apply(target: Project) { target.dependencies.apply { add(\"implementation\", project(\":first\")) } } }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/first/PluginIds.kt",
            ParserKind::Kotlin,
            "package first\nobject PluginIds { const val library = \"demo.first\" }\n",
        ),
        parse_file(
            "app-rejected-only/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.PluginIds as `first-ids`\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-renamed-orig/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.PluginIds as FirstIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-renamed-ok/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.PluginIds as FirstIds\nplugins {\n    id(FirstIds.library)\n}\n",
        ),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv_alias = inv_from_files(&alias_only_files);
    let (out_alias, ctx_alias) = run_resolve(&alias_only_files, &inv_alias);
    let app_rej = ModuleId::new(&BuildId::root(), ":app-rejected-only");
    let app_ren_orig = ModuleId::new(&BuildId::root(), ":app-renamed-orig");
    let app_ren_ok = ModuleId::new(&BuildId::root(), ":app-renamed-ok");
    let first_id_alias = ModuleId::new(&BuildId::root(), ":first");
    assert!(
        !ctx_alias.dep_edges.iter().any(|e| e.owning_project == app_rej),
        "rejected alias-only import must NOT revive `PluginIds` via shorthand"
    );
    assert!(
        !ctx_alias.dep_edges.iter().any(|e| e.owning_project == app_ren_orig),
        "renamed import `as FirstIds` must NOT revive original `PluginIds` via shorthand"
    );
    assert!(
        out_alias.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::UnresolvedSymbol
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-rejected-only/build.gradle.kts")
        }),
        "expected UnresolvedSymbol on app-rejected-only/build.gradle.kts"
    );
    assert!(
        out_alias.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::UnresolvedSymbol
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-renamed-orig/build.gradle.kts")
        }),
        "expected UnresolvedSymbol on app-renamed-orig/build.gradle.kts"
    );
    assert!(
        ctx_alias
            .dep_edges
            .iter()
            .any(|e| e.owning_project == app_ren_ok && e.target_project == first_id_alias),
        "valid alias `FirstIds.library` must resolve `demo.first`"
    );

    // 5. Deeply nested objects beyond MAX_OBJECT_NESTING_DEPTH (64) must not overflow stack
    //    and must flag `has_unresolved_effect`.
    let depth = 70usize;
    let mut deep_src = String::from("package deep\n");
    for i in 0..depth {
        deep_src.push_str(&format!("object O{i} {{\n"));
    }
    deep_src.push_str("const val library = \"demo.deep\"\n");
    for _ in 0..depth {
        deep_src.push_str("}\n");
    }
    let deep_parsed = parse_file(
        "build-logic/src/main/kotlin/deep/Deep.kt",
        ParserKind::Kotlin,
        &deep_src,
    );
    let deep_pf = deep_parsed
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.plugin_source.as_ref())
        .expect("deep object nesting beyond depth bound must preserve unresolved fact");
    assert!(
        deep_pf.has_unresolved_effect,
        "object nesting beyond depth bound must mark has_unresolved_effect"
    );
}

#[test]
fn turn27_unicode_import_target_java_depth_and_kotlin_conditional_bound() {
    // 1. Unsupported Unicode import target `import café.PluginIds` and `import café.PluginIds as SafeAlias`
    //    must block the validated local identifier (`PluginIds` / `SafeAlias`) without retaining `"café"`
    //    and MUST NOT fall back to `unrelated.PluginIds.library`.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app-unicode\", \":app-unicode-alias\", \":unrelated\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\ngradlePlugin {\n    plugins {\n        register(\"unrelated\") { id = \"demo.unrelated\"; implementationClass = \"com.example.UnrelatedPlugin\" }\n    }\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/UnrelatedPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass UnrelatedPlugin : Plugin<Project> { override fun apply(target: Project) { target.dependencies.apply { add(\"implementation\", project(\":unrelated\")) } } }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/unrelated/PluginIds.kt",
            ParserKind::Kotlin,
            "package unrelated\nobject PluginIds { const val library = \"demo.unrelated\" }\n",
        ),
        parse_file(
            "app-unicode/build.gradle.kts",
            ParserKind::GradleKts,
            "import café.PluginIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-unicode-alias/build.gradle.kts",
            ParserKind::GradleKts,
            "import café.PluginIds as SafeAlias\nplugins {\n    id(SafeAlias.library)\n}\n",
        ),
        parse_file("unrelated/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (_out, ctx) = run_resolve(&files, &inv);
    let app_u = ModuleId::new(&BuildId::root(), ":app-unicode");
    let app_ua = ModuleId::new(&BuildId::root(), ":app-unicode-alias");
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_u),
        "unsupported Unicode import target MUST NOT fall back to `unrelated.PluginIds.library`"
    );
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_ua),
        "aliased unsupported Unicode import target MUST stay blocked"
    );
    assert!(
        files[5]
            .file_diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::AmbiguousBinding && d.message_key == "ambiguous_plugin_import"),
        "expected blocked import diagnostic on app-unicode/build.gradle.kts, got: {:?}",
        files[5].file_diagnostics
    );
    assert!(
        files[6]
            .file_diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::AmbiguousBinding && d.message_key == "ambiguous_plugin_import"),
        "expected blocked import diagnostic on app-unicode-alias/build.gradle.kts, got: {:?}",
        files[6].file_diagnostics
    );

    // 2. Deeply nested Java classes (>64) stay iterative and mark has_unresolved_effect.
    let mut deep_java = String::from("package deep;\n");
    for i in 0..70 {
        deep_java.push_str(&format!("class C{i} {{\n"));
    }
    deep_java.push_str("static final String library = \"demo.deep\";\n");
    for _ in 0..70 {
        deep_java.push_str("}\n");
    }
    let dj = parse_file(
        "build-logic/src/main/java/deep/Deep.java",
        ParserKind::Java,
        &deep_java,
    );
    let dj_pf = dj
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.plugin_source.as_ref())
        .expect("deep java plugin_source");
    assert!(
        dj_pf.has_unresolved_effect,
        "deep Java class nesting beyond depth bound must mark has_unresolved_effect"
    );

    // 3. Deeply nested Kotlin conditionals inside dependencies { ... } (>64) emit conditional_nesting_limit.
    let mut deep_if = String::from("dependencies {\n");
    for i in 0..70 {
        deep_if.push_str(&format!("if (flag{i}) {{\n"));
    }
    deep_if.push_str("implementation(project(\":unrelated\"))\n");
    for _ in 0..70 {
        deep_if.push_str("}\n");
    }
    deep_if.push_str("}\n");
    let dk = parse_file("app-deep/build.gradle.kts", ParserKind::GradleKts, &deep_if);
    assert!(
        dk.file_diagnostics
            .iter()
            .any(|d| d.message_key == "conditional_nesting_limit"),
        "deep Kotlin conditionals must emit conditional_nesting_limit, got: {:?}",
        dk.file_diagnostics
    );
}

#[test]
fn turn28_unicode_wildcard_kmp_conditional_source_set_and_shared_depth_bounds() {
    // 1. Unsupported wildcard `import café.*` blocks unqualified shorthand fallback to
    //    `unrelated.PluginIds.library`, while explicit `import unrelated.PluginIds` still wins.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app-wc\", \":app-wc-explicit\", \":app-kmp\", \":core\", \":unrelated\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\ngradlePlugin {\n    plugins {\n        register(\"unrelated\") { id = \"demo.unrelated\"; implementationClass = \"com.example.UnrelatedPlugin\" }\n    }\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/UnrelatedPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass UnrelatedPlugin : Plugin<Project> { override fun apply(target: Project) { target.dependencies.apply { add(\"implementation\", project(\":unrelated\")) } } }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/unrelated/PluginIds.kt",
            ParserKind::Kotlin,
            "package unrelated\nobject PluginIds { const val library = \"demo.unrelated\" }\n",
        ),
        parse_file(
            "app-wc/build.gradle.kts",
            ParserKind::GradleKts,
            "import café.*\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-wc-explicit/build.gradle.kts",
            ParserKind::GradleKts,
            "import café.*\nimport unrelated.PluginIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-kmp/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
kotlin {
    sourceSets {
        getByName("commonMain") {
            if (enableFeature) {
                dependencies {
                    implementation(project(":core"))
                }
            }
        }
    }
}
"#,
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("unrelated/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_wc = ModuleId::new(&BuildId::root(), ":app-wc");
    let app_wc_exp = ModuleId::new(&BuildId::root(), ":app-wc-explicit");
    let unrelated_id = ModuleId::new(&BuildId::root(), ":unrelated");
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_wc),
        "unsupported wildcard `import café.*` MUST NOT resolve `unrelated.PluginIds.library`"
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::UnresolvedSymbol
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-wc/build.gradle.kts")
        }),
        "expected UnresolvedSymbol on app-wc/build.gradle.kts, got: {:?}",
        out.diagnostics
    );
    assert!(
        ctx.dep_edges
            .iter()
            .any(|e| e.owning_project == app_wc_exp && e.target_project == unrelated_id),
        "explicit import alongside unsupported wildcard must still resolve `demo.unrelated`"
    );

    // 2. Conditional dependency inside KMP sourceSets body preserves source set and guard.
    let kmp_bf = files[7]
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.build_file.as_ref())
        .expect("kmp build_file facts");
    let kmp_dep = kmp_bf.dependencies.first().expect("guarded KMP dependency");
    assert_eq!(kmp_dep.source_set.as_deref(), Some("commonMain"));
    assert!(!kmp_dep.guards.is_empty(), "KMP conditional dep must preserve guard");

    // 3. Shared conditional depth bound enforced across settings.gradle.kts, settings.gradle,
    //    includeBuild, build.gradle, and Kotlin convention Plugin<Project>.apply.
    let mut deep_settings_kts = String::new();
    for i in 0..70 {
        deep_settings_kts.push_str(&format!("if (f{i}) {{\n"));
    }
    deep_settings_kts.push_str("include(\":core\")\n");
    for _ in 0..70 {
        deep_settings_kts.push_str("}\n");
    }
    let sk = parse_file("settings.gradle.kts", ParserKind::GradleKts, &deep_settings_kts);
    assert!(
        sk.file_diagnostics
            .iter()
            .any(|d| d.message_key == "conditional_nesting_limit"),
        "deep settings.gradle.kts must emit conditional_nesting_limit"
    );

    let mut deep_inc = String::from("includeBuild(\"sub\") {\n");
    for i in 0..70 {
        deep_inc.push_str(&format!("if (f{i}) {{\n"));
    }
    deep_inc.push_str("name = \"sub-alt\"\n");
    for _ in 0..70 {
        deep_inc.push_str("}\n");
    }
    deep_inc.push_str("}\n");
    let sk_inc = parse_file("settings.gradle.kts", ParserKind::GradleKts, &deep_inc);
    assert!(
        sk_inc
            .file_diagnostics
            .iter()
            .any(|d| d.message_key == "substitution_nesting_limit"),
        "deep includeBuild block must emit substitution_nesting_limit"
    );
    let sk_inc_fact = sk_inc
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.settings.as_ref())
        .and_then(|s| s.build_inclusions.first())
        .expect("includeBuild fact");
    assert_eq!(
        sk_inc_fact.explicit_name.as_deref(),
        Some(""),
        "truncated includeBuild must invalidate explicit_name to sentinel empty string"
    );

    let mut deep_groovy_settings = String::new();
    for i in 0..70 {
        deep_groovy_settings.push_str(&format!("if (f{i}) {{\n"));
    }
    deep_groovy_settings.push_str("include ':core'\n");
    for _ in 0..70 {
        deep_groovy_settings.push_str("}\n");
    }
    let sg = parse_file("settings.gradle", ParserKind::GradleGroovy, &deep_groovy_settings);
    assert!(
        sg.file_diagnostics
            .iter()
            .any(|d| d.message_key == "conditional_nesting_limit"),
        "deep settings.gradle must emit conditional_nesting_limit"
    );

    let mut deep_groovy_build = String::from("dependencies {\n");
    for i in 0..70 {
        deep_groovy_build.push_str(&format!("if (f{i}) {{\n"));
    }
    deep_groovy_build.push_str("implementation project(':core')\n");
    for _ in 0..70 {
        deep_groovy_build.push_str("}\n");
    }
    deep_groovy_build.push_str("}\n");
    let bg = parse_file("app/build.gradle", ParserKind::GradleGroovy, &deep_groovy_build);
    assert!(
        bg.file_diagnostics
            .iter()
            .any(|d| d.message_key == "conditional_nesting_limit"),
        "deep build.gradle must emit conditional_nesting_limit"
    );

    let mut deep_plugin = String::from(
        "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass DeepPlugin : Plugin<Project> {\noverride fun apply(target: Project) {\n",
    );
    for i in 0..70 {
        deep_plugin.push_str(&format!("if (f{i}) {{\n"));
    }
    deep_plugin.push_str("target.dependencies.apply { add(\"implementation\", project(\":core\")) }\n");
    for _ in 0..70 {
        deep_plugin.push_str("}\n");
    }
    deep_plugin.push_str("}\n}\n");
    let dp = parse_file(
        "build-logic/src/main/kotlin/DeepPlugin.kt",
        ParserKind::Kotlin,
        &deep_plugin,
    );
    let dp_pf = dp
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.plugin_source.as_ref())
        .expect("deep plugin source");
    assert!(
        dp_pf.has_unresolved_effect,
        "deep convention plugin apply() conditionals must mark has_unresolved_effect"
    );
}

#[test]
fn turn29_ascii_wildcard_truncated_substitution_and_dsl_container_bounds() {
    // 1. Valid ASCII wildcard `import first.*` must NOT allow shorthand fallback to
    //    `unrelated.PluginIds.library`; explicit import alongside it still wins.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app-wc-ascii\", \":app-wc-ascii-exp\", \":unrelated\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\ngradlePlugin {\n    plugins {\n        register(\"unrelated\") { id = \"demo.unrelated\"; implementationClass = \"com.example.UnrelatedPlugin\" }\n    }\n}\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/UnrelatedPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass UnrelatedPlugin : Plugin<Project> { override fun apply(target: Project) { target.dependencies.apply { add(\"implementation\", project(\":unrelated\")) } } }\n",
        ),
        parse_file(
            "build-logic/src/main/kotlin/unrelated/PluginIds.kt",
            ParserKind::Kotlin,
            "package unrelated\nobject PluginIds { const val library = \"demo.unrelated\" }\n",
        ),
        parse_file(
            "app-wc-ascii/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.*\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file(
            "app-wc-ascii-exp/build.gradle.kts",
            ParserKind::GradleKts,
            "import first.*\nimport unrelated.PluginIds\nplugins {\n    id(PluginIds.library)\n}\n",
        ),
        parse_file("unrelated/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    let app_wc = ModuleId::new(&BuildId::root(), ":app-wc-ascii");
    let app_exp = ModuleId::new(&BuildId::root(), ":app-wc-ascii-exp");
    let unrelated_id = ModuleId::new(&BuildId::root(), ":unrelated");
    assert!(
        !ctx.dep_edges.iter().any(|e| e.owning_project == app_wc),
        "ASCII wildcard `import first.*` MUST NOT resolve `unrelated.PluginIds.library`"
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::UnresolvedSymbol
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-wc-ascii/build.gradle.kts")
        }),
        "expected UnresolvedSymbol on app-wc-ascii/build.gradle.kts"
    );
    assert!(
        ctx.dep_edges
            .iter()
            .any(|e| e.owning_project == app_exp && e.target_project == unrelated_id),
        "explicit import alongside ASCII wildcard must still resolve `demo.unrelated`"
    );

    // 2. Truncated includeBuild strictly inside dependencySubstitution must preserve earlier
    //    `name = "kept-name"` (since dependencySubstitution does not affect name) AND prevent the
    //    surviving unconditional substitution from resolving authoritatively (`Knowledge::Derived`).
    let mut trunc_settings = String::from(
        "include(\":app\")\nincludeBuild(\"sub\") {\nname = \"kept-name\"\ndependencySubstitution {\nsubstitute(module(\"org.demo:core\")).using(project(\":first\"))\n",
    );
    for i in 0..70 {
        trunc_settings.push_str(&format!("if (f{i}) {{\n"));
    }
    trunc_settings.push_str("substitute(module(\"org.demo:core\")).using(project(\":second\"))\n");
    for _ in 0..70 {
        trunc_settings.push_str("}\n");
    }
    trunc_settings.push_str("}\n}\n");
    let sfiles = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, &trunc_settings),
        parse_file(
            "sub/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"sub\"\ninclude(\":first\", \":second\")\n",
        ),
        parse_file("sub/first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("sub/second/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("direct/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(\"org.demo:core:1.0.0\")\n    implementation(project(\":direct\"))\n}\n",
        ),
    ];
    // Include `:direct` alongside `:app`
    let mut sfiles = sfiles;
    sfiles[0] = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        &trunc_settings.replace("include(\":app\")", "include(\":app\", \":direct\")"),
    );
    let sinv = inv_from_files(&sfiles);
    let (sout, sctx) = run_resolve(&sfiles, &sinv);
    let app_mod = ModuleId::new(&BuildId::root(), ":app");
    let direct_mod = ModuleId::new(&BuildId::root(), ":direct");
    assert!(
        sctx.dep_edges
            .iter()
            .any(|e| e.owning_project == app_mod && e.target_project == direct_mod),
        "substitution-only truncation MUST preserve unrelated direct project dependency :app -> :direct"
    );
    assert!(
        sfiles[0]
            .facts
            .gradle
            .as_ref()
            .and_then(|g| g.settings.as_ref())
            .and_then(|s| s.build_inclusions.first())
            .is_some_and(|inc| inc.explicit_name.as_deref() == Some("kept-name")),
        "truncation strictly inside dependencySubstitution must preserve unconditional `name = \"kept-name\"`"
    );
    assert!(
        sout.diagnostics
            .iter()
            .any(|d| d.message_key == "incomplete_substitution_inventory"),
        "expected incomplete_substitution_inventory diagnostic"
    );
    assert!(
        !sctx.dep_edges.iter().any(|e| e.owning_project == app_mod && e.target_project != direct_mod),
        "truncated substitution inventory must NOT promote surviving rule to resolved dep edge: {:?}",
        sctx.dep_edges
    );
    assert!(
        sout.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
        }),
        "expected exact AmbiguousBinding unresolved edge for incomplete substitution inventory"
    );

    // 3. Deeply nested `with(target)` containers inside convention plugin apply() stay bounded.
    let mut deep_with = String::from(
        "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass DeepWithPlugin : Plugin<Project> {\noverride fun apply(target: Project) {\n",
    );
    for _ in 0..70 {
        deep_with.push_str("with(target) {\n");
    }
    deep_with.push_str("dependencies { add(\"implementation\", project(\":first\")) }\n");
    for _ in 0..70 {
        deep_with.push_str("}\n");
    }
    deep_with.push_str("}\n}\n");
    let dw = parse_file(
        "build-logic/src/main/kotlin/DeepWithPlugin.kt",
        ParserKind::Kotlin,
        &deep_with,
    );
    let dw_pf = dw
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.plugin_source.as_ref())
        .expect("deep with plugin source");
    assert!(
        dw_pf.has_unresolved_effect,
        "deeply nested with(target) blocks must mark has_unresolved_effect"
    );

    // 4. Deeply nested dependencySubstitution blocks stay bounded and invalidate explicit_name.
    let mut deep_ds = String::from("includeBuild(\"sub\") {\n");
    for _ in 0..70 {
        deep_ds.push_str("dependencySubstitution {\n");
    }
    deep_ds.push_str("substitute(module(\"org.demo:core\")).using(project(\":first\"))\n");
    for _ in 0..70 {
        deep_ds.push_str("}\n");
    }
    deep_ds.push_str("}\n");
    let ds = parse_file("settings.gradle.kts", ParserKind::GradleKts, &deep_ds);
    assert!(
        ds.file_diagnostics
            .iter()
            .any(|d| d.message_key == "substitution_nesting_limit"),
        "deeply nested dependencySubstitution blocks must emit substitution_nesting_limit"
    );
    assert!(
        ds.facts
            .gradle
            .as_ref()
            .and_then(|g| g.settings.as_ref())
            .and_then(|s| s.build_inclusions.first())
            .is_some_and(|inc| inc.explicit_name.as_deref() == Some("sub") || inc.explicit_name.is_none()),
        "truncation strictly inside dependencySubstitution must not clobber explicit_name"
    );
}

#[test]
fn turn30_top_level_truncation_dynamic_selector_name_recovery_and_dsl_bounds() {
    // 1. Top-level settings truncation propagates incomplete substitution inventory and module
    //    identity uncertainty into Phase B even when no truncated `includeBuild` was reached.
    let mut top_trunc = String::from(
        "include(\":app\")\nincludeBuild(\"first\") {\ndependencySubstitution {\nsubstitute(module(\"org.demo:core\")).using(project(\":lib\"))\n}\n}\n",
    );
    for i in 0..70 {
        top_trunc.push_str(&format!("if (f{i}) {{\n"));
    }
    top_trunc.push_str(
        "includeBuild(\"second\") {\ndependencySubstitution {\nsubstitute(module(\"org.demo:core\")).using(project(\":lib\"))\n}\n}\n",
    );
    for _ in 0..70 {
        top_trunc.push_str("}\n");
    }
    let tfiles = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, &top_trunc),
        parse_file(
            "first/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"first\"\ninclude(\":lib\")\n",
        ),
        parse_file("first/lib/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(\"org.demo:core:1.0.0\")\n}\n",
        ),
    ];
    let tinv = inv_from_files(&tfiles);
    let (tout, tctx) = run_resolve(&tfiles, &tinv);
    assert!(
        tout.diagnostics
            .iter()
            .any(|d| d.message_key == "incomplete_substitution_inventory"),
        "top-level settings truncation must emit incomplete_substitution_inventory"
    );
    assert!(
        tctx.dep_edges.is_empty(),
        "top-level settings truncation must NOT promote surviving substitution to resolved edge"
    );
    assert!(
        tout.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
        }),
        "expected DynamicContextMutation unresolved edge after top-level settings truncation"
    );

    // 2. Dynamic substitution selector (`substitute(module(selectedCoordinate))`) invalidates
    //    uniqueness for surviving literal rules.
    let dfiles = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            r#"
include(":app")
includeBuild("sub") {
    dependencySubstitution {
        substitute(module("org.demo:core")).using(project(":first"))
        substitute(module(selectedCoordinate)).using(project(":second"))
    }
}
"#,
        ),
        parse_file(
            "sub/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"sub\"\ninclude(\":first\", \":second\")\n",
        ),
        parse_file("sub/first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("sub/second/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(\"org.demo:core:1.0.0\")\n}\n",
        ),
    ];
    let dinv = inv_from_files(&dfiles);
    let (dout, dctx) = run_resolve(&dfiles, &dinv);
    assert!(
        dctx.dep_edges.is_empty(),
        "dynamic substitution selector must NOT allow literal rule to resolve authoritatively"
    );
    assert!(
        dout.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
        }),
        "expected AmbiguousBinding unresolved edge when dynamic substitution selector is present"
    );

    // 3. Subsequent unconditional `name = "final-name"` recovers after name-context truncation.
    let mut recover = String::from("includeBuild(\"sub\") {\n");
    for i in 0..70 {
        recover.push_str(&format!("if (f{i}) {{\n"));
    }
    recover.push_str("name = \"hidden\"\n");
    for _ in 0..70 {
        recover.push_str("}\n");
    }
    recover.push_str("name = \"final-name\"\n}\n");
    let rf = parse_file("settings.gradle.kts", ParserKind::GradleKts, &recover);
    assert_eq!(
        rf.facts
            .gradle
            .as_ref()
            .and_then(|g| g.settings.as_ref())
            .and_then(|s| s.build_inclusions.first())
            .and_then(|inc| inc.explicit_name.as_deref()),
        Some("final-name"),
        "later unconditional `name = \"final-name\"` must recover after truncation"
    );

    // 4. Deeply nested dependencyResolutionManagement & gradlePlugin.plugins stay bounded.
    let mut deep_drm = String::new();
    for _ in 0..70 {
        deep_drm.push_str("dependencyResolutionManagement {\n");
    }
    deep_drm.push_str("include(\":app\")\n");
    for _ in 0..70 {
        deep_drm.push_str("}\n");
    }
    let drm_f = parse_file("settings.gradle.kts", ParserKind::GradleKts, &deep_drm);
    assert!(
        drm_f
            .file_diagnostics
            .iter()
            .any(|d| d.message_key == "conditional_nesting_limit"),
        "deep dependencyResolutionManagement must emit conditional_nesting_limit"
    );

    let mut deep_gp = String::from("gradlePlugin {\n");
    for _ in 0..70 {
        deep_gp.push_str("plugins {\n");
    }
    deep_gp.push_str("register(\"x\") { id = \"demo.x\"; implementationClass = \"XPlugin\" }\n");
    for _ in 0..70 {
        deep_gp.push_str("}\n");
    }
    deep_gp.push_str("}\n");
    let gp_f = parse_file("build-logic/build.gradle.kts", ParserKind::GradleKts, &deep_gp);
    assert!(
        gp_f.file_diagnostics
            .iter()
            .any(|d| d.message_key == "gradle_plugin_registration_incomplete"),
        "deep gradlePlugin.plugins nesting must emit gradle_plugin_registration_incomplete"
    );
}

#[test]
fn turn31_uncertain_plugin_descriptor_and_nested_when_in_if_branch() {
    // 1. Plugin build with truncated conditional `project(":logic").projectDir` must NOT
    //    produce authoritative convention-plugin edges from original `logic/src/main/kotlin`.
    let mut plugin_settings = String::from("rootProject.name = \"build-logic\"\ninclude(\":logic\")\n");
    for i in 0..70 {
        plugin_settings.push_str(&format!("if (f{i}) {{\n"));
    }
    plugin_settings.push_str("project(\":logic\").projectDir = file(\"logic-alt\")\n");
    for _ in 0..70 {
        plugin_settings.push_str("}\n");
    }
    let pfiles = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            &plugin_settings,
        ),
        parse_file("build-logic/logic/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "build-logic/logic/src/main/kotlin/demo.conv.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(project(\":core\"))\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(\"demo.conv\")\n}\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let pinv = inv_from_files(&pfiles);
    let (pout, pctx) = run_resolve(&pfiles, &pinv);
    assert!(
        pctx.dep_edges.is_empty(),
        "uncertain plugin-build descriptor MUST NOT emit authoritative convention edges: {:?}",
        pctx.dep_edges
    );
    assert!(
        pout.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::DynamicContextMutation
                && d.message_key == "ambiguous_visible_plugin"
        }),
        "expected DynamicContextMutation diagnostic for uncertain plugin-build descriptor, got: {:?}",
        pout.diagnostics
    );

    // 2. Nested `when` expression directly inside an `if` branch (no braces) preserves conditional
    //    `project(":app").projectDir` mutation in settings.gradle.kts.
    let nested_when = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        r#"
include(":app")
if (enabled)
    when (mode) {
        "alternate" -> project(":app").projectDir = file("alternate")
        else -> Unit
    }
"#,
    );
    let sf = nested_when
        .facts
        .gradle
        .as_ref()
        .and_then(|g| g.settings.as_ref())
        .expect("settings facts");
    assert!(
        sf.project_dir_overrides
            .iter()
            .any(|(path, _, conditional, _)| path == ":app" && *conditional),
        "expected conditional projectDir override for :app inside if -> when branch, got: {:?}",
        sf.project_dir_overrides
    );
}

#[test]
fn turn32_conditional_plugin_dir_competing_build_and_stale_context_suppression() {
    // 1. Build A has an ordinary conditional `projectDir` override (NO nesting limit!) while
    //    Build B unconditionally supplies `demo.library`. Build B MUST NOT win as unique!
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app\", \":core\")\n",
        ),
        parse_file(
            "build-a/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-a\"\ninclude(\":logic\")\nif (alt) {\n    project(\":logic\").projectDir = file(\"logic-alt\")\n}\n",
        ),
        parse_file("build-a/logic/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "build-b/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-b\"\ninclude(\":logic\")\n",
        ),
        parse_file("build-b/logic/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "build-b/logic/src/main/kotlin/demo.library.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(project(\":core\"))\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(\"demo.library\")\n}\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    assert!(
        ctx.dep_edges.is_empty(),
        "Build B MUST NOT win when visible Build A has conditional projectDir override: {:?}",
        ctx.dep_edges
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::DynamicContextMutation
                && d.message_key == "ambiguous_visible_plugin"
        }),
        "expected DynamicContextMutation for competing uncertain Build A, got: {:?}",
        out.diagnostics
    );

    // 2. Truncated root settings MUST suppress stale root_project_name, project_dir, build_script,
    //    applied_plugins, Room schema directories, and manifest source-set registrations.
    let mut trunc_root = String::from("rootProject.name = \"Earlier\"\ninclude(\":app\")\n");
    for i in 0..70 {
        trunc_root.push_str(&format!("if (f{i}) {{\n"));
    }
    trunc_root.push_str("rootProject.name = \"Later\"\n");
    for _ in 0..70 {
        trunc_root.push_str("}\n");
    }
    let mut app_file = parse_file(
        "app/build.gradle.kts",
        ParserKind::GradleKts,
        "plugins {\n    id(\"com.android.application\")\n}\nroom {\n    schemaDirectory(\"$projectDir/schemas\")\n}\n",
    );
    app_file.facts.manifest = Some(crate::model::manifest::ManifestFileFacts {
        manifest_package: None,
        application: None,
        uses_permissions: Vec::new(),
        top_level_directives: Vec::new(),
        components: Vec::new(),
        gradle_namespaces: Vec::new(),
        gradle_src_files: vec![crate::model::manifest::ManifestSrcFileObservation {
            source_set_name: "main".to_string(),
            target_literal: Some(crate::source::DeclaredLiteral::Relative(
                crate::source::SafeRelativeLiteral::new("src/main/AndroidManifest.xml").unwrap(),
            )),
            is_dynamic_or_conditional: false,
            span: crate::provenance::Span::point(1, 1).unwrap(),
        }],
    });
    let tfiles_intact = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"Earlier\"\ninclude(\":app\")\n",
        ),
        app_file.clone(),
        parse_file("app/schemas/1.json", ParserKind::Json, "{}"),
        parse_file("app/src/main/AndroidManifest.xml", ParserKind::Xml, "<manifest/>"),
    ];
    let mut tinv_intact = inv_from_files(&tfiles_intact);
    tinv_intact.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/schemas").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/schemas").unwrap()),
        outcome: ResolutionOutcome::Directory,
    });
    tinv_intact.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap()),
        outcome: ResolutionOutcome::RegularFile,
    });
    let (_tout_ok, tctx_ok) = run_resolve(&tfiles_intact, &tinv_intact);
    assert_eq!(tctx_ok.root_project_name.as_deref(), Some("Earlier"));
    assert!(
        !tctx_ok.room_schema_dirs.is_empty(),
        "positive control must resolve app/schemas; app_bf={:?}",
        tfiles_intact[1]
            .facts
            .gradle
            .as_ref()
            .and_then(|g| g.build_file.as_ref())
            .map(|b| &b.room_schema_dirs)
    );
    assert!(
        !tctx_ok.source_set_registrations.is_empty(),
        "positive control must resolve app/src/main/AndroidManifest.xml"
    );

    let tfiles = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, &trunc_root),
        app_file,
        parse_file("app/schemas/1.json", ParserKind::Json, "{}"),
        parse_file("app/src/main/AndroidManifest.xml", ParserKind::Xml, "<manifest/>"),
    ];
    let mut tinv = inv_from_files(&tfiles);
    tinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/schemas").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/schemas").unwrap()),
        outcome: ResolutionOutcome::Directory,
    });
    tinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap()),
        outcome: ResolutionOutcome::RegularFile,
    });
    let (_tout, tctx) = run_resolve(&tfiles, &tinv);
    assert!(
        tctx.root_project_name.is_none(),
        "truncated settings MUST clear root_project_name, got: {:?}",
        tctx.root_project_name
    );
    let app_mid = ModuleId::new(&BuildId::root(), ":app");
    let app_ctx = tctx.modules.get(&app_mid).expect("app module context");
    assert!(app_ctx.project_dir.is_none(), "truncated settings must suppress project_dir");
    assert!(app_ctx.build_script.is_none(), "truncated settings must suppress build_script");
    assert!(app_ctx.applied_plugins.is_empty(), "truncated settings must suppress applied_plugins");
    assert!(tctx.room_schema_dirs.is_empty(), "truncated settings must suppress room_schema_dirs");
    assert!(
        tctx.source_set_registrations.is_empty(),
        "truncated settings must suppress manifest source_set_registrations"
    );
}

#[test]
fn turn33_dcl_plugin_uncertainty_conditional_manifest_and_build_file_name_dir_preserved() {
    // 1. Build A with unsupported `build.gradle.dcl` (BuildScriptState::Unresolved) must prevent
    //    competing Build B from winning `demo.library` uniquely.
    let dcl_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app\", \":core\")\n",
        ),
        parse_file(
            "build-a/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-a\"\ninclude(\":logic\")\n",
        ),
        parse_file("build-a/logic/build.gradle.dcl", ParserKind::Properties, "androidLibrary { }"),
        parse_file(
            "build-b/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-b\"\ninclude(\":logic\")\n",
        ),
        parse_file("build-b/logic/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "build-b/logic/src/main/kotlin/demo.library.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(project(\":core\"))\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins {\n    id(\"demo.library\")\n}\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let dcl_inv = inv_from_files(&dcl_files);
    let (dcl_out, dcl_ctx) = run_resolve(&dcl_files, &dcl_inv);
    assert!(
        dcl_ctx.dep_edges.is_empty(),
        "Build B MUST NOT win when competing Build A has BuildScriptState::Unresolved (.gradle.dcl)"
    );
    assert!(
        dcl_out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::DynamicContextMutation
                && d.message_key == "ambiguous_visible_plugin"
        }),
        "expected DynamicContextMutation for competing .gradle.dcl plugin build, got: {:?}",
        dcl_out.diagnostics
    );

    // 2. Conditional manifest registration with a resolvable literal target MUST be excluded
    //    from authoritative ctx.source_set_registrations and emit a diagnostic.
    let mut cond_app = parse_file("app/build.gradle.kts", ParserKind::GradleKts, "");
    cond_app.facts.manifest = Some(crate::model::manifest::ManifestFileFacts {
        manifest_package: None,
        application: None,
        uses_permissions: Vec::new(),
        top_level_directives: Vec::new(),
        components: Vec::new(),
        gradle_namespaces: Vec::new(),
        gradle_src_files: vec![crate::model::manifest::ManifestSrcFileObservation {
            source_set_name: "main".to_string(),
            target_literal: Some(crate::source::DeclaredLiteral::Relative(
                crate::source::SafeRelativeLiteral::new("src/main/AndroidManifest.xml").unwrap(),
            )),
            is_dynamic_or_conditional: true,
            span: crate::provenance::Span::point(1, 1).unwrap(),
        }],
    });
    let mfiles = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\n",
        ),
        cond_app,
        parse_file("app/src/main/AndroidManifest.xml", ParserKind::Xml, "<manifest/>"),
    ];
    let mut minv = inv_from_files(&mfiles);
    minv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap()),
        outcome: ResolutionOutcome::RegularFile,
    });
    let (mout, mctx) = run_resolve(&mfiles, &minv);
    assert!(
        mctx.source_set_registrations.is_empty(),
        "conditional manifest observation MUST NOT enter authoritative source_set_registrations"
    );
    assert!(
        mout.diagnostics
            .iter()
            .any(|d| d.message_key == "uncertain_manifest_source_set_registration"),
        "expected uncertain_manifest_source_set_registration diagnostic"
    );

    // 3. Conditional `buildFileName` preserves known `project_dir` while suppressing `build_script`
    //    and `applied_plugins`.
    let bfn_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\nif (alternate) {\n    project(\":app\").buildFileName = \"alternate.gradle.kts\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"com.android.application\") }\n",
        ),
    ];
    let bfn_inv = inv_from_files(&bfn_files);
    let (_bfn_out, bfn_ctx) = run_resolve(&bfn_files, &bfn_inv);
    let app_mid = ModuleId::new(&BuildId::root(), ":app");
    let app_ctx = bfn_ctx.modules.get(&app_mid).expect("app module context");
    assert_eq!(
        app_ctx.project_dir.as_ref().map(RepoPath::as_str),
        Some("app"),
        "conditional buildFileName must preserve known project_dir"
    );
    assert!(
        app_ctx.build_script.is_none(),
        "conditional buildFileName must suppress unresolved build_script"
    );
    assert!(
        app_ctx.applied_plugins.is_empty(),
        "conditional buildFileName must suppress applied_plugins"
    );
}

#[test]
fn turn34_unresolved_plugin_inclusion_and_missing_dcl_resolution() {
    // 1. Unresolved plugin inclusion (Build A missing settings) MUST prevent Build B from
    //    resolving either literal plugin ID or constant-ref applications uniquely.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app-id\", \":app-const\", \":core\")\n",
        ),
        parse_file(
            "build-b/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-b\"\ninclude(\":logic\")\n",
        ),
        parse_file(
            "build-b/logic/build.gradle.kts",
            ParserKind::GradleKts,
            "gradlePlugin {\n    plugins {\n        register(\"lib\") { id = \"demo.lib\"; implementationClass = \"com.example.LibPlugin\" }\n    }\n}\n",
        ),
        parse_file(
            "build-b/logic/src/main/kotlin/com/example/LibPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass LibPlugin : Plugin<Project> {\n    override fun apply(target: Project) {\n        target.dependencies.apply { add(\"implementation\", project(\":core\")) }\n    }\n}\n",
        ),
        parse_file(
            "build-b/logic/src/main/kotlin/com/example/PluginIds.kt",
            ParserKind::Kotlin,
            "package com.example\nobject PluginIds { const val lib = \"demo.lib\" }\n",
        ),
        parse_file(
            "app-id/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.lib\") }\n",
        ),
        parse_file(
            "app-const/build.gradle.kts",
            ParserKind::GradleKts,
            "import com.example.PluginIds\nplugins { id(PluginIds.lib) }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let (out, ctx) = run_resolve(&files, &inv);
    assert!(
        ctx.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling plugin inclusion Build A is unresolved: {:?}",
        ctx.dep_edges
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::ExternalBuildUnavailable
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-id/build.gradle.kts")
        }),
        "expected ExternalBuildUnavailable on app-id/build.gradle.kts"
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::ExternalBuildUnavailable
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app-const/build.gradle.kts")
        }),
        "expected ExternalBuildUnavailable on app-const/build.gradle.kts"
    );

    // 2. Recorded `ResolutionOutcome::Missing` for `build.gradle.dcl` MUST stay `Absent`
    //    (not `Unresolved`), allowing plugin resolution to succeed cleanly.
    let mfiles = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\ninclude(\":logic\")\n",
        ),
        parse_file(
            "build-logic/logic/src/main/kotlin/demo.conv.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":core\")) }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.conv\") }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let mut minv = inv_from_files(&mfiles);
    minv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("build-logic/logic/build.gradle.dcl").unwrap(),
        resolved_path: None,
        outcome: ResolutionOutcome::Missing,
    });
    let (_mout, mctx) = run_resolve(&mfiles, &minv);
    let app_mid = ModuleId::new(&BuildId::root(), ":app");
    let core_mid = ModuleId::new(&BuildId::root(), ":core");
    assert!(
        mctx.dep_edges
            .iter()
            .any(|e| e.owning_project == app_mid && e.target_project == core_mid),
        "ResolutionOutcome::Missing for build.gradle.dcl must preserve Absent semantics and allow plugin expansion"
    );
}

#[test]
fn turn35_unavailable_higher_precedence_scripts_and_explicit_missing_dcl_override() {
    // 1. Unavailable higher-precedence `build.gradle` (SymlinkOutsideRepo) must block fallback
    //    to `build.gradle.kts`.
    let bfiles = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":core\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":core\")) }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let mut binv = inv_from_files(&bfiles);
    binv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/build.gradle").unwrap(),
        resolved_path: None,
        outcome: ResolutionOutcome::SymlinkOutsideRepo,
    });
    let (_bout, bctx) = run_resolve(&bfiles, &binv);
    assert!(
        bctx.dep_edges.is_empty(),
        "unavailable app/build.gradle MUST block fallback to app/build.gradle.kts"
    );

    // 2. Unavailable higher-precedence `settings.gradle` (SymlinkOutsideRepo) must block fallback
    //    to `settings.gradle.kts` on included builds.
    let sfiles = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\nincludeBuild(\"sub\") {\n    dependencySubstitution { substitute(module(\"org.demo:core\")).using(project(\":lib\")) }\n}\n",
        ),
        parse_file(
            "sub/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"sub\"\ninclude(\":lib\")\n",
        ),
        parse_file("sub/lib/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(\"org.demo:core:1.0.0\") }\n",
        ),
    ];
    let mut sinv = inv_from_files(&sfiles);
    sinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("sub/settings.gradle").unwrap(),
        resolved_path: None,
        outcome: ResolutionOutcome::SymlinkOutsideRepo,
    });
    let (sout, sctx) = run_resolve(&sfiles, &sinv);
    assert!(
        sctx.dep_edges.is_empty(),
        "unavailable sub/settings.gradle MUST block fallback to sub/settings.gradle.kts"
    );
    assert!(
        sout.diagnostics
            .iter()
            .any(|d| d.message_key == "unresolved_build_inclusion"),
        "expected unresolved_build_inclusion when sub/settings.gradle is unavailable"
    );

    // 3. Explicit `buildFileName = "build.gradle.dcl"` with recorded `ResolutionOutcome::Missing`
    //    MUST stay Absent and allow plugin expansion.
    let dfiles = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\ninclude(\":logic\")\nproject(\":logic\").buildFileName = \"build.gradle.dcl\"\n",
        ),
        parse_file(
            "build-logic/logic/src/main/kotlin/demo.conv.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":core\")) }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.conv\") }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let mut dinv = inv_from_files(&dfiles);
    dinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("build-logic/logic/build.gradle.dcl").unwrap(),
        resolved_path: None,
        outcome: ResolutionOutcome::Missing,
    });
    let (_dout, dctx) = run_resolve(&dfiles, &dinv);
    let app_mid = ModuleId::new(&BuildId::root(), ":app");
    let core_mid = ModuleId::new(&BuildId::root(), ":core");
    assert!(
        dctx.dep_edges
            .iter()
            .any(|e| e.owning_project == app_mid && e.target_project == core_mid),
        "explicit buildFileName = build.gradle.dcl with ResolutionOutcome::Missing must preserve Absent semantics"
    );
}

#[test]
fn turn36_undecodable_higher_precedence_script_symlink_kind_and_root_settings_reason() {
    // 1. Invalid UTF-8 `app/build.gradle` in inventory (no Gradle facts, empty resolutions)
    //    must block fallback to `app/build.gradle.kts`.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":core\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":core\")) }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let mut inv = inv_from_files(&files);
    inv.files.push(DiscoveredFile {
        path: RepoPath::new_non_empty("app/build.gradle").unwrap(),
        parser_kind: ParserKind::GradleGroovy,
        content_sha256: [0xFF; 32],
        byte_len: 4,
    });
    let (_out, ctx) = run_resolve(&files, &inv);
    assert!(
        ctx.dep_edges.is_empty(),
        "undecodable app/build.gradle in inventory MUST block fallback to app/build.gradle.kts"
    );

    // 2. SymlinkInRepo target-kind validation in fallback mode:
    //    - Room schema dir symlink pointing to a regular file MUST NOT enter ctx.room_schema_dirs.
    //    - Manifest file symlink pointing to a directory MUST NOT enter ctx.source_set_registrations.
    let mut s_app = parse_file(
        "app/build.gradle.kts",
        ParserKind::GradleKts,
        "room { schemaDirectory(\"$projectDir/schemas-link\") }\n",
    );
    s_app.facts.manifest = Some(crate::model::manifest::ManifestFileFacts {
        manifest_package: None,
        application: None,
        uses_permissions: Vec::new(),
        top_level_directives: Vec::new(),
        components: Vec::new(),
        gradle_namespaces: Vec::new(),
        gradle_src_files: vec![crate::model::manifest::ManifestSrcFileObservation {
            source_set_name: "main".to_string(),
            target_literal: Some(crate::source::DeclaredLiteral::Relative(
                crate::source::SafeRelativeLiteral::new("manifest-link").unwrap(),
            )),
            is_dynamic_or_conditional: false,
            span: crate::provenance::Span::point(1, 1).unwrap(),
        }],
    });
    let sfiles = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, "include(\":app\")\n"),
        s_app,
        parse_file("app/real-file.txt", ParserKind::Properties, "x"),
    ];
    let mut sinv = inv_from_files(&sfiles);
    sinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/schemas-link").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/real-file.txt").unwrap()),
        outcome: ResolutionOutcome::SymlinkInRepo,
    });
    sinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/real-file.txt").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/real-file.txt").unwrap()),
        outcome: ResolutionOutcome::RegularFile,
    });
    sinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/manifest-link").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/real-dir").unwrap()),
        outcome: ResolutionOutcome::SymlinkInRepo,
    });
    sinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("app/real-dir").unwrap(),
        resolved_path: Some(RepoPath::new_non_empty("app/real-dir").unwrap()),
        outcome: ResolutionOutcome::Directory,
    });
    let (_sout, sctx) = run_resolve(&sfiles, &sinv);
    assert!(
        sctx.room_schema_dirs.is_empty(),
        "SymlinkInRepo pointing to regular file must NOT enter room_schema_dirs"
    );
    assert!(
        sctx.source_set_registrations.is_empty(),
        "SymlinkInRepo pointing to directory must NOT enter source_set_registrations"
    );

    // 3. Unavailable root `settings.gradle` (SymlinkOutsideRepo) must preserve PathOutsideRepo
    //    diagnostic instead of misdiagnosing as MalformedInput.
    let rfiles = vec![parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        "include(\":app\")\n",
    )];
    let mut rinv = inv_from_files(&rfiles);
    rinv.resolutions.push(crate::source::PathResolutionEntry {
        logical_path: RepoPath::new_non_empty("settings.gradle").unwrap(),
        resolved_path: None,
        outcome: ResolutionOutcome::SymlinkOutsideRepo,
    });
    let (rout, _rctx) = run_resolve(&rfiles, &rinv);
    assert!(
        rout.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::PathOutsideRepo
                && d.message_key == "unavailable_root_settings"
        }),
        "expected PathOutsideRepo diagnostic for unavailable root settings.gradle, got: {:?}",
        rout.diagnostics
    );
}

#[test]
fn turn37_undecodable_plugin_source_direct_inv_manifest_and_root_parse_failed() {
    // 1. Build A has an undecodable precompiled plugin source in `inv.files` (no Gradle facts)
    //    while Build B successfully parses `demo.library`. Build B MUST NOT win as unique!
    let pfiles = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app\", \":core\")\n",
        ),
        parse_file(
            "build-a/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-a\"\ninclude(\":logic\")\n",
        ),
        parse_file("build-a/logic/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "build-b/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-b\"\ninclude(\":logic\")\n",
        ),
        parse_file("build-b/logic/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "build-b/logic/src/main/kotlin/demo.library.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(project(\":core\"))\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.library\") }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let mut pinv = inv_from_files(&pfiles);
    pinv.files.push(DiscoveredFile {
        path: RepoPath::new_non_empty("build-a/logic/src/main/kotlin/demo.library.gradle.kts")
            .unwrap(),
        parser_kind: ParserKind::GradleKts,
        content_sha256: [0xEE; 32],
        byte_len: 10,
    });
    let (pout, pctx) = run_resolve(&pfiles, &pinv);
    assert!(
        pctx.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A has undecodable precompiled plugin source"
    );
    assert!(
        pout.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::DynamicContextMutation
                && d.message_key == "ambiguous_visible_plugin"
        }),
        "expected DynamicContextMutation diagnostic for undecodable plugin source, got: {:?}",
        pout.diagnostics
    );

    // 2. Direct `AndroidManifest.xml` present in `inv.files` (no resolution entries) MUST resolve
    //    into `ctx.source_set_registrations`.
    let mut m_app = parse_file("app/build.gradle.kts", ParserKind::GradleKts, "");
    m_app.facts.manifest = Some(crate::model::manifest::ManifestFileFacts {
        manifest_package: None,
        application: None,
        uses_permissions: Vec::new(),
        top_level_directives: Vec::new(),
        components: Vec::new(),
        gradle_namespaces: Vec::new(),
        gradle_src_files: vec![crate::model::manifest::ManifestSrcFileObservation {
            source_set_name: "main".to_string(),
            target_literal: Some(crate::source::DeclaredLiteral::Relative(
                crate::source::SafeRelativeLiteral::new("src/main/AndroidManifest.xml").unwrap(),
            )),
            is_dynamic_or_conditional: false,
            span: crate::provenance::Span::point(1, 1).unwrap(),
        }],
    });
    let mfiles = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, "include(\":app\")\n"),
        m_app,
    ];
    let mut minv = inv_from_files(&mfiles);
    minv.files.push(DiscoveredFile {
        path: RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap(),
        parser_kind: ParserKind::Xml,
        content_sha256: [0x11; 32],
        byte_len: 12,
    });
    let (_mout, mctx) = run_resolve(&mfiles, &minv);
    let manifest_path = RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap();
    assert!(
        mctx.source_set_registrations.contains_key(&manifest_path),
        "inventory-only AndroidManifest.xml must resolve into source_set_registrations when resolution lists are empty"
    );

    // 3. Root `settings.gradle.kts` with `ParseFailed` (`settings: None`) MUST emit
    //    `unavailable_root_settings` (`MalformedInput`) and clear `root_settings_path`.
    let mut bad_file = parse_file("settings.gradle.kts", ParserKind::GradleKts, "");
    bad_file.parse_status = ParseStatus::Error;
    bad_file.facts.gradle.as_mut().unwrap().settings = None;
    let rfiles = vec![bad_file];
    let rinv = inv_from_files(&rfiles);
    let (rout, rctx) = run_resolve(&rfiles, &rinv);
    assert!(
        rctx.settings_path.is_none(),
        "failed root settings parse must NOT retain dangling settings_path"
    );
    assert!(
        rout.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::MalformedInput
                && d.message_key == "unavailable_root_settings"
        }),
        "expected unavailable_root_settings (MalformedInput) diagnostic, got: {:?}",
        rout.diagnostics
    );
}

#[test]
fn turn38_parse_failed_plugin_source_conditional_registration_and_unresolved_catalog_reg() {
    let competing_base = |build_a_script: &str, build_a_src: Option<IntrinsicFile>| {
        let mut files = vec![
            parse_file(
                "settings.gradle.kts",
                ParserKind::GradleKts,
                "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app\", \":core\")\n",
            ),
            parse_file(
                "build-a/settings.gradle.kts",
                ParserKind::GradleKts,
                "rootProject.name = \"build-a\"\ninclude(\":logic\")\n",
            ),
            parse_file("build-a/logic/build.gradle.kts", ParserKind::GradleKts, build_a_script),
            parse_file(
                "build-b/settings.gradle.kts",
                ParserKind::GradleKts,
                "rootProject.name = \"build-b\"\ninclude(\":logic\")\n",
            ),
            parse_file("build-b/logic/build.gradle.kts", ParserKind::GradleKts, ""),
            parse_file(
                "build-b/logic/src/main/kotlin/demo.library.gradle.kts",
                ParserKind::GradleKts,
                "dependencies {\n    implementation(project(\":core\"))\n}\n",
            ),
            parse_file(
                "app/build.gradle.kts",
                ParserKind::GradleKts,
                "plugins { id(\"demo.library\") }\n",
            ),
            parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        ];
        if let Some(src) = build_a_src {
            files.push(src);
        }
        files
    };

    // 1. Parse-failed plugin source retaining `Some(GradleFileFacts)` (`ParseStatus::Error`,
    //    `plugin_source: None`) in Build A MUST block Build B from winning uniquely.
    let mut bad_src = parse_file(
        "build-a/logic/src/main/kotlin/demo.library.gradle.kts",
        ParserKind::GradleKts,
        "",
    );
    bad_src.parse_status = ParseStatus::Error;
    bad_src.facts.gradle.as_mut().unwrap().plugin_source = None;
    let f1 = competing_base("", Some(bad_src));
    let inv1 = inv_from_files(&f1);
    let (out1, ctx1) = run_resolve(&f1, &inv1);
    assert!(
        ctx1.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A has parse-failed plugin source"
    );
    assert!(
        out1.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::DynamicContextMutation
                && d.message_key == "ambiguous_visible_plugin"
        }),
        "expected DynamicContextMutation for parse-failed plugin source, got: {:?}",
        out1.diagnostics
    );

    // 2. Conditional registration inside Build A `gradlePlugin { plugins { if (enabled) ... } }`
    //    MUST block Build B from winning uniquely.
    let cond_reg = r#"
gradlePlugin {
    plugins {
        if (enabled) {
            register("library") {
                id = "demo.library"
                implementationClass = "example.LibraryPlugin"
            }
        }
    }
}
"#;
    let f2 = competing_base(cond_reg, None);
    let inv2 = inv_from_files(&f2);
    let (out2, ctx2) = run_resolve(&f2, &inv2);
    assert!(
        ctx2.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A has conditional plugin registration"
    );
    assert!(
        out2.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::DynamicContextMutation
                && d.message_key == "ambiguous_visible_plugin"
        }),
        "expected DynamicContextMutation for conditional plugin registration, got: {:?}",
        out2.diagnostics
    );

    // 3. Unresolved catalog-backed registration ID in Build A MUST block Build B from winning uniquely.
    let cat_reg = r#"
gradlePlugin {
    plugins {
        register("library") {
            id = libs.plugins.missing.get().pluginId
            implementationClass = "example.LibraryPlugin"
        }
    }
}
"#;
    let f3 = competing_base(cat_reg, None);
    let inv3 = inv_from_files(&f3);
    let (out3, ctx3) = run_resolve(&f3, &inv3);
    assert!(
        ctx3.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A has unresolved catalog registration ID"
    );
    assert!(
        out3.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::DynamicContextMutation
                && d.message_key == "ambiguous_visible_plugin"
        }),
        "expected DynamicContextMutation for unresolved catalog registration ID, got: {:?}",
        out3.diagnostics
    );
}

#[test]
fn turn39_dynamic_id_partial_syntax_reg_and_dependency_only_depth_isolation() {
    let competing = |script_a: &str| {
        vec![
            parse_file(
                "settings.gradle.kts",
                ParserKind::GradleKts,
                "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app\", \":core\")\n",
            ),
            parse_file(
                "build-a/settings.gradle.kts",
                ParserKind::GradleKts,
                "rootProject.name = \"build-a\"\ninclude(\":logic\")\n",
            ),
            parse_file("build-a/logic/build.gradle.kts", ParserKind::GradleKts, script_a),
            parse_file(
                "build-b/settings.gradle.kts",
                ParserKind::GradleKts,
                "rootProject.name = \"build-b\"\ninclude(\":logic\")\n",
            ),
            parse_file("build-b/logic/build.gradle.kts", ParserKind::GradleKts, ""),
            parse_file(
                "build-b/logic/src/main/kotlin/demo.library.gradle.kts",
                ParserKind::GradleKts,
                "dependencies {\n    implementation(project(\":core\"))\n}\n",
            ),
            parse_file(
                "app/build.gradle.kts",
                ParserKind::GradleKts,
                "plugins { id(\"demo.library\") }\n",
            ),
            parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        ]
    };

    // 1. Dynamic registration ID (`id = selectedPluginId`) in Build A blocks Build B.
    let f1 = competing(
        "gradlePlugin {\n    plugins {\n        register(\"lib\") {\n            id = selectedPluginId\n            implementationClass = \"example.LibPlugin\"\n        }\n    }\n}\n",
    );
    let (out1, ctx1) = run_resolve(&f1, &inv_from_files(&f1));
    assert!(
        ctx1.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A has dynamic registration ID"
    );
    assert!(
        out1.diagnostics.iter().any(|d| d.reason_code == ReasonCode::DynamicContextMutation),
        "expected DynamicContextMutation for dynamic registration ID"
    );

    // 2. Dynamic assignment overwriting an earlier literal ID blocks Build B.
    let f2 = competing(
        "gradlePlugin {\n    plugins {\n        register(\"lib\") {\n            id = \"demo.other\"\n            id = selectedPluginId\n            implementationClass = \"example.LibPlugin\"\n        }\n    }\n}\n",
    );
    let (_out2, ctx2) = run_resolve(&f2, &inv_from_files(&f2));
    assert!(
        ctx2.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A overwrites literal ID with dynamic expression"
    );

    // 3. Syntax-recovered malformed registration (`ParseStatus::Partial`) blocks Build B.
    let f3 = competing(
        "gradlePlugin {\n    plugins {\n        register(\"lib\") {\n            id = \"demo.library\"\n            @@@\n        }\n    }\n}\n",
    );
    assert_eq!(f3[2].parse_status, ParseStatus::Partial);
    let (_out3, ctx3) = run_resolve(&f3, &inv_from_files(&f3));
    assert!(
        ctx3.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A has syntax-recovered malformed registration"
    );

    // 4. Positive control: dependency-only nesting exhaustion inside a plugin build script MUST
    //    NOT invalidate an intact `gradlePlugin` registration in that same build!
    let mut deep_deps_script = String::from(
        "gradlePlugin {\n    plugins {\n        register(\"lib\") {\n            id = \"demo.library\"\n            implementationClass = \"com.example.LibPlugin\"\n        }\n    }\n}\ndependencies {\n",
    );
    for i in 0..70 {
        deep_deps_script.push_str(&format!("if (f{i}) {{\n"));
    }
    deep_deps_script.push_str("implementation(\"org.example:tool:1.0\")\n");
    for _ in 0..70 {
        deep_deps_script.push_str("}\n");
    }
    deep_deps_script.push_str("}\n");
    let f4 = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            &deep_deps_script,
        ),
        parse_file(
            "build-logic/src/main/kotlin/com/example/LibPlugin.kt",
            ParserKind::Kotlin,
            "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass LibPlugin : Plugin<Project> {\n    override fun apply(target: Project) {\n        target.dependencies.apply { add(\"implementation\", project(\":core\")) }\n    }\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.library\") }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (_out4, ctx4) = run_resolve(&f4, &inv_from_files(&f4));
    let app_mid = ModuleId::new(&BuildId::root(), ":app");
    let core_mid = ModuleId::new(&BuildId::root(), ":core");
    assert!(
        ctx4.dep_edges
            .iter()
            .any(|e| e.owning_project == app_mid && e.target_project == core_mid),
        "dependency-only nesting limit must NOT invalidate an intact gradlePlugin registration"
    );
}

#[test]
fn turn40_conditional_id_this_receiver_top_level_depth_and_same_file_duplicate_reg() {
    let competing = |script_a: &str| {
        vec![
            parse_file(
                "settings.gradle.kts",
                ParserKind::GradleKts,
                "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app\", \":core\")\n",
            ),
            parse_file(
                "build-a/settings.gradle.kts",
                ParserKind::GradleKts,
                "rootProject.name = \"build-a\"\ninclude(\":logic\")\n",
            ),
            parse_file("build-a/logic/build.gradle.kts", ParserKind::GradleKts, script_a),
            parse_file(
                "build-b/settings.gradle.kts",
                ParserKind::GradleKts,
                "rootProject.name = \"build-b\"\ninclude(\":logic\")\n",
            ),
            parse_file("build-b/logic/build.gradle.kts", ParserKind::GradleKts, ""),
            parse_file(
                "build-b/logic/src/main/kotlin/demo.library.gradle.kts",
                ParserKind::GradleKts,
                "dependencies {\n    implementation(project(\":core\"))\n}\n",
            ),
            parse_file(
                "app/build.gradle.kts",
                ParserKind::GradleKts,
                "plugins { id(\"demo.library\") }\n",
            ),
            parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        ]
    };

    // 1. Conditional ID reassignment inside register { ... } blocks competing Build B.
    let f1 = competing(
        "gradlePlugin {\n    plugins {\n        register(\"lib\") {\n            id = \"demo.other\"\n            if (enabled) {\n                id = \"demo.library\"\n            }\n            implementationClass = \"example.LibPlugin\"\n        }\n    }\n}\n",
    );
    let (_out1, ctx1) = run_resolve(&f1, &inv_from_files(&f1));
    assert!(
        ctx1.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A conditionally reassigns registration ID"
    );

    // 2. Explicit `this.id = selectedPluginId` invalidates earlier literal ID and blocks Build B.
    let f2 = competing(
        "gradlePlugin {\n    plugins {\n        register(\"lib\") {\n            id = \"demo.other\"\n            this.id = selectedPluginId\n            implementationClass = \"example.LibPlugin\"\n        }\n    }\n}\n",
    );
    let (_out2, ctx2) = run_resolve(&f2, &inv_from_files(&f2));
    assert!(
        ctx2.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A overwrites ID via `this.id = selectedPluginId`"
    );

    // 3. Top-level conditional nesting limit hiding `gradlePlugin` MUST block competing Build B.
    let mut top_if = String::new();
    for i in 0..70 {
        top_if.push_str(&format!("if (f{i}) {{\n"));
    }
    top_if.push_str("gradlePlugin { plugins { register(\"lib\") { id = \"demo.library\" } } }\n");
    for _ in 0..70 {
        top_if.push_str("}\n");
    }
    let f3 = competing(&top_if);
    let (_out3, ctx3) = run_resolve(&f3, &inv_from_files(&f3));
    assert!(
        ctx3.dep_edges.is_empty(),
        "Build B MUST NOT win when sibling Build A hits top-level conditional nesting limit"
    );

    // 4. Same-file duplicate registration emits `duplicate_plugin_registration` (`AmbiguousBinding`).
    let dup_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\n",
        ),
        parse_file(
            "build-logic/build.gradle.kts",
            ParserKind::GradleKts,
            "gradlePlugin {\n    plugins {\n        register(\"a\") { id = \"demo.dup\"; implementationClass = \"A\" }\n        register(\"b\") { id = \"demo.dup\"; implementationClass = \"B\" }\n    }\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.dup\") }\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (dup_out, _dup_ctx) = run_resolve(&dup_files, &inv_from_files(&dup_files));
    assert!(
        dup_out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::AmbiguousBinding
                && d.message_key == "duplicate_plugin_registration"
        }),
        "expected duplicate_plugin_registration (AmbiguousBinding) for same-file duplicate, got: {:?}",
        dup_out.diagnostics
    );
}

#[test]
fn turn41_unrelated_conditional_metadata_source_order_recovery_and_compound_assignment() {
    // 1. Unrelated conditional `description` inside register { ... } preserves id + implementationClass.
    // 2. Later unconditional `id` and `implementationClass` fully recover after conditional/dynamic writes.
    let run_reg = |reg_body: &str| {
        let files = vec![
            parse_file(
                "settings.gradle.kts",
                ParserKind::GradleKts,
                "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\")\n",
            ),
            parse_file(
                "build-logic/settings.gradle.kts",
                ParserKind::GradleKts,
                "rootProject.name = \"build-logic\"\n",
            ),
            parse_file(
                "build-logic/build.gradle.kts",
                ParserKind::GradleKts,
                &format!("gradlePlugin {{\n    plugins {{\n        register(\"lib\") {{\n{reg_body}\n        }}\n    }}\n}}\n"),
            ),
            parse_file(
                "build-logic/src/main/kotlin/com/example/LibPlugin.kt",
                ParserKind::Kotlin,
                "package com.example\nimport org.gradle.api.Plugin\nimport org.gradle.api.Project\nclass LibPlugin : Plugin<Project> {\n    override fun apply(target: Project) {\n        target.dependencies.apply { add(\"implementation\", project(\":core\")) }\n    }\n}\n",
            ),
            parse_file(
                "app/build.gradle.kts",
                ParserKind::GradleKts,
                "plugins { id(\"demo.library\") }\n",
            ),
            parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        ];
        run_resolve(&files, &inv_from_files(&files))
    };
    let app_mid = ModuleId::new(&BuildId::root(), ":app");
    let core_mid = ModuleId::new(&BuildId::root(), ":core");

    let (_o1, c1) = run_reg(
        "id = \"demo.library\"\nimplementationClass = \"com.example.LibPlugin\"\nif (enabled) {\n    description = \"Enabled library\"\n}",
    );
    assert!(
        c1.dep_edges
            .iter()
            .any(|e| e.owning_project == app_mid && e.target_project == core_mid),
        "unrelated conditional metadata must preserve id and implementationClass"
    );

    let (_o2, c2) = run_reg(
        "if (enabled) {\n    id = \"demo.experimental\"\n}\nid = \"demo.library\"\nimplementationClass = dynamicClass\nimplementationClass = \"com.example.LibPlugin\"",
    );
    assert!(
        c2.dep_edges
            .iter()
            .any(|e| e.owning_project == app_mid && e.target_project == core_mid),
        "later unconditional id and implementationClass must fully recover end-to-end"
    );

    // 3. Compound assignment `+=` MUST NOT be treated as replacement `=`.
    let sf = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        "rootProject.name = \"Demo\"\nrootProject.name += \"Android\"\n",
    );
    let settings = sf.facts.gradle.as_ref().and_then(|g| g.settings.as_ref()).unwrap();
    assert!(
        settings.root_project_name.is_none() && settings.root_project_name_dynamic,
        "compound `rootProject.name += \"Android\"` must invalidate root_project_name, got: {:?}",
        settings.root_project_name
    );

    let rf = parse_file(
        "build-logic/build.gradle.kts",
        ParserKind::GradleKts,
        "gradlePlugin {\n    plugins {\n        register(\"lib\") {\n            id = \"demo.lib\"\n            id += \".extra\"\n        }\n    }\n}\n",
    );
    assert!(
        rf.file_diagnostics
            .iter()
            .any(|d| d.message_key == "gradle_plugin_registration_incomplete"),
        "compound `id += \".extra\"` must emit gradle_plugin_registration_incomplete"
    );
}

#[test]
fn turn42_groovy_compound_settings_target_project_path_compound_and_commented_assignment() {
    // 1. Groovy settings compound assignment `+=` invalidates rootProject.name and includeBuild name.
    let gs = parse_file(
        "settings.gradle",
        ParserKind::GradleGroovy,
        "rootProject.name = 'Demo'\nrootProject.name += 'Android'\nincludeBuild('sub') {\n    name = 'One'\n    name += 'Two'\n}\n",
    );
    let sf = gs.facts.gradle.as_ref().and_then(|g| g.settings.as_ref()).unwrap();
    assert!(
        sf.root_project_name.is_none() && sf.root_project_name_dynamic,
        "Groovy `rootProject.name += 'Android'` must invalidate root_project_name"
    );
    assert_eq!(
        sf.build_inclusions.first().and_then(|i| i.explicit_name.as_deref()),
        Some(""),
        "Groovy `includeBuild {{ name += 'Two' }}` must invalidate explicit_name"
    );

    // 2. Compound `targetProjectPath += ...` in both Kotlin and Groovy becomes unresolved (not replacement).
    let kt_tp = parse_file(
        "bench/build.gradle.kts",
        ParserKind::GradleKts,
        "android {\n    targetProjectPath = \":parent\"\n    targetProjectPath += \":child\"\n}\n",
    );
    let kt_rels = &kt_tp.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().relations;
    assert_eq!(kt_rels.len(), 2);
    assert!(
        kt_rels[1].target_path.is_none() && kt_rels[1].target_expr == "unresolved_expr",
        "Kotlin `targetProjectPath += ':child'` must be unresolved, got: {:?}",
        kt_rels[1]
    );

    let gr_tp = parse_file(
        "bench/build.gradle",
        ParserKind::GradleGroovy,
        "android {\n    targetProjectPath = ':parent'\n    targetProjectPath += ':child'\n}\n",
    );
    let gr_rels = &gr_tp.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().relations;
    assert_eq!(gr_rels.len(), 2);
    assert!(
        gr_rels[1].target_path.is_none() && gr_rels[1].target_expr == "unresolved_expr",
        "Groovy `targetProjectPath += ':child'` must be unresolved, got: {:?}",
        gr_rels[1]
    );

    // 3. Groovy assignment with inline block comment preserves literal RHS.
    let gr_cmt = parse_file(
        "bench/build.gradle",
        ParserKind::GradleGroovy,
        "android {\n    targetProjectPath = /* benchmark target */ ':app'\n}\n",
    );
    let cmt_rels = &gr_cmt.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().relations;
    assert_eq!(
        cmt_rels.first().and_then(|r| r.target_path.as_deref()),
        Some(":app"),
        "commented Groovy `targetProjectPath` assignment must preserve `:app`, got: {:?}",
        cmt_rels
    );
}

#[test]
fn turn43_conditional_android_target_commented_lhs_and_relation_edge_reason() {
    // 1. Single-expression conditional `targetProjectPath` in Kotlin AND Groovy emits guarded
    //    `test_target` edges end-to-end.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":bench-kt\", \":bench-gr\", \":bench-comp\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "bench-kt/build.gradle.kts",
            ParserKind::GradleKts,
            "android {\n    if (benchmarkEnabled) targetProjectPath = \":app\"\n}\n",
        ),
        parse_file(
            "bench-gr/build.gradle",
            ParserKind::GradleGroovy,
            "android {\n    if (benchmarkEnabled) {\n        targetProjectPath = ':app'\n    }\n}\n",
        ),
        parse_file(
            "bench-comp/build.gradle.kts",
            ParserKind::GradleKts,
            "android {\n    targetProjectPath += \":app\"\n}\n",
        ),
    ];
    let (out, _ctx) = run_resolve(&files, &inv_from_files(&files));
    let app_id = ModuleId::new(&BuildId::root(), ":app").as_node_id();
    let bench_kt = ModuleId::new(&BuildId::root(), ":bench-kt").as_node_id();
    let bench_gr = ModuleId::new(&BuildId::root(), ":bench-gr").as_node_id();
    let bench_comp = ModuleId::new(&BuildId::root(), ":bench-comp").as_node_id();

    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "test_target"
                && e.from_id() == &bench_kt
                && e.to_id() == &app_id
                && e.knowledge() == Knowledge::Heuristic
                && e.reason_code() == Some(ReasonCode::ConditionalBranch)
        }),
        "expected guarded Kotlin test_target edge :bench-kt -> :app"
    );
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "test_target"
                && e.from_id() == &bench_gr
                && e.to_id() == &app_id
                && e.knowledge() == Knowledge::Heuristic
                && e.reason_code() == Some(ReasonCode::ConditionalBranch)
        }),
        "expected guarded Groovy test_target edge :bench-gr -> :app"
    );
    // 2. Compound `targetProjectPath += ":app"` preserves `UnsupportedExpression` on the edge!
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "test_target"
                && e.from_id() == &bench_comp
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::UnsupportedExpression)
        }),
        "expected UnsupportedExpression on unresolved compound test_target edge"
    );

    // 3. Commented/whitespace-separated qualified LHS overwrites earlier literal cleanly.
    let cmt_settings = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        "rootProject.name = \"Earlier\"\nrootProject./* override */name = \"Final\"\n",
    );
    assert_eq!(
        cmt_settings
            .facts
            .gradle
            .as_ref()
            .and_then(|g| g.settings.as_ref())
            .and_then(|s| s.root_project_name.as_deref()),
        Some("Final"),
        "commented `rootProject./* override */name = \"Final\"` must overwrite `Earlier`"
    );

    let cmt_android = parse_file(
        "bench/build.gradle.kts",
        ParserKind::GradleKts,
        "android . /* target */ targetProjectPath = \":app\"\n",
    );
    assert_eq!(
        cmt_android
            .facts
            .gradle
            .as_ref()
            .and_then(|g| g.build_file.as_ref())
            .and_then(|b| b.relations.first())
            .and_then(|r| r.target_path.as_deref()),
        Some(":app"),
        "commented/spaced `android . /* target */ targetProjectPath` must preserve `:app`"
    );
}

#[test]
fn turn44_strict_nav_chain_groovy_cmd_arity_and_ambiguous_relation_accessor() {
    // 1. Call and index receivers MUST NOT match `android.targetProjectPath` or `rootProject.name`.
    let bad_kt = parse_file(
        "bench/build.gradle.kts",
        ParserKind::GradleKts,
        "android().targetProjectPath = \":app\"\nandroid[0].targetProjectPath = \":app\"\n",
    );
    assert!(
        bad_kt.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().relations.is_empty(),
        "call/index receivers must NOT match android.targetProjectPath"
    );
    let bad_root = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        "rootProject().name = \"Wrong\"\n",
    );
    assert!(
        bad_root.facts.gradle.as_ref().unwrap().settings.as_ref().unwrap().root_project_name.is_none(),
        "call receiver rootProject().name must NOT match rootProject.name"
    );

    // 2. Groovy `targetProjectPath ':app', selectedTarget` and closure form become unresolved.
    let gr_multi = parse_file(
        "bench/build.gradle",
        ParserKind::GradleGroovy,
        "android {\n    targetProjectPath ':app', selectedTarget\n    targetProjectPath(':app') { }\n}\n",
    );
    let rels = &gr_multi.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().relations;
    assert_eq!(rels.len(), 2);
    assert!(
        rels.iter().all(|r| r.target_path.is_none() && r.target_expr == "unresolved_expr"),
        "multi-arg and closure Groovy targetProjectPath must be unresolved, got: {:?}",
        rels
    );

    // 3. Ambiguous `projects.*` accessor inside `baselineProfile(...)` preserves `AmbiguousBinding`.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":some-module\", \":some_module\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    baselineProfile(projects.someModule)\n}\n",
        ),
        parse_file("some-module/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("some_module/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (out, _ctx) = run_resolve(&files, &inv_from_files(&files));
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "profile_producer"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
        }),
        "expected AmbiguousBinding on ambiguous baselineProfile(projects.someModule) relation edge, got: {:?}",
        out.edges
    );
}

#[test]
fn turn45_conditional_accessor_collision_strict_kotlin_nav_op_and_commented_groovy_accessor() {
    // 1. Conditional rename on `:some_module` MUST preserve collision with `:some-module`
    //    so `projects.someModule` stays `AmbiguousBinding` instead of resolving to `:some-module`.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":some-module\", \":some_module\", \":app\", \":core\")\nif (renameEnabled) {\n    project(\":some_module\").name = \"other\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(projects.someModule)\n    implementation(projects?.core)\n    implementation(libs?.core)\n}\n",
        ),
        parse_file("some-module/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("some_module/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (out, ctx) = run_resolve(&files, &inv_from_files(&files));
    assert!(
        ctx.dep_edges.is_empty(),
        "conditional rename collision and safe-call accessors MUST NOT produce authoritative edges: {:?}",
        ctx.dep_edges
    );
    assert!(
        out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
        }),
        "expected AmbiguousBinding for conditional accessor collision projects.someModule"
    );

    // 2. Kotlin safe-call navigation `projects?.core` and `libs?.core` MUST NOT be parsed as accessors.
    use crate::model::gradle::GradleRawTargetKind;
    let app_deps = &files[1].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert_eq!(app_deps.len(), 3);
    assert!(
        matches!(app_deps[1].target_kind, GradleRawTargetKind::Unresolved { .. }),
        "projects?.core must NOT parse as TypeSafeAccessor, got: {:?}",
        app_deps[1].target_kind
    );
    assert!(
        matches!(app_deps[2].target_kind, GradleRawTargetKind::Unresolved { .. }),
        "libs?.core must NOT parse as CatalogRef, got: {:?}",
        app_deps[2].target_kind
    );

    // 3. Commented Groovy project & catalog accessors preserve valid targets.
    let gr = parse_file(
        "app-gr/build.gradle",
        ParserKind::GradleGroovy,
        "dependencies {\n    implementation(projects./* selected */core)\n    implementation(libs./* core */demo)\n}\n",
    );
    let gr_deps = &gr.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert_eq!(gr_deps.len(), 2);
    assert!(
        matches!(&gr_deps[0].target_kind, GradleRawTargetKind::TypeSafeAccessor { accessor } if accessor == "core"),
        "commented Groovy project accessor must parse cleanly, got: {:?}",
        gr_deps[0].target_kind
    );
    assert!(
        matches!(&gr_deps[1].target_kind, GradleRawTargetKind::CatalogLibrary { catalog, alias } if catalog == "libs" && alias == "demo"),
        "commented Groovy catalog accessor must parse cleanly, got: {:?}",
        gr_deps[1].target_kind
    );
}

#[test]
fn turn46_conditional_rename_dest_collision_order_independent_diag_and_groovy_dot_path() {
    // 1. Conditional rename destination (`if (renameEnabled) project(":other").name = "some_module"`)
    //    must collide with `:some-module` so `projects.someModule` stays `AmbiguousBinding`.
    let dest_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":some-module\", \":other\")\nif (renameEnabled) {\n    project(\":other\").name = \"some_module\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(projects.someModule) }\n",
        ),
        parse_file("some-module/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("other/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (dest_out, dest_ctx) = run_resolve(&dest_files, &inv_from_files(&dest_files));
    assert!(
        dest_ctx.dep_edges.is_empty(),
        "conditional rename destination collision must prevent authoritative projects.someModule edge"
    );
    assert!(
        dest_out.diagnostics.iter().any(|d| d.message_key == "accessor_collision"),
        "expected build-level accessor_collision diagnostic for conditional rename destination"
    );

    // 2. Order-independence: conditionally renaming `:some-module` (which sorts BEFORE `:some_module`)
    //    must STILL emit `accessor_collision`.
    let ord_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":some-module\", \":some_module\")\nif (renameEnabled) {\n    project(\":some-module\").name = \"other\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(projects.someModule) }\n",
        ),
        parse_file("some-module/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("some_module/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (ord_out, ord_ctx) = run_resolve(&ord_files, &inv_from_files(&ord_files));
    assert!(ord_ctx.dep_edges.is_empty());
    assert!(
        ord_out.diagnostics.iter().any(|d| d.message_key == "accessor_collision"),
        "accessor_collision diagnostic MUST be emitted regardless of lexical ordering"
    );

    // 3. Groovy positional `project(projects.core.path)` and named `project(path: projects.core.path)`
    //    resolve through the shared accessor classifier, while `projects.core.name` and standalone
    //    `projects.core.path` stay explicitly unresolved.
    let gr_files = vec![
        parse_file(
            "settings.gradle",
            ParserKind::GradleGroovy,
            "enableFeaturePreview('TYPESAFE_PROJECT_ACCESSORS')\ninclude ':app', ':core'\n",
        ),
        parse_file(
            "app/build.gradle",
            ParserKind::GradleGroovy,
            "dependencies {\n    implementation(project(projects.core.path))\n    implementation(project(path: projects.core.path))\n    implementation(projects.core.name)\n    implementation(projects.core.path)\n}\n",
        ),
        parse_file("core/build.gradle", ParserKind::GradleGroovy, ""),
    ];
    let (gr_out, gr_ctx) = run_resolve(&gr_files, &inv_from_files(&gr_files));
    let app_mid = ModuleId::new(&BuildId::root(), ":app");
    let core_mid = ModuleId::new(&BuildId::root(), ":core");
    assert_eq!(
        gr_ctx.dep_edges.len(),
        2,
        "only positional and named project(projects.core.path) should emit dep_edges"
    );
    let mut resolved_lines: Vec<u32> = gr_out
        .edges
        .iter()
        .filter(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Derived
                && *e.from_id() == app_mid.as_node_id()
                && *e.to_id() == core_mid.as_node_id()
        })
        .filter_map(|e| {
            e.evidence()
                .iter()
                .find(|ev| ev.path.as_str() == "app/build.gradle")
                .map(|ev| ev.span.line())
        })
        .collect();
    resolved_lines.sort();
    assert_eq!(
        resolved_lines,
        vec![2, 3],
        "expected only positional (line 2) and named (line 3) project(projects.core.path) to resolve"
    );
    let unresolved_lines: Vec<u32> = gr_out
        .edges
        .iter()
        .filter(|e| e.kind() == "dep" && e.knowledge() == Knowledge::Unresolved)
        .filter_map(|e| {
            e.evidence()
                .iter()
                .find(|ev| ev.path.as_str() == "app/build.gradle")
                .map(|ev| ev.span.line())
        })
        .collect();
    assert!(
        unresolved_lines.contains(&4) && unresolved_lines.contains(&5),
        "expected projects.core.name (line 4) and standalone projects.core.path (line 5) to stay unresolved, got: {:?}",
        unresolved_lines
    );
}

#[test]
fn turn47_ordered_dest_materialization_no_self_collision_and_compact_parent_rename() {
    // 1. Ordered settings: `include(":app", ":original"); if (enabled) project(":original").name = "replacement"; include(":replacement", ":replacement:sub")`
    //    must mark `:replacement` and `:replacement:sub` uncertain so neither direct `project(...)`
    //    edges nor dependencies extracted from `replacement/build.gradle.kts` become authoritative.
    let ord_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":original\")\nif (enabled) {\n    project(\":original\").name = \"replacement\"\n}\ninclude(\":replacement\", \":replacement:sub\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(project(\":replacement\"))\n    implementation(project(\":replacement:sub\"))\n}\n",
        ),
        parse_file(
            "replacement/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file("replacement/sub/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("original/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (ord_out, ord_ctx) = run_resolve(&ord_files, &inv_from_files(&ord_files));
    assert!(
        ord_ctx.dep_edges.is_empty(),
        "ordered conditional rename destination and descendants must stay uncertain: {:?}",
        ord_ctx.dep_edges
    );
    let app_unres_count = ord_out
        .edges
        .iter()
        .filter(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.evidence()
                    .iter()
                    .any(|ev| ev.path.as_str() == "app/build.gradle.kts")
        })
        .count();
    assert_eq!(
        app_unres_count, 2,
        "both :replacement and :replacement:sub dependencies from :app must be Unresolved"
    );

    // 2. Single descriptor conditionally renamed to a different spelling of the SAME accessor key
    //    must keep `projects.someModule` unresolved WITHOUT emitting a false `accessor_collision`.
    let self_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":some-module\")\nif (enabled) {\n    project(\":some-module\").name = \"some_module\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(projects.someModule) }\n",
        ),
        parse_file("some-module/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (self_out, self_ctx) = run_resolve(&self_files, &inv_from_files(&self_files));
    assert!(self_ctx.dep_edges.is_empty());
    assert!(
        self_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
        }),
        "self-rename across spellings must keep projects.someModule Ambiguous"
    );
    assert!(
        !self_out
            .diagnostics
            .iter()
            .any(|d| d.message_key == "accessor_collision"),
        "mutually exclusive names of a single descriptor must NOT emit accessor_collision"
    );

    // 3. Compact conditional parent rename collision: `:parent:sub` vs `:alt:sub` when
    //    `if (e) project(":parent").name = "alt"` MUST detect descendant collision and keep
    //    `projects.alt.sub` unresolved without eagerly expanding synthetic descendant paths.
    let parent_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":parent\", \":parent:sub\", \":alt:sub\", \":clean\")\nif (enabled) {\n    project(\":parent\").name = \"alt\"\n}\nif (enabled2) {\n    project(\":parent\").name = \"ghost\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(projects.alt.sub)\n    implementation(projects.ghost.sub)\n    implementation(projects.clean)\n}\n",
        ),
        parse_file("parent/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("parent/sub/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("alt/sub/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("clean/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (parent_out, parent_ctx) = run_resolve(&parent_files, &inv_from_files(&parent_files));
    let app_mid = ModuleId::new(&BuildId::root(), ":app");
    let clean_mid = ModuleId::new(&BuildId::root(), ":clean");
    assert_eq!(
        parent_ctx.dep_edges.len(),
        1,
        "only :clean should resolve; :alt:sub and :ghost:sub must stay unresolved: {:?}",
        parent_ctx.dep_edges
    );
    assert_eq!(parent_ctx.dep_edges[0].owning_project, app_mid);
    assert_eq!(parent_ctx.dep_edges[0].target_project, clean_mid);
    assert!(
        parent_out
            .diagnostics
            .iter()
            .any(|d| d.message_key == "accessor_collision"),
        "conditional parent rename colliding on :alt:sub must emit accessor_collision"
    );
    let ghost_unres = parent_out.edges.iter().any(|e| {
        e.kind() == "dep"
            && e.knowledge() == Knowledge::Unresolved
            && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
            && e.evidence().iter().any(|ev| ev.span.line() == 3)
    });
    assert!(
        ghost_unres,
        "projects.ghost.sub under conditional rename destination root must be AmbiguousBinding"
    );
}

#[test]
fn turn48_composed_parent_child_rename_and_two_conditional_dest_collision() {
    // 1. Composed conditional parent + child renames:
    //    `if (renameChild) project(":parent:child").name = "new_child"`
    //    `if (renameParent) project(":parent").name = "new_parent"`
    //    MUST prevent `projects.newParent.newChild` from resolving authoritatively to `:new-parent:new-child`.
    let composed_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":parent:child\", \":new-parent:new-child\", \":unaffected\")\nif (renameChild) {\n    project(\":parent:child\").name = \"new_child\"\n}\nif (renameParent) {\n    project(\":parent\").name = \"new_parent\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(projects.newParent.newChild)\n    implementation(projects.unaffected)\n}\n",
        ),
        parse_file("parent/child/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("new-parent/new-child/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("unaffected/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (composed_out, composed_ctx) = run_resolve(&composed_files, &inv_from_files(&composed_files));
    assert_eq!(
        composed_ctx.dep_edges.len(),
        1,
        "only :unaffected should resolve; projects.newParent.newChild must NOT be falsely certain: {:?}",
        composed_ctx.dep_edges
    );
    assert_eq!(
        composed_ctx.dep_edges[0].target_project,
        ModuleId::new(&BuildId::root(), ":unaffected")
    );
    assert!(
        composed_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
                && e.evidence().iter().any(|ev| ev.span.line() == 2)
        }),
        "projects.newParent.newChild must be AmbiguousBinding"
    );

    // 2. Two distinct conditional rename destinations colliding on the same accessor key
    //    (`some-module` vs `some_module`) when neither original module occupies that key
    //    MUST still emit `accessor_collision` and keep `projects.someModule` unresolved.
    let two_dest_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":first\", \":second\")\nif (a) {\n    project(\":first\").name = \"some-module\"\n}\nif (b) {\n    project(\":second\").name = \"some_module\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(projects.someModule) }\n",
        ),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("second/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (two_out, two_ctx) = run_resolve(&two_dest_files, &inv_from_files(&two_dest_files));
    assert!(two_ctx.dep_edges.is_empty());
    assert_eq!(
        two_out
            .diagnostics
            .iter()
            .filter(|d| d.message_key == "accessor_collision")
            .count(),
        1,
        "two distinct conditional destinations sharing someModule must emit exactly one accessor_collision"
    );
    assert!(
        two_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
        }),
        "projects.someModule must stay AmbiguousBinding"
    );

    // 3. Repeated conditional renames on a parent with many descendants complete cleanly
    //    without redundant subtree invalidation or false collisions on unrelated modules.
    let mut many_settings = String::from(
        "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":parent\", \":safe\"",
    );
    let mut many_files = Vec::new();
    for i in 0..40 {
        many_settings.push_str(&format!(", \":parent:c{i}\""));
        many_files.push(parse_file(
            &format!("parent/c{i}/build.gradle.kts"),
            ParserKind::GradleKts,
            "",
        ));
    }
    many_settings.push_str(")\n");
    for r in 0..40 {
        many_settings.push_str(&format!("if (r{r}) {{ project(\":parent\").name = \"alt{r}\" }}\n"));
    }
    many_files.push(parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        &many_settings,
    ));
    many_files.push(parse_file(
        "app/build.gradle.kts",
        ParserKind::GradleKts,
        "dependencies {\n    implementation(projects.alt5.c7)\n    implementation(projects.safe)\n}\n",
    ));
    many_files.push(parse_file("parent/build.gradle.kts", ParserKind::GradleKts, ""));
    many_files.push(parse_file("safe/build.gradle.kts", ParserKind::GradleKts, ""));
    let (_many_out, many_ctx) = run_resolve(&many_files, &inv_from_files(&many_files));
    assert_eq!(many_ctx.dep_edges.len(), 1);
    assert_eq!(
        many_ctx.dep_edges[0].target_project,
        ModuleId::new(&BuildId::root(), ":safe")
    );
}

#[test]
fn turn49_descriptor_replacement_invalidation_and_unsupported_parent_rename_dest() {
    // 1. Descriptor replacement at `:a` after dynamic conditional rename + unconditional move:
    //    `uncertain_subtrees` MUST be invalidated when `:a` leaves `build.modules` so the later
    //    conditional rename on the new `:a` descriptor is NOT skipped.
    let repl_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":a\")\nif (flag) {\n    project(\":a\").name = dynamicName\n}\nproject(\":a\").name = \"moved\"\ninclude(\":a\")\nif (enabled) {\n    project(\":a\").name = \"replacement\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":a\")) }\n",
        ),
        parse_file("a/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (repl_out, repl_ctx) = run_resolve(&repl_files, &inv_from_files(&repl_files));
    assert!(
        repl_ctx.dep_edges.is_empty(),
        "new :a descriptor invalidated by later conditional rename must NOT be authoritative: {:?}",
        repl_ctx.dep_edges
    );
    assert!(
        repl_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.evidence().iter().any(|ev| ev.path.as_str() == "app/build.gradle.kts")
        }),
        "project(\":a\") must be explicitly Unresolved"
    );

    // 2. Unsupported unconditional parent rename records destination uncertainty so
    //    `projects.newParent.child` cannot resolve authoritatively to `:new-parent:child`.
    let parent_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":parent:child\", \":new-parent:child\", \":clean\")\nproject(\":parent\").name = \"new_parent\"\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(projects.newParent.child)\n    implementation(projects.clean)\n}\n",
        ),
        parse_file("parent/child/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("new-parent/child/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("clean/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (parent_out, parent_ctx) = run_resolve(&parent_files, &inv_from_files(&parent_files));
    assert_eq!(parent_ctx.dep_edges.len(), 1);
    assert_eq!(
        parent_ctx.dep_edges[0].target_project,
        ModuleId::new(&BuildId::root(), ":clean")
    );
    assert!(
        parent_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
                && e.evidence().iter().any(|ev| ev.span.line() == 2)
        }),
        "projects.newParent.child must stay AmbiguousBinding after unsupported parent rename"
    );
    assert!(
        parent_out
            .diagnostics
            .iter()
            .any(|d| d.message_key == "accessor_collision"),
        "expected accessor_collision for unsupported parent rename destination conflict"
    );

    // 3. Repeated leaf rename collisions into an occupied parent mark both the colliding leaves
    //    and the occupied parent subtree uncertain.
    let coll_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":occ\", \":occ:sub\", \":l1\", \":l2\")\nproject(\":l1\").name = \"occ\"\nproject(\":l2\").name = \"occ\"\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(project(\":occ\"))\n    implementation(project(\":occ:sub\"))\n    implementation(project(\":l1\"))\n    implementation(project(\":l2\"))\n}\n",
        ),
        parse_file("occ/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("occ/sub/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("l1/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("l2/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (coll_out, coll_ctx) = run_resolve(&coll_files, &inv_from_files(&coll_files));
    assert!(
        coll_ctx.dep_edges.is_empty(),
        "colliding leaves and occupied parent subtree must all stay uncertain: {:?}",
        coll_ctx.dep_edges
    );
    let mut coll_unres_lines: Vec<u32> = coll_out
        .edges
        .iter()
        .filter(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
        })
        .filter_map(|e| {
            e.evidence()
                .iter()
                .find(|ev| ev.path.as_str() == "app/build.gradle.kts")
                .map(|ev| ev.span.line())
        })
        .collect();
    coll_unres_lines.sort();
    assert_eq!(
        coll_unres_lines,
        vec![2, 3, 4, 5],
        "expected all 4 colliding deps (:occ, :occ:sub, :l1, :l2) to be explicitly Unresolved(DynamicContextMutation)"
    );
}

#[test]
fn turn50_unconditional_rename_to_cond_dest_and_nonexistent_subtree_cache() {
    // 1. Unconditional leaf rename landing on a conditional rename destination MUST inherit
    //    destination uncertainty so `project(":replacement")` is NOT authoritative.
    let ren_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":first\", \":second\")\nif (enabled) {\n    project(\":first\").name = \"replacement\"\n}\nproject(\":second\").name = \"replacement\"\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":replacement\")) }\n",
        ),
        parse_file("first/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("second/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (ren_out, ren_ctx) = run_resolve(&ren_files, &inv_from_files(&ren_files));
    assert!(
        ren_ctx.dep_edges.is_empty(),
        "unconditional rename landing on conditional destination must NOT be authoritative: {:?}",
        ren_ctx.dep_edges
    );
    assert!(
        ren_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                && e.evidence()
                    .iter()
                    .any(|ev| ev.path.as_str() == "app/build.gradle.kts")
        }),
        "project(\":replacement\") must be Unresolved(DynamicContextMutation)"
    );

    // 2. Conditional rename targeting a nonexistent descriptor (from a skipped conditional include)
    //    MUST NOT poison `uncertain_subtrees` for a later unconditional `include(":a")`.
    let nonexist_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\nif (flag) {\n    include(\":a\")\n    project(\":a\").name = \"temporary\"\n}\ninclude(\":a\")\nif (enabled) {\n    project(\":a\").name = \"replacement\"\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":a\")) }\n",
        ),
        parse_file("a/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (ne_out, ne_ctx) = run_resolve(&nonexist_files, &inv_from_files(&nonexist_files));
    assert!(
        ne_ctx.dep_edges.is_empty(),
        "skipped conditional include must NOT mask later conditional rename on :a: {:?}",
        ne_ctx.dep_edges
    );
    assert!(
        ne_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                && e.evidence()
                    .iter()
                    .any(|ev| ev.path.as_str() == "app/build.gradle.kts")
        }),
        "project(\":a\") must be Unresolved(DynamicContextMutation)"
    );
}

#[test]
fn turn51_conditional_include_accessor_collision_and_pending_mutations() {
    // 1. Conditional include colliding with existing module MUST mark `projects.someModule`
    //    ambiguous and emit `accessor_collision` without materializing `:some_module`.
    let inc_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":some-module\", \":clean\")\nif (enabled) {\n    include(\":some_module\")\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(projects.someModule)\n    implementation(projects.clean)\n}\n",
        ),
        parse_file("some-module/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("clean/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (inc_out, inc_ctx) = run_resolve(&inc_files, &inv_from_files(&inc_files));
    assert!(
        !inc_ctx
            .modules
            .contains_key(&ModuleId::new(&BuildId::root(), ":some_module")),
        "conditional include must NOT materialize phantom :some_module descriptor"
    );
    assert_eq!(inc_ctx.dep_edges.len(), 1);
    assert_eq!(
        inc_ctx.dep_edges[0].target_project,
        ModuleId::new(&BuildId::root(), ":clean")
    );
    assert!(
        inc_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::AmbiguousBinding)
                && e.evidence().iter().any(|ev| ev.span.line() == 2)
        }),
        "projects.someModule must stay AmbiguousBinding under conditional include collision"
    );
    assert!(
        inc_out
            .diagnostics
            .iter()
            .any(|d| d.message_key == "accessor_collision"),
        "expected accessor_collision for conditional include collision"
    );

    // 2. Conditional `projectDir` / `buildFileName` before later unconditional `include` MUST
    //    suppress default script extraction until a subsequent unconditional assignment recovers.
    let pend_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\nif (enabled) {\n    include(\":logic\")\n    project(\":logic\").projectDir = file(\"alternate\")\n    include(\":custom\")\n    project(\":custom\").buildFileName = \"alt.gradle.kts\"\n}\ninclude(\":logic\", \":custom\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "logic/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "custom/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_pend_out, pend_ctx) = run_resolve(&pend_files, &inv_from_files(&pend_files));
    assert!(
        pend_ctx.dep_edges.is_empty(),
        "pending conditional projectDir/buildFileName must suppress default build script deps: {:?}",
        pend_ctx.dep_edges
    );

    // 3. Source-ordered recovery via later unconditional literal assignments restores exact deps.
    let rec_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\nif (enabled) {\n    include(\":logic\")\n    project(\":logic\").projectDir = file(\"alternate\")\n    include(\":custom\")\n    project(\":custom\").buildFileName = \"alt.gradle.kts\"\n}\ninclude(\":logic\", \":custom\")\nproject(\":logic\").projectDir = file(\"logic\")\nproject(\":custom\").buildFileName = \"build.gradle.kts\"\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "logic/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "custom/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_rec_out, rec_ctx) = run_resolve(&rec_files, &inv_from_files(&rec_files));
    assert_eq!(
        rec_ctx.dep_edges.len(),
        2,
        "later unconditional projectDir/buildFileName must recover both :logic and :custom deps: {:?}",
        rec_ctx.dep_edges
    );
}

#[test]
fn turn52_conditional_plugin_module_child_dir_inheritance_and_redundant_inc_rename() {
    // 1. Conditional plugin module in visible `build-a` prevents `build-b`'s `demo.library` from
    //    winning authoritatively (and does NOT materialize a phantom module in `build-a`).
    let plugin_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app\", \":core\")\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.library\") }\n",
        ),
        parse_file(
            "build-a/settings.gradle.kts",
            ParserKind::GradleKts,
            "if (enabled) include(\":logic\")\n",
        ),
        parse_file(
            "build-a/logic/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\n",
        ),
        parse_file(
            "build-b/settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":logic\")\n",
        ),
        parse_file(
            "build-b/logic/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\n",
        ),
        parse_file(
            "build-b/logic/src/main/kotlin/demo.library.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":core\")) }\n",
        ),
    ];
    let (p_out, p_ctx) = run_resolve(&plugin_files, &inv_from_files(&plugin_files));
    assert!(
        p_ctx.dep_edges.is_empty(),
        "conditional plugin module in build-a must prevent build-b demo.library from winning uniquely: {:?}",
        p_ctx.dep_edges
    );
    assert!(
        p_out
            .diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::DynamicContextMutation),
        "expected DynamicContextMutation diagnostic for uncertain conditional plugin module"
    );
    let build_a_logic = ModuleId::new(&BuildId::try_new("build-a").unwrap(), ":logic");
    assert!(
        !p_ctx.modules.contains_key(&build_a_logic),
        "build-a conditional include must NOT materialize phantom :logic module: {:?}",
        p_ctx.modules.keys().collect::<Vec<_>>()
    );

    // 2. Conditional child creation before parent `projectDir` reassignment makes later
    //    unconditional child materialization directory-ambiguous (neither `parent/child` nor
    //    `alternate/child` can emit authoritative deps).
    let child_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\nif (enabled) include(\":parent:child\")\nproject(\":parent\").projectDir = file(\"alternate\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "alternate/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_child_out, child_ctx) = run_resolve(&child_files, &inv_from_files(&child_files));
    assert!(
        child_ctx.dep_edges.is_empty(),
        "conditional child directory-inheritance ambiguity must suppress alternate/child deps: {:?}",
        child_ctx.dep_edges
    );

    // 3. Redundant conditional include followed by unconditional include + rename MUST consume
    //    the conditional candidate so `:some_module` does NOT falsely collide with `:some-module`.
    let red_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":some-module\")\nif (enabled) include(\":some_module\")\ninclude(\":some_module\")\nproject(\":some_module\").name = \"other\"\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(projects.someModule)\n    implementation(projects.other)\n}\n",
        ),
        parse_file("some-module/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("some_module/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (red_out, red_ctx) = run_resolve(&red_files, &inv_from_files(&red_files));
    assert_eq!(
        red_ctx.dep_edges.len(),
        2,
        "both projects.someModule and projects.other should resolve cleanly: {:?}",
        red_ctx.dep_edges
    );
    assert!(
        !red_out
            .diagnostics
            .iter()
            .any(|d| d.message_key == "accessor_collision"),
        "consumed conditional include must NOT emit false accessor_collision after rename"
    );
}

#[test]
fn turn53_dynamic_plugin_include_rename_over_cond_inc_and_parent_middle_dir() {
    // 1. Dynamic plugin-module include in visible `build-a` prevents `build-b`'s `demo.library`
    //    from winning authoritatively.
    let dyn_plugin_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement {\n    includeBuild(\"build-a\")\n    includeBuild(\"build-b\")\n}\ninclude(\":app\", \":core\")\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.library\") }\n",
        ),
        parse_file(
            "build-a/settings.gradle.kts",
            ParserKind::GradleKts,
            "include(selectedModule)\n",
        ),
        parse_file(
            "build-a/logic/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\n",
        ),
        parse_file(
            "build-b/settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":logic\")\n",
        ),
        parse_file(
            "build-b/logic/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\n",
        ),
        parse_file(
            "build-b/logic/src/main/kotlin/demo.library.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":core\")) }\n",
        ),
    ];
    let (dp_out, dp_ctx) = run_resolve(&dyn_plugin_files, &inv_from_files(&dyn_plugin_files));
    assert!(
        dp_ctx.dep_edges.is_empty(),
        "dynamic include in build-a must prevent build-b demo.library from winning uniquely: {:?}",
        dp_ctx.dep_edges
    );
    assert!(
        dp_out.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::DynamicContextMutation
                && matches!(&d.location, DiagnosticLocation::Source { path, .. } if path.as_str() == "app/build.gradle.kts")
        }),
        "expected DynamicContextMutation diagnostic at app/build.gradle.kts"
    );

    // 2. Unconditional leaf rename landing on a conditionally included destination MUST keep
    //    both direct `project(":replacement")` and `projects.replacement` unresolved.
    let ren_cond_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":original\")\nif (enabled) include(\":replacement\")\nproject(\":original\").name = \"replacement\"\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(project(\":replacement\"))\n    implementation(projects.replacement)\n}\n",
        ),
        parse_file("original/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (rc_out, rc_ctx) = run_resolve(&ren_cond_files, &inv_from_files(&ren_cond_files));
    assert!(
        rc_ctx.dep_edges.is_empty(),
        "rename over conditional include must NOT produce authoritative direct or accessor edges: {:?}",
        rc_ctx.dep_edges
    );
    let mut rc_unres_lines: Vec<u32> = rc_out
        .edges
        .iter()
        .filter(|e| e.kind() == "dep" && e.knowledge() == Knowledge::Unresolved)
        .filter_map(|e| {
            e.evidence()
                .iter()
                .find(|ev| ev.path.as_str() == "app/build.gradle.kts")
                .map(|ev| ev.span.line())
        })
        .collect();
    rc_unres_lines.sort();
    assert_eq!(rc_unres_lines, vec![2, 3]);

    // 3. Reassigning `:parent`'s `projectDir` MUST NOT invalidate a conditional grandchild whose
    //    nearest existing ancestor `:parent:middle` was already materialized.
    let mid_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent:middle\")\nif (enabled) include(\":parent:middle:child\")\nproject(\":parent\").projectDir = file(\"alternate\")\ninclude(\":parent:middle:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/middle/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_mid_out, mid_ctx) = run_resolve(&mid_files, &inv_from_files(&mid_files));
    assert_eq!(
        mid_ctx.dep_edges.len(),
        1,
        "child inheriting from unchanged :parent:middle must retain exact parent/middle/child deps: {:?}",
        mid_ctx.dep_edges
    );
}

#[test]
fn turn54_dynamic_include_accessor_cond_desc_parent_rename_and_noop_dir() {
    // 1. Dynamic `include(selectedModule)` blocks `projects.someModule` from resolving uniquely,
    //    while independently resolvable direct `project(":some-module")` remains exact.
    let dyn_acc_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":some-module\")\ninclude(selectedModule)\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(projects.someModule)\n    implementation(project(\":some-module\"))\n}\n",
        ),
        parse_file("some-module/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (da_out, da_ctx) = run_resolve(&dyn_acc_files, &inv_from_files(&dyn_acc_files));
    assert_eq!(da_ctx.dep_edges.len(), 1);
    assert!(
        da_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                && e.evidence().iter().any(|ev| ev.span.line() == 2)
        }),
        "projects.someModule must be Unresolved(DynamicContextMutation) under dynamic include"
    );
    assert!(
        da_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Declared
                && e.evidence().iter().any(|ev| ev.span.line() == 3)
        }),
        "direct project(\":some-module\") must remain Declared"
    );

    // 2. Conditional descendant blocks leaf-rename handling of its parent (`unsupported_parent_rename`).
    let cond_desc_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\nif (enabled) include(\":parent:child\")\nproject(\":parent\").name = \"renamed\"\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":renamed\")) }\n",
        ),
        parse_file("parent/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (cd_out, cd_ctx) = run_resolve(&cond_desc_files, &inv_from_files(&cond_desc_files));
    assert!(
        cd_ctx.dep_edges.is_empty(),
        "parent rename with conditional descendant must NOT become authoritative: {:?}",
        cd_ctx.dep_edges
    );
    assert!(
        cd_out
            .diagnostics
            .iter()
            .any(|d| d.message_key == "unsupported_parent_rename"),
        "expected unsupported_parent_rename diagnostic"
    );

    // 3. No-op `projectDir` assignment (`file("parent")` on default `parent/`) MUST NOT invalidate
    //    conditional child inheritance.
    let noop_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\nif (enabled) include(\":parent:child\")\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_noop_out, noop_ctx) = run_resolve(&noop_files, &inv_from_files(&noop_files));
    assert_eq!(
        noop_ctx.dep_edges.len(),
        1,
        "no-op projectDir assignment must preserve valid parent/child deps: {:?}",
        noop_ctx.dep_edges
    );
}

#[test]
fn turn55_intermediate_parent_transfer_and_dynamic_include_dir_inheritance() {
    // 1. Conditional child created before its intermediate parent `:parent` is materialized MUST
    //    become directory-ambiguous when `:parent`'s `projectDir` subsequently changes before the
    //    unconditional `include(":parent:child")`.
    let inter_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\nif (enabled) include(\":parent:child\")\ninclude(\":parent\")\nproject(\":parent\").projectDir = file(\"alternate\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "alternate/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_inter_out, inter_ctx) = run_resolve(&inter_files, &inv_from_files(&inter_files));
    assert!(
        inter_ctx.dep_edges.is_empty(),
        "child conditionally created before :parent materialization and dir change must stay directory-ambiguous: {:?}",
        inter_ctx.dep_edges
    );
    let child_mid = ModuleId::new(&BuildId::root(), ":parent:child");
    let inter_child = inter_ctx
        .modules
        .get(&child_mid)
        .expect(":parent:child must exist in modules");
    assert!(inter_child.project_dir.is_none());
    assert!(inter_child.build_script.is_none());

    // 2. Dynamic `include(selectedModule)` followed by parent `projectDir` change MUST mark a
    //    subsequently included child directory-ambiguous.
    let dyn_dir_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\ninclude(selectedModule)\nproject(\":parent\").projectDir = file(\"alternate\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "alternate/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_dd_out, dd_ctx) = run_resolve(&dyn_dir_files, &inv_from_files(&dyn_dir_files));
    assert!(
        dd_ctx.dep_edges.is_empty(),
        "child included after dynamic include and parent projectDir change must stay directory-ambiguous: {:?}",
        dd_ctx.dep_edges
    );
    let dd_child = dd_ctx
        .modules
        .get(&child_mid)
        .expect(":parent:child must exist in modules");
    assert!(dd_child.project_dir.is_none());
    assert!(dd_child.build_script.is_none());
}

#[test]
fn turn56_dynamic_include_blocks_rename_restored_dir_and_depth_limit() {
    // 1. Dynamic include gates leaf-rename eligibility so neither `project(":renamed")` nor
    //    `project(":parent")` becomes authoritative, while unrelated `:other` stays Declared.
    let dyn_ren_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\", \":other\")\ninclude(selectedModule)\nproject(\":parent\").name = \"renamed\"\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(project(\":renamed\"))\n    implementation(project(\":parent\"))\n    implementation(project(\":other\"))\n}\n",
        ),
        parse_file("parent/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("other/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (dr_out, dr_ctx) = run_resolve(&dyn_ren_files, &inv_from_files(&dyn_ren_files));
    assert_eq!(dr_ctx.dep_edges.len(), 1);
    assert_eq!(
        dr_ctx.dep_edges[0].target_project,
        ModuleId::new(&BuildId::root(), ":other")
    );
    assert!(
        dr_out
            .diagnostics
            .iter()
            .any(|d| d.message_key == "uncertain_rename_under_dynamic_include"),
        "expected uncertain_rename_under_dynamic_include diagnostic"
    );

    // 2. Parent `projectDir` changed and restored back to exact original directory preserves valid
    //    conditional child inheritance (`parent/child/build.gradle.kts`).
    let rest_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\nif (enabled) include(\":parent:child\")\nproject(\":parent\").projectDir = file(\"alternate\")\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_rest_out, rest_ctx) = run_resolve(&rest_files, &inv_from_files(&rest_files));
    assert_eq!(
        rest_ctx.dep_edges.len(),
        1,
        "restored parent directory must preserve valid parent/child deps: {:?}",
        rest_ctx.dep_edges
    );

    // 3. Over-deep conditional include path (> 64 segments) triggers `include_depth_limit`
    //    instead of expanding quadratic prefix sets.
    let deep_path = (0..80)
        .map(|i| format!("m{i}"))
        .collect::<Vec<_>>()
        .join(":");
    let deep_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            &format!("enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":safe\")\nif (enabled) include(\":{deep_path}\")\n"),
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n    implementation(projects.safe)\n    implementation(project(\":safe\"))\n}\n",
        ),
        parse_file("safe/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (deep_out, deep_ctx) = run_resolve(&deep_files, &inv_from_files(&deep_files));
    assert!(
        deep_out
            .diagnostics
            .iter()
            .any(|d| d.message_key == "include_depth_limit"),
        "expected include_depth_limit diagnostic for 80-segment conditional include"
    );
    assert_eq!(
        deep_ctx.dep_edges.len(),
        1,
        "projects.safe must fail closed while direct project(\":safe\") remains Declared"
    );
    assert!(
        deep_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Unresolved
                && e.reason_code() == Some(ReasonCode::DynamicContextMutation)
                && e.evidence().iter().any(|ev| ev.span.line() == 2)
        }),
        "projects.safe on line 2 must be Unresolved(DynamicContextMutation)"
    );
    assert!(
        deep_out.edges.iter().any(|e| {
            e.kind() == "dep"
                && e.knowledge() == Knowledge::Declared
                && e.evidence().iter().any(|ev| ev.span.line() == 3)
        }),
        "direct project(\":safe\") on line 3 must remain Declared"
    );
}

#[test]
fn turn57_repeated_cond_includes_implicit_parent_restore_and_dyn_restore() {
    let child_mid = ModuleId::new(&BuildId::root(), ":parent:child");

    // 1. Repeated conditional includes observing DIFFERENT parent directories MUST stay
    //    directory-ambiguous even when the parent is later restored to the first snapshot.
    let rep_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\nif (first) include(\":parent:child\")\nproject(\":parent\").projectDir = file(\"alternate\")\nif (second) include(\":parent:child\")\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "alternate/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_rep_out, rep_ctx) = run_resolve(&rep_files, &inv_from_files(&rep_files));
    assert!(
        rep_ctx.dep_edges.is_empty(),
        "conflicting repeated conditional include snapshots must stay ambiguous: {:?}",
        rep_ctx.dep_edges
    );
    let rep_child = rep_ctx.modules.get(&child_mid).expect(":parent:child exists");
    assert!(rep_child.project_dir.is_none());
    assert!(rep_child.build_script.is_none());

    // 2. Implicit parent initially absent, then materialized, changed, and restored back to
    //    its derived default `parent/` MUST preserve valid `parent/child` dependencies.
    let imp_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\nif (enabled) include(\":parent:child\")\ninclude(\":parent\")\nproject(\":parent\").projectDir = file(\"alternate\")\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_imp_out, imp_ctx) = run_resolve(&imp_files, &inv_from_files(&imp_files));
    assert_eq!(
        imp_ctx.dep_edges.len(),
        1,
        "implicit parent restored to default parent/ must preserve valid parent/child deps: {:?}",
        imp_ctx.dep_edges
    );

    // 3. Dynamic include + temporary parent dir change + restoration with NO intervening dynamic
    //    include MUST preserve valid `parent/child` dependencies.
    let dyn_rest_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\ninclude(selectedModule)\nproject(\":parent\").projectDir = file(\"alternate\")\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_dr_out, dr_ctx) = run_resolve(&dyn_rest_files, &inv_from_files(&dyn_rest_files));
    assert_eq!(
        dr_ctx.dep_edges.len(),
        1,
        "restored parent dir after dynamic include (no intervening dynamic include) must preserve deps: {:?}",
        dr_ctx.dep_edges
    );

    // 4. Intervening dynamic include while parent is at `alternate/` followed by restoration back
    //    to `parent/` MUST remain directory-ambiguous.
    let dyn_inter_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\ninclude(dyn1)\nproject(\":parent\").projectDir = file(\"alternate\")\ninclude(dyn2)\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "alternate/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_di_out, di_ctx) = run_resolve(&dyn_inter_files, &inv_from_files(&dyn_inter_files));
    assert!(
        di_ctx.dep_edges.is_empty(),
        "intervening dynamic include at alternate/ must keep :parent:child directory-ambiguous: {:?}",
        di_ctx.dep_edges
    );
    let di_child = di_ctx.modules.get(&child_mid).expect(":parent:child exists");
    assert!(di_child.project_dir.is_none());
    assert!(di_child.build_script.is_none());
}

#[test]
fn turn58_implicit_parent_pending_dir_and_repeated_dyn_restore() {
    let child_mid = ModuleId::new(&BuildId::root(), ":parent:child");

    // 1. Conditional mutation of an implicit (not-yet-materialized) parent BEFORE conditional
    //    child inclusion MUST make the child's directory snapshot Ambiguous even after later
    //    materialization and explicit restoration to `parent/`.
    let pend_imp_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\")\nif (enabled) {\n    include(\":parent\")\n    project(\":parent\").projectDir = file(\"alternate\")\n    include(\":parent:child\")\n}\ninclude(\":parent\")\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "alternate/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_pi_out, pi_ctx) = run_resolve(&pend_imp_files, &inv_from_files(&pend_imp_files));
    assert!(
        pi_ctx.dep_edges.is_empty(),
        "implicit parent with pending dir mutation must keep child directory-ambiguous: {:?}",
        pi_ctx.dep_edges
    );
    let pi_child = pi_ctx.modules.get(&child_mid).expect(":parent:child exists");
    assert!(pi_child.project_dir.is_none());
    assert!(pi_child.build_script.is_none());

    // 2. Repeated dynamic includes that ALL observe `parent/` (no dynamic include while at
    //    `alternate/`) MUST preserve valid `parent/child` dependencies.
    let rep_dyn_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\ninclude(dynamic1)\nproject(\":parent\").projectDir = file(\"alternate\")\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(dynamic2)\nproject(\":parent\").projectDir = file(\"alternate\")\nproject(\":parent\").projectDir = file(\"parent\")\ninclude(\":parent:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "parent/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_rd_out, rd_ctx) = run_resolve(&rep_dyn_files, &inv_from_files(&rep_dyn_files));
    assert_eq!(
        rd_ctx.dep_edges.len(),
        1,
        "repeated dynamic includes at identical parent/ directory must preserve valid deps: {:?}",
        rd_ctx.dep_edges
    );
}

#[test]
fn turn59_ambiguous_implicit_parent_propagates_to_descendant() {
    // Conflicting conditional observations on implicit `:parent:middle` MUST propagate
    // `CondDirSnap::Ambiguous` to `:parent:middle:child` so later explicit recovery of
    // `:parent:middle` cannot make `alternate/middle/child/build.gradle.kts` authoritative.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":parent\")\nif (first) include(\":parent:middle\")\nproject(\":parent\").projectDir = file(\"alternate\")\nif (second) include(\":parent:middle:child\")\ninclude(\":parent:middle\")\nproject(\":parent:middle\").projectDir = file(\"alternate/middle\")\ninclude(\":parent:middle:child\")\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file(
            "alternate/middle/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
        parse_file(
            "parent/middle/child/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies { implementation(project(\":app\")) }\n",
        ),
    ];
    let (_out, ctx) = run_resolve(&files, &inv_from_files(&files));
    assert!(
        ctx.dep_edges.is_empty(),
        "ambiguous implicit :parent:middle must propagate ambiguity to :parent:middle:child: {:?}",
        ctx.dep_edges
    );
    let child_mid = ModuleId::new(&BuildId::root(), ":parent:middle:child");
    let child = ctx
        .modules
        .get(&child_mid)
        .expect(":parent:middle:child exists");
    assert!(child.project_dir.is_none());
    assert!(child.build_script.is_none());
}

#[test]
fn ordinal_free_declaration_ids_survive_top_insertion_and_disambiguate_duplicates() {
    let mut settings = String::from("rootProject.name = \"StableIds\"\ninclude(\":app\", \":inserted\"");
    let mut base_deps = String::new();
    let mut files_base = Vec::new();
    let mut files_inserted = Vec::new();

    for i in 0..10 {
        settings.push_str(&format!(", \":lib{i}\""));
        base_deps.push_str(&format!("    implementation(project(\":lib{i}\"))\n"));
        let path = format!("lib{i}/build.gradle.kts");
        files_base.push(parse_file(&path, ParserKind::GradleKts, ""));
        files_inserted.push(parse_file(&path, ParserKind::GradleKts, ""));
    }
    settings.push_str(")\n");
    base_deps.push_str("    testImplementation(project(\":lib0\"))\n");
    base_deps.push_str("    testImplementation(testFixtures(project(\":lib0\")))\n");
    // Exact duplicate declaration receives distinct `#0` / `#1` indices.
    base_deps.push_str("    implementation(project(\":lib0\"))\n");

    files_base.push(parse_file("settings.gradle.kts", ParserKind::GradleKts, &settings));
    files_inserted.push(parse_file("settings.gradle.kts", ParserKind::GradleKts, &settings));
    files_base.push(parse_file("inserted/build.gradle.kts", ParserKind::GradleKts, ""));
    files_inserted.push(parse_file("inserted/build.gradle.kts", ParserKind::GradleKts, ""));
    files_base.push(parse_file(
        "app/build.gradle.kts",
        ParserKind::GradleKts,
        &format!("dependencies {{\n{base_deps}}}\n"),
    ));
    files_inserted.push(parse_file(
        "app/build.gradle.kts",
        ParserKind::GradleKts,
        &format!("dependencies {{\n    implementation(project(\":inserted\"))\n{base_deps}}}\n"),
    ));

    let (out_base, _) = run_resolve(&files_base, &inv_from_files(&files_base));
    let (out_inserted, _) = run_resolve(&files_inserted, &inv_from_files(&files_inserted));

    let app_id = ModuleId::new(&BuildId::root(), ":app").as_node_id();
    let inserted_id = ModuleId::new(&BuildId::root(), ":inserted").as_node_id();

    let dep_ids_base: Vec<(String, String)> = out_base
        .edges
        .iter()
        .filter(|e| e.kind() == "dep" && e.from_id() == &app_id)
        .map(|e| {
            let sem: serde_json::Value = serde_json::from_str(e.semantic_json()).unwrap();
            (
                e.id().as_str().to_string(),
                sem["decl_id"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let dep_ids_inserted: Vec<(String, String)> = out_inserted
        .edges
        .iter()
        .filter(|e| e.kind() == "dep" && e.from_id() == &app_id && e.to_id() != &inserted_id)
        .map(|e| {
            let sem: serde_json::Value = serde_json::from_str(e.semantic_json()).unwrap();
            (
                e.id().as_str().to_string(),
                sem["decl_id"].as_str().unwrap().to_string(),
            )
        })
        .collect();

    assert_eq!(dep_ids_base.len(), 13);
    assert_eq!(dep_ids_inserted, dep_ids_base);

    let DomainProjections::Gradle(ref gp) = out_base.projections else {
        panic!("expected Gradle projections");
    };
    let lib0_impl_decls: Vec<&str> = gp
        .declarations
        .iter()
        .map(|(did, _, _)| did.as_str())
        .filter(|d| d.contains("implementation") && d.contains("lib0") && d.contains("default"))
        .collect();
    assert_eq!(lib0_impl_decls.len(), 2);
    assert!(lib0_impl_decls.iter().any(|d| d.ends_with("/0")));
    assert!(lib0_impl_decls.iter().any(|d| d.ends_with("/1")));

    let lib0_test_default: Vec<&str> = gp
        .declarations
        .iter()
        .map(|(did, _, _)| did.as_str())
        .filter(|d| d.contains("testImplementation") && d.contains("lib0") && d.contains("default"))
        .collect();
    let lib0_test_fixtures: Vec<&str> = gp
        .declarations
        .iter()
        .map(|(did, _, _)| did.as_str())
        .filter(|d| d.contains("testImplementation") && d.contains("lib0") && d.contains("test_fixtures"))
        .collect();
    assert_eq!(lib0_test_default.len(), 1);
    assert_eq!(lib0_test_fixtures.len(), 1);
    assert!(lib0_test_default[0].ends_with("/0"));
    assert!(lib0_test_fixtures[0].ends_with("/0"));
}

#[test]
fn b3_computed_includes_unknown_config_helpers_and_catalog_diagnostics() {
    // 1. Computed settings includes mark dynamic inventory and suppress Derived accessors.
    for src in [
        "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":core\")\nlistOf(\":x\").forEach { include(it) }\n",
        "enableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":core\")\nfor (m in listOf(\":x\")) include(m)\n",
    ] {
        let files = vec![
            parse_file("settings.gradle.kts", ParserKind::GradleKts, src),
            parse_file("app/build.gradle.kts", ParserKind::GradleKts, "dependencies { implementation(projects.core) }\n"),
            parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        ];
        let (out, _) = run_resolve(&files, &inv_from_files(&files));
        assert!(out.diagnostics.iter().any(|d| d.reason_code == ReasonCode::UnsupportedExpression));
        assert!(!out.edges.iter().any(|e| e.kind() == "dep" && e.knowledge() == Knowledge::Derived));
    }

    // 2. Custom config preserves local connectivity while emitting UnknownConfiguration.
    let custom = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, "include(\":app\", \":core\")\n"),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, "dependencies { add(\"customBucket\", project(\":core\")) }\n"),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (co, cc) = run_resolve(&custom, &inv_from_files(&custom));
    assert!(co.diagnostics.iter().any(|d| d.reason_code == ReasonCode::UnknownConfiguration));
    assert!(cc.dep_edges.iter().any(|e| e.target_project.as_str() == ModuleId::new(&BuildId::root(), ":core").as_node_id().as_str()));

    // 3. Kotlin helper lambdas, afterEvaluate, and Groovy dynamic add/apply plugin.
    // `customWrapper { ... }` is rejected at Phase A; `bareHelper(project(":core"))` is deferred
    // to Phase B so configured `custom_configurations` can match it, and emits
    // `unknown_dependency_call` during `resolve` when unconfigured.
    let kt = parse_file("app/build.gradle.kts", ParserKind::GradleKts, "afterEvaluate { dependencies { implementation(project(\":core\")) } }\ndependencies { customWrapper { implementation(project(\":core\")) }; bareHelper(project(\":core\")) }\ntasks.register(\"hi\") { println(\"ok\") }\n");
    assert!(kt.file_diagnostics.iter().any(|d| d.message_key == "dynamic_after_evaluate_dependencies"));
    assert_eq!(kt.file_diagnostics.iter().filter(|d| d.message_key == "unknown_dependency_call").count(), 1);
    let kt_files = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, "include(\":app\", \":core\")\n"),
        kt,
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (kt_out, _) = run_resolve(&kt_files, &inv_from_files(&kt_files));
    assert!(
        kt_out.diagnostics.iter().any(|d| d.message_key == "unknown_dependency_call"),
        "unconfigured bareHelper(project(\":core\")) must emit unknown_dependency_call in Phase B: {:?}",
        kt_out.diagnostics
    );

    let gr = parse_file("app/build.gradle", ParserKind::GradleGroovy, "apply plugin: pluginName\ndependencies { add(cfgName, project(':core')) }\n");
    assert!(gr.file_diagnostics.iter().any(|d| d.message_key == "dynamic_plugin_application"));
    assert!(gr.file_diagnostics.iter().any(|d| d.message_key == "dynamic_add_configuration"));

    // 4. Malformed catalog sections and missing version.ref.
    let bad = parse_file("gradle/libs.versions.toml", ParserKind::Toml, "libraries = 42\nbundles = [\"x\"]\n");
    assert_eq!(bad.parse_status, ParseStatus::Partial);
    assert_eq!(bad.file_diagnostics.iter().filter(|d| d.message_key == "catalog_section_invalid").count(), 2);

    let miss = parse_file("gradle/libs.versions.toml", ParserKind::Toml, "[versions]\nok = \"1.0\"\n[libraries]\na = { module = \"c:a\", version.ref = \"nope\" }\nb = { module = \"c:b\" }\n[plugins]\np = { id = \"c.p\", version.ref = \"nope\" }\n");
    assert_eq!(miss.file_diagnostics.iter().filter(|d| d.message_key == "catalog_missing_version_ref").count(), 2);
}

#[test]
fn b5_gradle_semantic_ids_survive_plugin_move_bundle_reorder_and_missing_swap() {
    let dep_ids = |o: &DomainOutput| -> BTreeSet<String> {
        o.edges.iter().filter(|e| e.kind() == "dep").map(|e| e.id().as_str().to_string()).collect()
    };

    // 1. Moving convention plugin application keeps dep EdgeId identical.
    let shared = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":core\")\n"),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "include(\":convention\")\n"),
        parse_file("build-logic/convention/build.gradle.kts", ParserKind::GradleKts, "plugins { `kotlin-dsl` }\ngradlePlugin { plugins { register(\"d\") { id = \"demo.conv\"; implementationClass = \"conv.P\" } } }\n"),
        parse_file("build-logic/convention/src/main/kotlin/P.kt", ParserKind::Kotlin, "package conv\nimport org.gradle.api.*\nclass P : Plugin<Project> { override fun apply(t: Project) { t.dependencies { add(\"implementation\", t.project(\":core\")) } } }\n"),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let mut fa = shared.clone();
    fa.push(parse_file("app/build.gradle.kts", ParserKind::GradleKts, "plugins { id(\"demo.conv\") }\n"));
    let mut fb = shared;
    fb.push(parse_file("app/build.gradle.kts", ParserKind::GradleKts, "\n\n// moved\nplugins { id(\"demo.conv\") }\n"));
    let (oa, _) = run_resolve(&fa, &inv_from_files(&fa));
    let (ob, _) = run_resolve(&fb, &inv_from_files(&fb));
    assert!(!dep_ids(&oa).is_empty());
    assert_eq!(dep_ids(&oa), dep_ids(&ob));

    // 2. Swapping differently configured missing-module refs preserves both IDs and targets.
    let pair = |deps: &str| {
        let fs = vec![
            parse_file("settings.gradle.kts", ParserKind::GradleKts, "include(\":app\")\n"),
            parse_file("app/build.gradle.kts", ParserKind::GradleKts, deps),
        ];
        run_resolve(&fs, &inv_from_files(&fs)).0.edges.into_iter().filter(|e| e.kind() == "dep").map(|e| (e.id().as_str().to_string(), e.to_id().as_str().to_string())).collect::<BTreeSet<_>>()
    };
    let p1 = pair("dependencies { implementation(project(\":missing\")); testImplementation(project(\":missing\")) }\n");
    let p2 = pair("dependencies { testImplementation(project(\":missing\")); implementation(project(\":missing\")) }\n");
    assert_eq!(p1.len(), 2);
    assert_eq!(p1, p2);

    // 3. Reordering substituted bundle members preserves EdgeId set.
    let b_base = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, "include(\":app\", \":a\", \":b\")\nincludeBuild(\"ext\") { dependencySubstitution { substitute(module(\"c:a\")).using(project(\":a\")); substitute(module(\"c:b\")).using(project(\":b\")) } }\n"),
        parse_file("ext/settings.gradle.kts", ParserKind::GradleKts, "include(\":a\", \":b\")\n"),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, "dependencies { implementation(libs.bundles.both) }\n"),
    ];
    let mut b1 = b_base.clone();
    b1.push(parse_file("gradle/libs.versions.toml", ParserKind::Toml, "[libraries]\nla=\"c:a:1\"\nlb=\"c:b:1\"\n[bundles]\nboth=[\"la\",\"lb\"]\n"));
    let mut b2 = b_base;
    b2.push(parse_file("gradle/libs.versions.toml", ParserKind::Toml, "[libraries]\nla=\"c:a:1\"\nlb=\"c:b:1\"\n[bundles]\nboth=[\"lb\",\"la\"]\n"));
    assert_eq!(dep_ids(&run_resolve(&b1, &inv_from_files(&b1)).0), dep_ids(&run_resolve(&b2, &inv_from_files(&b2)).0));
}

#[test]
fn annotated_included_build_settings_loads_parent_version_catalog() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\nrootProject.name = \"demo\"\ninclude(\":app\")\n",
        ),
        parse_file(
            "gradle/conventions.versions.toml",
            ParserKind::Toml,
            "[plugins]\ndemo_android = { id = \"demo.android\" }\n",
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            "[libraries]\nagp = \"com.android.tools.build:gradle:8.5.0\"\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "@Suppress(\"UnstableApiUsage\")\ndependencyResolutionManagement {\n  versionCatalogs {\n    create(\"libs\") { from(files(\"../gradle/libs.versions.toml\")) }\n    create(\"conventions\") { from(files(\"../gradle/conventions.versions.toml\")) }\n  }\n}\nrootProject.name = \"build-logic\"\ninclude(\":convention\")\n",
        ),
        parse_file(
            "build-logic/convention/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\ndependencies { compileOnly(libs.agp); compileOnly(gradleApi()) }\ngradlePlugin {\n  plugins {\n    register(\"demoAndroid\") {\n      id = conventions.plugins.demo.android.get().pluginId\n      implementationClass = \"DemoAndroidPlugin\"\n    }\n  }\n}\n",
        ),
        parse_file(
            "build-logic/convention/src/main/kotlin/DemoAndroidPlugin.kt",
            ParserKind::Kotlin,
            "class DemoAndroidPlugin : Plugin<Project> { override fun apply(target: Project) {} }\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.android\") }\n",
        ),
    ];
    let (out, _) = run_resolve(&files, &inv_from_files(&files));
    for key in [
        "catalog_unavailable",
        "unresolved_plugin_registration_id",
        "ambiguous_visible_plugin",
        "unresolved_target_expr",
    ] {
        assert!(
            !out.diagnostics.iter().any(|d| d.message_key == key),
            "unexpected {key} diagnostic: {:?}",
            out.diagnostics
        );
    }
}

#[test]
fn root_prefixed_typesafe_project_accessors_resolve_and_fail_closed_on_collision() {
    let base_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"sample-app\"\nenableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":core:api\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n  implementation(projects.sampleApp.core.api)\n}\n",
        ),
        parse_file("core/api/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let (out, _) = run_resolve(&base_files, &inv_from_files(&base_files));
    assert!(
        !out.diagnostics.iter().any(|d| d.message_key == "unresolved_project_accessor"),
        "expected root-prefixed accessor to resolve: {:?}",
        out.diagnostics
    );
    let app_id = ModuleId::new(&BuildId::root(), ":app").as_node_id();
    let core_id = ModuleId::new(&BuildId::root(), ":core:api").as_node_id();
    assert!(
        out.edges.iter().any(|e| e.kind() == "dep" && e.from_id() == &app_id && e.to_id() == &core_id),
        "expected dep edge :app -> :core:api"
    );

    // Collision: a top-level `:sample-app:core:api` subproject shadows the root-prefixed accessor.
    let mut colliding = base_files;
    colliding[0] = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        "rootProject.name = \"sample-app\"\nenableFeaturePreview(\"TYPESAFE_PROJECT_ACCESSORS\")\ninclude(\":app\", \":core:api\", \":sample-app:core:api\")\n",
    );
    colliding.push(parse_file("sample-app/core/api/build.gradle.kts", ParserKind::GradleKts, ""));
    let (out_c, _) = run_resolve(&colliding, &inv_from_files(&colliding));
    assert!(
        out_c.diagnostics.iter().any(|d| d.message_key == "ambiguous_project_accessor"),
        "expected collision to fail closed as ambiguous: {:?}",
        out_c.diagnostics
    );
}

#[test]
fn gradle_kotlin_dsl_builtin_dependency_calls_do_not_emit_unresolved() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\", \":plugin\")\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\ninclude(\":convention\")\n",
        ),
        parse_file(
            "build-logic/convention/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\ngradlePlugin { plugins { register(\"demo\") { id = \"demo.convention\"; implementationClass = \"DemoPlugin\" } } }\n",
        ),
        parse_file(
            "build-logic/convention/src/main/kotlin/DemoPlugin.kt",
            ParserKind::Kotlin,
            "import org.gradle.api.Plugin\nimport org.gradle.api.Project\nimport org.gradle.kotlin.dsl.dependencies\nimport org.gradle.kotlin.dsl.kotlin\nclass DemoPlugin : Plugin<Project> {\n  override fun apply(target: Project) {\n    with(target) {\n      dependencies {\n        testImplementation(kotlin(\"test\"))\n      }\n    }\n  }\n}\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"demo.convention\") }\ndependencies {\n  implementation(kotlin(\"stdlib\", \"2.1.0\"))\n  implementation(kotlin(module = \"reflect\", version = \"2.1.0\"))\n  testImplementation(kotlin(\"test\", null))\n}\n",
        ),
        parse_file(
            "plugin/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n  compileOnly(gradleApi())\n  compileOnly(localGroovy())\n  testImplementation(gradleTestKit())\n}\n",
        ),
    ];
    let (out, _) = run_resolve(&files, &inv_from_files(&files));
    assert!(
        !out.diagnostics.iter().any(|d| d.message_key == "unresolved_target_expr"),
        "unexpected unresolved_target_expr: {:?}",
        out.diagnostics
    );

    use crate::model::gradle::GradleRawTargetKind;
    let app_deps = &files[4]
        .facts
        .gradle
        .as_ref()
        .unwrap()
        .build_file
        .as_ref()
        .unwrap()
        .dependencies;
    assert_eq!(
        app_deps
            .iter()
            .map(|d| d.target_kind.clone())
            .collect::<Vec<_>>(),
        vec![
            GradleRawTargetKind::ExternalCoord {
                group: "org.jetbrains.kotlin".to_string(),
                artifact: "kotlin-stdlib".to_string(),
                version: Some("2.1.0".to_string()),
            },
            GradleRawTargetKind::ExternalCoord {
                group: "org.jetbrains.kotlin".to_string(),
                artifact: "kotlin-reflect".to_string(),
                version: Some("2.1.0".to_string()),
            },
            GradleRawTargetKind::ExternalCoord {
                group: "org.jetbrains.kotlin".to_string(),
                artifact: "kotlin-test".to_string(),
                version: None,
            },
        ]
    );
    let plugin_deps = files[3]
        .facts
        .gradle
        .as_ref()
        .unwrap()
        .plugin_source
        .as_ref()
        .unwrap()
        .dependencies
        .iter()
        .map(|d| d.target_kind.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        plugin_deps,
        vec![GradleRawTargetKind::ExternalCoord {
            group: "org.jetbrains.kotlin".to_string(),
            artifact: "kotlin-test".to_string(),
            version: None,
        }]
    );

    // Fail closed on dynamic/empty/colon/unknown-named `kotlin(...)` calls.
    let bad_files = vec![
        parse_file("settings.gradle.kts", ParserKind::GradleKts, "include(\":bad\")\n"),
        parse_file(
            "bad/build.gradle.kts",
            ParserKind::GradleKts,
            "val dynVar = \"test\"\ndependencies {\n  testImplementation(kotlin(dynVar))\n  testImplementation(kotlin(\"\"))\n  testImplementation(kotlin(\"test:1.0\"))\n  testImplementation(kotlin(\"test\", \"\"))\n  testImplementation(kotlin(other = \"test\"))\n}\n",
        ),
    ];
    let (bad_out, _) = run_resolve(&bad_files, &inv_from_files(&bad_files));
    let bad_count = bad_out
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "unresolved_target_expr")
        .count();
    assert_eq!(
        bad_count, 5,
        "expected all 5 invalid kotlin(...) calls to emit unresolved_target_expr: {:?}",
        bad_out.diagnostics
    );
}

#[test]
fn custom_settings_plugin_fails_loud_until_configured_and_respects_ignore_dirs() {
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\nplugins { id(\"demo.settings\") }\nrootProject.name = \"demo\"\ndemoSettings {\n  includeModules(\"app\", \"data\")\n  includeModuleTrees(\"feature\", \"core\")\n}\n",
        ),
        parse_file(
            "build-logic/settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"build-logic\"\ninclude(\":settings\")\n",
        ),
        parse_file("build-logic/settings/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, "dependencies { implementation(project(\":feature:home\")) }\n"),
        parse_file("data/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("feature/home/build.gradle.kts", ParserKind::GradleKts, "dependencies { implementation(project(\":core:ui\")) }\n"),
        parse_file("feature/screenshots/sample/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("core/ui/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);

    // 1. Unconfigured -> MUST fail loud with unindexed_build_scripts.
    let (out_unconf, _) = crate::gradle::resolve(
        [0u8; 32],
        &files
            .iter()
            .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
            .collect::<Vec<_>>(),
        &inv,
        &ResolutionOptions::v1_default(),
    );
    assert!(
        out_unconf
            .diagnostics
            .iter()
            .any(|d| d.message_key == "unindexed_build_scripts"),
        "expected unindexed_build_scripts when unconfigured: {:?}",
        out_unconf.diagnostics
    );

    // 2. Configured -> discovers all declared modules, skips ignored screenshots & build-logic.
    let mut opts = ResolutionOptions::v1_default();
    opts.gradle_settings.include_calls.insert("includeModules".to_string());
    opts.gradle_settings
        .include_tree_calls
        .insert("includeModuleTrees".to_string());
    opts.gradle_settings.ignore_dirs.insert("screenshots".to_string());

    let (out_conf, _) = crate::gradle::resolve(
        [0u8; 32],
        &files
            .iter()
            .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
            .collect::<Vec<_>>(),
        &inv,
        &opts,
    );
    assert!(
        !out_conf
            .diagnostics
            .iter()
            .any(|d| d.message_key == "unindexed_build_scripts"),
        "unexpected unindexed_build_scripts when configured: {:?}",
        out_conf.diagnostics
    );
    let mod_labels: BTreeSet<&str> = out_conf
        .nodes
        .iter()
        .filter(|n| n.kind() == "module")
        .map(|n| n.label())
        .collect();
    for expected in [":", ":app", ":data", ":feature:home", ":core:ui"] {
        assert!(mod_labels.contains(expected), "missing {expected} in {mod_labels:?}");
    }
    assert!(
        !mod_labels.iter().any(|l| l.contains("screenshots")),
        "ignored screenshots dir leaked into modules: {mod_labels:?}"
    );
}

#[test]
fn repo_config_adapters_handle_include_globs_custom_configs_and_external_helpers() {
    use crate::contracts::{CustomConfigRole, ResolutionOptions};

    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "rootProject.name = \"demo\"\ninclude(\":app\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n  customTestClasses(project(\":feature:home:api\"))\n  implementation(extLib(\"junit\"))\n  implementation(otherHelper(\"x\"))\n}\n",
        ),
        parse_file("feature/home/api/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("feature/screenshots/snap/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let pairs: Vec<_> = files
        .iter()
        .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
        .collect();
    let mut opts = ResolutionOptions::v1_default();
    opts.gradle_settings.include_globs.insert("feature/*/*".to_string());
    opts.gradle_settings.ignore_dirs.insert("screenshots".to_string());
    opts.gradle_dependencies
        .custom_configurations
        .insert("customTestClasses".to_string(), CustomConfigRole::UnitTest);
    opts.gradle_dependencies
        .external_helpers
        .insert("extLib".to_string());
    let (out, ctx) = crate::gradle::resolve([0u8; 32], &pairs, &inv, &opts);

    let mod_labels: BTreeSet<&str> = out
        .nodes
        .iter()
        .filter(|n| n.kind() == "module")
        .map(|n| n.label())
        .collect();
    assert!(mod_labels.contains(":feature:home:api"), "got {mod_labels:?}");
    assert!(!mod_labels.iter().any(|l| l.contains("screenshots")));
    assert!(
        !out.diagnostics.iter().any(|d| d.message_key == "unknown_configuration"),
        "configured custom_configuration must not warn: {:?}",
        out.diagnostics
    );
    let expected_to = ModuleId::new(&BuildId::root(), ":feature:home:api")
        .as_node_id()
        .as_str()
        .to_string();
    assert!(
        ctx.dep_edges.iter().any(|e| {
            e.target_project.as_str() == expected_to
                && e.config_name == "customTestClasses"
                && e.interpretation.dep_role == DepRole::Implementation
        }),
        "configured customTestClasses edge to :feature:home:api must be emitted: {:?}",
        ctx.dep_edges
    );
    let unresolved_target_count = out
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "unresolved_target_expr")
        .count();
    assert_eq!(
        unresolved_target_count, 1,
        "only unconfigured otherHelper() must emit unresolved_target_expr: {:?}",
        out.diagnostics
    );
}

#[test]
fn slice3_gradle_non_runtime_groovy_globs_kmp_conventions_and_settings() {
    use crate::contracts::{CustomConfigRole, ResolutionOptions};
    use crate::model::gradle::{ComponentKind, DepRole};

    // 1. CustomConfigRole::NonRuntime + include_globs ignoring buildSrc + literal_separator(true)
    //    + standalone nested settings.gradle(.kts) not poisoning root build.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "plugins { id(\"custom.settings\") version \"1.0\" apply false }\ninclude(\":app\")\n",
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            "dependencies {\n  docOnly(project(\":feature:home:api\"))\n}\n",
        ),
        parse_file("feature/home/api/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("buildSrc/sub/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("sample/settings.gradle.kts", ParserKind::GradleKts, "include(\":demo\")\n"),
        parse_file("sample/demo/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&files);
    let pairs: Vec<_> = files
        .iter()
        .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
        .collect();
    let mut opts = ResolutionOptions::v1_default();
    opts.gradle_settings.include_globs.insert("feature/*/*".to_string());
    opts.gradle_settings.include_globs.insert("buildSrc/*".to_string());
    opts.gradle_dependencies
        .custom_configurations
        .insert("docOnly".to_string(), CustomConfigRole::NonRuntime);
    let (out, ctx) = crate::gradle::resolve([0u8; 32], &pairs, &inv, &opts);
    let mods: BTreeSet<&str> = out
        .nodes
        .iter()
        .filter(|n| n.kind() == "module")
        .map(|n| n.label())
        .collect();
    assert!(mods.contains(":feature:home:api"), "got {mods:?}");
    assert!(!mods.iter().any(|m| m.contains("buildSrc")), "buildSrc leaked: {mods:?}");
    assert!(!mods.iter().any(|m| m.contains("sample")), "standalone nested build leaked: {mods:?}");
    assert!(
        ctx.dep_edges.iter().any(|d| {
            d.interpretation.dep_role == DepRole::NonRuntime
                && d.interpretation.component_kind == ComponentKind::NonRuntime
        }),
        "expected NonRuntime ModuleDep edge: {:?}",
        ctx.dep_edges
    );
    assert!(
        !out.diagnostics.iter().any(|d| d.message_key == "unindexed_build_scripts"),
        "apply false settings plugin + standalone sample must not trigger unindexed_build_scripts: {:?}",
        out.diagnostics
    );

    // 2. include_tree_calls with "." discovers top-level siblings without claiming nested settings build.
    let tree_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "includeTree(\".\")\n",
        ),
        parse_file("core/build.gradle.kts", ParserKind::GradleKts, ""),
        parse_file("nested/settings.gradle.kts", ParserKind::GradleKts, "include(\":inner\")\n"),
        parse_file("nested/inner/build.gradle.kts", ParserKind::GradleKts, ""),
    ];
    let inv = inv_from_files(&tree_files);
    let pairs: Vec<_> = tree_files
        .iter()
        .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
        .collect();
    let mut tree_opts = ResolutionOptions::v1_default();
    tree_opts.gradle_settings.include_tree_calls.insert("includeTree".to_string());
    let (tree_out, _) = crate::gradle::resolve([0u8; 32], &pairs, &inv, &tree_opts);
    let tree_mods: BTreeSet<&str> = tree_out
        .nodes
        .iter()
        .filter(|n| n.kind() == "module")
        .map(|n| n.label())
        .collect();
    assert!(tree_mods.contains(":core"), "got {tree_mods:?}");
    assert!(!tree_mods.iter().any(|m| m.contains("inner")), "nested build leaked: {tree_mods:?}");

    // 3. Groovy external_helpers, gradleApi(), .get(), and baselineProfile { variants { create(...) { from(...) } } }.
    let gr_files = vec![
        parse_file("settings.gradle", ParserKind::GradleGroovy, "include ':app', ':bench'\n"),
        parse_file(
            "app/build.gradle",
            ParserKind::GradleGroovy,
            "dependencies {\n  implementation extLib('junit')\n  implementation gradleApi()\n  implementation libs.foo.get()\n}\nbaselineProfile {\n  variants {\n    create('release') {\n      from project(':bench')\n    }\n  }\n}\n",
        ),
        parse_file("bench/build.gradle", ParserKind::GradleGroovy, ""),
    ];
    let gr_inv = inv_from_files(&gr_files);
    let gr_pairs: Vec<_> = gr_files
        .iter()
        .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
        .collect();
    let mut gr_opts = ResolutionOptions::v1_default();
    gr_opts.gradle_dependencies.external_helpers.insert("extLib".to_string());
    let (gr_out, _) = crate::gradle::resolve([0u8; 32], &gr_pairs, &gr_inv, &gr_opts);
    assert!(
        !gr_out.diagnostics.iter().any(|d| d.message_key == "unresolved_target_expr"),
        "Groovy external_helpers/gradleApi should not emit unresolved_target_expr: {:?}",
        gr_out.diagnostics
    );
    assert!(
        gr_out.edges.iter().any(|e| {
            e.kind() == "profile_producer"
                && e.semantic_json().contains("\"release\"")
        }),
        "expected Groovy baselineProfile variants relation: {:?}",
        gr_out.edges
    );

    // 4. KMP property delegate `by getting { dependencies { ... } }`.
    let kmp = parse_file(
        "shared/build.gradle.kts",
        ParserKind::GradleKts,
        "kotlin {\n  sourceSets {\n    val commonMain by getting {\n      dependencies {\n        implementation(project(\":core\"))\n      }\n    }\n  }\n}\n",
    );
    let kmp_deps = &kmp.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert!(
        kmp_deps.iter().any(|d| d.source_set.as_deref() == Some("commonMain")),
        "expected commonMain dep from `by getting`: {kmp_deps:?}"
    );

    // 5. Convention plugin transitive applied_plugins + cycle diagnostic.
    let conv_files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "pluginManagement { includeBuild(\"build-logic\") }\ninclude(\":app\")\n",
        ),
        parse_file("build-logic/settings.gradle.kts", ParserKind::GradleKts, "include(\":conv\")\n"),
        parse_file(
            "build-logic/conv/build.gradle.kts",
            ParserKind::GradleKts,
            "plugins { `kotlin-dsl` }\ngradlePlugin {\n  plugins {\n    register(\"a\") { id = \"demo.a\"; implementationClass = \"c.A\" }\n    register(\"b\") { id = \"demo.b\"; implementationClass = \"c.B\" }\n  }\n}\n",
        ),
        parse_file(
            "build-logic/conv/src/main/kotlin/A.kt",
            ParserKind::Kotlin,
            "package c\nimport org.gradle.api.*\nclass A : Plugin<Project> { override fun apply(t: Project) { t.pluginManager.apply(\"demo.b\") } }\n",
        ),
        parse_file(
            "build-logic/conv/src/main/kotlin/B.kt",
            ParserKind::Kotlin,
            "package c\nimport org.gradle.api.*\nclass B : Plugin<Project> { override fun apply(t: Project) { t.pluginManager.apply(\"demo.a\") } }\n",
        ),
        parse_file("app/build.gradle.kts", ParserKind::GradleKts, "plugins { id(\"demo.a\") }\n"),
    ];
    let (conv_out, conv_ctx) = run_resolve(&conv_files, &inv_from_files(&conv_files));
    assert!(
        conv_out.diagnostics.iter().any(|d| d.message_key == "convention_plugin_cycle"),
        "expected convention_plugin_cycle diagnostic: {:?}",
        conv_out.diagnostics
    );
    let app_mod = conv_ctx
        .modules
        .values()
        .find(|m| m.gradle_path == ":app")
        .expect(":app module");
    assert!(
        app_mod
            .applied_plugins
            .iter()
            .any(|p| p.as_str() == "gradle.plugin:demo.b"),
        "transitive unconditional plugin demo.b should be persisted on :app: {:?}",
        app_mod.applied_plugins
    );

    // 6. settings.rs multi-level infix `apply false` and safe custom_include_calls arg filtering.
    let s = parse_file(
        "settings.gradle.kts",
        ParserKind::GradleKts,
        "plugins { id(\"demo.root\") version \"1.0\" apply false }\nincludeModules(\"/etc/passwd\", \"../secret\", \"https://example.com/tok\", \":safe\")\n",
    );
    let sf = s.facts.gradle.as_ref().unwrap().settings.as_ref().unwrap();
    assert!(
        sf.settings_plugins.iter().any(|p| p.plugin_id.as_deref() == Some("demo.root") && p.apply_false),
        "expected apply_false on multi-level infix plugin apply: {:?}",
        sf.settings_plugins
    );
    let custom_args: Vec<&str> = sf
        .custom_include_calls
        .iter()
        .flat_map(|c| c.string_args.iter().map(String::as_str))
        .collect();
    assert_eq!(custom_args, vec![":safe"], "unsafe args leaked into custom_include_calls.string_args: {custom_args:?}");
}

#[test]
fn catalog_empty_library_version_and_agp_typed_configure() {
    // 1. `[libraries]` allows `version = ""` as unversioned (BOM-managed / substituted),
    //    while `[plugins]` `version = ""`, whitespace `"   "`, and `{ require = "" }` remain rejected.
    let files = vec![
        parse_file(
            "settings.gradle.kts",
            ParserKind::GradleKts,
            "include(\":app\", \":bench\")\n",
        ),
        parse_file(
            "gradle/libs.versions.toml",
            ParserKind::Toml,
            r#"
[libraries]
bom-lib = { group = "org.demo", name = "bom-lib", version = "" }
sub-lib = { module = "org.demo:sub-lib", version = "" }
bad-ws = { module = "org.demo:bad-ws", version = "   " }
bad-tbl = { module = "org.demo:bad-tbl", version = { require = "" } }

[bundles]
core = ["bom-lib", "sub-lib"]

[plugins]
bad-plugin = { id = "org.demo.plugin", version = "" }
"#,
        ),
        parse_file(
            "app/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
dependencies {
    implementation(libs.bom.lib)
    implementation(libs.bundles.core)
}
"#,
        ),
        parse_file(
            "bench/build.gradle.kts",
            ParserKind::GradleKts,
            r#"
plugins {
    id("com.android.test")
}
extensions.configure<TestExtension> {
    targetProjectPath = ":app"
}
extensions.configure<OtherExtension> {
    targetProjectPath = ":ignored"
}
extensions.configure<com.android.build.api.dsl.LibraryExtension> {
    sourceSets {
        getByName("main") {
            manifest.srcFile("src/alt/AndroidManifest.xml")
        }
    }
}
configure<ApplicationExtension> {
    targetProjectPath = ":app"
}
extensions.configure<CommonExtension<*, *, *, *, *, *>> {
    targetProjectPath = ":app"
}
extensions.configure(TestExtension::class.java) {
    targetProjectPath = ":app"
}
"#,
        ),
        parse_file("app/src/main/AndroidManifest.xml", ParserKind::Xml, "<manifest/>"),
    ];
    let cat = files[1].facts.gradle.as_ref().unwrap().catalog.as_ref().unwrap();
    assert_eq!(cat.libraries.get("bom.lib").and_then(|e| e.version.as_ref()), None);
    assert!(cat.libraries.contains_key("bom.lib"));
    assert!(cat.libraries.contains_key("sub.lib"));
    assert!(!cat.libraries.contains_key("bad.ws"));
    assert!(!cat.libraries.contains_key("bad.tbl"));
    assert!(!cat.plugins.contains_key("bad.plugin"));
    assert!(
        files[1]
            .file_diagnostics
            .iter()
            .any(|d| d.message_key == "catalog_plugin_entry_unsupported")
    );

    let (out, _) = run_resolve(&files, &inv_from_files(&files));
    assert!(
        !out.diagnostics.iter().any(|d| matches!(
            d.message_key.as_str(),
            "catalog_alias_absent" | "bundle_member_unresolved"
        )),
        "empty library version must not cascade: {:?}",
        out.diagnostics
    );

    let test_targets: Vec<_> = out
        .edges
        .iter()
        .filter(|e| e.kind() == "test_target")
        .collect();
    assert_eq!(
        test_targets.len(),
        4,
        "expected 4 AGP configure test_target edges (excluding OtherExtension): {test_targets:?}"
    );
    assert!(test_targets.iter().all(|e| e.to_id().as_str().contains("%3Aapp")));

    let bench_bf = files[3].facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
    assert!(
        bench_bf.relations.iter().all(|r| r.target_path.as_deref() != Some(":ignored")),
        "non-AGP OtherExtension must be ignored: {:?}",
        bench_bf.relations
    );
    let mf = files[3].facts.manifest.as_ref().unwrap();
    assert!(
        mf.gradle_src_files.iter().any(|s| s.source_set_name == "main"),
        "expected sourceSets inside AGP configure<LibraryExtension>: {mf:?}"
    );
}
