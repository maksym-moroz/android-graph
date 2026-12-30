use std::collections::BTreeMap;

use crate::contracts::{
    DomainOutput, DomainProjections, IntrinsicFile, ParserKind, ResolutionOptions,
};
use crate::dispatch::extract_intrinsic;
use crate::id::{BuildId, ModuleId};
use crate::model::di::{
    BindingFamily, DiBindingKind, DiFileFacts, DiModuleKind, DiProjections, KoinDeclaredOverride,
    Lifetime, Purpose, QualifierRef, RequestContext, RequestKind, RequestOwnerKind,
};
use crate::model::gradle::{
    ApplicabilityKind, ComponentKind, ConfigurationInterpretation, DepOrigin, DepRole,
    GradleContextFacts, GradleDepEdgeContext, GradleModuleContext, TargetRequest,
};
use crate::provenance::{GlobalDiagnosticKind, Knowledge, ReasonCode};
use crate::source::{RepoInventory, RepoPath, SourceFile};

fn parse_kt(path: &str, src: &str) -> IntrinsicFile {
    let rp = RepoPath::new_non_empty(path).expect("valid repo path");
    extract_intrinsic(
        SourceFile {
            path: &rp,
            bytes: src.as_bytes(),
        },
        ParserKind::Kotlin,
    )
    .expect("extract kotlin")
}

fn parse_java(path: &str, src: &str) -> IntrinsicFile {
    let rp = RepoPath::new_non_empty(path).expect("valid repo path");
    extract_intrinsic(
        SourceFile {
            path: &rp,
            bytes: src.as_bytes(),
        },
        ParserKind::Java,
    )
    .expect("extract java")
}

fn resolve_files(
    files: &[IntrinsicFile],
    gradle: &GradleContextFacts,
) -> DomainOutput {
    let pairs: Vec<(&IntrinsicFile, &DiFileFacts)> = files
        .iter()
        .filter_map(|f| f.facts.di.as_ref().map(|d| (f, d)))
        .collect();
    let inv = RepoInventory {
        files: Vec::new(),
        resolutions: Vec::new(),
        declared_resolutions: Vec::new(),
        room_schema_roots: Vec::new(),
        referenced_missing_paths: Vec::new(),
    };
    let out = super::resolve([7u8; 32], &pairs, &inv, gradle, &ResolutionOptions::v1_default());
    out.validate().expect("DomainOutput::validate() must pass");
    out
}

fn di_proj(out: &DomainOutput) -> &DiProjections {
    match &out.projections {
        DomainProjections::Di(p) => p,
        _ => panic!("expected DiProjections"),
    }
}

fn verify_exposes_match_edges(out: &DomainOutput) {
    let p = di_proj(out);
    for exp in &p.exposes {
        let edge = out
            .edges
            .iter()
            .find(|e| e.id() == &exp.edge_id)
            .expect("expose edge_id must exist in DomainOutput.edges");
        assert_eq!(edge.from_id(), &exp.service_id.as_node_id());
        assert_eq!(edge.to_id(), &exp.reg_id.as_node_id());
    }
}

#[test]
fn hilt_javax_inject_without_dagger_import_and_flavor_modules() {
    let impl_file = parse_kt(
        "core/analytics/src/prod/kotlin/com/example/analytics/RealAnalytics.kt",
        r#"
package com.example.analytics
import javax.inject.Inject
class RealAnalytics @Inject constructor() : AnalyticsHelper
"#,
    );
    let prod_mod = parse_kt(
        "core/analytics/src/prod/kotlin/com/example/analytics/AnalyticsModule.kt",
        r#"
package com.example.analytics
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
@Module
@InstallIn(SingletonComponent::class)
abstract class AnalyticsModule {
@Binds
abstract fun bindAnalytics(impl: RealAnalytics): AnalyticsHelper
}
"#,
    );
    let demo_mod = parse_kt(
        "core/analytics/src/demo/kotlin/com/example/analytics/AnalyticsModule.kt",
        r#"
package com.example.analytics
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
@Module
@InstallIn(SingletonComponent::class)
abstract class AnalyticsModule {
@Binds
abstract fun bindAnalytics(impl: FakeAnalytics): AnalyticsHelper
}
"#,
    );
    let files = vec![impl_file, prod_mod, demo_mod];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    verify_exposes_match_edges(&out);

    let p = di_proj(&out);
    // RealAnalytics constructor registration MUST be detected WITHOUT `import dagger.`.
    assert!(
        p.bindings
            .iter()
            .any(|b| b.binding_kind == DiBindingKind::Constructor && b.source_set == "prod")
    );
    // Flavor-duplicated modules stay distinct by source_set.
    let analytics_mods: Vec<_> = p
        .modules
        .iter()
        .filter(|m| m.kind == DiModuleKind::DaggerModule)
        .collect();
    assert_eq!(analytics_mods.len(), 2);
    let ss: Vec<&str> = analytics_mods.iter().map(|m| m.source_set.as_str()).collect();
    assert!(ss.contains(&"demo") && ss.contains(&"prod"));

    // `@Binds` produces NO synthetic `di_impl` node, and emits `aliases` edge.
    let binds_regs: Vec<_> = p
        .bindings
        .iter()
        .filter(|b| b.binding_kind == DiBindingKind::Alias)
        .collect();
    assert_eq!(binds_regs.len(), 2);
    for reg in binds_regs {
        assert!(
            !out.edges
                .iter()
                .any(|e| e.kind() == "implements" && e.from_id() == &reg.node_id.as_node_id())
        );
        assert!(
            out.edges
                .iter()
                .any(|e| e.kind() == "aliases" && e.from_id() == &reg.node_id.as_node_id())
        );
    }
}

#[test]
fn custom_qualifier_test_install_in_and_purpose_classification() {
    let qual_file = parse_kt(
        "core/common/src/main/kotlin/com/example/common/AppDispatchers.kt",
        r#"
package com.example.common
import javax.inject.Qualifier
@Qualifier
@Retention(AnnotationRetention.RUNTIME)
annotation class Dispatcher(val kind: AppDispatchers)
enum class AppDispatchers { Default, IO }
"#,
    );
    let prod_mod = parse_kt(
        "core/common/src/main/kotlin/com/example/common/DispatchersModule.kt",
        r#"
package com.example.common
import com.example.common.AppDispatchers.IO
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
@Module
@InstallIn(SingletonComponent::class)
object DispatchersModule {
@Provides
@Dispatcher(IO)
fun provideIo(): CoroutineDispatcher = Dispatchers.IO
}
"#,
    );
    let test_replace = parse_kt(
        "core/testing/src/main/kotlin/com/example/testing/TestDispatchersModule.kt",
        r#"
package com.example.testing
import com.example.common.AppDispatchers.IO
import com.example.common.Dispatcher
import com.example.common.DispatchersModule
import dagger.Module
import dagger.Provides
import dagger.hilt.components.SingletonComponent
import dagger.hilt.testing.TestInstallIn
import kotlinx.coroutines.CoroutineDispatcher
@Module
@TestInstallIn(
components = [SingletonComponent::class],
replaces = [DispatchersModule::class],
)
object TestDispatchersModule {
@Provides
@Dispatcher(IO)
fun provideIo(testDispatcher: TestDispatcher): CoroutineDispatcher = testDispatcher
}
"#,
    );
    let test_support = parse_kt(
        "core/testing/src/main/kotlin/com/example/testing/ExtraTestModule.kt",
        r#"
package com.example.testing
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
@Module
@InstallIn(SingletonComponent::class)
object ExtraTestModule {
@Provides
fun provideClock(): FakeClock = FakeClock()
}
"#,
    );

    let build_id = BuildId::root();
    let app_id = ModuleId::new(&build_id, ":app");
    let common_id = ModuleId::new(&build_id, ":core:common");
    let testing_id = ModuleId::new(&build_id, ":core:testing");
    let mut modules = BTreeMap::new();
    modules.insert(
        app_id.clone(),
        GradleModuleContext {
            module_id: app_id.clone(),
            build_id: build_id.clone(),
            gradle_path: ":app".to_string(),
            project_dir: Some(RepoPath::new_non_empty("app").unwrap()),
            build_script: None,
            applied_plugins: Vec::new(),
        },
    );
    modules.insert(
        common_id.clone(),
        GradleModuleContext {
            module_id: common_id.clone(),
            build_id: build_id.clone(),
            gradle_path: ":core:common".to_string(),
            project_dir: Some(RepoPath::new_non_empty("core/common").unwrap()),
            build_script: None,
            applied_plugins: Vec::new(),
        },
    );
    modules.insert(
        testing_id.clone(),
        GradleModuleContext {
            module_id: testing_id.clone(),
            build_id: build_id.clone(),
            gradle_path: ":core:testing".to_string(),
            project_dir: Some(RepoPath::new_non_empty("core/testing").unwrap()),
            build_script: None,
            applied_plugins: Vec::new(),
        },
    );
    let gradle = GradleContextFacts {
        root_project_name: Some("sample".to_string()),
        settings_path: None,
        modules,
        dep_edges: vec![
            GradleDepEdgeContext {
                build_id: build_id.clone(),
                owning_project: app_id.clone(),
                target_project: common_id.clone(),
                config_name: "implementation".to_string(),
                interpretation: ConfigurationInterpretation {
                    component_kind: ComponentKind::Main,
                    dep_role: DepRole::Implementation,
                    target_request: TargetRequest::Default,
                    applicability_kind: ApplicabilityKind::Main,
                    variant_hint: None,
                },
                origin: DepOrigin::Direct,
                is_conditional: false,
                is_substitution: false,
            },
            GradleDepEdgeContext {
                build_id: build_id.clone(),
                owning_project: app_id,
                target_project: testing_id,
                config_name: "testDemoImplementation".to_string(),
                interpretation: ConfigurationInterpretation {
                    component_kind: ComponentKind::UnitTest,
                    dep_role: DepRole::Implementation,
                    target_request: TargetRequest::Default,
                    applicability_kind: ApplicabilityKind::Test,
                    variant_hint: Some("demo".to_string()),
                },
                origin: DepOrigin::Direct,
                is_conditional: false,
                is_substitution: false,
            },
        ],
        source_set_registrations: BTreeMap::new(),
        room_schema_dirs: Vec::new(),
        plugin_build_roots: Vec::new(),
    };

    let files = vec![qual_file, prod_mod, test_replace, test_support];
    let out = resolve_files(&files, &gradle);
    verify_exposes_match_edges(&out);
    let p = di_proj(&out);

    let disp_mod = p
        .modules
        .iter()
        .find(|m| m.node_id.as_str().contains("DispatchersModule") && !m.node_id.as_str().contains("Test"))
        .unwrap();
    assert_eq!(disp_mod.purpose, Purpose::Production);

    let test_rep = p
        .modules
        .iter()
        .find(|m| m.node_id.as_str().contains("TestDispatchersModule"))
        .unwrap();
    assert_eq!(test_rep.purpose, Purpose::TestReplacement);
    assert_eq!(test_rep.replaces, vec!["DispatchersModule".to_string()]);

    let extra_test = p
        .modules
        .iter()
        .find(|m| m.node_id.as_str().contains("ExtraTestModule"))
        .unwrap();
    assert_eq!(extra_test.purpose, Purpose::TestSupport);

    // Qualifier `@Dispatcher(IO)` resolves statically imported enum arg.
    let io_exp = p
        .exposes
        .iter()
        .find(|e| matches!(&e.declared_qualifier, QualifierRef::Known { key, args } if key.ends_with("Dispatcher") && args.iter().any(|a| a.ends_with("AppDispatchers.IO"))))
        .expect("Dispatcher(IO) qualifier resolved");
    assert!(io_exp.qualifier_key.contains("Dispatcher"));
}

#[test]
fn non_registration_targets_multibindings_reusable_and_wrappers() {
    let vm_and_targets = parse_kt(
        "app/src/main/kotlin/com/example/Targets.kt",
        r#"
package com.example
import android.content.Context
import androidx.hilt.work.HiltWorker
import dagger.Lazy
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.AndroidEntryPoint
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.components.SingletonComponent
import java.util.Optional
import javax.inject.Inject
import javax.inject.Provider

@HiltViewModel
class MyViewModel @Inject constructor(
private val repo: Repo,
private val lazySvc: Lazy<Call.Factory>,
private val optSvc: Optional<Feature>,
private val provLazy: Provider<Lazy<Cache>>,
)

@HiltWorker
class MyWorker @AssistedInject constructor(
@Assisted appContext: Context,
private val repo: Repo,
)

@AndroidEntryPoint
class MainScreen {
@Inject lateinit var tracker: Tracker
}

@EntryPoint
@InstallIn(SingletonComponent::class)
interface WorkerEntryPoint {
fun repo(): Repo
}
"#,
    );
    let multi_mod = parse_kt(
        "app/src/main/kotlin/com/example/MultiModule.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.Reusable
import dagger.multibindings.ElementsIntoSet
import dagger.multibindings.IntoMap
import dagger.multibindings.IntoSet
import dagger.multibindings.StringKey
import javax.inject.Singleton
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

class BuiltExpr

@Module
@InstallIn(SingletonComponent::class)
object MultiModule {
@Provides @Singleton fun singleDep(): SingleDep = SingleDep()
@Provides @Reusable fun reusableDep(): ReusableDep = ReusableDep()
@Provides @IntoSet fun pluginA(): Plugin = PluginA()
@Provides @ElementsIntoSet fun plugins(): Set<Plugin> = setOf(PluginB())
@Provides @IntoMap @StringKey("k") fun keyed(): Handler = HandlerA()
@Provides fun inferred() = BuiltExpr()
@Provides fun inferredUnknown() = UnknownFactory.create()
}
"#,
    );
    let files = vec![vm_and_targets, multi_mod];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    verify_exposes_match_edges(&out);
    let p = di_proj(&out);

    // `@HiltViewModel`, `@HiltWorker`, `@AndroidEntryPoint`, `@EntryPoint` emit ZERO ordinary producer bindings!
    assert!(!p.bindings.iter().any(|b| b.binding_kind == DiBindingKind::Constructor));
    assert!(p.requests.iter().any(|r| r.owner_kind == RequestOwnerKind::ManagedViewModel));
    assert!(p.requests.iter().any(|r| r.owner_kind == RequestOwnerKind::AssistedTarget));
    assert!(p.requests.iter().any(|r| r.owner_kind == RequestOwnerKind::MembersInjection));
    assert!(p.requests.iter().any(|r| r.owner_kind == RequestOwnerKind::EntryPoint));

    // `@Assisted` parameter excluded from requests.
    assert!(!p.requests.iter().any(|r| r.owner_kind == RequestOwnerKind::AssistedTarget && r.requested_type == "Context"));

    // Wrapper kinds preserved accurately.
    assert!(p.requests.iter().any(|r| r.request_kind == RequestKind::Lazy && r.requested_type == "Call.Factory"));
    assert!(p.requests.iter().any(|r| r.request_kind == RequestKind::Optional && r.is_optional_lookup));
    assert!(p.requests.iter().any(|r| r.request_kind == RequestKind::ProviderOfLazy && r.requested_type == "Cache"));

    // `@Singleton` -> Singleton, `@Reusable` -> None (preserved!), unscoped -> Transient.
    let single_b = p.bindings.iter().find(|b| b.node_id.as_str().contains("singleDep")).unwrap();
    assert_eq!(single_b.lifetime, Some(Lifetime::Singleton));
    let reusable_b = p.bindings.iter().find(|b| b.node_id.as_str().contains("reusableDep")).unwrap();
    assert_eq!(reusable_b.lifetime, None);
    assert_eq!(reusable_b.scope_label.as_deref(), Some("Reusable"));

    // Multibindings key on aggregate `Set<...>` / `Map<...>`.
    assert!(p.exposes.iter().any(|e| e.declared_type.contains("Set<Plugin>")));
    assert!(p.exposes.iter().any(|e| e.declared_type.contains("Map<kotlin.String, Handler>")));

    // Expression-body inferred `@Provides` tagged Heuristic; receiver call `UnknownFactory.create()` stays Unresolved.
    let inferred_exp = p
        .exposes
        .iter()
        .find(|e| e.declared_type == "BuiltExpr")
        .expect("inferred expression exposure present");
    let inferred_edge = out.edges.iter().find(|e| e.id() == &inferred_exp.edge_id).unwrap();
    assert_eq!(inferred_edge.knowledge(), Knowledge::Heuristic);
    let unknown_exp = p
        .exposes
        .iter()
        .find(|e| e.declared_type == "<unresolved>")
        .expect("unprovable expression body exposure present");
    let unknown_edge = out.edges.iter().find(|e| e.id() == &unknown_exp.edge_id).unwrap();
    assert_eq!(unknown_edge.knowledge(), Knowledge::Unresolved);
}

#[test]
fn koin_modules_bind_binds_extensions_expect_actual_and_receiver_rules() {
    let expect_file = parse_kt(
        "core/flags/src/commonMain/kotlin/com/example/flags/PlatformFlagsModule.kt",
        r#"
package com.example.flags
import org.koin.core.module.Module
expect val platformFlagsModule: Module
"#,
    );
    let actual_android = parse_kt(
        "core/flags/src/androidMain/kotlin/com/example/flags/PlatformFlagsModule.android.kt",
        r#"
package com.example.flags
import com.example.flags.FlagSource
import com.example.flags.AndroidFlagSource
import org.koin.core.module.Module
import org.koin.dsl.module
actual val platformFlagsModule: Module = module {
single<FlagSource> { AndroidFlagSource(get()) }
}
"#,
    );
    let ext_file = parse_kt(
        "app/src/debug/kotlin/com/example/dev/DevAdditions.kt",
        r#"
package com.example.dev
import org.koin.core.module.Module
import org.koin.core.qualifier.named
fun Module.developmentModuleAdditions() {
single<String>(named("env")) { "debug" }
}
"#,
    );
    let main_mod = parse_kt(
        "app/src/main/kotlin/com/example/AppDiModule.kt",
        r#"
package com.example
import com.example.dev.developmentModuleAdditions
import com.example.flags.platformFlagsModule
import com.example.logging.Logger
import com.example.logging.LoggingControl
import com.example.logging.ToggleableLogger
import com.example.config.PlatformConfigProvider
import org.koin.core.module.dsl.singleOf
import org.koin.core.qualifier.named
import org.koin.dsl.bind
import org.koin.dsl.binds
import org.koin.dsl.module

val appDiModule = module {
includes(platformFlagsModule)
developmentModuleAdditions()

single {
    ToggleableLogger(sink = get(), enabled = get<Boolean>(named("logEnabled")))
}.binds(arrayOf(Logger::class, LoggingControl::class))

single<Boolean>(named("logEnabled")) {
    get<PlatformConfigProvider>().isDebug
}

singleOf(::DeferredService) {
    bind<ServiceApi>()
}

factory { parameters ->
    val args = parameters.get<ScreenArgs>()
    val items = getAll<PluginItem>()
    val helper = this@factory.get<Helper>()
    ScreenModel(args, items, helper)
}

single {
    val obj = Any()
    obj.run {
        val bad = this.get<ShadowedType>()
        bad
    }
}

single {
    val fromRepo = repository.getAll<IgnoredType>()
    fromRepo
}
}
"#,
    );
    let logger_decl = parse_kt(
        "core/logging/src/main/kotlin/com/example/logging/LoggerTypes.kt",
        r#"
package com.example.logging
interface Logger
interface LoggingControl
class ToggleableLogger
"#,
    );
    let service_decl = parse_kt(
        "app/src/main/kotlin/com/example/ServiceApi.kt",
        r#"
package com.example
interface ServiceApi
class DeferredService
"#,
    );
    let java_consumer = parse_java(
        "legacy/src/main/java/com/example/LegacyScreen.java",
        r#"
package com.example;
import org.koin.java.KoinJavaComponent;
class LegacyScreen {
void load() {
    Object x = DI.get(Object.class);
}
}
"#,
    );

    let files = vec![
        expect_file,
        actual_android,
        ext_file,
        main_mod,
        logger_decl,
        service_decl,
        java_consumer,
    ];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    verify_exposes_match_edges(&out);
    let p = di_proj(&out);

    // `expect` module is `ExpectModuleRef`, `actual` links via `implements_expect`, `includes` targets `ExpectModuleRef`.
    let exp_mod = p.modules.iter().find(|m| m.kind == DiModuleKind::ExpectModuleRef).unwrap();
    let act_mod = p
        .modules
        .iter()
        .find(|m| m.implements_expect_id.as_ref() == Some(&exp_mod.node_id))
        .expect("actual module links to expect module");
    assert_eq!(act_mod.source_set, "androidMain");
    assert!(
        out.edges
            .iter()
            .any(|e| e.kind() == "includes" && e.to_id() == &exp_mod.node_id.as_node_id())
    );

    // `KoinModuleExtension` linked via `includes` with `extension` metadata.
    let ext_mod = p
        .modules
        .iter()
        .find(|m| m.kind == DiModuleKind::KoinModuleExtension)
        .expect("KoinModuleExtension emitted");
    assert!(
        out.edges
            .iter()
            .any(|e| e.kind() == "includes" && e.to_id() == &ext_mod.node_id.as_node_id())
    );

    // `binds(arrayOf(Logger::class, LoggingControl::class))` emits 3 exposures on ONE shared KoinDefinition!
    let logger_exps: Vec<_> = p
        .exposes
        .iter()
        .filter(|e| matches!(e.declared_type.as_str(), "ToggleableLogger" | "Logger" | "LoggingControl"))
        .collect();
    assert_eq!(logger_exps.len(), 3);
    let reg_id = &logger_exps[0].reg_id;
    assert!(logger_exps.iter().all(|e| &e.reg_id == reg_id));
    // Secondary exposure `Logger` has JVM `KoinRegistryKey` (NOT on commonMain!).
    let l_exp = logger_exps.iter().find(|e| e.declared_type == "Logger").unwrap();
    assert_eq!(
        l_exp.registry_key.as_ref().map(|k| k.classifier_name.as_str()),
        Some("com.example.logging.Logger")
    );

    // `get<PlatformConfigProvider>().isDebug` MUST NOT be marked as forwarding factory!
    let bool_reg = p
        .bindings
        .iter()
        .find(|b| {
            p.exposes
                .iter()
                .any(|e| e.reg_id == b.node_id && e.declared_type == "Boolean")
        })
        .expect("Boolean binding found");
    let bool_node = out.nodes.iter().find(|n| n.id() == &bool_reg.node_id.as_node_id()).unwrap();
    assert!(bool_node.semantic_json().contains("\"forwarding_factory\":false"));
    assert!(bool_node.semantic_json().contains("\"property_projection\":true"));

    // `singleOf(::DeferredService) { bind<ServiceApi>() }`: primary is Heuristic, explicit secondary `ServiceApi` stays Derived (NOT poisoned!).
    let api_exp = p
        .exposes
        .iter()
        .find(|e| e.declared_type == "ServiceApi")
        .expect("ServiceApi secondary exposure");
    let api_edge = out.edges.iter().find(|e| e.id() == &api_exp.edge_id).unwrap();
    assert_eq!(api_edge.knowledge(), Knowledge::Derived);
    let def_exp = p
        .exposes
        .iter()
        .find(|e| e.declared_type == "DeferredService")
        .expect("DeferredService primary exposure");
    let def_edge = out.edges.iter().find(|e| e.id() == &def_exp.edge_id).unwrap();
    assert_eq!(def_edge.knowledge(), Knowledge::Heuristic);
    assert_eq!(def_edge.reason_code(), Some(ReasonCode::UnsupportedExpression));

    // `parameters.get<ScreenArgs>()`, `repository.getAll<IgnoredType>()`, and shadowed `this.get<ShadowedType>()` MUST be excluded!
    assert!(!p.requests.iter().any(|r| r.requested_type == "ScreenArgs"));
    assert!(!p.requests.iter().any(|r| r.requested_type == "IgnoredType"));
    assert!(!p.requests.iter().any(|r| r.requested_type == "ShadowedType"));

    // `getAll<PluginItem>()` and labeled `this@factory.get<Helper>()` MUST be included!
    assert!(p.requests.iter().any(|r| r.requested_type == "PluginItem" && r.is_collection));
    assert!(p.requests.iter().any(|r| r.requested_type == "Helper"));

    // Shadowed nested lambda request context check & Koin override default.
    let koin_b = p.bindings.iter().find(|b| b.variant.binding_family() == BindingFamily::Koin).unwrap();
    assert_eq!(koin_b.variant.declared_override_str(), KoinDeclaredOverride::Omitted.as_str());

    // Java DI coverage gap reported without fabricating Java bindings.
    assert!(out.diagnostics.iter().any(|d| {
        matches!(
            d.location,
            crate::provenance::DiagnosticLocation::Global {
                global_kind: GlobalDiagnosticKind::CoverageGapJavaDiConsumers
            }
        )
    }));
}

#[test]
fn koin_common_main_omits_registry_key_and_nested_lambda_context() {
    let common_file = parse_kt(
        "core/common/src/commonMain/kotlin/com/example/CommonDi.kt",
        r#"
package com.example
import org.koin.dsl.module
val commonDi = module {
single<Foo> {
    run {
        val dep = this@single.get<Bar>()
        Foo(dep)
    }
}
}
"#,
    );
    let foo_bar = parse_kt(
        "core/common/src/commonMain/kotlin/com/example/Types.kt",
        r#"
package com.example
class Foo
class Bar
"#,
    );
    let files = vec![common_file, foo_bar];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    let p = di_proj(&out);

    let foo_exp = p.exposes.iter().find(|e| e.declared_type == "Foo").unwrap();
    assert!(foo_exp.registry_key.is_none(), "commonMain must leave registry_key None");

    let bar_req = p.requests.iter().find(|r| r.requested_type == "Bar").unwrap();
    assert_eq!(bar_req.request_context, RequestContext::NestedLambda);
}

#[test]
fn koin_enum_qualifier_respects_to_string_override_and_delimiter_collision() {
    let file = parse_kt(
        "app/src/main/kotlin/com/example/QualTest.kt",
        r#"
package com.example
import org.koin.core.qualifier.named
import org.koin.dsl.module
enum class PlainQual { Local }
enum class CustomQual {
Local;
override fun toString(): String = "custom"
}
val qualMod = module {
single<String>(named(PlainQual.Local)) { "a" }
single<String>(named(CustomQual.Local)) { "b" }
single<String>(named("bad:colon")) { "c" }
}
"#,
    );
    let files = vec![file];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    let p = di_proj(&out);

    let plain_exp = p
        .exposes
        .iter()
        .find(|e| matches!(&e.declared_qualifier, QualifierRef::Known { key, .. } if key.ends_with("PlainQual")))
        .unwrap();
    assert_eq!(
        plain_exp.registry_key.as_ref().map(|k| k.qualifier_value.as_str()),
        Some("local")
    );

    let custom_exp = p
        .exposes
        .iter()
        .find(|e| matches!(&e.declared_qualifier, QualifierRef::Known { key, .. } if key.ends_with("CustomQual")))
        .unwrap();
    assert!(
        custom_exp.registry_key.is_none(),
        "enum overriding toString() must NOT derive lowercase registry key"
    );

    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.message_key == "koin_registry_delimiter_collision")
    );
}

#[test]
fn typealias_valid_cyclic_generic_and_imported_never_overflow() {
    let alias_file = parse_kt(
        "core/types/src/main/kotlin/com/example/types/Aliases.kt",
        r#"
package com.example.types
import com.example.real.RealService
typealias ServiceAlias = RealService
typealias CycleA = CycleB
typealias CycleB = CycleA
typealias GenericAlias<T> = List<T>
"#,
    );
    let real_file = parse_kt(
        "core/real/src/main/kotlin/com/example/real/RealService.kt",
        r#"
package com.example.real
class RealService
"#,
    );
    let consumer = parse_kt(
        "app/src/main/kotlin/com/example/Consumer.kt",
        r#"
package com.example
import com.example.types.CycleA
import com.example.types.GenericAlias
import com.example.types.ServiceAlias
import javax.inject.Inject
class Consumer @Inject constructor(
val ok: ServiceAlias,
val cyc: CycleA,
val gen: GenericAlias<String>,
)
"#,
    );
    let files = vec![alias_file, real_file, consumer];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    verify_exposes_match_edges(&out);
    let p = di_proj(&out);

    let ok_req = p.requests.iter().find(|r| r.requested_type == "ServiceAlias").unwrap();
    assert_eq!(ok_req.type_lookup_key, "com.example.real.RealService");

    let cyc_req = p.requests.iter().find(|r| r.requested_type == "CycleA").unwrap();
    assert!(cyc_req.service_id.is_none());
    let cyc_node = out.nodes.iter().find(|n| n.id() == &cyc_req.node_id.as_node_id()).unwrap();
    assert_eq!(cyc_node.knowledge(), Knowledge::Unresolved);

    let gen_req = p.requests.iter().find(|r| r.requested_type == "GenericAlias<String>").unwrap();
    assert!(gen_req.service_id.is_none());
}

#[test]
fn dagger_param_qualifiers_binds_qualifiers_and_factory_method_name() {
    let qual_file = parse_kt(
        "core/common/src/main/kotlin/com/example/common/Quals.kt",
        r#"
package com.example.common
import javax.inject.Qualifier
import javax.inject.Scope
@Qualifier annotation class Dispatcher(val kind: AppDispatchers)
@Qualifier annotation class Remote
@Scope annotation class AppScope
enum class AppDispatchers { Default, IO }
"#,
    );
    let mod_file = parse_kt(
        "app/src/main/kotlin/com/example/AppMod.kt",
        r#"
package com.example
import com.example.common.AppDispatchers.IO
import com.example.common.AppScope
import com.example.common.Dispatcher
import com.example.common.Remote
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Named
import kotlinx.coroutines.CoroutineDispatcher

class Config
class Client
class Api
class RealApi

@Module
@InstallIn(SingletonComponent::class)
abstract class AppMod {
@Binds
@Named("out")
abstract fun bindQualified(@Named("in") impl: RealApi): Api

companion object {
    @Provides
    fun factoryClient(
        @Dispatcher(IO) ioDispatcher: CoroutineDispatcher,
        config: Config,
    ): Client = Client()

    @Provides
    @AppScope
    @Remote
    fun provideRemoteApi(): Api = Api()

    @Provides
    @ExternalQualifier
    fun provideExternal(): Config = Config()
}
}
"#,
    );
    let files = vec![qual_file, mod_file];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    verify_exposes_match_edges(&out);
    let p = di_proj(&out);

    // `@Binds` preserves distinct output vs parameter qualifiers.
    let binds_reg = p.bindings.iter().find(|b| b.binding_kind == DiBindingKind::Alias).unwrap();
    let binds_exp = p.exposes.iter().find(|e| e.reg_id == binds_reg.node_id).unwrap();
    assert!(matches!(&binds_exp.declared_qualifier, QualifierRef::Known { key, args } if key == "Named" && args == &["out"]));
    let alias_edge = out.edges.iter().find(|e| e.kind() == "aliases" && e.from_id() == &binds_reg.node_id.as_node_id()).unwrap();
    assert!(alias_edge.to_id().as_str().contains("in"));

    // `@Provides fun factoryClient(...)` MUST stay Dagger (`depends_on`), NOT Koin (`resolves`),
    // AND parameter `@Dispatcher(IO)` MUST be preserved via sibling `parameter_modifiers`!
    let io_req = p.requests.iter().find(|r| r.requested_type == "CoroutineDispatcher").unwrap();
    assert!(io_req.qualifier_key.contains("Dispatcher"));
    let io_edge = out.edges.iter().find(|e| e.from_id() == &io_req.node_id.as_node_id()).unwrap();
    assert_eq!(io_edge.kind(), "depends_on");
    assert!(io_edge.to_id().as_str().starts_with("di.service:dagger/"));

    // Cross-file `@AppScope` + `@Remote` BOTH preserved!
    let remote_reg = p.bindings.iter().find(|b| b.node_id.as_str().contains("provideRemoteApi")).unwrap();
    assert_eq!(remote_reg.lifetime, Some(Lifetime::Scoped));
    let remote_exp = p.exposes.iter().find(|e| e.reg_id == remote_reg.node_id).unwrap();
    assert!(matches!(&remote_exp.declared_qualifier, QualifierRef::Known { key, .. } if key.ends_with("Remote")));

    // Unknown `@ExternalQualifier` MUST stay `QualifierRef::Unresolved` (NEVER `Absent`!).
    let ext_reg = p.bindings.iter().find(|b| b.node_id.as_str().contains("provideExternal")).unwrap();
    let ext_exp = p.exposes.iter().find(|e| e.reg_id == ext_reg.node_id).unwrap();
    assert!(matches!(ext_exp.declared_qualifier, QualifierRef::Unresolved { .. }));
}

#[test]
fn custom_map_keys_and_map_provider_requests() {
    let keys_file = parse_kt(
        "app/src/main/kotlin/com/example/MapKeys.kt",
        r#"
package com.example
import dagger.MapKey
@MapKey(unwrapValue = false)
annotation class RouteKey(val path: String)
@MapKey(unwrapValue = true)
annotation class CustomUnwrapKey(val id: Int)
class Handler
"#,
    );
    let mod_src = r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.IntoMap
import javax.inject.Inject
import javax.inject.Provider

@Module
@InstallIn(SingletonComponent::class)
object MapMod {
@Provides @IntoMap @RouteKey("/home") fun home(): Handler = Handler()
@Provides @IntoMap @CustomUnwrapKey(1) fun custom(): Handler = Handler()
}

class Consumer @Inject constructor(
val handlers: Map<String, Provider<Handler>>,
)
"#;
    let mod_file = parse_kt("app/src/main/kotlin/com/example/MapMod.kt", mod_src);
    let files = vec![keys_file, mod_file];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    let p = di_proj(&out);

    assert!(p.exposes.iter().any(|e| e.declared_type.contains("Map<com.example.RouteKey, Handler>")));
    let custom_exp = p.exposes.iter().find(|e| e.declared_type.contains("Map<<unresolved>, Handler>")).unwrap();
    let custom_edge = out.edges.iter().find(|e| e.id() == &custom_exp.edge_id).unwrap();
    assert_eq!(custom_edge.knowledge(), Knowledge::Unresolved);

    let map_req = p.requests.iter().find(|r| r.requested_type == "Map<String, Provider<Handler>>").unwrap();
    assert_eq!(map_req.request_kind, RequestKind::Provider);
    assert_eq!(map_req.type_lookup_key, "kotlin.collections.Map<kotlin.String,com.example.Handler>");
}

#[test]
fn koin_nested_jvm_name_scope_registry_custom_dsl_positional_eq_and_service_locator() {
    let types_file = parse_kt(
        "app/src/main/kotlin/com/example/Types.kt",
        r#"
package com.example
class Outer {
interface Inner
}
enum class ScopeQual { Local }
enum class CustomScopeQual {
Local;
override fun toString(): String = "custom"
}
class LogSink
class Dep
class Foo
class Api
class ApiImpl
"#,
    );
    let mod_file = parse_kt(
        "app/src/main/kotlin/com/example/KoinEdge.kt",
        r#"
package com.example
import org.koin.core.qualifier.named
import org.koin.dsl.binds
import org.koin.dsl.module

val edgeMod = module {
single<Api>(named("region=eu")) { ApiImpl() }
single { ApiImpl() }.binds(arrayOf(Outer.Inner::class))
singleListOf<LogSink>({ LogSink(); get<Dep>() })

scope(named(ScopeQual.Local)) {
    scoped<Foo> { Foo() }
}
scope(named(CustomScopeQual.Local)) {
    scoped<Api> { ApiImpl() }
}
scope<String> {
    scoped<Dep> { Dep() }
}
single {
    val v = Any()
    v.let { this.get<LogSink>() }
    this@factory.get<Api>()
    Dep()
}
}

class OutsideConsumer {
fun load() = getKoin().get(Foo::class)
}
"#,
    );
    let files = vec![types_file, mod_file];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    let p = di_proj(&out);

    // Positional `named("region=eu")` preserved!
    let eq_exp = p
        .exposes
        .iter()
        .find(|e| matches!(&e.declared_qualifier, QualifierRef::Known { key, args } if key == "Named" && args == &["region=eu"]))
        .expect("region=eu qualifier preserved");
    assert_eq!(eq_exp.registry_key.as_ref().map(|k| k.qualifier_value.as_str()), Some("region=eu"));

    // Nested class uses JVM `$` binary name!
    let nested_exp = p.exposes.iter().find(|e| e.declared_type == "Outer.Inner").unwrap();
    assert_eq!(
        nested_exp.registry_key.as_ref().map(|k| k.classifier_name.as_str()),
        Some("com.example.Outer$Inner")
    );

    // `singleListOf` MUST NOT fabricate an unqualified `List` exposure, and preserves inner `get<Dep>()`
    // as a KOIN `resolves` edge (NOT a Dagger `depends_on` edge!).
    assert!(!p.exposes.iter().any(|e| e.declared_type.contains("List<")));
    assert!(out.diagnostics.iter().any(|d| d.message_key == "koin_custom_dsl"));
    let dep_req = p.requests.iter().find(|r| r.requested_type == "Dep").expect("Dep request preserved");
    assert!(
        dep_req
            .service_id
            .as_ref()
            .is_some_and(|s| s.as_str().starts_with("di.service:koin/")),
        "custom DSL request must resolve to Koin service family"
    );
    let dep_edge = out
        .edges
        .iter()
        .find(|e| e.from_id() == &dep_req.node_id.as_node_id())
        .expect("Dep request edge present");
    assert_eq!(dep_edge.kind(), "resolves");

    // Qualified scope registry values:
    let foo_exp = p.exposes.iter().find(|e| e.declared_type == "Foo").unwrap();
    assert_eq!(foo_exp.registry_key.as_ref().map(|k| k.scope_value.as_str()), Some("local"));

    let custom_scope_api = p
        .exposes
        .iter()
        .find(|e| e.declared_type == "Api" && matches!(&e.declared_qualifier, QualifierRef::Absent))
        .unwrap();
    assert!(custom_scope_api.registry_key.is_none());

    let str_scope_dep = p
        .exposes
        .iter()
        .find(|e| e.declared_type == "Dep" && e.registry_key.is_some())
        .unwrap();
    assert_eq!(
        str_scope_dep.registry_key.as_ref().map(|k| k.scope_value.as_str()),
        Some("java.lang.String")
    );

    // `v.let { this.get<LogSink>() }` keeps `this`; mismatched `this@factory.get<Api>()` inside `single` excluded!
    assert!(p.requests.iter().any(|r| r.requested_type == "LogSink"));
    assert!(!p.requests.iter().any(|r| r.requested_type == "Api"));

    // Whole-file `getKoin().get(...)` outside builder reported!
    assert!(out.diagnostics.iter().any(|d| d.message_key == "koin_service_locator_unsupported"));
}

#[test]
fn purpose_path_sensitive_and_source_set_visibility_and_import_contradiction() {
    let build_id = BuildId::root();
    let app_id = ModuleId::new(&build_id, ":app");
    let feat_id = ModuleId::new(&build_id, ":feature");
    let test_id = ModuleId::new(&build_id, ":testing");
    let helper_id = ModuleId::new(&build_id, ":test-helper");
    let mut modules = BTreeMap::new();
    for (id, path, dir) in [
        (&app_id, ":app", "app"),
        (&feat_id, ":feature", "feature"),
        (&test_id, ":testing", "testing"),
        (&helper_id, ":test-helper", "test-helper"),
    ] {
        modules.insert(
            id.clone(),
            GradleModuleContext {
                module_id: id.clone(),
                build_id: build_id.clone(),
                gradle_path: path.to_string(),
                project_dir: Some(RepoPath::new_non_empty(dir).unwrap()),
                build_script: None,
                applied_plugins: Vec::new(),
            },
        );
    }
    let mk_edge = |from: &ModuleId, to: &ModuleId, ck: ComponentKind, ak: ApplicabilityKind| {
        GradleDepEdgeContext {
            build_id: build_id.clone(),
            owning_project: from.clone(),
            target_project: to.clone(),
            config_name: "dep".to_string(),
            interpretation: ConfigurationInterpretation {
                component_kind: ck,
                dep_role: DepRole::Implementation,
                target_request: TargetRequest::Default,
                applicability_kind: ak,
                variant_hint: None,
            },
            origin: DepOrigin::Direct,
            is_conditional: false,
            is_substitution: false,
        }
    };
    let gradle = GradleContextFacts {
        root_project_name: Some("sample".to_string()),
        settings_path: None,
        modules,
        dep_edges: vec![
            mk_edge(&app_id, &feat_id, ComponentKind::Main, ApplicabilityKind::Main),
            mk_edge(&feat_id, &test_id, ComponentKind::UnitTest, ApplicabilityKind::Test),
            mk_edge(&test_id, &helper_id, ComponentKind::Main, ApplicabilityKind::Main),
        ],
        source_set_registrations: BTreeMap::new(),
        room_schema_dirs: Vec::new(),
        plugin_build_roots: Vec::new(),
    };

    let feat_mod = parse_kt("feature/src/main/kotlin/com/example/FeatMod.kt", "package com.example\nimport dagger.Module\n@Module object FeatMod");
    let test_mod = parse_kt("testing/src/main/kotlin/com/example/TestMod.kt", "package com.example\nimport dagger.Module\n@Module object TestMod");
    let helper_mod = parse_kt("test-helper/src/main/kotlin/com/example/HelperMod.kt", "package com.example\nimport dagger.Module\n@Module object HelperMod");
    let fake_inject = parse_kt(
        "feature/src/main/kotlin/com/example/FakeInject.kt",
        "package com.example\nimport unrelated.framework.Inject\nclass FakeInject @Inject constructor()",
    );
    let alias_inject = parse_kt(
        "feature/src/main/kotlin/com/example/AliasInject.kt",
        "package com.example\nimport javax.inject.Inject as Construct\nclass AliasInject @Construct constructor()",
    );
    let test_only_logger = parse_kt("feature/src/test/kotlin/com/example/Logger.kt", "package com.example\nclass Logger");
    let main_consumer = parse_kt(
        "feature/src/main/kotlin/com/example/MainConsumer.kt",
        "package com.example\nimport javax.inject.Inject\nclass MainConsumer @Inject constructor(val l: Logger)",
    );
    let latest_mod = parse_kt("feature/src/latest/kotlin/com/example/LatestMod.kt", "package com.example\nimport dagger.Module\n@Module object LatestMod");
    let test_debug_mod = parse_kt("feature/src/testDebug/kotlin/com/example/TestDebugCase.kt", "package com.example\nimport dagger.Module\n@Module object TestDebugCase");
    let debug_unit_test_mod = parse_kt("feature/src/debugUnitTest/kotlin/com/example/DebugUnitTestCase.kt", "package com.example\nimport dagger.Module\n@Module object DebugUnitTestCase");
    let files = vec![
        feat_mod,
        test_mod,
        helper_mod,
        latest_mod,
        test_debug_mod,
        debug_unit_test_mod,
        fake_inject,
        alias_inject,
        test_only_logger,
        main_consumer,
    ];
    let out = resolve_files(&files, &gradle);
    let p = di_proj(&out);

    assert_eq!(p.modules.iter().find(|m| m.node_id.as_str().contains("FeatMod")).unwrap().purpose, Purpose::Production);
    assert_eq!(p.modules.iter().find(|m| m.node_id.as_str().contains("TestMod")).unwrap().purpose, Purpose::TestSupport);
    assert_eq!(p.modules.iter().find(|m| m.node_id.as_str().contains("HelperMod")).unwrap().purpose, Purpose::TestSupport);

    // `import unrelated.framework.Inject` MUST NOT produce a constructor registration; alias `Construct` MUST!
    assert!(!p.bindings.iter().any(|b| b.node_id.as_str().contains("FakeInject")));
    assert!(p.bindings.iter().any(|b| b.node_id.as_str().contains("AliasInject")));

    // `src/test/.../Logger.kt` MUST NOT resolve `src/main/.../MainConsumer.kt` request!
    let l_req = p.requests.iter().find(|r| r.requested_type == "Logger").unwrap();
    assert!(l_req.service_id.is_none());

    // `latest` MUST NOT be classified as a test source set!
    assert_eq!(p.modules.iter().find(|m| m.node_id.as_str().contains("LatestMod")).unwrap().purpose, Purpose::Production);
    assert_eq!(p.modules.iter().find(|m| m.node_id.as_str().contains("TestDebugCase")).unwrap().purpose, Purpose::Test);
    assert_eq!(p.modules.iter().find(|m| m.node_id.as_str().contains("DebugUnitTestCase")).unwrap().purpose, Purpose::Test);
}

#[test]
fn duplicate_diagnostics_across_variants_are_both_retained() {
    let dbg = parse_kt(
        "app/src/debug/kotlin/com/example/Mod.kt",
        "package com.example\nimport org.koin.dsl.module\nval m = module { includes(missingMod) }",
    );
    let rel = parse_kt(
        "app/src/release/kotlin/com/example/Mod.kt",
        "package com.example\nimport org.koin.dsl.module\nval m = module { includes(missingMod) }",
    );
    let files = vec![dbg, rel];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    let inc_diags: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "koin_unresolved_include")
        .collect();
    assert_eq!(inc_diags.len(), 2, "both debug and release diagnostics must survive");
}

#[test]
fn turn3_binds_instance_param_isolation_structural_ids_aliases_and_class_key() {
    let factory_file = parse_kt(
        "app/src/main/kotlin/com/example/AppComponent.kt",
        r#"
package com.example
import dagger.BindsInstance
import dagger.Component
import javax.inject.Named
class Config
class Client
class Handler
class Home
@Component
interface AppComponent {
@Component.Factory
interface Factory {
    fun create(
        @BindsInstance @Named("baseUrl") url: String,
        @BindsInstance config: Config,
    ): AppComponent
}
}
"#,
    );
    let dagger_alias_and_isolation = parse_kt(
        "app/src/main/kotlin/com/example/DaggerAliased.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides as Supply
import dagger.hilt.components.SingletonComponent
import dagger.hilt.testing.TestInstallIn as Replace
import dagger.multibindings.ClassKey
import dagger.multibindings.IntoMap
import dagger.multibindings.IntoSet as Contribute
import javax.inject.Inject

@Module
@Replace(components = [SingletonComponent::class], replaces = [ProdMod::class])
object AliasedTestMod {
@Supply
@Contribute
fun handler(): Handler = Handler()

@Supply
@IntoMap
@ClassKey(Home::class)
fun homeHandler(): Handler = Handler()

@Supply
fun provideClient(@ExternalQualifier config: Config): Client = Client()

@Supply
fun provideVararg(vararg handlers: Handler): String = ""
}
"#,
    );
    let custom_map_file = parse_kt(
        "app/src/main/kotlin/com/example/CustomMap.kt",
        r#"
package com.example
import custom.collections.Map
import javax.inject.Inject
import javax.inject.Provider
class CustomMapConsumer @Inject constructor(
val customHandlers: Map<String, Provider<Handler>>,
)
"#,
    );
    let demo_alias = parse_kt(
        "app/src/demo/kotlin/com/example/Backend.kt",
        "package com.example\nimport javax.inject.Inject\nclass DemoBackend\ntypealias Backend = DemoBackend\nclass DemoConsumer @Inject constructor(val b: Backend)",
    );
    let prod_alias = parse_kt(
        "app/src/prod/kotlin/com/example/Backend.kt",
        "package com.example\nimport javax.inject.Inject\nclass ProdBackend\ntypealias Backend = ProdBackend\nclass ProdConsumer @Inject constructor(val b: Backend)",
    );
    assert_eq!(demo_alias.parse_status, crate::contracts::ParseStatus::Ok);
    assert_eq!(prod_alias.parse_status, crate::contracts::ParseStatus::Ok);
    let files = vec![
        factory_file,
        dagger_alias_and_isolation,
        custom_map_file,
        demo_alias,
        prod_alias,
    ];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    verify_exposes_match_edges(&out);
    let p = di_proj(&out);

    // 1. Parameter-level `@BindsInstance` emits 2 independent registrations with qualifiers.
    let inst_bindings: Vec<_> = p
        .bindings
        .iter()
        .filter(|b| b.binding_kind == DiBindingKind::InstanceBinding)
        .collect();
    assert_eq!(inst_bindings.len(), 2);
    assert!(p.exposes.iter().any(|e| {
        e.declared_type == "String"
            && matches!(&e.declared_qualifier, QualifierRef::Known { key, args } if key == "Named" && args == &["baseUrl"])
    }));

    // 2. Aliased `@TestInstallIn as Replace` -> `Purpose::TestReplacement`.
    let aliased_mod = p
        .modules
        .iter()
        .find(|m| m.node_id.as_str().contains("AliasedTestMod"))
        .unwrap();
    assert_eq!(aliased_mod.purpose, Purpose::TestReplacement);

    // 3. Aliased `@IntoSet as Contribute` -> `Set<Handler>` aggregate exposure!
    assert!(p.exposes.iter().any(|e| e.declared_type.contains("Set<Handler>")));

    // 4. `@ClassKey(Home::class)` resolves cleanly (NOT `Unresolved`)!
    let class_key_exp = p
        .exposes
        .iter()
        .find(|e| e.declared_type.contains("Map<java.lang.Class<*>, Handler>"))
        .expect("ClassKey aggregate exposure present");
    let class_key_edge = out.edges.iter().find(|e| e.id() == &class_key_exp.edge_id).unwrap();
    assert_eq!(class_key_edge.knowledge(), Knowledge::Derived);

    // 5. `@Provides fun provideClient(@ExternalQualifier config: Config): Client`:
    //    `Client` exposure stays Derived (NOT poisoned by param annotation!), `config` request stays Unresolved!
    let client_exp = p.exposes.iter().find(|e| e.declared_type == "Client").unwrap();
    let client_edge = out.edges.iter().find(|e| e.id() == &client_exp.edge_id).unwrap();
    assert_eq!(client_edge.knowledge(), Knowledge::Derived);
    let cfg_req = p.requests.iter().find(|r| r.requested_type == "Config").unwrap();
    let cfg_node = out.nodes.iter().find(|n| n.id() == &cfg_req.node_id.as_node_id()).unwrap();
    assert_eq!(cfg_node.knowledge(), Knowledge::Unresolved);

    // 6. `vararg handlers: Handler` preserves array contract (`kotlin.Array<Handler>`).
    assert!(p.requests.iter().any(|r| r.requested_type == "kotlin.Array<Handler>"));

    // 7. Contradictory `import custom.collections.Map` MUST NOT be rewritten to `kotlin.collections.Map`!
    let custom_map_req = p
        .requests
        .iter()
        .find(|r| r.requested_type == "Map<String, Provider<Handler>>")
        .unwrap();
    assert_eq!(custom_map_req.request_kind, RequestKind::Direct);
    assert!(custom_map_req.type_lookup_key.starts_with("custom.collections.Map<"));

    // 8. `demo` and `prod` typealiases stay strictly isolated!
    let demo_req = p
        .requests
        .iter()
        .find(|r| r.owner_node_id.as_str().contains("DemoConsumer"))
        .unwrap();
    let prod_req = p
        .requests
        .iter()
        .find(|r| r.owner_node_id.as_str().contains("ProdConsumer"))
        .unwrap();
    assert_eq!(demo_req.type_lookup_key, "com.example.DemoBackend");
    assert_eq!(prod_req.type_lookup_key, "com.example.ProdBackend");
}

#[test]
fn turn3_koin_structural_ids_dynamic_positional_qualifiers_and_single_service_locator_diag() {
    let before = parse_kt(
        "app/src/main/kotlin/com/example/Mod.kt",
        r#"
package com.example
import org.koin.dsl.module
class Logger
class Client
class Config
class Api
class RemoteApi
val m = module {
single { Logger() }
single { Client() }
single<Api>(remote) { RemoteApi() }
factory {
    val a = get<Api>(remote)
    val b = getKoin().get<Config>()
    Client()
}
}
"#,
    );
    let after = parse_kt(
        "app/src/main/kotlin/com/example/Mod.kt",
        r#"
package com.example
import org.koin.dsl.module
class Logger
class Client
class Config
class Api
class RemoteApi
val m = module {
single { Config() }
single { Logger() }
single { Client() }
single<Api>(remote) { RemoteApi() }
factory {
    val a = get<Api>(remote)
    val b = getKoin().get<Config>()
    Client()
}
}
"#,
    );
    let out_before = resolve_files(std::slice::from_ref(&before), &GradleContextFacts::empty());
    let out_after = resolve_files(std::slice::from_ref(&after), &GradleContextFacts::empty());
    let pb = di_proj(&out_before);
    let pa = di_proj(&out_after);

    // Inserting `single { Config() }` first MUST NOT shift Logger or Client registration IDs!
    let logger_id_b = &pb
        .exposes
        .iter()
        .find(|e| e.declared_type == "Logger")
        .unwrap()
        .reg_id;
    let logger_id_a = &pa
        .exposes
        .iter()
        .find(|e| e.declared_type == "Logger")
        .unwrap()
        .reg_id;
    assert_eq!(logger_id_b, logger_id_a);
    // Select `single { Client() }` explicitly (distinct from `factory { ... Client() }`).
    let client_single_id = |proj: &DiProjections| {
        proj.bindings
            .iter()
            .find(|b| b.binding_kind == DiBindingKind::KoinSingle && b.node_id.as_str().contains("Client"))
            .unwrap()
            .node_id
            .clone()
    };
    assert_eq!(client_single_id(pb), client_single_id(pa));

    // Positional dynamic qualifier `remote` MUST NOT collapse to `QualifierRef::Absent`!
    let api_exp = pb.exposes.iter().find(|e| e.declared_type == "Api").unwrap();
    assert!(matches!(api_exp.declared_qualifier, QualifierRef::Unresolved { .. }));
    assert!(api_exp.registry_key.is_none());
    let api_req = pb.requests.iter().find(|r| r.requested_type == "Api").unwrap();
    assert!(api_req.qualifier_key.starts_with("unresolved:"));

    // `getKoin().get<Config>()` inside a builder emits EXACTLY ONE diagnostic!
    let sl_diags: Vec<_> = out_before
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "koin_service_locator_unsupported")
        .collect();
    assert_eq!(sl_diags.len(), 1);
}

#[test]
fn turn4_same_service_reorder_aliases_variant_anns_class_star_forwarding_and_cond() {
    // 1. Reordering two `single<Api>` with different constructors keeps each ID attached to its own impl!
    let r1 = parse_kt(
        "app/src/main/kotlin/com/example/Reorder.kt",
        r#"
package com.example
import org.koin.dsl.module
interface Api
class RemoteApi
class CachedApi
val m = module {
single<Api> { RemoteApi() }
single<Api> { CachedApi() }
}
"#,
    );
    let r2 = parse_kt(
        "app/src/main/kotlin/com/example/Reorder.kt",
        r#"
package com.example
import org.koin.dsl.module
interface Api
class RemoteApi
class CachedApi
val m = module {
single<Api> { CachedApi() }
single<Api> { RemoteApi() }
}
"#,
    );
    let out1 = resolve_files(std::slice::from_ref(&r1), &GradleContextFacts::empty());
    let out2 = resolve_files(std::slice::from_ref(&r2), &GradleContextFacts::empty());
    // 1. Two `single<Api>` bindings share the same closed-grammar `fp` and disambiguate via `#0`/`#1`
    //    in source order (independent of lambda body hash).
    let ids1: std::collections::BTreeSet<String> = di_proj(&out1)
        .bindings
        .iter()
        .map(|b| b.node_id.as_str().to_string())
        .collect();
    let ids2: std::collections::BTreeSet<String> = di_proj(&out2)
        .bindings
        .iter()
        .map(|b| b.node_id.as_str().to_string())
        .collect();
    assert_eq!(ids1.len(), 2);
    assert_eq!(ids1, ids2);
    let b1 = &di_proj(&out1).bindings;
    let b2 = &di_proj(&out2).bindings;
    let mut by_order_1: Vec<_> = b1.iter().collect();
    by_order_1.sort_by_key(|b| b.variant.source_order());
    let mut by_order_2: Vec<_> = b2.iter().collect();
    by_order_2.sort_by_key(|b| b.variant.source_order());
    assert_eq!(by_order_1.len(), 2);
    assert_eq!(by_order_2.len(), 2);
    assert_ne!(by_order_1[0].node_id, by_order_1[1].node_id);
    assert_eq!(by_order_1[0].node_id, by_order_2[0].node_id);
    assert_eq!(by_order_1[1].node_id, by_order_2[1].node_id);

    // 2. Aliased `@ApplicationContext as AppCtx`, `@StringKey as Key`, primary-ctor & primitive varargs.
    let aliased = parse_kt(
        "app/src/main/kotlin/com/example/AliasedQuals.kt",
        r#"
package com.example
import android.content.Context
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext as AppCtx
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.IntoMap
import dagger.multibindings.StringKey as Key
import javax.inject.Inject

class Handler
class PrimaryVarargHandlers @Inject constructor(
@AppCtx val ctx: Context,
vararg handlers: Handler,
)
class PrimaryVarargInts @Inject constructor(
vararg values: Int,
)

@Module
@InstallIn(SingletonComponent::class)
object KeyMod {
@Provides
@IntoMap
@Key("home")
fun home(): Handler = Handler()

@Provides
fun provideValues(): IntArray = intArrayOf(1, 2)
}
"#,
    );
    // 3. Variant-specific `@Qualifier` annotation: demo has `@Qualifier`, prod does NOT!
    let demo_tag = parse_kt(
        "app/src/demo/kotlin/com/example/Tag.kt",
        "package com.example\nimport javax.inject.Qualifier\n@Qualifier annotation class Tag",
    );
    let prod_tag = parse_kt(
        "app/src/prod/kotlin/com/example/Tag.kt",
        "package com.example\nannotation class Tag",
    );
    let prod_tag_use = parse_kt(
        "app/src/prod/kotlin/com/example/ProdTagMod.kt",
        "package com.example\nimport dagger.Module\nimport dagger.Provides\nimport dagger.hilt.InstallIn\nimport dagger.hilt.components.SingletonComponent\n@Module\n@InstallIn(SingletonComponent::class)\nobject ProdTagMod {\n    @Provides @Tag fun tagApi(): Api = Api()\n}",
    );
    // 4. Contradictory `import custom.types.Class` with `Class<*>` and Koin erasure of `Class<*>` vs `Class<Foo>`.
    let custom_cls = parse_kt(
        "app/src/main/kotlin/com/example/CustomClass.kt",
        "package com.example\nimport custom.types.Class\nimport javax.inject.Inject\nclass CustomClassConsumer @Inject constructor(val value: Class<*>)",
    );
    let koin_cls = parse_kt(
        "app/src/main/kotlin/com/example/KoinClassAndCond.kt",
        r#"
package com.example
import org.koin.dsl.module
enum class LogLevel { VERBOSE, DEBUG }
class PlatformConfigProvider
class Foo
interface Api2
class RemoteApi2
val km = module {
single<Class<*>> { Foo::class.java }
single<Class<Foo>> { Foo::class.java }
single<Api2> { get<RemoteApi2>(remote) }
single<LogLevel> {
    if (get<PlatformConfigProvider>().isDebug) LogLevel.VERBOSE else LogLevel.DEBUG
}
}
"#,
    );
    let files = vec![aliased, demo_tag, prod_tag, prod_tag_use, custom_cls, koin_cls];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    verify_exposes_match_edges(&out);
    let p = di_proj(&out);

    // Aliased `@ApplicationContext as AppCtx` preserved!
    let ctx_req = p.requests.iter().find(|r| r.requested_type == "Context").unwrap();
    assert!(ctx_req.qualifier_key.contains("ApplicationContext"));

    // Aliased `@StringKey as Key` resolves to `Map<kotlin.String, Handler>`!
    assert!(p.exposes.iter().any(|e| e.declared_type.contains("Map<kotlin.String, Handler>")));

    // Primary-constructor & primitive varargs match `IntArray` provider service ID identically!
    assert!(p.requests.iter().any(|r| r.requested_type == "kotlin.Array<Handler>"));
    let int_req = p.requests.iter().find(|r| r.type_lookup_key == "kotlin.IntArray").unwrap();
    let int_exp = p.exposes.iter().find(|e| e.declared_type == "IntArray").unwrap();
    assert_eq!(int_req.service_id.as_ref(), Some(&int_exp.service_id));

    // Prod `@Tag` MUST NOT inherit demo's `@Qualifier`!
    let prod_tag_exp = p.exposes.iter().find(|e| e.declared_type == "Api").unwrap();
    assert!(matches!(prod_tag_exp.declared_qualifier, QualifierRef::Unresolved { .. }));

    // Contradictory `import custom.types.Class` stays `custom.types.Class<*>` (NOT `java.lang.Class<*>`)!
    let custom_cls_req = p.requests.iter().find(|r| r.requested_type == "Class<*>").unwrap();
    assert_eq!(custom_cls_req.type_lookup_key, "custom.types.Class<*>");

    // Koin `Class<*>` and `Class<Foo>` erase identically to `java.lang.Class`!
    let koin_cls_keys: Vec<_> = p
        .exposes
        .iter()
        .filter(|e| e.declared_type.starts_with("Class<"))
        .map(|e| e.type_lookup_key.as_str())
        .collect();
    assert_eq!(koin_cls_keys, vec!["java.lang.Class", "java.lang.Class"]);

    // `single<Api2> { get<RemoteApi2>(remote) }` is marked `forwarding_factory: true` with unresolved qualifier!
    let api2_reg = p.exposes.iter().find(|e| e.declared_type == "Api2").unwrap().reg_id.clone();
    let api2_impl_id = crate::id::DiImplId::new(&api2_reg);
    let api2_impl = out
        .nodes
        .iter()
        .find(|n| n.id() == &api2_impl_id.as_node_id())
        .unwrap();
    assert!(api2_impl.semantic_json().contains("\"is_forwarding_factory\":true"));
    let r2_req = p.requests.iter().find(|r| r.requested_type == "RemoteApi2").unwrap();
    assert!(r2_req.qualifier_key.starts_with("unresolved:"));

    // Thunderbird conditional `LogLevel` retains `Heuristic` + `ConditionalBranch` + enum candidates!
    let ll_reg = p.exposes.iter().find(|e| e.declared_type == "LogLevel").unwrap().reg_id.clone();
    let ll_impl_id = crate::id::DiImplId::new(&ll_reg);
    let ll_impl = out
        .nodes
        .iter()
        .find(|n| n.id() == &ll_impl_id.as_node_id())
        .unwrap();
    assert_eq!(ll_impl.knowledge(), Knowledge::Heuristic);
    assert_eq!(ll_impl.reason_code(), Some(ReasonCode::ConditionalBranch));
    assert!(ll_impl.semantic_json().contains("LogLevel.VERBOSE"));
    assert!(ll_impl.semantic_json().contains("LogLevel.DEBUG"));
}

#[test]
fn turn5_same_ctor_diff_args_conditional_provides_meta_aliases_when_block_and_unicode() {
    // 1. Same constructor `Client(...)` with different args keeps distinct stable IDs across reorder!
    let a = parse_kt(
        "app/src/main/kotlin/com/example/SameCtor.kt",
        r#"
package com.example
import org.koin.dsl.module
interface Api
class Client
class RemoteTransport
class LocalTransport
val m = module {
single<Api> { Client(get<RemoteTransport>()) }
single<Api> { Client(get<LocalTransport>()) }
}
"#,
    );
    let b = parse_kt(
        "app/src/main/kotlin/com/example/SameCtor.kt",
        r#"
package com.example
import org.koin.dsl.module
interface Api
class Client
class RemoteTransport
class LocalTransport
val m = module {
single<Api> { Client(get<LocalTransport>()) }
single<Api> { Client(get<RemoteTransport>()) }
}
"#,
    );
    let oa = resolve_files(std::slice::from_ref(&a), &GradleContextFacts::empty());
    let ob = resolve_files(std::slice::from_ref(&b), &GradleContextFacts::empty());
    // With body-hash-free closed-grammar IDs, both `single<Api>` definitions share the exact
    // same key and disambiguate cleanly via `#0` / `#1` (independent of lambda bodies).
    let ids_a: std::collections::BTreeSet<_> = di_proj(&oa)
        .bindings
        .iter()
        .map(|b| b.node_id.clone())
        .collect();
    let ids_b: std::collections::BTreeSet<_> = di_proj(&ob)
        .bindings
        .iter()
        .map(|b| b.node_id.clone())
        .collect();
    assert_eq!(ids_a.len(), 2);
    assert_eq!(ids_a, ids_b);

    // 2. Dagger conditional `@Provides` never fabricates pipe-joined `RemoteApi|CachedApi`!
    let cond_prov = parse_kt(
        "app/src/main/kotlin/com/example/CondProv.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
class RemoteApi
class CachedApi
@Module
@InstallIn(SingletonComponent::class)
object CondMod {
@Provides fun inferredCond(flag: Boolean) = if (flag) RemoteApi() else CachedApi()
@Provides fun explicitCond(flag: Boolean): Api = if (flag) RemoteApi() else CachedApi()
}
"#,
    );
    // 3. Meta-annotation aliases & contradictions + custom `com.example.StringKey`.
    let meta_alias = parse_kt(
        "app/src/main/kotlin/com/example/MetaAliases.kt",
        r#"
package com.example
import javax.inject.Qualifier as DiQualifier
import dagger.MapKey
@DiQualifier
annotation class AliasedQual
@MapKey(unwrapValue = false)
annotation class StringKey(val value: String)
"#,
    );
    let meta_contra = parse_kt(
        "app/src/main/kotlin/com/example/MetaContra.kt",
        r#"
package com.example
import unrelated.framework.Qualifier
@Qualifier
annotation class NotDiQual
"#,
    );
    let meta_use = parse_kt(
        "app/src/main/kotlin/com/example/MetaUse.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.IntoMap
import javax.inject.Named
class Handler
@Module
@InstallIn(SingletonComponent::class)
object MetaUseMod {
@Provides @AliasedQual fun qApi(): Api = Api()
@Provides @NotDiQual fun nApi(): Api = Api()
@Provides @IntoMap @StringKey("k") fun customKeyed(): Handler = Handler()
@Provides fun namedWithUnknown(@Named("x") @UnknownParam dep: Api): Client = Client()
}
"#,
    );
    // 4. Koin `when` with block-bodied branches + Unicode `\u0061` == `"a"`.
    let koin_when_unicode = parse_kt(
        "app/src/main/kotlin/com/example/WhenAndUnicode.kt",
        r#"
package com.example
import org.koin.core.qualifier.named
import org.koin.dsl.module
val wm = module {
single<Api> {
    when (env) {
        1 -> {
            RemoteApi()
        }
        else -> {
            CachedApi()
        }
    }
}
single<String>(named("\u0061")) { "alpha" }
}
"#,
    );
    let files = vec![cond_prov, meta_alias, meta_contra, meta_use, koin_when_unicode];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    let p = di_proj(&out);

    // No pipe-joined composite service type fabricated!
    assert!(!p.exposes.iter().any(|e| e.declared_type.contains('|')));
    let exp_cond_reg = p
        .bindings
        .iter()
        .find(|b| b.node_id.as_str().contains("explicitCond"))
        .unwrap()
        .node_id
        .clone();
    let exp_cond_impl = out
        .nodes
        .iter()
        .find(|n| n.id() == &crate::id::DiImplId::new(&exp_cond_reg).as_node_id())
        .unwrap();
    assert_eq!(exp_cond_impl.knowledge(), Knowledge::Heuristic);
    assert_eq!(exp_cond_impl.reason_code(), Some(ReasonCode::ConditionalBranch));

    // Aliased `@DiQualifier` recognized; contradicted `@NotDiQual` stays Unresolved!
    let q_reg = p.bindings.iter().find(|b| b.node_id.as_str().contains("qApi")).unwrap();
    let q_exp = p.exposes.iter().find(|e| e.reg_id == q_reg.node_id).unwrap();
    assert!(matches!(&q_exp.declared_qualifier, QualifierRef::Known { key, .. } if key == "com.example.AliasedQual"));

    let n_reg = p.bindings.iter().find(|b| b.node_id.as_str().contains("nApi")).unwrap();
    let n_exp = p.exposes.iter().find(|e| e.reg_id == n_reg.node_id).unwrap();
    assert!(matches!(n_exp.declared_qualifier, QualifierRef::Unresolved { .. }));

    // Custom `com.example.StringKey` with `unwrapValue = false` keeps `com.example.StringKey` (NOT `kotlin.String`)!
    assert!(p.exposes.iter().any(|e| e.declared_type.contains("Map<com.example.StringKey, Handler>")));

    // `@Named("x") @UnknownParam` does NOT short-circuit to definitely `@Named("x")`!
    let nw_req_node = out
        .nodes
        .iter()
        .find(|n| n.kind() == "di_request" && n.semantic_json().contains("\"parameter_hint\":\"dep\""))
        .unwrap();
    let nw_req = p
        .requests
        .iter()
        .find(|r| &r.node_id.as_node_id() == nw_req_node.id())
        .unwrap();
    assert!(nw_req.qualifier_key.starts_with("unresolved:"));

    // Koin `when` block branches preserved on `di_impl` (not embedded in registration ID)!
    let when_reg = p
        .exposes
        .iter()
        .find(|e| e.declared_type == "Api" && e.reg_id.as_str().contains("single%3A"))
        .unwrap()
        .reg_id
        .clone();
    let when_impl = out
        .nodes
        .iter()
        .find(|n| n.id() == &crate::id::DiImplId::new(&when_reg).as_node_id())
        .unwrap();
    assert_eq!(when_impl.label(), "conditional_when");
    assert!(when_impl.semantic_json().contains("RemoteApi"));
    assert!(when_impl.semantic_json().contains("CachedApi"));

    // Unicode `\u0061` decodes identically to `"a"`.
    let uni_exp = p.exposes.iter().find(|e| e.declared_type == "String").unwrap();
    assert_eq!(uni_exp.registry_key.as_ref().map(|k| k.qualifier_value.as_str()), Some("a"));
}

#[test]
fn turn6_named_with_cross_file_scope_ast_fingerprint_block_cond_vararg_alias_and_surrogates() {
    // 1. `@AppScope` (cross-file) + `@Named("remote")` preserves BOTH scope AND qualifier!
    let scope_file = parse_kt(
        "app/src/main/kotlin/com/example/AppScope.kt",
        "package com.example\nimport javax.inject.Scope\n@Scope annotation class AppScope",
    );
    let mod_file = parse_kt(
        "app/src/main/kotlin/com/example/ScopedNamed.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Inject
import javax.inject.Named
import kotlin.Int as ImportCount
class Api
class RemoteApi
class CachedApi
typealias AliasCount = Int
@Module
@InstallIn(SingletonComponent::class)
object ScopedNamedMod {
@Provides
@AppScope
@Named("remote")
fun provideRemote(): Api = RemoteApi()

@Provides
fun blockCond(flag: Boolean): Api =
    if (flag) {
        RemoteApi()
    } else {
        CachedApi()
    }
}
class ImportCountConsumer @Inject constructor(vararg counts: ImportCount)
class AliasCountConsumer @Inject constructor(vararg counts: AliasCount)
"#,
    );
    // 2. Koin closed-grammar registration IDs: `"a b"` != `"a  b"` disambiguate cleanly via `#0`/`#1`.
    let k_str_1 = parse_kt(
        "app/src/main/kotlin/com/example/KStr.kt",
        "package com.example\nimport org.koin.dsl.module\nclass Api\nclass Client\nval m = module {\n    single<Api> { Client(\"a b\") }\n    single<Api> { Client(\"a  b\") }\n}",
    );
    // 3. UTF-16 surrogate pair `named("\uD83D\uDE00")` == `named("😀")`.
    let surr_file = parse_kt(
        "app/src/main/kotlin/com/example/Surr.kt",
        "package com.example\nimport org.koin.core.qualifier.named\nimport org.koin.dsl.module\nval sm = module {\n    single<String>(named(\"\\uD83D\\uDE00\")) { \"x\" }\n    single<String>(named(\"😀\")) { \"y\" }\n}",
    );

    let files = vec![scope_file, mod_file, surr_file];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    let p = di_proj(&out);

    let rem_reg = p.bindings.iter().find(|b| b.node_id.as_str().contains("provideRemote")).unwrap();
    assert_eq!(rem_reg.lifetime, Some(Lifetime::Scoped));
    let rem_exp = p.exposes.iter().find(|e| e.reg_id == rem_reg.node_id).unwrap();
    assert!(matches!(&rem_exp.declared_qualifier, QualifierRef::Known { key, args } if key == "Named" && args == &["remote"]));

    let bc_reg = p.bindings.iter().find(|b| b.node_id.as_str().contains("blockCond")).unwrap();
    let bc_impl = out
        .nodes
        .iter()
        .find(|n| n.id() == &crate::id::DiImplId::new(&bc_reg.node_id).as_node_id())
        .unwrap();
    assert!(bc_impl.semantic_json().contains("RemoteApi"));
    assert!(bc_impl.semantic_json().contains("CachedApi"));

    let imp_req = p.requests.iter().find(|r| r.owner_node_id.as_str().contains("ImportCountConsumer")).unwrap();
    assert_eq!(imp_req.type_lookup_key, "kotlin.IntArray");
    let ali_req = p.requests.iter().find(|r| r.owner_node_id.as_str().contains("AliasCountConsumer")).unwrap();
    assert_eq!(ali_req.type_lookup_key, "kotlin.IntArray");

    // Surrogate pair and literal emoji produce identical registry qualifier value!
    let surr_qvals: Vec<_> = p
        .exposes
        .iter()
        .filter(|e| e.declared_type == "String")
        .map(|e| e.registry_key.as_ref().unwrap().qualifier_value.as_str())
        .collect();
    assert_eq!(surr_qvals, vec!["😀", "😀"]);

    // Body-hash-free closed-grammar IDs: duplicate `single<Api>` bindings share the same key
    // and disambiguate cleanly via `#0` / `#1` (regardless of string literal body edits).
    let ok_str = resolve_files(std::slice::from_ref(&k_str_1), &GradleContextFacts::empty());
    let str_ids: Vec<_> = di_proj(&ok_str).bindings.iter().map(|b| b.node_id.as_str()).collect();
    assert_eq!(str_ids.len(), 2);
    assert!(
        str_ids.iter().any(|id| id.ends_with("%230/0"))
            && str_ids.iter().any(|id| id.ends_with("%231/0")),
        "expected clean #0/#1 duplicate disambiguation: {str_ids:?}"
    );
    assert!(
        !str_ids.iter().any(|id| id.contains("ctor_call")),
        "lambda body hash / impl_expr_kind must not appear in DiRegistrationId: {str_ids:?}"
    );
}

#[test]
fn turn7_nullable_primitive_varargs_and_trailing_line_comment_inference() {
    let null_vararg = parse_kt(
        "app/src/main/kotlin/com/example/NullVararg.kt",
        r#"
package com.example
import javax.inject.Inject
typealias MaybeInt = Int?
class NullableIntConsumer @Inject constructor(vararg values: Int?)
class MaybeIntConsumer @Inject constructor(vararg values: MaybeInt)
"#,
    );
    let out_nv = resolve_files(std::slice::from_ref(&null_vararg), &GradleContextFacts::empty());
    let p_nv = di_proj(&out_nv);
    let n_req = p_nv.requests.iter().find(|r| r.owner_node_id.as_str().contains("NullableIntConsumer")).unwrap();
    assert_eq!(n_req.type_lookup_key, "kotlin.Array<kotlin.Int>");
    let m_req = p_nv.requests.iter().find(|r| r.owner_node_id.as_str().contains("MaybeIntConsumer")).unwrap();
    assert_eq!(m_req.type_lookup_key, "kotlin.Array<kotlin.Int>");

    let k_trailing = parse_kt(
        "app/src/main/kotlin/com/example/KTrail.kt",
        "package com.example\nimport org.koin.dsl.module\nclass Client\nval m = module {\n    single {\n        Client(get())\n        // Constructed lazily\n    }\n}",
    );
    let ot = resolve_files(std::slice::from_ref(&k_trailing), &GradleContextFacts::empty());
    assert!(
        di_proj(&ot).exposes.iter().any(|e| e.declared_type == "Client"),
        "trailing line comment must not erase inferred tail type"
    );
}

#[test]
fn turn8_shadowed_vararg_and_dagger_comment_body() {
    // 1. Shadowed type parameter `class Consumer<Int>(vararg values: Int)` stays Unresolved!
    // 2. `@Provides fun provideClient() = /* shared client */ Client()` infers `Client`!
    let dagger_file = parse_kt(
        "app/src/main/kotlin/com/example/Turn8Dagger.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Inject
class Client
class ShadowedVararg<Int> @Inject constructor(vararg values: Int)
@Module
@InstallIn(SingletonComponent::class)
object CommentMod {
@Provides fun provideClient() = /* shared client */ Client()
}
"#,
    );
    let od = resolve_files(std::slice::from_ref(&dagger_file), &GradleContextFacts::empty());
    let pd = di_proj(&od);
    let sv_req = pd
        .requests
        .iter()
        .find(|r| r.owner_node_id.as_str().contains("ShadowedVararg"))
        .unwrap();
    assert!(sv_req.service_id.is_none());
    assert!(sv_req.type_lookup_key.contains("typeparam:Int"));
    assert!(pd.exposes.iter().any(|e| e.declared_type == "Client"));
}

#[test]
fn turn9_binds_instance_vararg_exposure() {
    let bi_file = parse_kt(
        "app/src/main/kotlin/com/example/BiVararg.kt",
        r#"
package com.example
import dagger.BindsInstance
import dagger.Component
import javax.inject.Inject
@Component
interface AppComp {
@Component.Factory
interface Factory {
    fun create(@BindsInstance vararg values: Int): AppComp
}
}
class IntArrayConsumer @Inject constructor(val values: IntArray)
"#,
    );
    let ob = resolve_files(std::slice::from_ref(&bi_file), &GradleContextFacts::empty());
    let pb = di_proj(&ob);
    let bi_exp = pb
        .exposes
        .iter()
        .find(|e| e.declared_type == "kotlin.Array<Int>")
        .unwrap();
    assert_eq!(bi_exp.type_lookup_key, "kotlin.IntArray");
    let consumer_req = pb
        .requests
        .iter()
        .find(|r| r.owner_node_id.as_str().contains("IntArrayConsumer"))
        .unwrap();
    assert_eq!(consumer_req.service_id.as_ref(), Some(&bi_exp.service_id));
}

#[test]
fn turn10_koin_delimiter_collision_resistant_fingerprint_reorder() {
    let a = parse_kt(
        "app/src/main/kotlin/com/example/Delim.kt",
        r#"
package com.example
import org.koin.core.qualifier.named
import org.koin.dsl.module
class Client
val m = module {
scope(named("c")) {
    scoped(named("a:named_str:b")) { Client() }
}
scope(named("b:named_str:c")) {
    scoped(named("a")) { Client() }
}
}
"#,
    );
    let b = parse_kt(
        "app/src/main/kotlin/com/example/Delim.kt",
        r#"
package com.example
import org.koin.core.qualifier.named
import org.koin.dsl.module
class Client
val m = module {
scope(named("b:named_str:c")) {
    scoped(named("a")) { Client() }
}
scope(named("c")) {
    scoped(named("a:named_str:b")) { Client() }
}
}
"#,
    );
    let oa = resolve_files(std::slice::from_ref(&a), &GradleContextFacts::empty());
    let ob = resolve_files(std::slice::from_ref(&b), &GradleContextFacts::empty());
    let find_reg_for_qual = |out: &DomainOutput, q: &str| {
        di_proj(out)
            .exposes
            .iter()
            .find(|e| matches!(&e.declared_qualifier, QualifierRef::Known { args, .. } if args.first().map(String::as_str) == Some(q)))
            .unwrap()
            .reg_id
            .clone()
    };
    assert_eq!(
        find_reg_for_qual(&oa, "a:named_str:b"),
        find_reg_for_qual(&ob, "a:named_str:b"),
        "qualifier/scope delimiter collision must not swap registration IDs on reorder"
    );
    assert_eq!(
        find_reg_for_qual(&oa, "a"),
        find_reg_for_qual(&ob, "a"),
        "qualifier/scope delimiter collision must not swap registration IDs on reorder"
    );
    assert_ne!(
        find_reg_for_qual(&oa, "a:named_str:b"),
        find_reg_for_qual(&oa, "a")
    );
}

#[test]
fn koin_const_qualifier_colon_collision_tracks_original_plaintext() {
    let file = parse_kt(
        "app/src/main/kotlin/com/example/ConstQual.kt",
        r#"
package com.example
import org.koin.core.qualifier.named
import org.koin.dsl.module
const val CLEAN = "ContactCache"
const val WITH_COLON = "ns:cache"
class Svc
val m = module {
single(qualifier = named(CLEAN)) { Svc() }
single(qualifier = named(WITH_COLON)) { Svc() }
single(qualifier = named("sha256:0000000000000000000000000000000000000000000000000000000000000000")) { Svc() }
}
"#,
    );
    let out = resolve_files(&[file], &GradleContextFacts::empty());
    out.validate().expect("di output valid");
    let proj = di_proj(&out);
    assert_eq!(proj.exposes.len(), 3);
    let sha_tag = |s: &str| {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let mut out = String::from("sha256:");
        for b in Sha256::digest(s.as_bytes()) {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    };
    let clean_digest = sha_tag("ContactCache");
    let colon_digest = sha_tag("ns:cache");
    let literal_sha =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    let by_qual: BTreeMap<&str, bool> = proj
        .exposes
        .iter()
        .map(|e| {
            let rk = e.registry_key.as_ref().expect("koin registryKey");
            (rk.qualifier_value.as_str(), rk.has_delimiter_collision())
        })
        .collect();
    assert_eq!(by_qual.get(clean_digest.as_str()), Some(&false));
    assert_eq!(by_qual.get(colon_digest.as_str()), Some(&true));
    assert_eq!(by_qual.get(literal_sha), Some(&true));

    let delim_diags = out
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "koin_registry_delimiter_collision")
        .count();
    assert_eq!(delim_diags, 2);
}

#[test]
fn dagger_single_line_modules_entrypoints_and_toplevel_infix_rejection() {
    let file = parse_kt(
        "app/src/main/kotlin/com/example/SingleLine.kt",
        r#"
package com.example
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.AndroidEntryPoint
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Inject
interface Repo
class Impl1 : Repo
class Impl2 : Repo
class Impl3 : Repo
@Module @InstallIn(SingletonComponent::class) object M1 { @Provides fun p1(): Repo = Impl1() }
@Module @InstallIn(SingletonComponent::class) abstract class M2 { @Binds abstract fun b2(i: Impl2): Repo }
@Module @InstallIn(SingletonComponent::class) class M3 { @Provides fun p3(): Repo = Impl3() }
@EntryPoint @InstallIn(SingletonComponent::class) interface E1 { fun repo(): Repo }
@Suppress("X") @AndroidEntryPoint class A1 { @Inject lateinit var r: Repo }
@Module @Suppress("X") (foo) myInfix bar { @Provides fun p(): Repo = Impl1() }
"#,
    );
    let out = resolve_files(&[file], &GradleContextFacts::empty());
    out.validate().expect("di output valid");
    let proj = di_proj(&out);
    assert_eq!(proj.modules.len(), 3, "expected 3 recovered single-line modules");
    assert_eq!(proj.bindings.len(), 3, "expected 3 bindings across object/abstract class/class");
    assert!(proj.modules.iter().all(|m| {
        m.installed_in
            .iter()
            .any(|c| c.ends_with("SingletonComponent"))
    }));
    assert!(
        proj.requests
            .iter()
            .any(|r| r.requested_type == "Repo" && r.owner_node_id.as_str().contains("E1")),
        "expected recovered @EntryPoint E1 request for Repo: {:?}",
        proj.requests
    );
    assert!(
        proj.requests
            .iter()
            .any(|r| r.requested_type == "Repo" && r.owner_node_id.as_str().contains("A1")),
        "expected recovered @AndroidEntryPoint A1 request for Repo: {:?}",
        proj.requests
    );
    assert!(
        !proj.modules.iter().any(|m| m.node_id.as_str().contains("bar")),
        "competing top-level @Module infix expression must not be recovered as a module"
    );
    assert!(
        !proj.bindings.iter().any(|b| b.node_id.as_str().contains("bar")),
        "competing top-level @Module infix expression must not emit a binding"
    );
}

#[test]
fn nested_generic_classifier_and_function_type_preserved_end_to_end() {
    let file = parse_kt(
        "app/src/main/kotlin/com/example/NestedGen.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import org.koin.dsl.module
class User
class Result
class Outer<T> {
inner class Inner<U>
}
class Repository<F>
@Module object M {
@Provides fun provideInner1(): Outer<User>.Inner<String> = TODO()
@Provides fun provideInner2(): Outer<com.example.User>.Inner<kotlin.String> = TODO()
@Provides fun provideInnerMissing(): Outer<User>.Inner<MissingArg> = TODO()
@Provides fun provideFnRepo(): com.example.Repository<(com.example.User) -> com.example.Result> = TODO()
}
val koinMod = module {
single<Outer<User>.Inner<String>> { TODO() }
}
"#,
    );
    let out = resolve_files(&[file], &GradleContextFacts::empty());
    out.validate().expect("di output valid");
    let proj = di_proj(&out);
    let exp_for_sig = |fn_name: &str| {
        let b = proj
            .bindings
            .iter()
            .find(|b| b.node_id.as_str().contains(fn_name))
            .expect(fn_name);
        proj.exposes
            .iter()
            .find(|e| e.reg_id == b.node_id)
            .expect(fn_name)
    };
    let inner1 = exp_for_sig("provideInner1");
    let inner2 = exp_for_sig("provideInner2");
    assert_eq!(
        inner1.type_lookup_key,
        "com.example.Outer<com.example.User>.Inner<kotlin.String>"
    );
    assert_eq!(inner1.type_lookup_key, inner2.type_lookup_key);
    assert_eq!(
        inner1.service_id, inner2.service_id,
        "equivalent nested generic spellings must yield identical DiServiceId"
    );
    let inner_missing = exp_for_sig("provideInnerMissing");
    let missing_svc = out
        .nodes
        .iter()
        .find(|n| n.id() == &inner_missing.service_id.as_node_id())
        .expect("missing inner service node");
    assert_eq!(
        missing_svc.knowledge(),
        Knowledge::Unresolved,
        "unresolved nested generic argument must propagate Unresolved knowledge"
    );
    let dagger_fn = exp_for_sig("provideFnRepo");
    assert_eq!(
        dagger_fn.type_lookup_key,
        "com.example.Repository<(com.example.User) -> com.example.Result>"
    );
    let koin_inner = proj
        .exposes
        .iter()
        .find(|e| e.service_id.as_str().starts_with("di.service:koin/"))
        .expect("koin Inner expose");
    assert_eq!(koin_inner.type_lookup_key, "com.example.Outer.Inner");
}

#[test]
fn nested_object_const_val_shadowing_and_visibility_isolation() {
    let f_pkg = parse_kt(
        "app/src/main/kotlin/com/example/PkgConsts.kt",
        r#"
package com.example
const val KEY = "PKG_DECOY"
const val UNEVAL = "PKG_UNEVAL"
private const val PRIV_KEY = "FILE_PRIVATE"
"#,
    );
    let f_unrelated = parse_kt(
        "app/src/main/kotlin/com/example/Unrelated.kt",
        r#"
package com.example
object Unrelated {
const val OTHER_KEY = "WRONG_NESTED"
}
"#,
    );
    let f_mod = parse_kt(
        "app/src/main/kotlin/com/example/Mod.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import external.constants.*
import javax.inject.Named
class Client
class Consumer
@Module object NetworkModule {
const val KEY = "MODULE_REAL"
const val PREFIX = "module"
const val UNEVAL = PREFIX + "_suffix"
@Provides @Named(KEY) fun shadowed(): Client = Client()
@Provides fun consumeShadowed(@Named(KEY) c: Client): Consumer = Consumer()
@Provides @Named(UNEVAL) fun unevaluableShadow(): Client = Client()
@Provides @Named(OTHER_KEY) fun unrelated(): Client = Client()
@Provides @Named(PRIV_KEY) fun privateOtherFile(): Client = Client()
}
"#,
    );
    let out = resolve_files(&[f_pkg, f_unrelated, f_mod], &GradleContextFacts::empty());
    out.validate().expect("di output valid");
    let proj = di_proj(&out);
    let sha_tag = |s: &str| {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let mut out = String::from("sha256:");
        for b in Sha256::digest(s.as_bytes()) {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    };
    let exp_for = |fn_name: &str| {
        let b = proj
            .bindings
            .iter()
            .find(|b| b.node_id.as_str().contains(fn_name))
            .expect(fn_name);
        proj.exposes
            .iter()
            .find(|e| e.reg_id == b.node_id)
            .expect(fn_name)
    };
    // Same-owner nested constant MUST shadow top-level PKG_DECOY on BOTH exposure and request!
    let shadowed = exp_for("shadowed");
    match &shadowed.declared_qualifier {
        QualifierRef::Known { args, .. } => {
            assert_eq!(args, &vec![sha_tag("MODULE_REAL")]);
        }
        other => panic!("expected MODULE_REAL qualifier, got {other:?}"),
    }
    let consume_req = proj
        .requests
        .iter()
        .find(|r| r.requested_type == "Client" && r.owner_node_id.as_str().contains("consumeShadowed"))
        .expect("consumeShadowed request");
    assert_eq!(
        consume_req.service_id.as_ref(),
        Some(&shadowed.service_id),
        "parameter request and exposure must resolve same-owner @Named(KEY) to identical DiServiceId"
    );
    assert!(
        matches!(exp_for("unevaluableShadow").declared_qualifier, QualifierRef::Unresolved { .. }),
        "unevaluable enclosing const val must NOT fall through to package-level PKG_UNEVAL"
    );
    assert!(
        matches!(exp_for("unrelated").declared_qualifier, QualifierRef::Unresolved { .. }),
        "unrelated object nested const val must NOT leak unqualified"
    );
    assert!(
        matches!(exp_for("privateOtherFile").declared_qualifier, QualifierRef::Unresolved { .. }),
        "private top-level const val from sibling file must NOT leak"
    );
}

#[test]
fn dagger_named_const_import_finality_mixed_case_and_digit_rejection() {
    let f_consts = parse_kt(
        "app/src/main/kotlin/com/example/Consts.kt",
        r#"
package com.example
const val ENDPOINT_KEY = "LOCAL_DECOY"
const val apiKey = "MIXED_CANARY"
"#,
    );
    let f_mod = parse_kt(
        "app/src/main/kotlin/com/example/NamedConst.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import external.ENDPOINT_KEY
import javax.inject.Named
import javax.inject.Scope
@Scope annotation class MyScope
class Client
@Module object M {
@Provides @Named(ENDPOINT_KEY) fun pMissingImport(): Client = Client()
@Provides @Named(value = apiKey) @MyScope fun pMixedCase(): Client = Client()
@Provides @Named(123) fun pDigits(): Client = Client()
}
"#,
    );
    let out = resolve_files(&[f_consts, f_mod], &GradleContextFacts::empty());
    out.validate().expect("di output valid");
    let json = serde_json::to_string(&out).unwrap();
    assert!(!json.contains("LOCAL_DECOY"));
    assert!(!json.contains("MIXED_CANARY"));
    let proj = di_proj(&out);

    let exp_for = |sig: &str| {
        let b = proj
            .bindings
            .iter()
            .find(|b| b.node_id.as_str().contains(sig))
            .expect(sig);
        proj.exposes
            .iter()
            .find(|e| e.reg_id == b.node_id)
            .expect(sig)
    };
    assert!(
        matches!(exp_for("pMissingImport").declared_qualifier, QualifierRef::Unresolved { .. }),
        "missing explicit import must NOT fall through to same-package LOCAL_DECOY"
    );
    assert!(
        exp_for("pMixedCase").declared_qualifier.qualifier_key().contains("sha256"),
        "mixed-case cross-file same-package const must resolve to hashed Named qualifier"
    );
    assert!(
        matches!(exp_for("pDigits").declared_qualifier, QualifierRef::Unresolved { .. }),
        "numeric literal 123 must NOT be treated as a const identifier"
    );
}

#[test]
fn detached_annotations_with_trailing_comment_resolve_and_preserve_spans() {
    let qual_file = parse_kt(
        "app/src/main/kotlin/com/example/Qualifiers.kt",
        r#"package com.example
import javax.inject.Qualifier
import javax.inject.Scope
import dagger.MapKey

@Qualifier
@Retention(AnnotationRetention.RUNTIME)
annotation class Dispatcher(val kind: Int) // trailing comment

@Scope
@Retention(AnnotationRetention.RUNTIME)
annotation class FeatureScope(val name: String) // trailing comment

@MapKey(unwrapValue = false)
@Target(AnnotationTarget.FUNCTION)
annotation class HandlerKey(val value: String) // trailing comment
"#,
    );

    let mod_file = parse_kt(
        "app/src/main/kotlin/com/example/DataModule.kt",
        r#"package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.IntoMap

@Module
@InstallIn(SingletonComponent::class)
object DataModule {
    @Provides
    @Dispatcher(1)
    @FeatureScope
    @IntoMap
    @HandlerKey("alpha")
    fun provideHandler(): String = "ok"
} // trailing comment
"#,
    );

    let extra_file = parse_kt(
        "app/src/main/kotlin/com/example/ExtraModules.kt",
        r#"package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@Module
@InstallIn(SingletonComponent::class)
abstract class GenericMod<T> {
    @Provides fun provideT(): T = error("stub")
} // trailing comment

@EntryPoint
@InstallIn(SingletonComponent::class)
interface AppEntry {
    fun getValue(): String
} // trailing comment

class Outer {
@Module
@InstallIn(SingletonComponent::class)
object NestedMod {
} // trailing comment
}
"#,
    );

    let comp_file = parse_kt(
        "app/src/main/kotlin/com/example/CompanionMods.kt",
        r#"package com.example
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

class OuterA {
companion object Factory {
    @Module
    @InstallIn(SingletonComponent::class)
    object NestedModule
}
}

class OuterB {
companion object {
    @Module
    @InstallIn(SingletonComponent::class)
    object UnnamedNested
}
}
"#,
    );

    let backtick_file = parse_kt(
        "app/src/main/kotlin/com/example/BacktickCompanion.kt",
        r#"package com.example
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

class OuterC {
companion object `Factory` {
    @Module
    @InstallIn(SingletonComponent::class)
    object NestedModule
}
}
"#,
    );

    let files = vec![qual_file, mod_file, extra_file, comp_file, backtick_file];
    let out = resolve_files(&files, &GradleContextFacts::empty());
    let dp = di_proj(&out);

    // Cross-file detached `@Qualifier`, `@Scope`, and `@MapKey` resolve in Phase B!
    let handler_b = dp
        .bindings
        .iter()
        .find(|b| b.node_id.as_str().contains("provideHandler"))
        .expect("provideHandler binding");
    assert_eq!(handler_b.lifetime, Some(Lifetime::Scoped));
    assert_eq!(handler_b.scope_label.as_deref(), Some("FeatureScope"));
    let handler_exp = dp
        .exposes
        .iter()
        .find(|e| e.reg_id == handler_b.node_id)
        .expect("provideHandler exposure");
    assert!(
        matches!(
            &handler_exp.declared_qualifier,
            QualifierRef::Known { key, .. } if key == "com.example.Dispatcher"
        ),
        "expected Dispatcher qualifier, got {:?}",
        handler_exp.declared_qualifier
    );
    assert_eq!(
        handler_exp.type_lookup_key,
        "kotlin.collections.Map<com.example.HandlerKey,kotlin.String>"
    );

    // Module & framework target spans start at the leading detached annotation line.
    let data_mod_node = out
        .nodes
        .iter()
        .find(|n| n.kind() == "di_module" && n.label() == "com.example.DataModule")
        .expect("DataModule node");
    assert_eq!(data_mod_node.evidence()[0].span.line(), 8);

    let nested_mod_node = out
        .nodes
        .iter()
        .find(|n| n.kind() == "di_module" && n.label() == "com.example.Outer.NestedMod")
        .expect("NestedMod node");
    assert_eq!(nested_mod_node.evidence()[0].span.line(), 21);

    let entry_node = out
        .nodes
        .iter()
        .find(|n| n.kind() == "di_framework_target" && n.label() == "com.example.AppEntry")
        .expect("AppEntry node");
    assert_eq!(entry_node.evidence()[0].span.line(), 14);

    // GenericMod<T> propagates enclosing `T` so `provideT(): T` resolves as `typeparam:T`.
    let generic_exp = dp
        .exposes
        .iter()
        .find(|e| e.reg_id.as_str().contains("provideT"))
        .expect("provideT exposure");
    assert_eq!(generic_exp.type_lookup_key, "typeparam:T");

    // Named & unnamed companions resolve cleanly, while backtick companions do not collapse.
    assert!(
        dp.modules
            .iter()
            .any(|m| m.node_id.as_str().contains("OuterA.Factory.NestedModule"))
    );
    assert!(
        dp.modules
            .iter()
            .any(|m| m.node_id.as_str().contains("OuterB.Companion.UnnamedNested"))
    );
    assert!(
        !dp.modules
            .iter()
            .any(|m| m.node_id.as_str().contains("OuterC.")),
        "backtick companion must not collapse to Companion: {:?}",
        dp.modules
    );
}

#[test]
fn companion_const_val_shadows_package_decoy_for_named_and_unnamed_companions() {
    let f_unnamed = parse_kt(
        "app/src/main/kotlin/com/example/NetUnnamed.kt",
        r#"package com.example
import dagger.Module
import dagger.Provides
import javax.inject.Named

const val KEY = "PKG_DECOY"
class Client

@Module
abstract class NetworkModule {
companion object {
    const val KEY = "MODULE_REAL_UNNAMED"
    @Provides
    @Named(KEY)
    fun provide(): Client = Client()
}
}
"#,
    );
    let sha_tag = |s: &str| {
        use sha2::{Digest, Sha256};
        use std::fmt::Write as _;
        let mut out = String::from("sha256:");
        for b in Sha256::digest(s.as_bytes()) {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    };
    let out_u = resolve_files(&[f_unnamed], &GradleContextFacts::empty());
    let ju = serde_json::to_string(&out_u).unwrap();
    assert!(!ju.contains("PKG_DECOY") && !ju.contains("MODULE_REAL_UNNAMED"));
    let pu = di_proj(&out_u);
    let eu = pu.exposes.iter().find(|e| e.reg_id.as_str().contains("provide")).unwrap();
    assert_eq!(
        eu.declared_qualifier,
        QualifierRef::Known {
            key: "Named".to_string(),
            args: vec![sha_tag("MODULE_REAL_UNNAMED")],
        },
        "unnamed companion const KEY must shadow package decoy"
    );

    let f_named = parse_kt(
        "app/src/main/kotlin/com/example/NetNamed.kt",
        r#"package com.example
import dagger.Module
import dagger.Provides
import javax.inject.Named

const val KEY = "PKG_DECOY"
class Client

@Module
abstract class NetworkNamedModule {
companion object Factory {
    const val KEY = "MODULE_REAL_NAMED"
    @Provides
    @Named(KEY)
    fun provide(): Client = Client()
}
}
"#,
    );
    let out_n = resolve_files(&[f_named], &GradleContextFacts::empty());
    let pn = di_proj(&out_n);
    let en = pn.exposes.iter().find(|e| e.reg_id.as_str().contains("provide")).unwrap();
    assert_eq!(
        en.declared_qualifier,
        QualifierRef::Known {
            key: "Named".to_string(),
            args: vec![sha_tag("MODULE_REAL_NAMED")],
        },
        "named companion const KEY must shadow package decoy"
    );

    let f_bt = parse_kt(
        "app/src/main/kotlin/com/example/NetBacktick.kt",
        r#"package com.example
import dagger.Module
import dagger.Provides
import javax.inject.Named

const val KEY = "PKG_DECOY"
class Client

@Module
abstract class NetworkBacktickModule {
companion object `Factory` {
    const val KEY = "MODULE_REAL_BACKTICK"
    @Provides
    @Named(KEY)
    fun provide(): Client = Client()
}
}
"#,
    );
    let out_b = resolve_files(&[f_bt], &GradleContextFacts::empty());
    let pb = di_proj(&out_b);
    let eb = pb.exposes.iter().find(|e| e.reg_id.as_str().contains("provide")).unwrap();
    assert_eq!(
        eb.declared_qualifier,
        QualifierRef::Known {
            key: "Named".to_string(),
            args: vec![sha_tag("MODULE_REAL_BACKTICK")],
        },
        "backtick companion const KEY must still shadow package decoy"
    );
}

#[test]
fn koin_nested_scope_preserves_dfs_source_order() {
    let f = parse_kt(
        "app/src/main/kotlin/com/example/KoinOrder.kt",
        r#"package com.example
import org.koin.dsl.module
class A
class B
class C

val appModule = module {
single { A() }
scope<String> {
    scoped { B() }
}
single { C() }
}
"#,
    );
    let di = f.facts.di.as_ref().unwrap();
    let order_of = |ty: &str| {
        di.bindings
            .iter()
            .find(|b| b.exposures.iter().any(|e| e.declared_type == ty))
            .unwrap_or_else(|| panic!("missing {ty} in {:#?}", di.bindings))
            .source_order
    };
    assert_eq!(order_of("A"), Some(0));
    assert_eq!(order_of("B"), Some(1));
    assert_eq!(order_of("C"), Some(2));
}

#[test]
fn koin_lazy_module_extracts_module_and_registrations() {
    let f = parse_kt(
        "feature/src/main/kotlin/com/example/FeatureModule.kt",
        r#"package com.example
import org.koin.core.module.dsl.factoryOf
import org.koin.core.module.dsl.viewModelOf
import org.koin.dsl.lazyModule

interface Api
class ApiImpl : Api
class DemoViewModel
class DemoFactory

fun featureModule() = lazyModule {
single<Api> { ApiImpl() }
viewModelOf(::DemoViewModel)
factoryOf(::DemoFactory)
}
"#,
    );
    let di = f.facts.di.as_ref().unwrap();
    assert_eq!(di.modules.len(), 1);
    assert_eq!(di.modules[0].symbol, "com.example.featureModule");
    assert_eq!(di.bindings.len(), 3);
    let types: Vec<&str> = di
        .bindings
        .iter()
        .flat_map(|b| b.exposures.iter().map(|e| e.declared_type.as_str()))
        .collect();
    assert!(types.contains(&"Api"), "missing Api in {types:?}");
    assert!(
        types.contains(&"DemoViewModel"),
        "missing DemoViewModel in {types:?}"
    );
    assert!(
        types.contains(&"DemoFactory"),
        "missing DemoFactory in {types:?}"
    );
}

#[test]
fn koin_infix_and_chained_on_close_inside_lazy_module() {
    let f = parse_kt(
        "feature/src/main/kotlin/com/example/CloseModule.kt",
        r#"package com.example
import org.koin.dsl.bind
import org.koin.dsl.lazyModule
import org.koin.dsl.onClose

interface CloseableApi
interface ExtraApi
class Dep
class MyService(val dep: Dep) : CloseableApi, ExtraApi {
fun close() {}
}

val closeModule = lazyModule {
single { MyService(get<Dep>()) } onClose { it?.close() }
(single<CloseableApi> { MyService(get<Dep>()) } bind ExtraApi::class) onClose { it?.close() }
single<ExtraApi> { MyService(get<Dep>()) } bind CloseableApi::class onClose { it?.close() }
single { Dep() }.onClose { }
}
"#,
    );
    let out = resolve_files(&[f], &GradleContextFacts::empty());
    verify_exposes_match_edges(&out);
    let p = di_proj(&out);

    assert!(
        !out.diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::UnsupportedDsl),
        "onClose and bind chains must not emit UnsupportedDsl: {:?}",
        out.diagnostics
    );
    assert_eq!(p.bindings.len(), 4);
    assert!(
        p.exposes
            .iter()
            .any(|e| e.declared_type == "MyService" && e.is_primary)
    );
    assert!(
        p.exposes
            .iter()
            .any(|e| e.declared_type == "CloseableApi" && e.is_primary)
    );
    assert!(
        p.exposes
            .iter()
            .any(|e| e.declared_type == "ExtraApi" && !e.is_primary)
    );
    assert!(
        p.exposes
            .iter()
            .any(|e| e.declared_type == "CloseableApi" && !e.is_primary)
    );
    assert!(
        p.exposes
            .iter()
            .any(|e| e.declared_type == "Dep" && e.is_primary)
    );
    assert_eq!(
        p.requests
            .iter()
            .filter(|r| r.requested_type == "Dep")
            .count(),
        3
    );
}

#[test]
fn koin_unsupported_dsl_emits_diagnostics_and_ignores_locals_and_control_flow() {
    let f = parse_kt(
        "feature/src/main/kotlin/com/example/UnsupportedModule.kt",
        r#"package com.example
import org.koin.dsl.lazyModule

interface Api
class Foo
class Bar

val unsupportedModule = lazyModule {
val helper = "ok"
if (helper.isNotEmpty()) {
    single { Foo() }
}
when (helper) {
    "ok" -> single { Bar() }
}
for (i in 1..2) {
    single { Foo() }
}
require(helper.isNotEmpty())
customWrapper<Api>(helper)
customRegister { Foo() }
single { Foo() } customOp Bar::class
}
"#,
    );
    let out = resolve_files(&[f], &GradleContextFacts::empty());
    let unsupported: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| d.reason_code == ReasonCode::UnsupportedDsl)
        .collect();

    let dsl_labels: BTreeMap<String, (u32, u32)> = unsupported
        .iter()
        .filter_map(|d| {
            let label = match d.params.get("dsl")? {
                crate::provenance::DiagnosticValue::String(s) => s.clone(),
                _ => return None,
            };
            let span = match &d.location {
                crate::provenance::DiagnosticLocation::Source { span, .. } => span,
                _ => return None,
            };
            Some((label, (span.line(), span.col())))
        })
        .collect();

    assert_eq!(
        dsl_labels.len(),
        3,
        "expected exactly customWrapper, customRegister, customOp diagnostics: {unsupported:?}"
    );
    assert_eq!(dsl_labels.get("customWrapper").map(|(l, _)| *l), Some(20));
    assert_eq!(dsl_labels.get("customRegister").map(|(l, _)| *l), Some(21));
    assert_eq!(dsl_labels.get("customOp").map(|(l, _)| *l), Some(22));

    // Underlying `single { Foo() }` on line 21 is still extracted alongside the UnsupportedDsl diagnostic.
    assert_eq!(di_proj(&out).bindings.len(), 1);
}

#[test]
fn koin_lambda_body_edit_preserves_registration_and_impl_ids() {
    let before = parse_kt(
        "feature/src/main/kotlin/com/example/RepoModule.kt",
        r#"package com.example
import org.koin.dsl.module
interface Repo
class RepoImpl(a: Any, b: Any, c: Any? = null) : Repo
val repoModule = module {
single<Repo> { RepoImpl(get(), get()) }
}
"#,
    );
    let after = parse_kt(
        "feature/src/main/kotlin/com/example/RepoModule.kt",
        r#"package com.example
import org.koin.dsl.module
interface Repo
class RepoImpl(a: Any, b: Any, c: Any? = null) : Repo
val repoModule = module {
single<Repo> { RepoImpl(get(), get(), get()) }
}
"#,
    );
    let ob = resolve_files(&[before], &GradleContextFacts::empty());
    let oa = resolve_files(&[after], &GradleContextFacts::empty());

    let reg_b = &di_proj(&ob).bindings[0].node_id;
    let reg_a = &di_proj(&oa).bindings[0].node_id;
    assert_eq!(reg_b, reg_a, "editing ctor args must keep DiRegistrationId identical");
    assert_eq!(
        crate::id::DiImplId::new(reg_b),
        crate::id::DiImplId::new(reg_a),
        "editing ctor args must keep DiImplId identical"
    );
    assert!(
        !reg_b.as_str().contains("ctor_call"),
        "DiRegistrationId must not contain impl_expr_kind/body_hash: {reg_b:?}"
    );
}

#[test]
fn di_request_id_is_semantic_for_typed_requests_and_disambiguates_duplicates() {
    let before = parse_kt(
        "feature/src/main/kotlin/com/example/ReqIdModule.kt",
        r#"package com.example
import org.koin.dsl.module
class Config
class Service(a: Config, b: Config, c: Any? = null)
val reqIdModule = module {
single<Service> { Service(get<Config>(), get<Config>()) }
}
"#,
    );
    let after = parse_kt(
        "feature/src/main/kotlin/com/example/ReqIdModule.kt",
        r#"package com.example
import org.koin.dsl.module
class Config
class Service(a: Config, b: Config, c: Any? = null)
val reqIdModule = module {
single<Service> { Service(c = get(), a = get<Config>(), b = get<Config>()) }
}
"#,
    );
    let ob = resolve_files(&[before], &GradleContextFacts::empty());
    let oa = resolve_files(&[after], &GradleContextFacts::empty());

    let typed_ids = |out: &crate::contracts::DomainOutput| -> Vec<String> {
        let mut ids: Vec<String> = di_proj(out)
            .requests
            .iter()
            .filter(|r| r.requested_type == "Config")
            .map(|r| r.node_id.as_str().to_string())
            .collect();
        ids.sort();
        ids
    };
    let ids_b = typed_ids(&ob);
    let ids_a = typed_ids(&oa);
    assert_eq!(ids_b.len(), 2, "expected 2 typed Config requests: {ids_b:?}");
    assert_eq!(
        ids_b, ids_a,
        "inserting untyped get() must not shift typed DiRequestId values"
    );
    assert!(ids_b[0].ends_with("/0"), "first duplicate should end in /0: {ids_b:?}");
    assert!(ids_b[1].ends_with("/1"), "second duplicate should end in /1: {ids_b:?}");
    assert!(
        ids_b[0].contains("Config"),
        "semantic DiRequestId should encode resolved target type: {ids_b:?}"
    );
}

#[test]
fn b4_qualified_koin_visibility_partial_operands_and_diag_ids() {
    // 1. Qualified org.koin.dsl.module/lazyModule without imports; bare module ignored.
    let q = parse_kt("f/src/main/kotlin/Q.kt", "package c\nclass A\nclass B\nval m1 = org.koin.dsl.module { single { A() } }\nval m2 = org.koin.dsl.lazyModule { single { B() } }\n");
    let oq = resolve_files(&[q], &GradleContextFacts::empty());
    assert_eq!((di_proj(&oq).modules.len(), di_proj(&oq).bindings.len()), (2, 2));
    let u = parse_kt("f/src/main/kotlin/U.kt", "package c\nclass C\nval m = module { single { C() } }\n");
    assert!(di_proj(&resolve_files(&[u], &GradleContextFacts::empty())).modules.is_empty());

    // 2. main -> test blocked; duplicate candidates are Heuristic & order-independent.
    let parent = parse_kt("app/src/main/kotlin/P.kt", "package c\nimport org.koin.dsl.module\nval p = module { includes(childMod) }\n");
    let test_c = parse_kt("app/src/test/kotlin/T.kt", "package c\nimport org.koin.dsl.module\nval childMod = module {}\n");
    assert!(!resolve_files(&[parent.clone(), test_c], &GradleContextFacts::empty()).edges.iter().any(|e| e.kind() == "includes"));
    let da = parse_kt("app/src/main/kotlin/A.kt", "package c\nimport org.koin.dsl.module\nval childMod = module {}\n");
    let db = parse_kt("app/src/main/kotlin/B.kt", "package c\nimport org.koin.dsl.module\nval childMod = module {}\n");
    let o_ab = resolve_files(&[parent.clone(), da.clone(), db.clone()], &GradleContextFacts::empty());
    let o_ba = resolve_files(&[db, da, parent], &GradleContextFacts::empty());
    let e1 = o_ab.edges.iter().find(|e| e.kind() == "includes").unwrap();
    let e2 = o_ba.edges.iter().find(|e| e.kind() == "includes").unwrap();
    assert_eq!((e1.knowledge(), e1.reason_code(), e1.to_id()), (Knowledge::Heuristic, Some(ReasonCode::AmbiguousBinding), e2.to_id()));

    // 3. Strict KClass::class parsing (rejects ::class.java), partial operands, withOptions, dynamic override, partial @InstallIn.
    let kclass_java = parse_kt("app/src/main/kotlin/KJava.kt", "package c\nimport org.koin.dsl.module\ninterface Api\nclass Impl : Api\nval m = module { single { Impl() } bind Api::class.java }\n");
    assert!(
        resolve_files(&[kclass_java], &GradleContextFacts::empty())
            .diagnostics
            .iter()
            .any(|d| d.message_key == "koin_custom_dsl"),
        "bind Api::class.java must emit koin_custom_dsl"
    );
    let opts = parse_kt("app/src/main/kotlin/O.kt", "package c\nimport org.koin.dsl.module\nimport org.koin.core.module.dsl.*\ninterface Api\nclass Impl : Api\nval flag = true\nval m = module { single { Impl() } binds arrayOf(Api::class, dyn()); singleOf(::Impl) { createdAtStart() }; singleOf(::Impl) { custom() }; single(override = flag) { Impl() } }\n");
    let o_opts = resolve_files(&[opts], &GradleContextFacts::empty());
    assert!(o_opts.diagnostics.iter().filter(|d| d.reason_code == ReasonCode::UnsupportedDsl).count() >= 3);
    let dp = parse_kt("app/src/main/kotlin/D.kt", "package c\nimport dagger.Module\nimport dagger.hilt.InstallIn\nimport dagger.hilt.components.SingletonComponent\n@Module @InstallIn(value = [SingletonComponent::class, dyn()]) object BadMod\n");
    assert!(resolve_files(&[dp], &GradleContextFacts::empty()).nodes.iter().any(|n| n.kind() == "di_module" && n.knowledge() != Knowledge::Declared));

    // 4. Simultaneous unresolved include and unrecognized extension-like call both retained.
    let both = parse_kt("app/src/main/kotlin/Both.kt", "package c\nimport org.koin.dsl.module\nval m = module {\n includes(missingMod)\n missingModuleAdditions()\n}\n");
    let keys: std::collections::BTreeSet<_> = resolve_files(&[both], &GradleContextFacts::empty()).diagnostics.into_iter().map(|d| d.message_key).collect();
    assert!(keys.contains("koin_unresolved_include") && keys.contains("koin_custom_dsl"), "got {keys:?}");
}

#[test]
fn b5_dagger_map_provider_request_id_uses_normalized_role() {
    let mk = |params: &str| {
        let f = parse_kt("app/src/main/kotlin/M.kt", &format!("package c\nimport javax.inject.Inject\nimport javax.inject.Provider\nclass H\nclass C @Inject constructor({params})\n"));
        di_proj(&resolve_files(&[f], &GradleContextFacts::empty()))
            .requests
            .iter()
            .map(|r| (r.request_kind.as_str().to_string(), r.node_id.as_str().split_once('/').map_or(r.node_id.as_str(), |(_, s)| s).to_string()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let m1 = mk("val d: Map<String, H>, val p: Map<String, Provider<H>>");
    let m2 = mk("val p: Map<String, Provider<H>>, val d: Map<String, H>");
    assert_eq!(m1.len(), 2);
    assert!(m1["direct"].starts_with("direct") && m1["direct"].ends_with("/0"));
    assert!(m1["provider"].starts_with("provider") && m1["provider"].ends_with("/0"));
    assert_eq!(m1, m2);
}

#[test]
fn koin_infix_with_options_extracts_bindings_qualifier_and_on_close() {
    let f = parse_kt(
        "feature/src/main/kotlin/com/example/Mod.kt",
        r#"package com.example
import org.koin.core.module.dsl.withOptions
import org.koin.core.qualifier.named
import org.koin.dsl.module

interface Foo
interface Bar
class FooImpl : Foo, Bar

val mod = module {
    single { FooImpl() } withOptions {
        bind<Foo>()
        bind<Bar>()
        qualifier = named("q")
        createdAtStart()
        onClose { it?.toString() }
    }
    single { FooImpl() } withOptions {
        bind<Foo>()
    } onClose { it?.toString() }
}
"#,
    );
    let out = resolve_files(&[f], &GradleContextFacts::empty());
    assert!(
        !out.diagnostics.iter().any(|d| d.message_key == "koin_custom_dsl"),
        "unexpected koin_custom_dsl diagnostics: {:?}",
        out.diagnostics
    );
    let proj = di_proj(&out);
    assert_eq!(proj.bindings.len(), 2);
    let first_exposed: Vec<&str> = proj
        .exposes
        .iter()
        .filter(|e| e.reg_id == proj.bindings[0].node_id)
        .map(|e| e.declared_type.as_str())
        .collect();
    assert!(
        first_exposed.contains(&"FooImpl")
            && first_exposed.contains(&"Foo")
            && first_exposed.contains(&"Bar"),
        "expected FooImpl, Foo, Bar in {first_exposed:?}"
    );
    let first_qual = proj
        .exposes
        .iter()
        .find(|e| e.reg_id == proj.bindings[0].node_id)
        .map(|e| e.qualifier_key.as_str())
        .unwrap();
    assert_eq!(first_qual, "known:Named:1:q");
}

#[test]
fn koin_scope_dsl_expr_extension_and_type_arg_helpers() {
    use crate::contracts::ResolutionOptions;
    let src = r#"
package com.example.di
import org.koin.core.module.Module
import org.koin.core.module.dsl.scopedOf
import org.koin.dsl.ScopeDSL
import org.koin.dsl.module

interface MyApi
interface MyHandler
class MyHandlerImpl : MyHandler
class Host

fun ScopeDSL.myHandlerDefinition() = scopedOf(::MyHandlerImpl)
inline fun <reified T : Any> Module.singleApi(): Unit = Unit

val appModule = module {
    singleApi<MyApi>()
    singleApi()
    unknownHelper<MyApi>()
    scope<Host> {
        myHandlerDefinition()
    }
}
"#;
    let f = extract_intrinsic(
        SourceFile {
            path: &RepoPath::new_non_empty("app/src/main/kotlin/com/example/di/AppModule.kt").unwrap(),
            bytes: src.as_bytes(),
        },
        ParserKind::Kotlin,
    )
    .unwrap();
    let gradle = GradleContextFacts::empty();
    let mut opts = ResolutionOptions::v1_default();
    opts.di_koin
        .single_type_arg_helpers
        .insert("singleApi".to_string());
    let out = crate::di::resolve(
        [0u8; 32],
        &[(&f, f.facts.di.as_ref().unwrap())],
        &RepoInventory::empty(),
        &gradle,
        &opts,
    );

    let DomainProjections::Di(dp) = out.projections else {
        panic!("expected DiProjections");
    };
    let exposed: std::collections::BTreeSet<&str> = dp.exposes.iter().map(|e| e.declared_type.as_str()).collect();
    assert!(exposed.contains("MyApi"), "expected MyApi exposed via singleApi<MyApi>: {exposed:?}");
    assert!(
        exposed.contains("MyHandlerImpl"),
        "expected MyHandlerImpl extracted from ScopeDSL = scopedOf extension: {exposed:?}"
    );
    let custom_dsl_calls: Vec<&str> = out
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "koin_custom_dsl")
        .filter_map(|d| match d.params.get("dsl") {
            Some(crate::provenance::DiagnosticValue::String(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        custom_dsl_calls,
        vec!["singleApi", "unknownHelper"],
        "expected untyped singleApi() and unconfigured unknownHelper() to stay koin_custom_dsl"
    );
    let handler_b = dp
        .bindings
        .iter()
        .find(|b| b.node_id.as_str().contains("myHandlerDefinition"))
        .expect("MyHandlerImpl binding");
    assert!(
        matches!(
            &handler_b.variant,
            crate::model::di::DiBindingVariant::Koin {
                koin_scope: crate::model::di::KoinScope::Qualified { .. },
                ..
            }
        ),
        "ScopeDSL extension must inherit caller scope Host, never Root: {:?}",
        handler_b.variant
    );
}

#[test]
fn slice3_di_scopedsl_multi_caller_helpers_koin_and_dagger_edges() {
    use crate::contracts::ResolutionOptions;
    use crate::model::di::{DiBindingVariant, KoinScope};
    // 1. Multi-caller ScopeDSL extension materializes distinct scoped bindings; uncalled -> Unknown.
    let scope_src = r#"
package com.example.di
import org.koin.core.module.dsl.scopedOf
import org.koin.dsl.ScopeDSL
import org.koin.dsl.module

class HostA
class HostB
class ScopedSvc
class OrphanSvc

fun ScopeDSL.sharedDef() = scopedOf(::ScopedSvc)
fun ScopeDSL.uncalledDef() = scopedOf(::OrphanSvc)

val m = module {
    scope<HostA> { sharedDef() }
    scope<HostB> { sharedDef() }
}
"#;
    let f = parse_kt("app/src/main/kotlin/com/example/di/S.kt", scope_src);
    let out = resolve_files(&[f], &GradleContextFacts::empty());
    let dp = di_proj(&out);
    let shared_bindings: Vec<_> = dp
        .bindings
        .iter()
        .filter(|b| b.node_id.as_str().contains("sharedDef"))
        .collect();
    assert_eq!(
        shared_bindings.len(),
        2,
        "expected 2 materialized scoped bindings for HostA & HostB: {shared_bindings:?}"
    );
    for b in &shared_bindings {
        assert!(matches!(
            &b.variant,
            DiBindingVariant::Koin {
                koin_scope: KoinScope::Qualified { .. },
                ..
            }
        ));
    }
    let orphan = dp
        .bindings
        .iter()
        .find(|b| b.node_id.as_str().contains("uncalledDef"))
        .expect("uncalled ScopeDSL binding");
    assert!(
        matches!(
            &orphan.variant,
            DiBindingVariant::Koin {
                koin_scope: KoinScope::Unknown,
                ..
            }
        ),
        "uncalled ScopeDSL extension must be Unknown, never Root: {:?}",
        orphan.variant
    );

    // 2. [di.koin] helper preserves qualifier, secondary bind, override, trailing-lambda requests,
    //    and rejects 2-type-arg calls as koin_custom_dsl.
    let helper_src = r#"
package com.example.di
import org.koin.core.module.Module
import org.koin.core.qualifier.named
import org.koin.dsl.module

interface Base
interface Api : Base
class Dep

val hm = module {
    apiHelper<Api>(qualifier = named("v1"), override = true) { get<Dep>() }.bind<Base>()
    apiHelper<Api, Dep>()
}
"#;
    let hf = parse_kt("app/src/main/kotlin/com/example/di/H.kt", helper_src);
    let mut opts = ResolutionOptions::v1_default();
    opts.di_koin
        .single_type_arg_helpers
        .insert("apiHelper".to_string());
    let hout = crate::di::resolve(
        [0u8; 32],
        &[(&hf, hf.facts.di.as_ref().unwrap())],
        &RepoInventory::empty(),
        &GradleContextFacts::empty(),
        &opts,
    );
    let hp = di_proj(&hout);
    let exp_types: std::collections::BTreeSet<&str> =
        hp.exposes.iter().map(|e| e.declared_type.as_str()).collect();
    assert!(exp_types.contains("Api") && exp_types.contains("Base"), "got {exp_types:?}");
    assert!(
        hp.bindings.iter().any(|b| matches!(
            &b.variant,
            DiBindingVariant::Koin {
                declared_override: crate::model::di::KoinDeclaredOverride::ExplicitTrue,
                ..
            }
        )),
        "expected override=true preserved: {:?}",
        hp.bindings
    );
    assert!(
        hp.requests.iter().any(|r| r.requested_type == "Dep"),
        "expected trailing-lambda get<Dep>() preserved: {:?}",
        hp.requests
    );
    assert!(
        hout.diagnostics
            .iter()
            .any(|d| d.message_key == "koin_custom_dsl"),
        "2-type-arg helper must fall back to koin_custom_dsl: {:?}",
        hout.diagnostics
    );

    // 3. Koin companion object module, block-body fun(): Module, default-pkg extension,
    //    dotted .withOptions, secondaryTypes, null qualifier, Outer::Inner & lowercase callable refs.
    let koin_misc = parse_kt(
        "app/src/main/kotlin/KoinMisc.kt",
        r#"
import org.koin.core.module.Module
import org.koin.core.module.dsl.singleOf
import org.koin.dsl.module

interface Svc
class Outer { class Inner : Svc }
fun makeSvc(): Svc = Outer.Inner()

fun Module.defaultPkgExt() { singleOf(Outer::Inner) }
fun blockMod(): Module {
    return module {
        defaultPkgExt()
        single(qualifier = null) { Outer.Inner() }.withOptions {
            secondaryTypes = listOf(Svc::class)
        }
        singleOf(::makeSvc)
    }
}
object Holder {
    companion object {
        val compMod = module { single<Svc> { Outer.Inner() } }
    }
}
"#,
    );
    let kout = resolve_files(&[koin_misc], &GradleContextFacts::empty());
    let kp = di_proj(&kout);
    assert!(kp.modules.len() >= 3, "expected blockMod, compMod, defaultPkgExt: {:?}", kp.modules);
    assert!(
        kp.exposes.iter().any(|e| e.declared_type == "Outer.Inner"),
        "expected Outer::Inner preserved: {:?}",
        kp.exposes
    );
    assert!(
        kp.exposes.iter().any(|e| e.declared_type == "Svc"),
        "expected Svc from secondaryTypes/compMod: {:?}",
        kp.exposes
    );
    assert!(
        kp.bindings
            .iter()
            .any(|b| b.node_id.as_str().contains("unresolved") || b.node_id.as_str().contains("makeSvc")),
        "expected binding for ::makeSvc: {:?}",
        kp.bindings
    );

    // 4. Dagger generics inference, @Module(includes), nested decl inside @Module,
    //    property @Provides/@EntryPoint, @Inject method, @BindsInstance on @Component.Factory.
    let dagger_src = r#"
package com.example.d
import dagger.BindsInstance
import dagger.Component
import dagger.Module
import dagger.Provides
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Inject

class Box<T>
class Item
class Extra
class Dep

@Module
@InstallIn(SingletonComponent::class)
object IncludedMod {
    @Provides fun extra(): Extra = Extra()
}

@Module(includes = [IncludedMod::class])
@InstallIn(SingletonComponent::class)
abstract class HostMod {
    @Provides fun box() = Box<Item>()
    @Provides val item: Item = Item()
    class NestedInject @Inject constructor(val d: Dep)
}

@EntryPoint
@InstallIn(SingletonComponent::class)
interface Ep {
    val item: Item
}

class MethodInjectHost {
    @Inject fun injectDep(d: Dep) {}
}

@Component(modules = [HostMod::class])
interface AppComp {
    @Component.Factory
    interface Factory {
        fun create(@BindsInstance d: Dep): AppComp
    }
}
"#;
    let df = parse_kt("app/src/main/kotlin/com/example/d/D.kt", dagger_src);
    let dout = resolve_files(&[df], &GradleContextFacts::empty());
    let dp2 = di_proj(&dout);
    let host_mod = dp2
        .modules
        .iter()
        .find(|m| m.node_id.as_str().contains("HostMod"))
        .expect("HostMod");
    assert!(
        dp2.exposes.iter().any(|e| e.declared_type == "Box<Item>"),
        "expected generic return Box<Item> from infer_expr_type: {:?}",
        dp2.exposes
    );
    assert!(
        dp2.exposes.iter().any(|e| e.declared_type == "Item"),
        "expected @Provides val item: {:?}",
        dp2.exposes
    );
    assert!(
        dp2.bindings.iter().any(|b| b.binding_kind == DiBindingKind::InstanceBinding),
        "expected @BindsInstance on @Component.Factory: {:?}",
        dp2.bindings
    );
    assert!(
        dp2.requests
            .iter()
            .any(|r| r.owner_kind == RequestOwnerKind::EntryPoint && r.requested_type == "Item"),
        "expected @EntryPoint val item request: {:?}",
        dp2.requests
    );
    assert!(
        dp2.requests
            .iter()
            .any(|r| r.owner_kind == RequestOwnerKind::MembersInjection && r.requested_type == "Dep"),
        "expected @Inject method request: {:?}",
        dp2.requests
    );
    assert!(
        dp2.requests
            .iter()
            .any(|r| r.owner_node_id.as_str().contains("NestedInject")),
        "expected nested class inside @Module traversed: {:?}",
        dp2.requests
    );
    let _ = host_mod;
}

#[test]
fn koin_includes_ast_unwraps_factories_named_args_and_collections() {
    let koin_src = r#"
package com.example.di

import org.koin.dsl.module
import org.koin.dsl.lazyModule
import com.example.sub.Holder

val devMenuPresentationModule = module { }
fun devMenuImplModule(variant: String) = module { }
fun fooModule(bar: String, extra: Int = 0) = module { }
val aModule = module { }
fun bModule(n: Int) = module { }
val dynamicA = module { }
val dynamicB = module { }

val rootModule = module {
    includes(devMenuPresentationModule)
    includes(devMenuImplModule(AppBuildVariant("prod")))
    includes(fooModule(bar = "baz"))
    includes(modules = fooModule(bar = "nested"))
    includes(Holder.holderModule(x = 1))
    includes(listOf(aModule, bModule(1)))
    includes(if (true) dynamicA else dynamicB)
}

val lazyRoot = lazyModule {
    includes(devMenuImplModule(AppBuildVariant("lazy")))
}
"#;
    let holder_src = r#"
package com.example.sub

import org.koin.dsl.module

object Holder {
    fun holderModule(x: Int) = module { }
}
"#;
    let f1 = parse_kt("app/src/main/kotlin/com/example/di/Modules.kt", koin_src);
    let f2 = parse_kt("app/src/main/kotlin/com/example/sub/Holder.kt", holder_src);
    let out = resolve_files(&[f1, f2], &GradleContextFacts::empty());

    let includes_edges: Vec<&str> = out
        .edges
        .iter()
        .filter(|e| e.kind() == "includes")
        .map(|e| e.to_id().as_str())
        .collect();
    for expected in [
        "devMenuPresentationModule",
        "devMenuImplModule",
        "fooModule",
        "holderModule",
        "aModule",
        "bModule",
    ] {
        assert!(
            includes_edges.iter().any(|id| id.contains(expected)),
            "missing includes edge for {expected}: {includes_edges:?}"
        );
    }

    let unresolved_includes: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "koin_unresolved_include")
        .collect();
    assert_eq!(
        unresolved_includes.len(),
        1,
        "only the conditional expression should remain unresolved: {unresolved_includes:?}"
    );
}

#[test]
fn metro_full_extraction_aggregation_wrappers_and_mixed_dagger() {
    let metro_src = r#"
package com.example.metro

import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.Assisted
import dev.zacsweers.metro.AssistedFactory
import dev.zacsweers.metro.AssistedInject
import dev.zacsweers.metro.BindingContainer
import dev.zacsweers.metro.Binds
import dev.zacsweers.metro.ClassKey
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesGraphExtension
import dev.zacsweers.metro.ContributesIntoMap
import dev.zacsweers.metro.ContributesIntoSet
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.DependencyGraph
import dev.zacsweers.metro.GraphExtension
import dev.zacsweers.metro.Includes
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.IntKey
import dev.zacsweers.metro.Named
import dev.zacsweers.metro.Provider
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.Qualifier
import dev.zacsweers.metro.Scope
import dev.zacsweers.metro.SingleIn
import dev.zacsweers.metro.StringKey
import dev.zacsweers.metro.binding

object ExtraScope
object SubScope

@Scope annotation class CustomMetroScope
@Qualifier annotation class MetroQual

interface Api
interface Secondary
interface Repo<T>
interface Plugin
interface Handler
interface Activity
interface DepA
interface DepB
interface DepC
interface DepD
interface DepE

@BindingContainer
interface BaseBindings {
    @Provides fun provideBase(): DepA = error("stub")
}

@BindingContainer(includes = [BaseBindings::class])
@ContributesTo(AppScope::class)
interface NetBindings {
    @Provides @SingleIn(AppScope::class) fun provideApi(): Api = error("stub")
    @Provides val depB: DepB
    @Binds fun RealRepo.bind(): Repo<String>
    @Binds @receiver:Named("x") val RealRepo.qualifiedBind: Secondary
    @Binds fun RealRepo.bindWithParam(impl: RealRepo): DepC
}

@DependencyGraph(
    scope = AppScope::class,
    additionalScopes = [ExtraScope::class],
    bindingContainers = [NetBindings::class],
    excludes = [ExcludedImpl::class],
)
interface AppGraph {
    val api: Api
    fun repo(): Repo<String>
    fun lazyDep(): Lazy<DepA>
    fun fnProvider(): () -> DepB
    fun fnProviderOfLazy(): () -> Lazy<DepC>
    fun metroProvider(): Provider<DepD>
    fun nonProviderFn(): (String) -> DepE
    fun suspendProviderFn(): suspend () -> DepE
    fun inject(target: Activity)
    fun helperWithBody(): String = "ignore"
    val computedProp: String get() = "ignore"

    @DependencyGraph.Factory fun interface Factory {
        fun create(@Provides seed: String, @Includes base: BaseBindings): AppGraph
    }
}

@GraphExtension(SubScope::class)
interface ManualSubGraph {
    val api: Api
}

@ContributesGraphExtension(SubScope::class)
interface ContributedSubGraph {
    val api: Api

    @ContributesGraphExtension.Factory(AppScope::class)
    interface Factory {
        fun create(): ContributedSubGraph
    }
}

@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class)
class RealRepo(val api: Api) : Repo<String>

@Inject
class ZeroArgLogger

@ContributesBinding(AppScope::class, binding = binding<Repo<Int>>(), replaces = [ProdImpl::class])
@ContributesBinding(ExtraScope::class, binding = binding<Secondary>())
class MultiImpl : Repo<Int>, Secondary

@ContributesBinding(AppScope::class)
class ExcludedImpl : Plugin

@ContributesBinding(AppScope::class)
class ProdImpl : Repo<Int>

@ContributesBinding(AppScope::class)
object SingletonObjPlugin : Plugin

@ContributesBinding(AppScope::class)
class AmbiguousImpl : Api, Secondary

@ContributesIntoSet(AppScope::class)
class SetPlugin : Plugin

@ContributesIntoMap(AppScope::class)
@StringKey("alpha")
class StrHandler : Handler

@ContributesIntoMap(AppScope::class)
@IntKey(7)
class IntHandler : Handler

@ContributesIntoMap(AppScope::class)
@ClassKey(Api::class)
class ClsHandler : Handler

@AssistedInject
class AssistedWorker(@Assisted val id: String, val logger: ZeroArgLogger) {
    @AssistedFactory
    interface Factory {
        fun create(id: String): AssistedWorker
    }
}
"#;
    let mixed_src = r#"
package com.example.mixed

import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import dagger.Module
import dagger.Provides as DaggerProvides
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.AppScope

interface Foo
interface Bar

@Module
@InstallIn(SingletonComponent::class)
object HiltMod {
    @DaggerProvides fun provideFoo(): Foo = error("stub")
    @DaggerProvides fun provideLazyBar(x: kotlin.Lazy<Foo>): Bar = error("stub")
}

@ContributesBinding(AppScope::class)
class MetroFoo : Foo
"#;

    let f1 = parse_kt("app/src/main/kotlin/com/example/metro/Metro.kt", metro_src);
    let f2 = parse_kt("app/src/main/kotlin/com/example/mixed/Mixed.kt", mixed_src);
    let out = resolve_files(&[f1, f2], &GradleContextFacts::empty());
    let dp = di_proj(&out);

    // Graphs, extensions, and binding containers.
    assert!(dp.modules.iter().any(|m| m.kind == DiModuleKind::MetroGraph && m.scopes.len() == 2));
    assert!(dp.modules.iter().any(|m| m.kind == DiModuleKind::MetroGraphExtension && !m.installed_in.is_empty()));
    assert!(dp.modules.iter().any(|m| m.kind == DiModuleKind::MetroBindingContainer));

    // Metro `@Includes` / `bindingContainers` edge resolved.
    assert!(out.edges.iter().any(|e| e.kind() == "includes" && e.to_id().as_str().contains("BaseBindings")));
    assert!(out.edges.iter().any(|e| e.kind() == "includes" && e.to_id().as_str().contains("NetBindings")));

    // `@ContributesTo` / `@ContributesBinding` / `@ContributesGraphExtension.Factory` edges.
    assert!(out.edges.iter().any(|e| e.kind() == "contributes_to" && e.from_id().as_str().contains("NetBindings") && e.to_id().as_str().contains("AppGraph")));
    assert!(out.edges.iter().any(|e| e.kind() == "contributes_to" && e.from_id().as_str().contains("ContributedSubGraph") && e.to_id().as_str().contains("AppGraph")));
    assert!(out.edges.iter().any(|e| e.kind() == "replaces" && e.to_id().as_str().contains("ProdImpl")));

    // `excludes = [ExcludedImpl::class]` suppresses `contributes_to` into `AppGraph`.
    assert!(
        !out.edges.iter().any(|e| e.kind() == "contributes_to" && e.from_id().as_str().contains("ExcludedImpl") && e.to_id().as_str().contains("AppGraph")),
        "ExcludedImpl must not contribute to AppGraph"
    );

    // Ambiguous multi-supertype `@ContributesBinding` fails loud.
    assert!(
        out.diagnostics.iter().any(|d| d.message_key == "metro_ambiguous_contributed_supertype"),
        "expected metro_ambiguous_contributed_supertype diagnostic: {:?}",
        out.diagnostics
    );

    // `@Binds` receiver fun/val, zero-arg `@Inject`, Kotlin object contribution, `@SingleIn`.
    assert!(dp.bindings.iter().any(|b| b.scope_label.as_deref() == Some("SingleIn(AppScope)")));
    assert!(dp.bindings.iter().any(|b| b.binding_kind == DiBindingKind::ContributesBinding && b.variant.binding_family() == BindingFamily::Metro));
    assert!(dp.bindings.iter().any(|b| b.binding_kind == DiBindingKind::Constructor && b.node_id.as_str().contains("ZeroArgLogger")));
    assert!(dp.exposes.iter().any(|e| e.declared_type == "Repo<String>"));
    assert!(dp.exposes.iter().any(|e| e.declared_type == "Secondary"));
    assert!(dp.exposes.iter().any(|e| e.type_lookup_key.contains("kotlin.reflect.KClass<*>")));
    assert!(dp.exposes.iter().any(|e| e.declared_type == "kotlin.collections.Set<Plugin>" || e.type_lookup_key.contains("Set<com.example.metro.Plugin>")));

    // Metro factory `@Provides seed: String` emitted as `instance_binding`.
    assert!(dp.bindings.iter().any(|b| b.binding_kind == DiBindingKind::InstanceBinding && b.variant.binding_family() == BindingFamily::Metro));

    // Concrete helper method/property on graph NOT emitted as accessor requests.
    assert!(
        !dp.requests.iter().any(|r| r.requested_type == "String" && r.owner_node_id.as_str().contains("AppGraph")),
        "concrete graph helpers must not emit EntryPoint requests"
    );

    // Wrapper unwrapping: Metro unwraps `kotlin.Lazy`, `() -> T`, `() -> Lazy<T>`, `metro.Provider`.
    assert!(dp.requests.iter().any(|r| r.requested_type == "DepA" && r.request_kind == RequestKind::Lazy));
    assert!(dp.requests.iter().any(|r| r.requested_type == "DepB" && r.request_kind == RequestKind::Provider));
    assert!(dp.requests.iter().any(|r| r.requested_type == "DepC" && r.request_kind == RequestKind::ProviderOfLazy));
    assert!(dp.requests.iter().any(|r| r.requested_type == "DepD" && r.request_kind == RequestKind::Provider));
    // Non-zero-arg and suspend function types are NOT unwrapped.
    assert!(dp.requests.iter().any(|r| r.requested_type.contains("(String) -> DepE") && r.request_kind == RequestKind::Direct));
    assert!(
        dp.requests.iter().any(|r| r.requested_type.contains("suspend () -> DepE") && r.request_kind == RequestKind::Direct),
        "requests: {:?}",
        dp.requests
    );

    // Dagger STILL refuses to unwrap `kotlin.Lazy` in mixed migration files!
    let hilt_lazy_req = dp
        .requests
        .iter()
        .find(|r| r.owner_node_id.as_str().contains("provideLazyBar"))
        .expect("Hilt provideLazyBar request");
    assert_eq!(hilt_lazy_req.request_kind, RequestKind::Direct);
    assert!(hilt_lazy_req.requested_type.contains("Lazy"));

    // Mixed file preserves Hilt and Metro families cleanly without cross-contamination.
    assert!(dp.bindings.iter().any(|b| b.node_id.as_str().contains("HiltMod") && b.variant.binding_family() == BindingFamily::Dagger));
    assert!(dp.bindings.iter().any(|b| b.node_id.as_str().contains("MetroFoo") && b.variant.binding_family() == BindingFamily::Metro));
}

#[test]
fn scope_dsl_preserves_impl_expr_kind_primary_heuristic_and_diag_ordinals() {
    let f = parse_kt(
        "app/src/main/kotlin/com/example/ScopeDslProps.kt",
        r#"
package com.example
import org.koin.core.module.dsl.scopedOf
import org.koin.dsl.ScopeDSL
import org.koin.dsl.module

class Host
interface Api
class Impl : Api
class ManualSvc

fun ScopeDSL.ext() {
    scopedOf(::Impl)
    scoped { ManualSvc() }
    scoped { ManualSvc() } bind Api::class.java
    unknownCustomCall()
}

val appModule = module {
    scope<Host> { ext() }
}
"#,
    );
    let out = resolve_files(&[f], &GradleContextFacts::empty());
    let dp = di_proj(&out);

    let scoped_of_b = dp
        .bindings
        .iter()
        .find(|b| b.binding_kind == DiBindingKind::KoinScopedOf)
        .expect("ScopeDSL scopedOf binding");
    let scoped_of_impl = out
        .nodes
        .iter()
        .find(|n| n.id() == &crate::id::DiImplId::new(&scoped_of_b.node_id).as_node_id())
        .expect("scopedOf di_impl");
    assert_eq!(scoped_of_impl.label(), "callable_ref");

    let scoped_ctor_b = dp
        .bindings
        .iter()
        .find(|b| b.binding_kind == DiBindingKind::KoinScoped)
        .expect("ScopeDSL scoped { ManualSvc() } binding");
    let scoped_ctor_impl = out
        .nodes
        .iter()
        .find(|n| n.id() == &crate::id::DiImplId::new(&scoped_ctor_b.node_id).as_node_id())
        .expect("scoped di_impl");
    assert_eq!(scoped_ctor_impl.label(), "ctor_call");

    let scoped_ctor_exp = dp
        .exposes
        .iter()
        .find(|e| e.reg_id == scoped_ctor_b.node_id && e.is_primary)
        .expect("scoped primary exposure");
    let scoped_svc_node = out
        .nodes
        .iter()
        .find(|n| n.id() == &scoped_ctor_exp.service_id.as_node_id())
        .expect("scoped service node");
    assert_eq!(scoped_svc_node.knowledge(), Knowledge::Heuristic);

    // Phase A `koin_custom_dsl` (from `bind Api::class.java`) and Phase B `unknownCustomCall()`
    // both survive with distinct `DiagnosticId`s.
    let custom_diags: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "koin_custom_dsl")
        .collect();
    assert_eq!(custom_diags.len(), 2, "expected 2 custom dsl diags: {custom_diags:?}");
}

#[test]
fn metro_contributes_binding_propagates_type_params_and_syntax_errors() {
    let f = parse_kt(
        "app/src/main/kotlin/com/example/MetroGenericContrib.kt",
        r#"
package com.example
import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.binding

interface Repo<T>

@ContributesBinding(AppScope::class, binding = binding<Repo<T>>())
class GenericRepo<T> : Repo<T>

@ContributesBinding(AppScope::class, binding = brokenExpr())
class BadContrib : Repo<String>
"#,
    );
    let out = resolve_files(&[f], &GradleContextFacts::empty());
    let dp = di_proj(&out);

    let gen_b = dp
        .bindings
        .iter()
        .find(|b| b.node_id.as_str().contains("GenericRepo"))
        .expect("GenericRepo binding");
    let gen_exp = dp
        .exposes
        .iter()
        .find(|e| e.reg_id == gen_b.node_id)
        .expect("GenericRepo exposure");
    assert_eq!(gen_exp.type_lookup_key, "com.example.Repo<typeparam:T>");

    let bad_b = dp
        .bindings
        .iter()
        .find(|b| b.node_id.as_str().contains("BadContrib"))
        .expect("BadContrib binding");
    let bad_node = out
        .nodes
        .iter()
        .find(|n| n.id() == &bad_b.node_id.as_node_id())
        .expect("BadContrib registration node");
    assert_eq!(bad_node.knowledge(), Knowledge::Heuristic);
    assert_eq!(bad_node.reason_code(), Some(ReasonCode::MalformedInput));
}

#[test]
fn di_binding_kind_camelcase_serde_and_domain_output_validate_invariants() {
    for kind in [
        DiBindingKind::KoinViewModel,
        DiBindingKind::KoinSingleOf,
        DiBindingKind::KoinFactoryOf,
        DiBindingKind::KoinScopedOf,
        DiBindingKind::KoinViewModelOf,
        DiBindingKind::KoinWorkerOf,
    ] {
        let json = serde_json::to_string(&kind).unwrap();
        assert_eq!(json, format!("\"{}\"", kind.as_str()));
        let rt: DiBindingKind = serde_json::from_str(&json).unwrap();
        assert_eq!(rt, kind);
        assert_eq!(DiBindingKind::from_db_str(kind.as_str()), Some(kind));
    }

    let f = parse_kt(
        "app/src/main/kotlin/com/example/ValidMod.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Inject

class Dep
class Consumer @Inject constructor(val dep: Dep)

@Module
@InstallIn(SingletonComponent::class)
object ValidMod {
    @Provides fun provideDep(): Dep = Dep()
}
"#,
    );
    let base = resolve_files(&[f], &GradleContextFacts::empty());

    // 1. Module (binding_family, kind) mismatch rejected.
    let mut bad_mod = base.clone();
    if let DomainProjections::Di(ref mut dp) = bad_mod.projections {
        dp.modules[0].kind = DiModuleKind::MetroGraph;
    }
    assert!(bad_mod.validate().is_err());

    // 2. Binding (variant.binding_family(), binding_kind) mismatch rejected.
    let mut bad_bind = base.clone();
    if let DomainProjections::Di(ref mut dp) = bad_bind.projections {
        dp.bindings[0].binding_kind = DiBindingKind::KoinSingle;
    }
    assert!(bad_bind.validate().is_err());

    // 3a. Expose edge (service_id, reg_id) mismatch rejected.
    let mut bad_exp_edge = base.clone();
    if let DomainProjections::Di(ref mut dp) = bad_exp_edge.projections {
        dp.exposes[0].reg_id = crate::id::DiRegistrationId::new("missing", "sig", 0);
    }
    let err_edge = bad_exp_edge.validate().unwrap_err();
    assert!(
        err_edge.to_string().contains("does not match (service_id, reg_id)"),
        "expected edge mismatch error, got {err_edge}"
    );

    // 3b. Expose referencing an existing non-di_registration node rejected.
    let mut bad_exp_kind = base.clone();
    let reg_node_id = di_proj(&bad_exp_kind).exposes[0].reg_id.as_node_id();
    let reg_pos = bad_exp_kind
        .nodes
        .iter()
        .position(|n| n.id() == &reg_node_id)
        .unwrap();
    let orig_ev = bad_exp_kind.nodes[reg_pos].evidence().to_vec();
    bad_exp_kind.nodes[reg_pos] = crate::contracts::NodeRecord::new_source_backed(
        reg_node_id,
        crate::contracts::DomainKind::Di,
        "di_module",
        "not_a_reg",
        Knowledge::Declared,
        None,
        None,
        &serde_json::json!({}),
        orig_ev,
    )
    .unwrap();
    let err_kind = bad_exp_kind.validate().unwrap_err();
    assert!(
        err_kind.to_string().contains("instead of 'di_registration'"),
        "expected non-di_registration node error, got {err_kind}"
    );

    // 4. Request referencing missing node rejected.
    let mut bad_req = base;
    if let DomainProjections::Di(ref mut dp) = bad_req.projections {
        dp.requests[0].node_id = crate::id::DiRequestId::new("missing", "sig", 0);
    }
    assert!(bad_req.validate().is_err());
}

#[test]
fn scope_dsl_literal_unresolved_qualifier_keeps_canonical_key() {
    let f = parse_kt(
        "app/src/main/kotlin/com/example/ScopeLiteralUnresolved.kt",
        r#"
package com.example
import org.koin.core.module.dsl.scopedOf
import org.koin.core.qualifier.named
import org.koin.dsl.ScopeDSL
import org.koin.dsl.module

class Impl
fun ScopeDSL.ext() = scopedOf(::Impl)
val appModule = module {
    scope(named("unresolved")) { ext() }
}
"#,
    );
    let out = resolve_files(&[f], &GradleContextFacts::empty());
    let dp = di_proj(&out);
    assert_eq!(dp.bindings.len(), 1);
    assert!(
        dp.bindings[0]
            .node_id
            .as_str()
            .contains("known%3ANamed%3A1%3Aunresolved"),
        "literal named(\"unresolved\") must not fall back to raw: scope key: {:?}",
        dp.bindings[0].node_id
    );
}

#[test]
fn in_repo_non_di_annotation_and_function_types_and_inherited_scope() {
    let ann_ok = parse_kt(
        "app/src/main/kotlin/com/example/Annotations.kt",
        r#"
package com.example
annotation class CustomMarker
"#,
    );
    let ann_err = parse_kt(
        "app/src/main/kotlin/com/example/BrokenAnnotation.kt",
        r#"
package com.example
annotation class BrokenMarker(val x: = )
"#,
    );
    let src = parse_kt(
        "app/src/main/kotlin/com/example/DiCases.kt",
        r#"
package com.example
import javax.inject.Inject
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import org.koin.core.module.dsl.scopedOf
import org.koin.dsl.ScopeDSL

interface Cache
class Dep
class Repo
@CustomMarker class CleanHandler @Inject constructor()
@BrokenMarker class BrokenHandler @Inject constructor()
@ExternalUnknownMarker class ExternalHandler @Inject constructor()

@Module
@InstallIn(SingletonComponent::class)
object FnModule {
    @Provides fun provideCacheFn(): () -> Cache = { error("stub") }
    @Provides fun provideNamedParamFn(): (id: String, count: Int) -> Repo = { _, _ -> Repo() }
    @Provides fun provideAnnotatedFn(): @JvmSuppressWildcards () -> Cache = { error("stub") }
    @Provides fun provideSuspendFn(): suspend Dep.(id: String) -> Cache = { error("stub") }
}

class UncalledScoped
fun ScopeDSL.uncalled() = scopedOf(::UncalledScoped)
"#,
    );
    let out = resolve_files(&[ann_ok, ann_err, src], &GradleContextFacts::empty());
    let dp = di_proj(&out);

    let expose_for = |needle: &str| {
        let b = dp
            .bindings
            .iter()
            .find(|b| b.node_id.as_str().contains(needle))
            .unwrap_or_else(|| panic!("missing binding matching {needle}"));
        let e = dp
            .exposes
            .iter()
            .find(|e| e.reg_id == b.node_id)
            .unwrap();
        let edge = out
            .edges
            .iter()
            .find(|ed| ed.id() == &e.edge_id)
            .unwrap();
        (e, edge)
    };

    // Proven in-repo non-DI annotation resolves cleanly (Declared).
    let (_, clean_edge) = expose_for("CleanHandler");
    assert_eq!(clean_edge.knowledge(), Knowledge::Declared);

    // Annotation in a syntax-error file or unindexed external annotation fails closed (Unresolved).
    let (_, broken_edge) = expose_for("BrokenHandler");
    assert_eq!(broken_edge.knowledge(), Knowledge::Unresolved);
    let (_, external_edge) = expose_for("ExternalHandler");
    assert_eq!(external_edge.knowledge(), Knowledge::Unresolved);

    // Kotlin function-type exposures resolve cleanly with canonical spelling.
    let (fn_exp, fn_edge) = expose_for("provideCacheFn");
    assert_eq!(fn_exp.type_lookup_key, "() -> com.example.Cache");
    assert_eq!(fn_edge.knowledge(), Knowledge::Derived);

    let (named_exp, named_edge) = expose_for("provideNamedParamFn");
    assert_eq!(
        named_exp.type_lookup_key,
        "(kotlin.String, kotlin.Int) -> com.example.Repo"
    );
    assert_eq!(named_edge.knowledge(), Knowledge::Derived);

    let (ann_fn_exp, ann_fn_edge) = expose_for("provideAnnotatedFn");
    assert_eq!(ann_fn_exp.type_lookup_key, "() -> com.example.Cache");
    assert_eq!(ann_fn_edge.knowledge(), Knowledge::Derived);

    let (sus_exp, sus_edge) = expose_for("provideSuspendFn");
    assert_eq!(
        sus_exp.type_lookup_key,
        "suspend com.example.Dep.(kotlin.String) -> com.example.Cache"
    );
    assert_eq!(sus_edge.knowledge(), Knowledge::Derived);

    // Inherited ScopeDSL fingerprint must not leak `__scope_dsl_inherited__`.
    assert!(
        dp.bindings
            .iter()
            .all(|b| !b.node_id.as_str().contains("__scope_dsl_inherited__"))
    );
}
