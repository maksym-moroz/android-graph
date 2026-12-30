# Android Repository Setup Guide

This cookbook shows concrete repository settings, build scripts, annotations, and `.projections/` wiring so an Android project stays inside the closed v1 static grammar documented in [`GRAMMAR.md`](../GRAMMAR.md) and gets maximum accuracy from `android-graph`.

Because `android-graph` does not run Gradle, the JVM, or KSP/kapt, explicit static declarations produce `declared` / `derived` facts, while dynamic build logic or opaque helpers emit fail-loud diagnostics instead of silent guesses.

---

## Quick-Start Checklist

- [ ] **Gradle (`settings.gradle.kts`):** Use static `include(":...")` literals, enable `TYPESAFE_PROJECT_ACCESSORS` (optional but supported), and keep catalogs in `gradle/libs.versions.toml` or explicit `versionCatalogs { ... }` blocks.
- [ ] **Module `build.gradle.kts`:** Keep inter-module dependencies explicit using `projects.<path>` or `project(":...")` and standard configurations (`api`, `implementation`, `testImplementation`, etc.).
- [ ] **Room:** Configure `room { schemaDirectory("$projectDir/schemas") }`, set `@Database(exportSchema = true)`, and commit `schemas/<fqn>/<version>.json` to Git.
- [ ] **DI (Koin 4 / Hilt / Metro):** Use top-level `module { ... }` / `lazyModule { ... }` with constructor DSL or typed `get<T>()`, single-component Kotlin `@Module @InstallIn(...)` classes, or Metro `@DependencyGraph` / `@BindingContainer` / `@ContributesBinding` declarations.
- [ ] **`AndroidManifest.xml`:** Declare explicit `android:exported="true|false"` booleans on components with `<intent-filter>`.
- [ ] **Projections & CI:** Install the desired definitions from [`projections-pack/`](../projections-pack/) into `.projections/` (choosing strict vs. exploration deliberately) and tailor `rules.yaml` to your module naming scheme. For freshness CI gates, check `android-graph query status --verify --format json | jq -e '.freshness.state == "fresh"'` (exit `0` alone does not prove freshness).

---

## 1. `settings.gradle.kts`

Use static literals for module registration, composite builds, and custom version catalogs.

### Recommended

```kotlin
pluginManagement {
    includeBuild("build-logic") // Recorded statically
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

rootProject.name = "my-android-app"

enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")

include(":app")
include(":core:model")
include(":core:database")
include(":core:data")
include(":feature:home:api")
include(":feature:home:impl")

dependencyResolutionManagement {
    versionCatalogs {
        create("testLibs") {
            from(files("gradle/test-libs.versions.toml"))
        }
    }
}
```

- `gradle/libs.versions.toml` is picked up automatically as the implicit `libs` catalog.
- Explicit custom catalogs declared with `create("<alias>")` or `register("<alias>")` and a literal `files("<path>.versions.toml")` are also resolved.
- Type-safe accessors (`projects.core.model` and root-prefixed `projects.myAndroidApp.core.model`) require `enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")`. Root-prefixed accessors fail closed as ambiguous if shadowed by a top-level subproject with the same name.
- Repositories using local settings plugins, typed dependency wrappers, generic Koin helpers, custom Room schema dirs, or manifest placeholders can configure declarative semantic adapters in `.android-graph.toml` at the repo root (shared automatically by CLI, MCP, and `projections-emit` — see [ADR-0006](./adr/0006-declarative-repo-config-semantic-adapters.md)):

```toml
[discovery]
exclude_paths = ["**/screenshots/**"]

[gradle.settings]
include_calls = ["includeModules"]
include_tree_calls = ["includeModuleTrees"]
include_globs = ["feature/*/*"]
ignore_dirs = ["screenshots"]

[gradle.dependencies]
custom_configurations = { customTestClasses = "unit_test" }
external_helpers = ["library"]

[di.koin]
single_type_arg_helpers = ["singleRetrofitApi"]

[room]
schema_dirs = ["core/database/schemas"]

[manifest]
placeholders = { applicationId = "com.example.app" }
```

Tier-B assumptions (`discovery.exclude_paths`, `gradle.dependencies.*`, `manifest.placeholders`) are allowed in `projections` strict mode and surfaced explicitly in `metadata.config_assumptions`, `query status`, MCP `graph_status`, and `doctor`. For `projections-emit --projections-stdin`, `inputs.settingsIncludeCalls`, `inputs.settingsTreeCalls`, and `inputs.settingsIgnoreDirs` can also be supplied directly and are merged on top of `.android-graph.toml`.

### Avoid (emits `UNSUPPORTED_EXPRESSION` / `EXTERNAL_BUILD_UNAVAILABLE`)

```kotlin
// Out of grammar: computed module discovery
file("features").listFiles()
    ?.filter { it.isDirectory }
    ?.forEach { include(":feature:${it.name}") }

// Out of grammar: interpolated catalog path
val catalogName = "extra"
versionCatalogs {
    create(catalogName) { from(files("gradle/$catalogName.versions.toml")) }
}
```

---

## 2. Module `build.gradle.kts` & Convention Plugins

Declare module-to-module dependencies directly inside each module's `dependencies { ... }` block so both `android-graph` and `projections` can determine exact compile/ABI vs. runtime blast radius.

### Recommended

```kotlin
dependencies {
    // Use `api` only when the dependency's types are part of this module's public ABI.
    // This directly drives compile-abi vs. runtime blast-radius buckets.
    api(projects.core.model)

    implementation(projects.core.common)
    implementation(project(":core:analytics"))

    // Target wrappers are preserved in edge IDs and visual labels
    testImplementation(testFixtures(projects.core.data))
    implementation(platform(libs.androidx.compose.bom))

    // Standard scopes and variant prefixes
    debugImplementation(projects.core.debugTools)
    testImplementation(projects.core.testing)
    androidTestImplementation(projects.core.testing)
    ksp(libs.room.compiler)
}
```

### Convention Plugins (`CONVENTION_PLUGIN_PARTIAL`)

Build-logic convention plugins (such as `alias(libs.plugins.myapp.android.feature)`) can add dependencies imperatively inside compiled plugin classes that static script parsing cannot fully see.

- **`android-gradle-modules` (`inputs.completeness: "strict"`)**: Use this **only** when module dependencies are declared statically without opaque convention plugins or dynamic DSL. Required negative rules (like "no cycles" or "no `:core` → `:feature` edges") are safe here.
- **`android-gradle-modules-exploration` (`inputs.completeness: "exploration"`)**: Use this for repositories like [`nowinandroid`](../examples/nowinandroid/README.md) that rely on `build-logic` convention plugins. Install `projections-pack/android-gradle-modules/projection.exploration.json` at `.projections/android-gradle-modules-exploration/projection.json` **without** `rules.yaml` so required negative rules are never evaluated against a partial graph.

### Avoid

- Custom helper functions wrapping `implementation(project(...))` (`UNSUPPORTED_DSL`).
- Dynamic string interpolation or computed lists inside `dependencies { ... }` (`UNSUPPORTED_EXPRESSION`).
- Overlapping processor+base combinations such as `kspTestImplementation` (rejected as ambiguous).
- Unregistered custom configurations (`UNKNOWN_CONFIGURATION`).

---

## 3. Room Schema Exports & Migrations

`android-graph` treats exported Room JSON histories as the source of truth for tables, columns, primary/foreign keys, indices, and migration diffs, enriched with Kotlin/Java `@Database` and `AutoMigrationSpec` source declarations.

### Module `build.gradle.kts`

Use the Room Gradle plugin's `schemaDirectory(...)` DSL (both 1-argument and 2-argument variant forms are parsed directly from Gradle scripts):

```kotlin
plugins {
    alias(libs.plugins.androidx.room)
}

room {
    schemaDirectory("$projectDir/schemas")
    // Variant-specific form is also supported:
    // schemaDirectory("debug", "$projectDir/schemas/debug")
}
```

Standard `schemas/**/*.json` histories committed under a module are discovered automatically as well.

### Database & Migrations

```kotlin
@Database(
    entities = [
        ArticleEntity::class,
        TopicEntity::class,
    ],
    version = 3,
    exportSchema = true,
    autoMigrations = [
        AutoMigration(from = 1, to = 2),
        AutoMigration(from = 2, to = 3, spec = AppMigrations.Schema2to3::class),
    ],
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun articleDao(): ArticleDao
}

object AppMigrations {
    @RenameColumn(
        tableName = "topics",
        fromColumnName = "description",
        toColumnName = "shortDescription",
    )
    class Schema2to3 : AutoMigrationSpec
}
```

### Checklist

- **Commit `schemas/<fqn>/<version>.json`** for every released database version (otherwise Room queries report `MISSING_ROOM_SCHEMA`).
- **Keep history directories clean:** stray non-numeric `.json` files emit classified export issues instead of being silently ignored.
- **Room 2.7+ compatibility:** omitted default `notNull` (on columns) and `unique` (on indices) booleans in `formatVersion: 1` exports are accepted as `false`.
- **SQL checks:** `@Query("SELECT ...")` strings are parsed with `sqlparser` for table/column references.

---

## 4. Dependency Injection

### 4.1 Koin 4 (Kotlin DSL)

Prefer top-level `val`/`fun` modules with constructor DSL (`singleOf`, `factoryOf`, `viewModelOf`, `scopedOf`, `workerOf`) or explicit typed `get<T>()` / `getOrNull<T>()` calls inside lambdas.

#### Recommended

```kotlin
val dataModule = module {
    includes(networkModule)

    singleOf(::OfflineUserRepository) bind UserRepository::class
    factoryOf(::RefreshUserUseCase)
    viewModelOf(::ProfileViewModel)

    single(named("io")) {
        Dispatchers.IO
    }

    // Explicit typed get<T>() produces resolved di_request nodes
    single {
        SyncCoordinator(
            repository = get<UserRepository>(),
            logger = getOrNull<Logger>(),
        )
    } onClose {
        it?.shutdown()
    }
}

val lazyFeatureModule = lazyModule {
    factoryOf(::FeatureController)
}
```

#### Avoid

```kotlin
// Untyped get() is never guessed via type inference.
// In android-di-discovery it is tallied under `untypedRequestCount` on `di_impl`.
val badModule = module {
    single { SyncCoordinator(get(), getOrNull()) }

    // Custom wrapper DSL -> UNSUPPORTED_DSL
    registerFeatureService(::MyService)
}

// Service-locator calls -> UNSUPPORTED_DSL warning
fun helper() = getKoin().get<UserRepository>()
```

### 4.2 Hilt / Dagger / JSR-330 (Kotlin)

```kotlin
@Module
@InstallIn(SingletonComponent::class)
interface DataModule {
    @Binds
    fun bindUserRepository(impl: OfflineUserRepository): UserRepository
}

@Module
@InstallIn(SingletonComponent::class)
object DispatchersModule {
    @Provides
    @Named("io")
    fun provideIoDispatcher(): CoroutineDispatcher = Dispatchers.IO
}
```

- Keep Hilt/Dagger modules in **Kotlin** (Java DI bindings and consumers are not parsed into full binding graphs in v1 and emit coverage-gap diagnostics).
- Keep `@Module` classes installed in a **single component** when targeting the strict `android-di` projection.

### 4.3 Metro (`dev.zacsweers.metro`)

```kotlin
@DependencyGraph(
    scope = AppScope::class,
    bindingContainers = [NetworkBindings::class],
)
interface AppGraph {
    val repository: UserRepository

    @DependencyGraph.Factory
    fun interface Factory {
        fun create(@Provides baseUrl: String): AppGraph
    }
}

@Inject
@SingleIn(AppScope::class)
@ContributesBinding(AppScope::class)
class RealUserRepository(
    val api: UserApi,
) : UserRepository
```

- When a contributed class implements multiple supertypes, pass an explicit bound type with `binding = binding<UserRepository>()` (otherwise `android-graph` fails loud with `metro_ambiguous_contributed_supertype`).
- `kotlin.Lazy<T>` and zero-arg non-suspend `() -> T` are unwrapped automatically for Metro graphs/bindings, while remaining untouched for Hilt/Dagger during mixed migrations.
- Query directly with `android-graph query di UserRepository --family metro` or visualize with `android-di` / `android-di-discovery`.

### Choosing `android-di` vs. `android-di-discovery`

| Projection | Schema | Use when |
| --- | --- | --- |
| `android-di` (`--view di`) | `architecture/v0` + `dependency-injection/v0` | Small, clean, single-component Kotlin Dagger/Hilt or single-graph Metro projects with zero multi-service exposures (`bind`/`binds`), zero duplicates, and zero analyzer warnings. |
| `android-di-discovery` (`--view graph`) | `graph/v0` | Almost all real-world Koin, multi-module Hilt, and multi-graph Metro repos. Preserves lossless discovery, internal `knowledge`/`reasonCode`, and unresolved items as graph content. |

---

## 5. `AndroidManifest.xml` Hygiene

`android-graph` parses pre-merger source `AndroidManifest.xml` files with strict safety limits (DTDs and entity expansion disabled) and omits `<meta-data android:value>` and raw XML excerpts for privacy.

### Recommended

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:name=".MyApplication">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data
                    android:scheme="https"
                    android:host="example.com"
                    android:pathPrefix="/items" />
            </intent-filter>
        </activity>

        <service
            android:name=".internal.SyncService"
            android:exported="false" />
    </application>
</manifest>
```

- Declare explicit `android:exported="true"` or `"false"` instead of manifest placeholders (`${exported}`) or `@bool/...` resources so exposure checks stay authoritative rather than `unresolved`.
- Custom manifest locations declared with `sourceSets.getByName("debug").manifest.srcFile("config/debug.xml")` are recognized statically.
- Note: `android:protectionLevel` XML diffs are out of v1 scope and surfaced in `metadata.limitations`.

---

## 6. `.projections/` & CI Setup

Copy the projections you want from [`projections-pack/`](../projections-pack/) into `.projections/` inside your Android Git repository:

```text
.projections/
├── android-gradle-modules-exploration/
│   └── projection.json          # copied from projection.exploration.json (no rules.yaml)
├── android-room-schema/
│   ├── projection.json
│   ├── rules.yaml
│   └── comparator.yaml
├── android-manifest/
│   ├── projection.json
│   ├── rules.yaml
│   └── comparator.yaml
└── android-di-discovery/
    └── projection.json
```

- **Using `.github/projections/` instead of `.projections/`?** Update `"comparator"` inside `android-room-schema/projection.json` and `android-manifest/projection.json` from `.projections/<id>/comparator.yaml` to `.github/projections/<id>/comparator.yaml`.
- **Tailor `rules.yaml` to your module taxonomy:** For strict Gradle repos using `android-gradle-modules`, edit `projections-pack/android-gradle-modules/rules.yaml` if your repo uses prefixes other than `:core` and `:feature`.
- **Verify locally before enabling CI gates:**

```sh
android-graph index --repo .
android-graph doctor --repo . --verify --format json

projections list --json
projections show -p android-room-schema --trust --no-cache
projections compare HEAD~1..HEAD -p android-manifest --definition-revision working-tree --trust --no-cache --json
```

- **CI policy gates:** When gating PRs on `android-room-schema` or `android-manifest` comparisons, verify `format == "projections.comparison"`, `version == 0`, expected `comparator.id` / `comparator.digest`, and assert that `comparison.metadata.potentialDataLossChangeIds` or `comparison.metadata.potentialExternalExposureChangeIds` is present as `array<string>` (fail if missing; never default to `[]`).
- **Coding-agent MCP tip:** In your repo's `AGENTS.md` or `CLAUDE.md`, list the 6 tool names (`module_blast_radius`, `find_di_binding`, `room_schema_diff`, `manifest_entrypoints`, `trace_dependency_path`, `graph_status`) for architecture questions rather than forcing graph-first execution on every task (see the A/B eval notes in [`README.md`](../README.md#controlled-ab-agent-navigation-evaluation)).

---

## 7. Keeping the Codebase Inside the Closed Grammar

Treat static extraction as a two-way street:

- Run `android-graph query status --verify` in CI or during architecture reviews and watch `top_unresolved_reasons` (`UNSUPPORTED_DSL`, `UNSUPPORTED_EXPRESSION`, `UNKNOWN_CONFIGURATION`, `DYNAMIC_CONTEXT_MUTATION`, `CONVENTION_PLUGIN_PARTIAL`).
- Pair `android-graph` with lightweight Konsist, Detekt, or custom lint rules enforcing:
  - No `getKoin()` / `GlobalContext` service-locator calls outside approved bootstrap boundaries.
  - Typed `get<T>()` or constructor DSL (`singleOf`/`factoryOf`/`viewModelOf`) in Koin modules.
  - Explicit `android:exported` booleans in `AndroidManifest.xml`.
  - Static module declarations in `settings.gradle.kts` and `build.gradle.kts`.
