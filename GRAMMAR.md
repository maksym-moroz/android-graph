# Closed v1 DSL Grammar Specification

This document defines the closed v1 static extraction grammar for `android-graph` across all four extractors: Gradle Module DAG, DI (Koin 4 + Hilt/Dagger/JSR-330 + Metro), Room Schema & DAO, and `AndroidManifest.xml`, along with discovery and identity-stability invariants.

## Design Guarantee: Closed Grammar, Fail-Loud Diagnostics

`android-graph` does **not** run Gradle, the JVM, KSP/kapt, or a full compiler. Instead, it parses a finite, documented subset of Android build and source constructs directly via `tree-sitter` (Kotlin, Java, Groovy), `roxmltree`, `toml`, and `sqlparser`.

- **In-grammar constructs** produce typed graph nodes, edges, and source spans classified internally as `declared` or `derived`.
- **Out-of-grammar constructs** are never silently dropped or guessed away. They emit explicit diagnostics constrained by SQLite to the closed `ReasonCode` set (`crates/analysis/src/provenance.rs`), with source `(path, line, col)` spans (or an allowlisted `GlobalDiagnosticKind` for repository-wide gaps).
- **Confidence mapping:**
  - Internal 4-state `Knowledge`: `declared | derived | heuristic | unresolved`
  - MCP wire confidence: `exact` (`declared` / `derived`), `heuristic`, or `unresolved`
  - `projections` wire confidence: `authoritative` (`declared`), `derived`, or `inferred` (`heuristic` / `unresolved`)
- **Kotlin 2.x parser boundary:** Kotlin source parsing uses `tree-sitter-kotlin-ng = 1.1.0`. Newer Kotlin 2.x syntax not yet supported by that grammar (such as explicit backing fields `field = ...`, trailing commas in generic type argument lists, parenthesized annotated function types like `@Composable (() -> Unit)`, and Kotlin 2.1 `when` guards) emits explicit `MALFORMED_INPUT` (`syntax_error_node` / `syntax_missing_node`) diagnostics rather than being silently ignored.

---

## 1. Gradle Module DAG

### Supported Files

- `settings.gradle` / `settings.gradle.kts` (root and included composite builds)
- `build.gradle` / `build.gradle.kts`
- `gradle/libs.versions.toml` (implicit `libs` catalog) and custom `*.versions.toml` catalogs declared via `versionCatalogs`
- `gradle.properties` (key names only)

### `settings.gradle(.kts)`

- `include(...)` with static string literal module paths (e.g., `include(":app", ":core:ui")`)
- `includeBuild(...)` for composite builds (recorded statically; unavailable external builds emit `EXTERNAL_BUILD_UNAVAILABLE`)
- `enableFeaturePreview(...)`
- `versionCatalogs { create("<alias>") { from(files("<path>.versions.toml")) } }` (and `register(...)` with static alias and file literal, including relative parent paths such as `../gradle/libs.versions.toml` in included builds)
- Annotated top-level Kotlin blocks (e.g., `@Suppress("UnstableApiUsage") dependencyResolutionManagement { ... }`) are unwrapped cleanly.
- Declarative custom settings-plugin DSLs configured via `.android-graph.toml` (`[gradle.settings]`: `include_calls`, `include_tree_calls`, `include_globs`, `ignore_dirs`) or repeatable CLI flags (`--settings-include-call`, `--settings-tree-call`, `--settings-ignore-dir`), or `projections` `inputs.settingsIncludeCalls` / `settingsTreeCalls` / `settingsIgnoreDirs`.
- Declarative semantic adapters in `.android-graph.toml` (see [`docs/adr/0006-declarative-repo-config-semantic-adapters.md`](./docs/adr/0006-declarative-repo-config-semantic-adapters.md)) are loaded uniformly by CLI, MCP, and `projections-emit` (both standalone and `--projections-stdin` modes):
  - **Tier A (self-verifying):** `[gradle.settings]`, `[di.koin]` (`single_type_arg_helpers`, `factory_type_arg_helpers`, `scoped_type_arg_helpers`), `[room]` (`schema_dirs`)
  - **Tier B (explicit trust assertions, surfaced in `config_assumptions` / `metadata.config_assumptions` and allowed in strict mode):** `[discovery]` (`exclude_paths`), `[gradle.dependencies]` (`custom_configurations`, `external_helpers`), `[manifest]` (`placeholders`)
- **Fail-loud unindexed check:** if unowned `build.gradle(.kts)` files remain alongside unhandled custom settings calls or settings plugins, `gradle` emits `DYNAMIC_CONTEXT_MUTATION` (`unindexed_build_scripts`) with `params.unindexed_count` and marks the build incomplete.

### `build.gradle(.kts)` `dependencies { ... }`

**Project targets:**
- Type-safe accessors: `projects.<path>` and root-prefixed `projects.<rootProject.name>.<path>` (failing closed as ambiguous on top-level subproject collisions)
- Literal project references: `project(":module:path")`
- Gradle Kotlin DSL built-in dependency helpers: `gradleApi()`, `localGroovy()`, `gradleTestKit()` (treated as `org.gradle` external coordinates), and `kotlin("<module>"[, "<version>"])` (`org.jetbrains.kotlin:kotlin-<module>`, including named `module`/`version` and optional `null` version)

**Target wrappers (`TargetRequest`):**
- `testFixtures(...)` → `TestFixtures`
- `platform(...)` → `Platform`
- `enforcedPlatform(...)` → `EnforcedPlatform`
- Bare `dependencies.platform(...)` / `dependencies.enforcedPlatform(...)` (and `project.dependencies.*`) are accepted in Kotlin DSL.

**Standard configurations (`crates/analysis/src/gradle/classify.rs`):**
- Base configurations: `api`, `implementation`, `compileOnly`, `compileOnlyApi`, `runtimeOnly`, `ksp`, `kapt`, `annotationProcessor`
- Dedicated configurations: `coreLibraryDesugaring`, `lintChecks`, `lintPublish`, `baselineProfile`, `ktlintRuleset`, `detektPlugins`, `androidTestUtil`
- Scope prefixes: `test`, `androidTest`, `testFixtures`, `screenshotTest` (e.g., `testImplementation`, `androidTestImplementation`, `testFixturesApi`)
- Variant-prefixed forms combining variant/scope + base suffix (longest-suffix match; e.g., `debugImplementation`, `releaseApi`, `kspDebug`, `kaptAndroidTest`)
- Overlapping processor+base combinations (e.g., `kspTestImplementation`) are rejected as ambiguous.

### Version Catalogs

- Implicit default catalog at `gradle/libs.versions.toml` (`libs`)
- Explicit catalogs declared in `settings.gradle(.kts)` via `versionCatalogs { create(...) { from(files(...)) } }` (or `register(...)`)
- Missing catalog references emit `MISSING_CATALOG_ENTRY`.

### Out-of-Grammar Constructs (Fail-Loud)

| Construct | Reason Code |
|---|---|
| Dynamic string interpolation, computed project lists, non-literal `include(...)` / catalog declarations | `UNSUPPORTED_EXPRESSION` |
| Unresolved project paths or accessor targets | `UNRESOLVED_SYMBOL` |
| Unrecognized or custom dependency configurations | `UNKNOWN_CONFIGURATION` |
| Conditional guards, dynamic script mutation, or non-static configuration wiring | `DYNAMIC_CONTEXT_MUTATION` / `CONDITIONAL_BRANCH` |
| Dynamic Groovy/Kotlin DSL blocks or helper calls outside the closed grammar | `UNSUPPORTED_DSL` |
| Partially opaque convention plugins | `CONVENTION_PLUGIN_PARTIAL` |

---

## 2. Dependency Injection (Koin 4 + Hilt/Dagger/JSR-330 + Metro)

### 2.1 Koin 4 (Kotlin DSL)

**Module declarations:**
- Top-level `val` or `fun` returning `module { ... }` or `lazyModule { ... }` (including qualified `org.koin.dsl.module` / `org.koin.dsl.lazyModule`)
- `includes(...)` linking child modules
- `Module` and `ScopeDSL` extension functions (both `{ ... }` block bodies and `= expr` expression bodies) are indexed as `KoinModuleExtension`s and linked from module/scope call sites.

**Scopes:**
- `scope<T> { ... }`
- `scope(named(...)) { ... }`

**Binding builders:**
- Constructor DSL: `singleOf`, `factoryOf`, `viewModelOf`, `scopedOf`, `workerOf`
- Explicit lambda builders: `single`, `factory`, `viewModel`, `scoped`, `worker`

**Secondary bindings, qualifiers, lifecycle hooks, and options (`withOptions`):**
- Secondary bindings: `.bind<T>()`, `.bind(T::class)`, infix `bind T::class`, `.binds(arrayOf(...))`, infix `binds arrayOf(...)`
- Qualifiers: `named(...)` (string literal, `const val`, enum, or dynamic flagged explicitly), `named<T>()`
- Lifecycle hooks: dotted `.onClose { ... }` and infix `onClose { ... }` (chained in any order with `bind`/`binds`/`withOptions`)
- Options block: dotted `.withOptions { ... }` and Koin 4.2 infix `withOptions { ... }` supporting `named(...)`, `qualifier = ...`, `bind<T>()` / `bind(...)`, `binds(...)`, `override = ...`, `createdAtStart()`, and `onClose { ... }`

**Dependency requests inside lambdas:**
- Typed `get<T>()` and `getOrNull<T>()` emit resolved dependency requests (`is_optional_lookup` set for `getOrNull`).
- Untyped `get()` is **never guessed** via type inference; in `android-di-discovery`, it is omitted as an untyped request node and tallied honestly via `untypedRequestCount` on the owning `di_impl` node.

**Non-spam exclusions inside module bodies:**
- Plain local `property_declaration`s (`val helper = ...`), standard Kotlin control flow (`if`, `when`, `for`), standard guard calls (`require`, `check`, `error`, `println`, `TODO`), and tracked `Module` extension calls do not emit spurious `UNSUPPORTED_DSL` diagnostics.

**Out-of-grammar constructs (fail-loud):**

| Construct | Reason Code |
|---|---|
| Unrecognized top-level call statements inside `module {}` / `lazyModule {}` (e.g., custom wrapper helpers) | `UNSUPPORTED_DSL` |
| Unsupported infix modifiers on a binding expression (anything other than `bind`, `binds`, `onClose`) | `UNSUPPORTED_DSL` |
| Service-locator calls (`getKoin().get`, `getKoin().getOrNull`, `getKoin().getAll`, `getKoin().inject`) | `UNSUPPORTED_DSL` (warning) |
| Koin delegated injection (`by inject<T>()`) and Compose injection (`koinInject<T>()`) | `UNSUPPORTED_DSL` (global `GlobalDiagnosticKind`) |
| Unresolved target/qualifier symbols, custom `Module` extension definitions | `UNSUPPORTED_DSL` / `UNRESOLVED_SYMBOL` |
| `GlobalContext` service-locator access and Koin Annotations (`org.koin.core.annotation.*`) | Out of v1 grammar (not extracted as bindings) |

### 2.2 Hilt / Dagger / JSR-330 (Kotlin)

Recognized structural annotations and bindings (extracted without requiring a `dagger.*` import guard):
- Modules & installation: `@Module`, `@InstallIn` (including test install annotations)
- Bindings & multibindings: `@Binds`, `@Provides`, `@IntoSet`, `@IntoMap` (with `@MapKey`-annotated keys)
- Entry points & builders: `@EntryPoint`, `@BindsInstance`
- Qualifiers & scopes: `@Qualifier` (including `@Named`, `@ApplicationContext`, `@ActivityContext`, and locally/repo-declared qualifiers), `@Singleton`, `@Reusable`, and Hilt component scopes (`@ActivityScoped`, `@ActivityRetainedScoped`, `@FragmentScoped`, `@ViewScoped`, `@ViewModelScoped`, `@ServiceScoped`)
- Type & annotation resolution: Kotlin function types (`() -> T`, `(id: String, ...) -> R`, `suspend Recv.(A) -> R`) resolve recursively to canonical signatures and JVM arity classifiers (`kotlin.FunctionN` / `kotlin.coroutines.SuspendFunctionN`). Annotation classes declared in cleanly parsed (`ParseStatus::Ok`) in-repo files carrying only known non-DI annotations with no conflicting DI meta-annotation in any source set are treated as proven non-DI annotations; external annotations, unverified meta-annotations, and annotations declared in syntax-error files fail closed as `Unresolved`.
- Constructor injection: `@Inject constructor(...)`

Java DI bindings and consumers are not parsed into full binding graphs in v1 and emit global `UNSUPPORTED_DSL` coverage-gap diagnostics (`coverage_gap_java_di_bindings`, `coverage_gap_java_di_consumers`).

### 2.3 Metro (`dev.zacsweers.metro`)

Metro declarations share the annotation-DI engine (`annotation_di/`) with package-aware `AnnotationOrigin` isolation (`Metro` vs. `Hilt`/`Dagger`/`Jsr330`) so mixed migration repositories preserve clean per-framework semantics:

- **Graphs & containers:** `@DependencyGraph`, `@GraphExtension`, `@ContributesGraphExtension`, `@BindingContainer`, `@DependencyGraph.Factory` / `@GraphExtension.Factory` / `@ContributesGraphExtension.Factory` (including `@Provides` and `@Includes` factory parameters), and `@ContributesTo` (with `replaces`, `excludes`, `additionalScopes`, and `bindingContainers`). Concrete helper/override members on graph interfaces are ignored.
- **Bindings & contributions:** Class-level `@Inject` (with or without explicit `constructor`), zero-arg `@Inject` classes, `@AssistedInject`, `@Provides`, `@Binds` (including extension-receiver functions/properties with `@receiver:` qualifiers), and repeatable `@ContributesBinding` / `@ContributesIntoSet` / `@ContributesIntoMap` (using single-supertype inference or explicit `binding = binding<T>()`). Multi-supertype `@ContributesBinding` classes without `binding<T>()` fail loudly with `metro_ambiguous_contributed_supertype`.
- **Scopes, map keys, and wrappers:** `@SingleIn`, `@Includes`, Metro `@StringKey` / `@IntKey` / `@LongKey` / `@ClassKey` (`kotlin.reflect.KClass<*>`), `dev.zacsweers.metro.Provider<T>`, `kotlin.Lazy<T>`, and zero-arg non-suspend `() -> T` / `() -> Lazy<T>` wrappers (unlike Hilt/Dagger, which intentionally do not unwrap `kotlin.Lazy<T>`).

### Strict vs. Discovery Projection Contract

- **`android-di`** (`dependency-injection/v0`) enforces static single-card Dagger/Hilt and Metro graphs and rejects unrepresentable constructs in both strict and exploration modes: multi-service exposures (`MULTI_SERVICE_EXPOSURE`, e.g., Koin `bind`/`binds`), duplicate/ambiguous registrations (`AMBIGUOUS_BINDING`), any remaining `BindingFamily::Koin` binding (`UNSUPPORTED_DI_FAMILY`), uninstalled or multi-component Dagger/Hilt modules or Metro `@BindingContainer`s with bindings, unknown component/graph ownership, unsupported binding kinds (multibindings, optional), unresolved aliases, or analyzer coverage-gap warnings.
- **`android-di-discovery`** (`graph/v0`) preserves the lossless unified Dagger/Hilt/JSR-330, Metro, and Koin discovery graph (with the default `Purpose::Test` exclusion and `untypedRequestCount` aggregation described in Section 5).

---

## 3. Room Schema & DAO

### Exported Schema JSON (`schemas/**/*.json`)

- Strict 3-way classifier (`NotRoom`, `UnsupportedFormatVersion`, `Malformed`, `ParsedV1`):
  - Only documents with `formatVersion: 1` and a `database` object are parsed as Room v1 exports.
  - Non-Room JSON documents are ignored silently without leaking raw keys or values.
  - Unsupported `formatVersion != 1` emits `UNSUPPORTED_FORMAT_VERSION`; invalid structures emit `MALFORMED_INPUT`.
- Parsed fields: `database.version`, `database.identityHash`, `entities` (tables, FTS metadata, columns, primary keys, indices, foreign keys), `views`, and `setupQueries`.
- **Room 2.7+ omitted default booleans:** omitted `notNull` on columns and omitted `unique` on indices default to `false` (explicit non-boolean values are rejected as `MALFORMED_INPUT`).
- Unknown fields in Room v1 exports are tracked strictly as canonical SHA-256 digests rather than silently discarded or leaking arbitrary payloads.

### Kotlin / Java Source Declarations

- Extracted via `tree-sitter` for `@Database`, `@Entity`, `@Fts3`, `@Fts4`, `@DatabaseView`, `@Dao`, `@Query`, `@Insert`, `@Update`, `@Delete`, `@Upsert`, `@Transaction`, `@RawQuery`, `@ColumnInfo`, `@Ignore`, `@Embedded`, `@Relation`, `@Junction`, `@AutoMigration`, and `AutoMigrationSpec` (`@RenameTable`, `@RenameColumn`, `@DeleteTable`, `@DeleteColumn`).
- SQL queries inside `@Query` are parsed with `sqlparser` for table access and bind-parameter analysis.
- Source-only schema reconstruction from `@Entity`/`@Database` without exported JSON is intentionally out of v1 (missing declared schema exports surface `MISSING_ROOM_SCHEMA`).
- `@Database(version = ...)` resolves integer literals (including `_` digit separators) and unambiguous same-file Kotlin `const val` (top-level, `object`, `companion object`) or Java `static final int` constants; computed or ambiguous references remain unresolved.

### Query JSON Convenience (`blast-radius`)

- `module_blast_radius` items in both CLI JSON (`android-graph query blast-radius --format json`) and MCP responses include an additive human-readable `module_path` (e.g. `":core:ui"`) alongside the canonical semantic `module_id`.

---

## 4. `AndroidManifest.xml`

Pre-merger source `AndroidManifest.xml` files are parsed with strict safety budgets (`4 MiB` max file size, depth `64`, `20,000` elements, `128` attributes per element, `16 KiB` attribute value, DTDs disabled, XML entity resolution disabled).

Extracted declarations:
- **Components:** `<activity>`, `<activity-alias>`, `<service>`, `<receiver>`, `<provider>` (including `android:exported`, `android:permission`, provider `readPermission` / `writePermission` / `authorities` / `grantUriPermissions`, and `tools:node` merger directives).
- **Deep links & routing:** `<intent-filter>` with `<action>`, `<category>`, `<data>` attributes (kept paired per filter), and `<uri-relative-filter-group>`.
- **Permissions:**
  - `<uses-permission>` and `<uses-permission-sdk-23>` (including `android:maxSdkVersion` and `android:usesPermissionFlags`).
  - Custom `<permission>` and `<permission-group>` declarations (recorded as top-level directives with `name` and merger attributes).
- **Privacy:** `<meta-data android:value>` and raw XML excerpts are omitted from output payloads.

Unresolved `android:exported` states (resource references, manifest placeholders, invalid values, or missing required declarations) are classified explicitly as unresolved rather than guessed.

---

## 5. Discovery & Identity Stability Invariants

1. **Non-compiled resource fixture exclusion:** Kotlin and Java files located under `src/<sourceSet>/resources/**/*.kt|java` (path segments containing `["src", <any_source_set>, "resources", ...]`) are excluded from source indexing. This prevents test fixtures and rule resources from polluting DI, Room, or source diagnostics. Compiled source directories (e.g., `src/main/kotlin/.../resources/...`), `AndroidManifest.xml`, `*.gradle(.kts)`, `*.versions.toml`, and Room `schemas/**/*.json` are unaffected.
2. **Test DI exclusion in `android-di-discovery`:** By default, `android-di-discovery` excludes DI nodes whose resolved purpose is `Purpose::Test` (`di_module`, `di_registration`, their linked `di_impl`, their owned `di_request` nodes, and any `di_service` left with zero surviving edges).
3. **Position- and body-hash-independent IDs:**
   - **Gradle `DeclarationId` & `EdgeId`:** Derived from `(module_id, decl_file, configuration, source_set, chain_sig, canonical_target, target_request)` plus a per-signature duplicate occurrence index (`#0`, `#1`, ...) assigned **only** on exact collisions. `chain_sig` excludes source coordinates so moving plugin applications keeps IDs stable; expanded catalog bundle edges omit bundle member position so reordering members preserves IDs; unresolved target IDs include `(configuration, target_request)` so differently configured missing references stay distinct.
   - **Koin registration IDs:** Derived from `(module, callee_name, primary, qualifier, scope, secondaries)` plus a duplicate occurrence index on exact collisions—no AST body hash and no statement ordinal. Editing a lambda body or constructor argument list (e.g., adding a `get()` parameter) keeps the registration and implementation IDs stable.
   - **Normalized `DiRequestId`:** Derived after Dagger wrapper and `Map<K, Provider<V>>` normalization so provider-map requests carry distinct `provider` IDs instead of colliding with `direct`.
4. **Collision-gated `sourceOrder`:** In `android-di-discovery` projections, `sourceOrder` is emitted **only** on registrations whose registry key actually collides with another surviving exposure (`count > 1`). Non-colliding registrations omit `sourceOrder` so harmless declaration reordering produces zero diff churn.
5. **Gradle projection edge identity:** In `android-gradle-modules`, non-default `TargetRequest` edges append the request modifier (`testFixtures`, `platform`, `enforcedPlatform`) to both the relation ID and the visual edge label so `testImplementation(projects.foo)` and `testImplementation(testFixtures(projects.foo))` remain distinct.

---

## 6. Adoption Guidance ("Two-Way Street")

For copy-pasteable `settings.gradle.kts`, `build.gradle.kts`, Room, Koin 4 / Hilt, `AndroidManifest.xml`, and `.projections/` examples, see [`docs/ANDROID_SETUP.md`](./docs/ANDROID_SETUP.md).

Static extraction works best when treated as a two-way street between the analyzer and the repository: keep the codebase inside the closed v1 grammar instead of expanding the analyzer to emulate arbitrary build scripts or runtime metaprogramming.

Pair `android-graph` with lightweight architecture or lint rules (such as Konsist, Detekt, or custom Gradle checks) tailored to your team's conventions:

- **Gradle:** Enforce literal `project(":...")` or `projects.<path>` accessors, standard configuration names, and version catalog entries in `gradle/libs.versions.toml` / `versionCatalogs`. Disallow computed project lists, string-interpolated includes, and ad-hoc dependency helper functions in `build.gradle(.kts)`.
- **Koin:** Restrict modules to top-level `val`/`fun` returning `module { ... }` or `lazyModule { ... }`, prefer constructor DSL (`singleOf`, `factoryOf`, `viewModelOf`, `scopedOf`, `workerOf`) or explicit typed `get<T>()` / `getOrNull<T>()` calls inside lambdas, and ban service-locator calls (`getKoin()`, `GlobalContext`) and undocumented module-wrapper DSLs outside approved boundaries. `includes(...)` unwraps module properties, parameterized module-factory calls (`fooModule(arg)`, `fooModule(bar = baz)`, `Holder.fooModule(...)`), outer named arguments, and `listOf`/`arrayOf`/`mutableListOf` collections to their callee symbol without evaluating runtime arguments.
- **Hilt / Dagger:** Keep `@Module` + `@InstallIn` declarations explicit and single-purpose; avoid mixing Kotlin bindings with unindexed Java DI modules when relying on strict single-graph checks. `kotlin.Lazy<T>` is intentionally **not** unwrapped for Dagger/Hilt.
- **Metro (`dev.zacsweers.metro`):** Supported natively via the shared annotation-DI engine (`annotation_di/`), including `@DependencyGraph`, `@GraphExtension`, `@ContributesGraphExtension`, `@BindingContainer`, `@ContributesTo`, repeatable `@ContributesBinding` / `@ContributesIntoSet` / `@ContributesIntoMap` (with single-supertype inference or explicit `binding = binding<T>()`), `replaces`, `excludes`, `additionalScopes`, `bindingContainers`, `@SingleIn`, `@Includes`, factory `@Provides` params, class-level `@Inject`, `@Binds` receiver functions/properties (and `@receiver:` qualifiers), Metro `@StringKey`/`@IntKey`/`@LongKey`/`@ClassKey` (`kotlin.reflect.KClass<*>`), `dev.zacsweers.metro.Provider<T>`, `kotlin.Lazy<T>`, and zero-arg non-suspend `() -> T` / `() -> Lazy<T>` (see Section 2.3). Multi-supertype `@ContributesBinding` classes without `binding<T>()` fail loud with `metro_ambiguous_contributed_supertype`. Concrete helper/override members on graphs are ignored.
- **Room:** Commit exported `schemas/**/*.json` for every `@Database` version so structural diffs and index checks stay authoritative.
- **Manifest:** Declare explicit `android:exported` booleans on components with `<intent-filter>` and avoid hiding critical routing behind unresolved placeholders where static verification matters.
- **CI feedback loop:** Treat unexpected `UNSUPPORTED_DSL`, `UNSUPPORTED_EXPRESSION`, `UNKNOWN_CONFIGURATION`, and `DYNAMIC_CONTEXT_MUTATION` diagnostics as architecture-drift signals to simplify the source declaration back into the closed grammar.
