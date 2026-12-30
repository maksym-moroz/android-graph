# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.1] - 2026-12-31

### Fixed

- **DI annotation, function-type, and variance precision (`EXTRACTOR_VERSION` `14` → `15`, `RESOLVER_VERSION` `14` → `15`):**
  - Recognized annotation classes declared in fully parsed (`ParseStatus::Ok`) in-repo files carrying only known non-DI annotations with no conflicting DI meta-annotation in any source set as proven non-DI annotations, clearing false `Unresolved` exposures while keeping external annotations, unverified meta-annotations, and annotations from syntax-error files failing closed.
  - Preserved whitespace before `(` in `clean_type_text` so `suspend () -> T` and `@JvmSuppressWildcards () -> T` never lose parameter boundaries, and updated `normalize_type_arg` to strip leading type annotations and `out`/`in` variance until fixed point.
  - Added `parse_kotlin_function_type` and recursive resolution in `Lookup::expand_type` for `() -> T`, `(id: String, ...) -> R`, `suspend Recv.(A) -> R`, and JVM arity `kotlin.FunctionN` / `kotlin.coroutines.SuspendFunctionN` classifiers.
  - Expanded standard public Kotlin/AndroidX/Compose/Media3/Java non-DI annotations and Kotlin default-import tables.
- **Projections strict-mode failure diagnostics:** Added `WireFailure::from_unresolved_or_summary` and `wire_diagnostic_from_unresolved` so strict failures in `manifest`, `room-schema`, and `di --view graph` populate `failure.first` and `warnings` consistently with `android-gradle-modules`.
- **Sentinel elimination & `doctor` diagnostic total:** Replaced the `"__scope_dsl_inherited__"` Koin scope fingerprint sentinel with `"inherited"`, replaced the `"__unverified__"` map-key sentinel in `store::query` with typed `VariantScope { dims, unverified }`, added `total_diagnostics` (`SELECT COUNT(*) FROM diagnostics`) so `doctor` no longer reports a truncated sum when `top_unresolved_reasons` is capped, and simplified `graph_status` edge-count grouping.

### Changed

- Scrubbed leftover internal development comments from production modules and fixed workspace production clippy polish findings (`redundant_clone`, `unused_qualifications`, `match_same_arms`, `trivially_copy_pass_by_ref`).

## [0.5.0] - 2026-12-31

### Added

- **Metro (`dev.zacsweers.metro`) DI support:** Full Phase A/B extraction and resolution for `@DependencyGraph`, `@GraphExtension`, `@ContributesGraphExtension`, `@BindingContainer`, `@ContributesTo`, `@ContributesBinding`, `@ContributesIntoSet`, `@ContributesIntoMap`, `@SingleIn`, `@Includes`, `@DependencyGraph.Factory` / `@GraphExtension.Factory` / `@ContributesGraphExtension.Factory` (including `@Provides` and `@Includes` params), class-level `@Inject` (with or without `constructor`), zero-arg `@Inject` classes, `@Binds` extension-receiver functions and properties (with receiver qualifiers), repeatable contributions, explicit `binding = binding<T>()` generics, `replaces`, `excludes`, `additionalScopes`, `bindingContainers`, Metro `@StringKey`/`@IntKey`/`@LongKey`/`@ClassKey` (`kotlin.reflect.KClass<*>`), `dev.zacsweers.metro.Provider<T>`, `kotlin.Lazy<T>`, and zero-arg non-suspend `() -> T` / `() -> Lazy<T>` wrappers.
- **Unified capability-driven DI architecture & typed Phase A/B contracts (ADR-0007):** Decomposed the DI subsystem into focused `kotlin_ast/`, `annotation_di/`, `koin/`, `resolve/`, and `projections/di/{strict_di,discovery_graph}` modules with package-aware `AnnotationOrigin` resolution (`Metro | Hilt | Dagger | Jsr330 | Unqualified | Contradicted`), `BindingFamily::{is_annotation_driven, is_runtime_ordered}`, and fully typed `DiBindingKind`, `DiRawQualifier`, `DiRawKoinScope`, `DiRawDiag`, and `DiFileFacts` fields—eliminating all 27 `__di_meta:*` string tags and `QUAL_*` string-prefix smuggling. Mixed Hilt/Dagger + Metro migration files preserve clean origin separation (Dagger continues refusing to unwrap `kotlin.Lazy<T>`).
- **CLI, MCP, and Projections Metro support:** Added `metro` to `query di --family`, MCP `find_di_binding.family`, and both `android-di` (`--view di`, strict single-graph ownership validation and `UNSUPPORTED_DI_FAMILY` rejection for Koin) and `android-di-discovery` (`--view graph`, lossless).
- Added [`docs/adr/0007-di-models-orthogonal-capabilities-across-annotation-and-dsl-frameworks.md`](./docs/adr/0007-di-models-orthogonal-capabilities-across-annotation-and-dsl-frameworks.md).

### Changed

- **SQLite schema v3 & version bumps (breaking cache upgrade):** Bumped `PRAGMA user_version` (`SCHEMA_USER_VERSION = 3`, enforcing `di_modules` `(binding_family, kind)` alignment and `di_bindings.binding_kind` enum `CHECK` constraints), `EXTRACTOR_VERSION` → `14`, `RESOLVER_VERSION` → `14`, and `QUERY_SEMANTICS_VERSION` → `7`. Existing v1/v2 index databases fail cleanly with `IncompatibleSchema` and should be rebuilt with `android-graph index --full` (or deleting the cached DB).
- **Workspace dependency centralization:** Centralized intra-workspace `analysis` and `store` path+version dependencies under `[workspace.dependencies]` in root `Cargo.toml`.

### Fixed

- **Koin `includes(...)` & `ScopeDSL` resolution:** Replaced raw-text `split_once('=')` in `koin/` with `split_value_arg` AST inspection that unwraps parameterized factory calls (`fooModule(arg)`, `fooModule(bar = baz)`, `Holder.fooModule(x = 1)`), outer named arguments (`includes(modules = ...)`), and `listOf`/`arrayOf`/`mutableListOf` collections to their callee symbol without evaluating runtime arguments, while leaving complex conditional/chained expressions honestly unresolved. Added qualified-import prefix lookup in `resolve_koin_module_target`, and preserved `impl_expr_kind` / `is_primary_heuristic` / `has_non_null_vararg` across `ScopeDSL` caller-scope expansion.
- **DI diagnostic family isolation & `metro_unsupported_contribution`:** Matched DI diagnostics explicitly per framework in `store/src/query/di.rs::is_di_diag_relevant` and included `ReasonCode::UnsupportedExpression` in the `find_di_binding` diagnostic query so `metro_unsupported_contribution` accurately transitions lookups from `Missing` to `Indeterminate`.
- **Metro graph & `@ContributesBinding` precision:** Ignored concrete default/helper/override methods and properties on `@DependencyGraph` / `@GraphExtension` interfaces, preserved `suspend()` return types in `kotlin_ast/`, propagated `type_params` and syntax-error checks to `@ContributesBinding`, enforced DI invariants in `DomainOutput::validate()`, and routed `@AssistedInject` Metro classes to `BindingFamily::Metro`.
- **Freshness & CLI latency:** Restored `FreshnessOptions::DEFAULT_QUICK_TIMEOUT_MS` to `250 ms` and switched `verify = false` quick freshness checks to metadata-only (`stat_checked`) comparisons against stored file metadata and `.android-graph.toml` hash. Ordinary query commands avoid full-repo content hashing while `status --verify` performs exact verification.
- **Config & security hygiene:** Loaded `.android-graph.toml` safely via `read_optional_repo_file_safe`, sanitized TOML errors into `AppError::InvalidConfig` (`INVALID_CONFIG`), persisted `repo_config_hash` and `config_assumptions` in snapshot metadata (reported by `status` with 32 KiB MCP wire-budget trimming without bloating every query response), tightened relative glob/settings arg validation (rejecting `..`, `://`, `\`, control chars, and duplicate/overlapping adapter entries), and checked `is_dir()` in `mcp serve`.
- **SQLite & query correctness:** Fixed duplicate Room FK PK collisions, overloaded Koin module/extension collisions, and central diagnostic ordinal re-sequencing; guarded `auto` file-target resolution on exact `files` table membership; routed `processor`/`lint` blast edges to `export_runtime` and preferred broader variant dimensions; kept best-case knowledge on `di_service`; mapped `room_view`/`contains`/history diagnostics in snapshot diffs; loaded lossless `IntentFilter` data from `semantic_json`; and used 3-pass priority in `trace_dependency_path`.
- **Gradle (`EXTRACTOR_VERSION` `11` → `12`, `RESOLVER_VERSION` `11` → `12`, `QUERY_SEMANTICS_VERSION` `4` → `5`):** Added `NonRuntime` custom configuration role (`scope: "other"` in Projections, excluded from `trace` when `!include_tests`), switched `include_globs` to `globset` ignoring `buildSrc`, ignored standalone nested `settings.gradle(.kts)` builds in `unindexed_build_scripts`, supported Groovy `external_helpers`/`gradleApi()`/`.get()`/`baselineProfile` closures, KMP `by getting` delegates, convention plugin transitive `applied_plugins` + cycle diagnostics, and multi-level infix `apply false` in `settings.gradle.kts`.
- **DI (Koin & Dagger/Hilt):** Fixed `ScopeDSL` extensions to inherit caller scope(s) via a fixed-point pre-pass (materializing distinct scoped bindings per caller, or `KoinScope::Unknown` when uncalled — never `Root`), preserved `[di.koin]` helper `type_args`, qualifiers, secondary binds, `override`, and trailing-lambda requests (requiring exactly 1 type arg), removed dead extension heuristics and unused `META_*` constants / duplicate Phase A wrapper unwrap, and improved Kotlin AST/qualifier/companion/block-body/Dagger `@Module(includes)`/property `@Provides`/generic inference/@Inject method/`@Component.Factory` handling.
- **Room & Manifest:** Removed dead `@DatabaseView` AST extraction, scoped `local_int_consts` with Java octal/hex/binary radices and positional `@AutoMigration` args, derived `is_virtual` strictly from DDL, stopped treating `CURRENT_TIMESTAMP`/`CURRENT_DATE`/`CURRENT_TIME` as safe static non-null literals, merged `pair_ddl` and marked conflicting specs incomplete in diffs, normalized leading `REPLACE INTO`, fixed Kotlin raw-string vs Java `$` / comments in `+` concat / `arrayOf(...)` / use-site targets / variance / `PagingSource` / `@Update(entity = ...)` / empty `tableName`, allowed leading-zero history stems (`02.json`), unified `sub_string_attr` and `sub_merger_directives` in Manifest substitution with list re-splitting/sorting/dedup, and added chained `sourceSets.<name>` / `configureEach` / `getByName(...).manifest` enrichment.
- **Projections & CI:** Unified `android-gradle-modules` strict failures and `metadata.unresolved` onto one deduplicated ledger (excluding `Info` from strict failure), enforced `Completeness::Strict` rejection in `room`, `manifest`, and `di --view graph` (defaulting `di --view graph` to `exploration`), attached `config_assumptions` on `WireExtraction::absent`, added workflow timeouts, moved release `TAG`/`TARGET` into `env:`, and ran `cargo test --workspace --locked` before release packaging.
- **Version catalogs, AGP typed `configure`, and relation edges:** Allowed `version = ""` on `[libraries]` TOML catalog entries as unversioned (for BOM-managed and substituted modules, keeping `[plugins]` and malformed values rejected), supported AGP typed Kotlin DSL `extensions.configure<...> { ... }` / `configure<...> { ... }` (including `TestExtension`, `ApplicationExtension`, `LibraryExtension`, `CommonExtension`, and `DynamicFeatureExtension`) in both Gradle and Manifest enrichment, emitted `test_target` (`tests-target`) and `profile_producer` (`produces-profile`) edges in `projections/gradle.rs`, and classified `com.android.test` (`android-test`) and `java-gradle-plugin` / `org.gradle.kotlin.kotlin-dsl` (`gradle-plugin`) in `infer_plugin_kind`.

## [0.4.0] - 2026-12-30

### Added

- Unified declarative `.android-graph.toml` semantic adapters (ADR-0006) loaded consistently across CLI, MCP, and `projections-emit` (both standalone and `--projections-stdin` modes), strictly validated with `deny_unknown_fields`:
  - **Tier A (self-verifying):** `[gradle.settings]` `include_globs`, `[di.koin]` `single_type_arg_helpers` / `factory_type_arg_helpers` / `scoped_type_arg_helpers`, and `[room]` `schema_dirs`.
  - **Tier B (explicit trust assertions, allowed in strict mode and surfaced explicitly):** `[discovery]` `exclude_paths`, `[gradle.dependencies]` `custom_configurations` / `external_helpers`, and `[manifest]` `placeholders` (single-pass non-recursive substitution).
- Explicit `config_assumptions` reporting in CLI `query status`, MCP `graph_status`, `doctor`, and `projections` `metadata.config_assumptions` whenever Tier-B assumptions are active.
- Built-in Koin `ScopeDSL` and `= expr` expression-body extension extraction (linked as `KoinModuleExtension` `includes` edges from call sites) and typed `DiRawCustomCall` Phase B resolution (`EXTRACTOR_VERSION` `10` → `11`, `RESOLVER_VERSION` `10` → `11`).
- Added [`docs/adr/0006-declarative-repo-config-semantic-adapters.md`](./docs/adr/0006-declarative-repo-config-semantic-adapters.md).

### Fixed

- Passed `&ctx.resolution_opts` into `projections` `room`, `manifest`, and `di` emitters (replacing hardcoded `ResolutionOptions::v1_default()`).
- Deduplicated repeated Gradle `projections` `metadata.unresolved` entries at the same `(code, source, line, column)` site without altering strict-mode rejection.
- Raised `FreshnessOptions::DEFAULT_QUICK_TIMEOUT_MS` from `250 ms` to `1,000 ms` and aligned `freshness.rs` with `.android-graph.toml` discovery excludes and Room schema roots.

## [0.3.0] - 2026-12-30

### Added

- Declarative custom Gradle settings-plugin discovery via `.android-graph.toml` (`[gradle.settings]`: `include_calls`, `include_tree_calls`, `ignore_dirs`), repeatable CLI flags (`--settings-include-call`, `--settings-tree-call`, `--settings-ignore-dir`), and `projections` inputs, paired with fail-loud `unindexed_build_scripts` detection (`DYNAMIC_CONTEXT_MUTATION`).
- Koin 4.2 infix `withOptions { ... }` support (bindings, qualifiers, `override`, `createdAtStart()`, `onClose`).
- Room `@Database(version = ...)` resolution for unambiguous same-file Kotlin `const val` and Java `static final int` constants.
- Additive human-readable `module_path` alongside canonical `module_id` in `blast-radius` JSON outputs (CLI and MCP; `QUERY_SEMANTICS_VERSION` `3` → `4`).
- Recognition of Gradle Kotlin DSL built-in dependency helpers (`gradleApi()`, `localGroovy()`, `gradleTestKit()`, and `kotlin("<module>"[, "<version>"])`).

### Fixed

- Unwrapped annotated top-level Kotlin blocks (e.g., `@Suppress("UnstableApiUsage") dependencyResolutionManagement { ... }`), loaded included-build parent-relative `../gradle/*.versions.toml` catalogs, and resolved root-prefixed `projects.<rootProject.name>.*` type-safe project accessors while failing closed on top-level subproject collisions (`EXTRACTOR_VERSION` `9` → `10`, `RESOLVER_VERSION` `9` → `10`).
- Documented `tree-sitter-kotlin-ng = 1.1.0` Kotlin 2.x syntax boundaries in `GRAMMAR.md`.

## [0.2.0] - 2026-12-30

### Fixed

- Bound `.github/workflows/release.yml` publication to `GH_REPO`, verified tag/version match, and bundled `projections-pack/` in release tarballs.
- Fixed `SettingsExtractor` file-scoped diagnostics so repos with dynamic `versionCatalogs` publish cleanly.
- Hardened SQLite initialization (`NOT GLOB 'sqlite_*'`, `diagnostics` file-scope `CHECK`), root-path rejection, corrupt-row detection, `IndexInaccessible` mapping, oversized-file freshness reporting, and blank CLI targets.
- Propagated incomplete Gradle inventories (computed `include`/`includeFlat`, unknown configs, malformed TOML catalog sections, missing `version.ref`, helper lambdas, `afterEvaluate`, dynamic Groovy `add`/`apply plugin:`), and forwarded intrinsic Gradle warnings into `projections` strict mode.
- Recognized qualified `org.koin.dsl.module`/`lazyModule`, enforced source-set visibility in Koin `includes()`/extensions, tightened `KClass`/operand checks, and separated Koin include vs. extension diagnostic IDs.
- Derived Gradle convention-plugin `chain_sig`, catalog bundle edges, unresolved target IDs, and DI `Map<K, Provider<V>>` request roles from normalized semantics.
- Removed unbound single-history Room migration attribution, recognized conventional `schemas/<db.fqn>/` corrupt exports, forwarded missing/conflicting Room diagnostics, failed loud on pinned versions with zero histories, validated FK actions/endpoints, warned on unsupported `@AutoMigration` args, and rejected `< 1` room-diff version selectors (`EXTRACTOR_VERSION` `5` → `9`, `RESOLVER_VERSION` `5` → `9`).
- Failed loud in `android-manifest` on `manifest_duplicate_application`, forwarded non-fatal XML warnings and `UNRESOLVED_SOURCE_SET_CONFIG` into `metadata.unresolved`, and added pinned `githubnext/projections v0.13.0` E2E checks to `CI/check-and-test`.

### Changed

- Trimmed verbose regression test boilerplate and aligned `README.md`, `SECURITY.md`, `GRAMMAR.md`, `projections-pack/README.md`, `docs/ANDROID_SETUP.md`, `CONTRIBUTING.md`, ADRs `0002`/`0003`, and MCP server instructions with current behavior.
- Simplified internal analyzer and store architecture across Gradle, Manifest, DI, and Store query modules (eliminated parameter threading, split large query/resolver/test modules, unified `Diagnostic::file`, centralized cursor parameter hashing, and removed parallel DI certainty state).
- Tightened crate and module visibility (`store` public modules narrowed to `{diff, index, query}`; `analysis::syntax`, `analysis::gradle::classify`, internal `analysis::room` submodules, Phase A `extract_file` inputs/outputs, `LineIndex`, and `android-graph` binary modules narrowed to crate-private).

### Removed

- Removed unshipped `store::index::export_static_snapshot` API, test-only `#[cfg(test)]` production seams (`to_project_relative`, `query_permits`, `resolve_logical_for_test`), test-only library helpers (`resolve_dao_dto_accesses`, `compute_canonical_digest`, `install_schema_atomic`, `LineIndex::line_count`, `LineIndex::bom_len`), and dead public/internal methods (`NodeRecord::new_global_unresolved`, `RoomColumnId::for_view`, `KoinScope::koin_scope_kind_str`, `OrdersState::orders_slice`, `Knowledge::mcp_confidence`, `SafeFsReader::{canonical_root, declared_scope}`).

## [0.1.0] - 2026-12-29

### Added

- Four compiler-free static extractors (`crates/analysis`) under the closed v1 grammar documented in [`GRAMMAR.md`](./GRAMMAR.md):
  - **Gradle Module DAG:** Tree-sitter Kotlin/Groovy parsing of `settings.gradle[.kts]`, `build.gradle[.kts]`, `gradle/libs.versions.toml`, custom `versionCatalogs`, `gradle.properties` key names, `testFixtures`/`platform`/`enforcedPlatform` target wrappers, and fail-loud diagnostics for dynamic DSL and partial convention plugins.
  - **Room Schema & DAO:** Exported `formatVersion: 1` Room schema JSON parsing (including Room 2.7+ omitted default `notNull`/`unique` booleans), `@Database`/`@Entity`/DAO SQL AST declarations, cross-file `AutoMigrationSpec` attribution, and intra-snapshot migration diffs.
  - **Pre-Merger `AndroidManifest.xml`:** Components, intent filters, paired `<data>` attributes, permissions, and `tools:node` merger directives.
  - **Kotlin DI:** Hilt/Dagger/JSR-330 and Koin 4 (`module` and `lazyModule`) extraction with explicit `declared | derived | heuristic | unresolved` knowledge states and provenance spans.
- Canonical `STRICT` SQLite WAL store (`crates/store`, `PRAGMA user_version = 1`) with content-hashed incremental publication, `canonical_digest`, coverage-aware DB-to-DB snapshot diffs, and cursor-bound pagination.
- Unified `android-graph` CLI (`index`, `query`, `diff`, `projections-emit`, `mcp serve`, `doctor`).
- Read-only local stdio MCP server (`rmcp`, protocol `2025-06-18` and `2025-11-25`, `32,768 B` response cap) exposing 6 bounded tools: `module_blast_radius`, `find_di_binding`, `room_schema_diff`, `manifest_entrypoints`, `trace_dependency_path`, and `graph_status`.
- Stateless [`githubnext/projections`](https://github.com/githubnext/projections) `v0` Android Pack (`projections-pack/`): 6 definitions (`android-room-schema`, `android-gradle-modules`, `android-gradle-modules-exploration`, `android-manifest`, `android-di`, `android-di-discovery`), `rules.yaml`, and `comparator.yaml` policy gates verified against upstream `projections 0.13.0`.
- Documentation and reproducible artifacts: [`docs/CONVENTIONS.md`](./docs/CONVENTIONS.md) repository conventions, [`docs/adr/`](./docs/adr/README.md) invariant ADRs, [`docs/ANDROID_SETUP.md`](./docs/ANDROID_SETUP.md) setup cookbook, [`examples/nowinandroid/`](./examples/nowinandroid/README.md) walkthrough and captures, `benchmarks/` and `evals/` suites, GitHub Actions CI (`stable` + MSRV `1.90.0`), Scorecard & Dependabot automation, and release packaging workflow (`release.yml`).

### Security

- Unix `openat`/`O_NOFOLLOW` symlink-safe `SafeFsReader` (`64 MiB` per-file read limit), disallowing all symlink traversal in `projections-emit --projections-stdin`.
- Strict XML safety budgets (`4 MiB` max file size, depth `64`, `20,000` elements, `128` attributes per element, `16 KiB` attribute value) with DTDs and entity expansion disabled.
- MCP `serde(deny_unknown_fields)` input validation, `256 KiB` inbound line limit, host-path redaction in `graph_status` and error summaries, and omission of `<meta-data android:value>` and raw XML excerpts in manifest outputs.

[Unreleased]: https://github.com/maksym-moroz/android-graph/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/maksym-moroz/android-graph/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/maksym-moroz/android-graph/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/maksym-moroz/android-graph/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/maksym-moroz/android-graph/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/maksym-moroz/android-graph/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/maksym-moroz/android-graph/releases/tag/v0.1.0
