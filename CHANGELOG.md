# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Failed loud in `android-manifest` on `manifest_duplicate_application`, forwarded non-fatal XML warnings and `UNRESOLVED_SOURCE_SET_CONFIG` into `metadata.unresolved`, and added a SHA-256-verified `githubnext/projections v0.13.0` E2E step to `CI/check-and-test`.
- Enforced Room ownership, corrupt-export detection, and strict version selectors (`EXTRACTOR_VERSION` `8` → `9`, `RESOLVER_VERSION` `8` → `9`):
  - Removed the single-history `db_id == None` fallback for attributing `auto_migration_evidence` in `crates/analysis/src/room/resolve.rs` and `crates/store/src/lower.rs`.
  - Recognized conventional `schemas/<db.fqn>/` numeric JSON histories via `is_conventional_room_history_dir` so corrupt Room exports are rejected even without explicit Gradle `room_schema_dirs` configuration.
  - Forwarded `MissingRoomSchema` and `ConflictingRoomExport` diagnostics into `android-room-schema` `metadata.unresolved` without duplicating `NON_NUMERIC_IN_HISTORY_DIR`, and failed loud when `inputs.version` is pinned against zero histories.
  - Validated Room foreign-key `onDelete`/`onUpdate` actions case-insensitively against SQLite's closed action set and JSON-encoded column lists in unknown-field endpoint keys so comma-bearing identifiers cannot collide.
  - Emitted file-scoped `UnsupportedExpression` warnings for unsupported `@AutoMigration` arguments (`from`, `to`, `spec`) in Kotlin/Java sources.
  - Rejected non-positive (`< 1`) `from_version`/`to_version` selectors in both CLI `query room-diff` and `store::query::load_room_diff_inputs` while keeping `from > to` valid.
- Derived Gradle and DI graph identities strictly from normalized semantics (`RESOLVER_VERSION` `7` → `8`):
  - Removed source coordinates from Gradle convention-plugin `chain_sig` so moving plugin applications keeps declaration and edge IDs stable.
  - Removed expanded-target index `t_ord` from Gradle dependency `EdgeId` discriminators so reordering catalog bundle members preserves edge IDs.
  - Included `(configuration, target_request)` in Gradle unresolved dependency target occurrence IDs so swapping differently configured references to a missing module preserves both target and edge IDs.
  - Computed DI `req_role` after Dagger wrapper and `Map<K, Provider<V>>` normalization so provider-map requests receive distinct `provider` IDs instead of colliding with `direct`.
- Hardened Kotlin DI extraction and resolution (`EXTRACTOR_VERSION` `7` → `8`, `RESOLVER_VERSION` `6` → `7`):
  - Recognized fully qualified `org.koin.dsl.module` and `org.koin.dsl.lazyModule` declarations without requiring Koin imports while keeping the import gate on unqualified names.
  - Enforced `is_source_set_visible` and deterministic ordering in Koin `includes()` and extension resolution, preventing `main` from resolving `test`/`debug` modules and marking ambiguous/unimported short-name matches as `Heuristic` (`AmbiguousBinding`).
  - Tightened `parse_kclass_ref` to exact `Type::class` literals and flagged partial/mixed `KClass` lists, unknown `withOptions { ... }` calls (keeping `createdAtStart()` as a supported no-op), and dynamic `override = ...` expressions instead of silently truncating them.
  - Separated Koin `koin_unresolved_include` and `koin_unresolved_extension` diagnostic IDs so simultaneous failures in one module are both preserved.
- Propagated incomplete Gradle inventories, unknown configuration warnings, and malformed catalog diagnostics (`EXTRACTOR_VERSION` `6` → `7`, `RESOLVER_VERSION` `5` → `6`):
  - Detected computed `include`/`includeFlat` calls inside Kotlin/Groovy loops and receiver calls (e.g. `modules.forEach { include(it) }`, `for (m in modules) include(m)`) in `settings.gradle[.kts]` as dynamic inclusion sites.
  - Emitted `ReasonCode::UnknownConfiguration` warnings on dependencies with unknown configuration roles while preserving resolved local project connectivity.
  - Included all intrinsic Gradle `Warning`/`Error` file diagnostics in `projections-emit --extractor modules` completeness checks so strict mode fails loud on incomplete DSL or catalog coverage.
  - Diagnosed Kotlin/Groovy dependency helper lambdas with project refs, `afterEvaluate { dependencies { ... } }`, Groovy dynamic `add(expr, ...)`, and Groovy dynamic `apply plugin: expr`; switched bare unknown dependency calls to `ReasonCode::UnsupportedDsl`.
  - Reported present non-table TOML catalog sections (`versions`, `libraries`, `plugins`, `bundles`) as `MalformedInput` (`ParseStatus::Partial`) and missing `version.ref` entries as `MissingCatalogEntry`.
- Hardened SQLite initialization, corruption detection, and CLI/freshness boundaries:
  - Replaced `NOT LIKE 'sqlite_%'` with literal `NOT GLOB 'sqlite_*'` in `crates/store/src/schema.rs` so unrelated `sqliteX` tables are not treated as empty DBs, and added `CHECK(domain != 'file' OR file_id IS NOT NULL)` to the `diagnostics` table DDL.
  - Rejected root-valued `settings_path` and `IntrinsicFile.path` in `validate_plan` (`crates/store/src/index.rs`).
  - Failed loud with `CorruptIndex` on malformed Gradle applicability JSON, out-of-range evidence `end_line`/`end_col`, duplicate or gapped Room primary-key positions, unknown `nodes`/`edges`/`diagnostics` domains, and unknown `files.parse_status` values; mapped filesystem inspection errors in `QueryEngine::open` to `IndexInaccessible`.
  - Added `CursorKind::NonNullMarker` accepting only `Int(0)` for non-null keyset leading marker slots.
  - Reported newly discovered oversized (`> 64 MiB`) eligible files as `FreshnessState::Stale` during full verification instead of `Unknown`.
  - Rejected whitespace-only positional targets in CLI `blast-radius` and `trace` (matching MCP validation).
- Fixed `SettingsExtractor::emit_diag` (`crates/analysis/src/gradle/settings.rs`) to emit `DiagnosticScope::File` and `"file"`-namespace IDs inside `IntrinsicFile.file_diagnostics`, preventing `CorruptIndex` failures when indexing repositories with rejected dynamic `versionCatalogs` declarations (`EXTRACTOR_VERSION` bumped `5` → `6`).
- Bound `.github/workflows/release.yml` `publish` job to `GH_REPO: ${{ github.repository }}` so checkout-free release publication has repository context.

### Changed

- Added a `validate` job to `.github/workflows/release.yml` asserting the pushed release tag matches `workspace.package.version` in `Cargo.toml` (and that `android-graph` inherits it).
- Bundled `projections-pack/` into release tarballs and added post-download archive, checksum, and repository-context verification in `publish`.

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

[Unreleased]: https://github.com/maksym-moroz/android-graph/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/maksym-moroz/android-graph/releases/tag/v0.1.0
