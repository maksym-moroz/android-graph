# DI models orthogonal capabilities across annotation and DSL frameworks

Status: accepted, 30 December 2026.

## Context

`android-graph` originally modeled DI as a binary `Dagger | Koin` split across Phase A (`dagger.rs`, `koin.rs`), 27 `__di_meta:*` string tags, SQLite `CHECK` constraints coupling `origin_tag` to Koin-only columns, and negated diagnostic filters (`req.family != Some(Koin)`). Adding Metro (`dev.zacsweers.metro`) as a third copy-pasted branch would duplicate roughly 1,500 lines of Kotlin annotation traversal, break binary diagnostic negation, and obscure the shared structure of Android/KMP DI frameworks.

## Decision

- There are only two DI syntax frontends: **annotation-driven** (`annotation_di.rs` with small dialect helpers such as `metro.rs`, covering Hilt, Dagger, JSR-330, and Metro) and **DSL-driven** (`koin.rs`).
- `BindingFamily` (`dagger | koin | metro`) is identity and filtering metadata, not a switch for graph mechanics. Behavior is gated by orthogonal capability methods (`is_annotation_driven()`, `is_runtime_ordered()`).
- Annotation resolution is package-aware (`AnnotationOrigin { Metro, Hilt, Dagger, Jsr330, Unqualified, Contradicted }`), including explicit aliases, wildcards, and nested annotation owners (`DependencyGraph.Factory`), so Hilt/Dagger and Metro coexist cleanly in migration repositories.
- Graph containers, scope wiring, exclusions, replacements, and contribution targets are stored as typed model fields (`scopes`, `excludes`, `contributes_to`, `replaces`, `alias_qualifier_raw`, `DiRawDiag`) and explicit graph edges (`includes`, `contributes_to`, `replaces`, `aliases`, `exposes`, `depends_on` / `resolves`), instead of adding new `__di_meta:*` string tags.
- `SCHEMA_USER_VERSION` bumps from `1` to `2` to generalize `di_modules` (`scopes_json`, `excludes_json`, Metro container kinds) and `di_bindings` (3-way `CHECK` preserving compile-time nullability invariants for runtime-ordered vs. compile-time graphs).
- Blind-spot diagnostic relevance in `find_di_binding` matches each diagnostic explicitly to its affected framework (`matches!(req.family, None | Some(...))`) rather than negating other families.
- Metro-specific wrapper semantics (`kotlin.Lazy<T>` and zero-arg non-suspend `() -> T`) stay scoped strictly to Metro; Dagger/Hilt still refuse to unwrap `kotlin.Lazy<T>`.

## Considered options

**Add a standalone `metro.rs` extractor mirroring `dagger.rs`.** Avoids touching existing Dagger code initially, but duplicates class/member/parameter/qualifier/map-key/recovery traversal and guarantees long-term divergence.

**Collapse Hilt/Dagger/Metro into a single `annotation` `BindingFamily`.** Simplifies the enum, but erases framework identity needed for `query di --family metro` and migration-repo filtering.

**Keep `SCHEMA_USER_VERSION = 1` and smuggle Metro fields inside `semantic_json`.** Avoids an index rebuild, but weakens SQLite `STRICT` invariants and breaks indexed filtering.

## Consequences

- Existing `PRAGMA user_version = 1` SQLite databases are rejected cleanly as `IncompatibleSchema` and require a fresh `android-graph index --full` (or deleting the cache file).
- Mixed Hilt/Dagger + Metro migration repositories report exact per-declaration provenance and family tags without cross-contamination.
- Strict `android-di` (`--view di`) and lossless `android-di-discovery` (`--view graph`) handle Metro graphs, extensions, binding containers, and contributions through the same graph-ownership rules.
- Future annotation-based Kotlin DI frameworks (e.g., `kotlin-inject`) attach as small dialect modules rather than new extractor forks.

[`GRAMMAR.md`](../../GRAMMAR.md) and [`docs/ANDROID_SETUP.md`](../ANDROID_SETUP.md) own the current DI syntax grammar and repository setup guidance.
