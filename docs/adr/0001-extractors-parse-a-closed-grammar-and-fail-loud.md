# Extractors parse a closed static grammar and fail loud

Status: accepted, 29 December 2026.

## Context

Android builds span Kotlin and Groovy Gradle scripts, convention plugins, version catalogs, Koin and Hilt/Dagger DI, Room schemas, and manifests. Resolving arbitrary build logic or bytecode requires executing Gradle, the JVM, or KSP/kapt, which is slow, mutating, and unsafe on untrusted pull requests. Falling back to loose regex heuristics hides coverage gaps and produces graphs that look complete when they are not.

## Decision

- All four extractors parse a finite, documented subset of Android build and source constructs directly with native AST parsers (`tree-sitter`, `roxmltree`, `toml`, and `sqlparser`).
- No extractor invokes Gradle, the JVM, KSP/kapt, or a full compiler.
- Any out-of-grammar construct emits an explicit diagnostic from the closed `ReasonCode` set with source `(path, line, col)` provenance (or an allowlisted `GlobalDiagnosticKind` for repository-wide gaps).
- Every graph node and edge keeps uncertainty distinct from absence via four SQLite-constrained `Knowledge` states (`declared`, `derived`, `heuristic`, `unresolved`), mapped deterministically to MCP (`exact`, `heuristic`, `unresolved` plus `completeness` and unresolved-cone counts) and `projections` (`authoritative`, `derived`, `inferred`).
- Expanding the grammar or changing extraction invariants requires updating `GRAMMAR.md` and bumping `EXTRACTOR_VERSION` or `RESOLVER_VERSION`.

## Considered options

**Execute the Gradle Tooling API and KSP.** Produces resolved variants and generated DI graphs, but requires project caches, SDKs, credentials, and network access, turns a read-only analyzer into arbitrary code execution, and breaks sub-second to few-second offline extraction.

**Open-ended best-effort heuristics.** Easier to grow quickly, but blurs exact declarations with guesses and lets negative architecture rules pass silently against incomplete graphs.

## Consequences

- Extraction stays fast, deterministic, and offline across large multi-module repositories.
- Repositories using opaque convention plugins or custom DI wrappers must either keep declarations inside the closed grammar or rely on explicit diagnostics and exploration views.
- Static extraction works as a two-way contract between the analyzer and companion repo checks (such as Konsist or Detekt).

[GRAMMAR.md](../../GRAMMAR.md) and [`crates/analysis/src/provenance.rs`](../../crates/analysis/src/provenance.rs) own the current supported grammar, knowledge mapping, and diagnostic catalog.
