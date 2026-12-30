# Declarative `.android-graph.toml` semantic adapters bridge repo conventions without blind suppressions

Status: accepted, 30 December 2026.

## Context

Real Android repositories legitimately use local DSL wrappers that fall outside the closed v1 grammar: custom settings-plugin discovery functions (`includeModules`), glob-based module trees, typed catalog wrapper helpers (`library(CatalogLibrary.*)`), custom Gradle configurations, generic Koin registration helpers (`singleApi<T>()`), custom Room schema locations, and AGP manifest placeholders (`${applicationId}`). Rewriting idiomatic repository abstractions to appease a static analyzer hurts app quality, while adding generic warning-suppression lists or regex rules hides genuine blind spots.

## Decision

- Repositories bridge local conventions onto built-in graph primitives through a single, strictly validated (`#[serde(deny_unknown_fields)]`) `.android-graph.toml` file loaded identically by CLI, MCP, and `projections-emit` (both standalone and `--projections-stdin` modes).
- Semantic adapters are split explicitly into two trust tiers:
  - **Tier A (self-verifying):** `[gradle.settings]` (`include_calls`, `include_tree_calls`, `include_globs`, `ignore_dirs`), `[di.koin]` (`single_type_arg_helpers`, `factory_type_arg_helpers`, `scoped_type_arg_helpers`), and `[room]` (`schema_dirs`). The analyzer still parses and validates the underlying AST or files on disk and fails loud when a configured call lacks required static arguments or scripts remain unindexed.
  - **Tier B (explicit trust assertions):** `[discovery]` (`exclude_paths`), `[gradle.dependencies]` (`custom_configurations`, `external_helpers`), and `[manifest]` (`placeholders`). These represent facts that cannot be proved statically without running Gradle or AGP.
- Tier-B assertions **are allowed in `projections` strict mode** because `.android-graph.toml` is part of the repository's reviewed CI contract, and they are **explicitly surfaced** as `config_assumptions` in CLI `query status`, MCP `graph_status`, `doctor`, and `projections` `metadata.config_assumptions` whenever non-empty.
- Generic `ignore_warnings` / regex mute lists remain forbidden.
- All parsed config fields participate in `ResolutionOptions::canonical_hash()` so config edits trigger deterministic snapshot invalidation.

## Considered options

**Force every repository into zero-config grammar.** Keeps analyzer surface tiny, but rejects real-world multi-module repos with clean typed wrappers and encourages weakening app-level `build-logic` safety.

**Disallow Tier-B assertions in strict mode.** Maximizes analyzer-only purity, but blocks strict negative architecture rules in repositories that legitimately wrap external Maven libraries or use `${applicationId}` manifest placeholders.

**Add a warning-suppression / regex allowlist.** Quick to ship, but erodes trust in negative rules because teams mute real blind spots instead of declaring semantics.

## Consequences

- Teams keep clean repo abstractions while pairing Tier-B assertions with lightweight repository checks (such as pre-commit or Konsist guards asserting helper exclusivity).
- Reviewers and CI can audit every active trust assumption directly from `metadata.config_assumptions`, `graph_status`, or `doctor`.
- Phase A intrinsic extraction (`extract_intrinsic`) stays pure and configuration-independent.

[GRAMMAR.md](../../GRAMMAR.md) and [`docs/ANDROID_SETUP.md`](../ANDROID_SETUP.md) own the current `.android-graph.toml` schema and setup examples.
