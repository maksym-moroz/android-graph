# One STRICT SQLite store feeds CLI and MCP while projections stays stateless

Status: accepted, 29 December 2026.

## Context

`android-graph` serves two distinct workflows: repeated interactive queries over a local checkout (CLI and MCP) and single-shot revision extraction driven by upstream `githubnext/projections`. Running `projections` through a mutable SQLite cache would couple it to `$HOME`, disk state, and cache invalidation bugs, while duplicating extraction logic across CLI and MCP would invite drift.

## Decision

- `crates/analysis` contains pure extraction and resolution with zero filesystem I/O, SQLite, networking, or process spawning.
- CLI (`query`, `diff`, `doctor`) and the read-only stdio MCP server read one canonical `STRICT` SQLite WAL store (`crates/store`, `SCHEMA_USER_VERSION` / `PRAGMA user_version = 3`) populated by incremental, content-hashed `canonical_digest` publication (`crates/android-graph/src/indexer.rs` owns discovery, caching, and invalidation; `crates/store` owns transactional publication).
- `projections-emit` runs statelessly directly over `crates/analysis`, using no SQLite database and no `$HOME` access.

## Considered options

**Route `projections-emit` through SQLite.** Reuses the store layer, but introduces side-effect state, locking, and cache divergence against upstream `projections`'s own content-addressed runner cache.

**Separate extractors per frontend.** Allows tailored shortcuts per consumer, but breaks semantic parity between CLI queries, MCP tools, and PR visual diffs.

## Consequences

- CLI and MCP share identical snapshot semantics, IDs, and query logic over one index database.
- `projections-emit` is deterministic, hermetic, and safe to execute repeatedly against any commit revision.
- Whole-file `facts_hash` currently republishes all four domains when a Kotlin/Java edit changes extracted facts; narrowing invalidation stays a localized `crates/store` change.

[README.md](../../README.md) and [`projections-pack/README.md`](../../projections-pack/README.md) own the current architecture and frontend contracts.
