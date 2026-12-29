# Graph identities are semantic and independent of source position

Status: accepted, 29 December 2026.

## Context

Architectural diffs are only useful when unrelated edits stay silent. IDs derived from statement ordinals, line numbers, or AST body hashes turn harmless reordering or lambda-body edits into cascading added/removed churn in PR comparisons and snapshot diffs.

## Decision

- Gradle `DeclarationId` derives from `(module_id, decl_file, configuration, source_set, chain_sig, canonical_target, target_request)` plus a duplicate occurrence index assigned only on exact collisions.
- Non-default Gradle `TargetRequest` modifiers (`testFixtures`, `platform`, `enforcedPlatform`) are encoded in both edge IDs and visual labels so `implementation(projects.foo)` and `implementation(testFixtures(projects.foo))` remain distinct.
- Koin registration IDs derive from `(module, callee_name, primary, qualifier, scope, secondaries)` plus a duplicate index on exact collisions—no AST body hash and no statement ordinal.
- Typed `DiRequestId` is keyed semantically by `(req_role, target_type, qualifier, dup_idx)` after wrapper and `Map<K, Provider<V>>` normalization.
- In `android-di-discovery`, `sourceOrder` is emitted only on colliding exposures (`count > 1`).
- Non-compiled Kotlin/Java files under `src/<sourceSet>/resources/**/*.kt|java` are excluded from source indexing so test fixtures do not pollute graphs or diagnostics.

## Considered options

**Sequential ordinals per file.** Simple to implement, but inserting one dependency or binding above existing entries renames every subsequent node and lights up unrelated diff rows.

**Include AST body hash in registration IDs.** Captures internal edits, but treats adding a parameter or reformatting a lambda body as a brand-new binding registration instead of updating the existing one.

## Consequences

- Reordering non-colliding declarations and editing lambda bodies preserve entity and edge IDs byte-for-byte.
- Exact duplicate declarations still remain distinguishable via collision-only indices.
- Identity changes require bumping `EXTRACTOR_VERSION` or `RESOLVER_VERSION` so stale indexes rebuild cleanly.

[GRAMMAR.md](../../GRAMMAR.md) (Section 5) and [`crates/analysis/src/contracts.rs`](../../crates/analysis/src/contracts.rs) own the current identity and version invariants.
