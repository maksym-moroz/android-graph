# Room schema truth comes from exported JSON, not entity reconstruction

Status: accepted, 29 December 2026.

## Context

Room's actual SQLite schema—including column affinities, default values, indices, foreign keys, FTS virtual tables, and `identityHash`—is computed by Room's annotation processor from Kotlin/Java types, type converters, and inherited fields. Re-implementing Room's schema compiler from source annotations without full type resolution risks silently drifting from what ships on device.

## Decision

- Exported `formatVersion: 1` Room schema JSON histories (`schemas/**/*.json` and Gradle `room { schemaDirectory(...) }`) are the sole authoritative source for Room tables, columns, keys, indices, views, `setupQueries`, and migration diffs.
- Room 2.7+ exports that omit default `false` values for column `notNull` and index `unique` booleans are accepted; explicit non-boolean values fail as `MALFORMED_INPUT`.
- Non-Room JSON documents are ignored silently without leaking raw keys or values; unknown fields inside Room v1 exports are tracked strictly as canonical SHA-256 digests.
- Kotlin/Java `@Database`, `@Entity`, `@Dao`, `@Query`, and `AutoMigrationSpec` declarations enrich exported schemas with provenance and `sqlparser`-based query analysis rather than replacing them.
- Missing declared schema exports emit `MISSING_ROOM_SCHEMA` instead of synthesizing tables from entities.

## Considered options

**Reconstruct schemas directly from `@Entity` and `@Database` annotations.** Helps repos that do not commit JSON exports, but cannot faithfully compute type-converter affinities, embedded prefixes, or `identityHash` without running Room/KSP.

**Require Room 2.6-style explicit booleans on every column and index.** Rejects valid Room 2.7+ schema exports as malformed.

## Consequences

- Structural schema diffs and data-loss checks stay grounded in Room's own exported artifacts.
- Adopters must enable `@Database(exportSchema = true)`, configure `room { schemaDirectory("$projectDir/schemas") }`, and commit `schemas/<fqn>/<version>.json`.
- Stray non-numeric files in history directories emit classified export issues instead of failing silently.

[GRAMMAR.md](../../GRAMMAR.md) (Section 3) and [`docs/ANDROID_SETUP.md`](../ANDROID_SETUP.md) (Section 3) own the current Room schema contract and setup recipe.
