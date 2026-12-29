# Contributing

Thank you for contributing to `android-graph`.

## Closed-Grammar Rule

This project maintains an explicit, closed v1 DSL grammar documented in [`GRAMMAR.md`](./GRAMMAR.md). Before adding parser support for a new Kotlin, Gradle, Room, Manifest, or DI construct:

1. Check whether the construct belongs in `GRAMMAR.md` or should emit an explicit diagnostic (`UNSUPPORTED_DSL`, `UNSUPPORTED_EXPRESSION`, `UNRESOLVED_SYMBOL`).
2. Never add silent heuristic fallbacks that mask unsupported syntax as absent or exact.
3. Update `GRAMMAR.md` and `EXTRACTOR_VERSION` / `RESOLVER_VERSION` in `crates/analysis/src/contracts.rs` whenever extraction or ID invariants change.
4. Record hard-to-reverse boundary, identity, or contract decisions in [`docs/adr/`](./docs/adr/README.md) using an assertive invariant title.

## Clean-Room Hygiene

All code, tests, fixtures, docs, benchmarks, and images must be strictly clean-room:

- Use synthetic minimal fixtures or public open-source Android repositories.
- Do not commit proprietary code, internal repository names, URLs, credentials, or local `/Users/` paths.

## Repository Conventions

[`docs/CONVENTIONS.md`](./docs/CONVENTIONS.md) is the single source of truth for our closed set of 6 conventions:

1. **Conventional Commits (`v1.0.0`)** — closed types, scopes, and `!` / `BREAKING CHANGE:` syntax.
2. **Semantic Versioning (`v2.0.0`)** — `0.x.y` and `1.0.0+` bump rules (`v*` tags trigger `release.yml`).
3. **Keep a Changelog (`v1.1.0`)** — `[Unreleased]` entries in [`CHANGELOG.md`](./CHANGELOG.md).
4. **Architecture Decision Records** — assertive-invariant ADRs in [`docs/adr/`](./docs/adr/README.md).
5. **OpenSSF Scorecard & Supply-Chain Hygiene** — SHA-pinned Actions, least-privilege `permissions:`, Dependabot, PR + required checks.
6. **Agent-Safe Conventional Comments** — narrowed 4-label closed set with evidence-first, falsify-before-fixing, and no solo-LLM merge gate rules.

## Local Verification

Run before opening a pull request (CI also runs pinned `githubnext/projections v0.13.0` E2E on `ubuntu-latest`):

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Dual-licensed under `MIT OR Apache-2.0`. Contributions are submitted under the same license.
