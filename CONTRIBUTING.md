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

## Commits & Versioning

- **Conventional Commits:** Use `type(optional-scope): concise summary` (`feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `perf`, `ci`, `build`), adding `!` or a `BREAKING CHANGE:` footer for breaking changes.
- **Semantic Versioning:** Releases follow `MAJOR.MINOR.PATCH` tagged as `vX.Y.Z` (e.g., `v0.1.0`). `fix:` bumps `PATCH`; `feat:` (and breaking CLI/MCP/`projections`/`GRAMMAR.md` changes during `0.x.y`) bumps `MINOR`; standalone `docs:`, `chore:`, `test:`, or `ci:` changes do not bump the version. Pushing a `v*` tag triggers `.github/workflows/release.yml`.
- **Changelog:** Record user-facing changes under `[Unreleased]` in [`CHANGELOG.md`](./CHANGELOG.md) following [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) (`Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`).

## Local Verification

Run before opening a pull request:

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Dual-licensed under `MIT OR Apache-2.0`. Contributions are submitted under the same license.
