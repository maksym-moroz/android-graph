# Strict projections reject incomplete or unrepresentable graphs

Status: accepted, 29 December 2026.

## Context

Declarative PR rules such as "no module cycles" or "no `:core` to `:feature` dependencies" are only trustworthy when the extracted graph is complete. Likewise, upstream `githubnext/projections`'s `dependency-injection/v0` card renderer models 1:1 `service <- registration -> implementation` relationships built for runtime-introspected containers, so forcing multi-service Koin bindings or multi-component Hilt modules into it would silently distort the graph.

## Decision

- `android-gradle-modules` commits `inputs.completeness: "strict"` and fails loud on convention plugins or dynamic DSL so required negative rules never pass vacuously.
- Repositories with partial static visibility use the separate `android-gradle-modules-exploration` definition (`inputs.completeness: "exploration"`) installed without `rules.yaml`.
- `android-di` (`architecture/v0` + `dependency-injection/v0`) rejects unrepresentable graphs in both strict and exploration modes: multi-service Koin exposures (`bind`/`binds`), duplicate or ambiguous bindings, uninstalled or multi-component Hilt/Dagger modules with bindings, unknown `@Inject` component ownership, unsupported binding kinds, unresolved aliases or requests, and analyzer coverage-gap warnings.
- `android-di-discovery` (`graph/v0`) preserves the lossless unified DI graph while excluding `Purpose::Test` DI nodes by default and collapsing untyped Koin `get()` calls into `untypedRequestCount` on the owning `di_impl` node.

## Considered options

**Silently drop unrepresentable bindings to fit `dependency-injection/v0`.** Makes every repo render a DI card, but hides real bindings, overrides, and multi-service exposures behind an incomplete card.

**Allow required negative `rules.yaml` in exploration mode.** Reduces setup friction, but produces false green CI checks whenever a convention plugin hides a forbidden dependency.

## Consequences

- Strict rule gates fail loud instead of passing on missing data.
- Most real-world Koin and multi-module Hilt repositories start with `android-gradle-modules-exploration` and `android-di-discovery`.
- Choosing between strict and exploration modes is an explicit, reviewable `.projections/` configuration decision.

[`projections-pack/README.md`](../../projections-pack/README.md) and [`docs/ANDROID_SETUP.md`](../ANDROID_SETUP.md) own the current projection matrix and setup guidance.
