# `projections` Android Extractor Pack

Ready-to-use [`githubnext/projections`](https://github.com/githubnext/projections) definitions (`protocolVersion: 0`, `--contract 1`) backed by the stateless `android-graph projections-emit` frontend.

No SQLite database, no `$HOME` access, and no implicit Gradle execution are used during extraction. Supported DSL forms and fail-loud diagnostics are defined in [`../GRAMMAR.md`](../GRAMMAR.md).

## Included Projections

| Projection ID | Extractor | Schema / Renderer | Mode & Notes |
|---|---|---|---|
| `android-room-schema` | `--extractor room-schema` | `database/v0` / `database` | Exported Room schema JSON histories (`rules.yaml` + `comparator.yaml` persisting `potentialDataLossChangeIds`). Accepts Room 2.7+ omitted default `notNull`/`unique` booleans; pinning `inputs.version` against zero histories fails loudly. |
| `android-gradle-modules` | `--extractor modules` | `graph/v0` / `graph-horizontal` | Commits `inputs.completeness: "strict"` for `required` negative rules. Fails loudly on convention plugins or dynamic expressions. Distinguishes `targetRequest` (`testFixtures`, `platform`, `enforcedPlatform`) in edge IDs and visual `label`s (e.g. `implementation`, `testImplementation (testFixtures)`). |
| `android-gradle-modules-exploration` | `--extractor modules` | `graph/v0` / `graph-horizontal` | Separate definition (`android-gradle-modules/projection.exploration.json`) with `inputs.completeness: "exploration"`. Install in its own `.projections/android-gradle-modules-exploration/projection.json` folder **without** `rules.yaml` so required negative rules are never run against a partial graph. Carries the same `targetRequest` identity and visual `label`s. |
| `android-manifest` | `--extractor manifest` | `graph/v0` / `graph` | Source `AndroidManifest.xml` declarations (`rules.yaml` + `comparator.yaml` persisting `potentialExternalExposureChangeIds`). Note: `android:protectionLevel` diffs require extending `analysis::manifest::xml` (surfaced in `metadata.limitations` when unavailable). |
| `android-di` | `--extractor di --view di` | `architecture/v0` + `dependency-injection/v0` / `dependency-injection` | Strict single-card DI view for static annotation-driven Dagger/Hilt and Metro graphs. Fails loudly in both `strict` and `exploration` modes on multi-service exposures (`MULTI_SERVICE_EXPOSURE`, e.g. Koin `bind`/`binds`), duplicate/ambiguous bindings (`AMBIGUOUS_BINDING`), any remaining `BindingFamily::Koin` bindings (`UNSUPPORTED_DI_FAMILY`), uninstalled or multi-component Hilt/Dagger modules or Metro `@BindingContainer`s with bindings, unknown `@Inject` component/graph ownership, unsupported binding kinds, unresolved/conditional implementation requests, analyzer coverage-gap warnings, or unestablished `getAll<T>()`. |
| `android-di-discovery` | `--extractor di --view graph` | `graph/v0` / `graph` | Lossless unified Hilt/Dagger/JSR-330, Metro, and Koin 4 (`module` and `lazyModule`) discovery graph keeping internal `knowledge`, `reasonCode`, `reasonDetail`, and unresolved constructs as graph content. Excludes `Purpose::Test` DI nodes by default, gates `sourceOrder` on colliding Koin registry keys, aggregates untyped Koin `get()` calls as `untypedRequestCount` on `di_impl`, and uses position-/body-hash-independent IDs for registrations and typed `di_request` nodes. |

## Setup

For concrete Android repository configuration (`settings.gradle.kts`, Room `schemaDirectory`, Koin/Hilt, and `AndroidManifest.xml`), see [`../docs/ANDROID_SETUP.md`](../docs/ANDROID_SETUP.md). For full sample outputs on `android/nowinandroid`, see [`../examples/nowinandroid/README.md`](../examples/nowinandroid/README.md).

1. Install the upstream [`githubnext/projections`](https://github.com/githubnext/projections) CLI (tested target: `0.13.0`) and ensure `android-graph` (with `projections-emit` wired) is installed on `PATH`. Release tarballs bundle `projections-pack/` alongside the binary going forward.
2. Copy the desired subdirectories from `projections-pack/` into `.projections/` in your Android repository.
   - If you install under `.github/projections/` instead of `.projections/`, update `"comparator"` in `android-room-schema/projection.json` and `android-manifest/projection.json` to `.github/projections/<id>/comparator.yaml`.
3. Ensure your repository has at least one Git commit (`projections` requires a commit before running `list`, `enforce`, or `compare`; `compare HEAD~1..HEAD` requires a parent commit).
4. Review the installed extractor commands and `PATH` resolution before passing `--trust` (which authorizes running those commands), then run locally:

```sh
projections list --json
projections show -p android-room-schema --trust --no-cache
projections enforce -p android-gradle-modules --trust --json
projections compare HEAD~1..HEAD -p android-manifest --definition-revision working-tree --trust --no-cache --json
```

## CI Policy Gates

For `android-room-schema` and `android-manifest` comparisons, `comparator.yaml` persists risk change IDs under:

- `comparison.metadata.potentialDataLossChangeIds`
- `comparison.metadata.potentialExternalExposureChangeIds`

CI gates should validate:

- `format == "projections.comparison"` and `version == 0`
- matching `comparator.id` and expected `comparator.digest` (the Projections rules-comparator digest incorporates both interpreter identity and RFC 8785 canonicalized rules)
- the expected risk key is present in `comparison.metadata` as `array<string>` (missing key fails the gate; never default to `[]`).
