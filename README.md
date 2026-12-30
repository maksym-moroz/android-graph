# android-graph

Static analyzer for Android architecture graphs—Gradle module dependencies, Room schemas and source declarations, pre-merger `AndroidManifest.xml` entrypoints, and Hilt/Dagger/JSR-330, Metro, & Koin DI—built on a canonical `STRICT` SQLite store with source provenance and explicit knowledge classifications.

Runs without invoking Gradle, the JVM, KSP/kapt, or the network (local indexing invokes `git --no-optional-locks rev-parse`/`status` only to record optional repository metadata when `.git` is present). Feeds three frontends: a unified CLI, a read-only local stdio MCP server (`rmcp`), and a stateless [`githubnext/projections`](https://github.com/githubnext/projections) `v0` Android Pack.

- **Version:** `0.5.0` (Rust edition `2024`; `rust-version = "1.90"`, verified locally on Rust `1.100.1`, checked on `1.90.0` in CI)
- **License:** Dual-licensed under [`MIT`](./LICENSE-MIT) or [`Apache-2.0`](./LICENSE-APACHE) · [Android Setup Guide](./docs/ANDROID_SETUP.md) · [Now in Android Examples](./examples/nowinandroid/README.md) · [Conventions](./docs/CONVENTIONS.md) · [ADRs](./docs/adr/README.md) · [Changelog](./CHANGELOG.md) · [Contributing](./CONTRIBUTING.md) · [Security](./SECURITY.md)

---

## Why This Exists

Android architecture spans `settings.gradle[.kts]`, `build.gradle[.kts]`, `*.versions.toml` catalogs, convention plugins, exported Room JSON snapshots, `AndroidManifest.xml`, and Kotlin DI declarations. Running Gradle sync to inspect dependency blast radius or DI bindings is slow and mutating, while raw grep drops structural context and mixes exact declarations with guesses.

`android-graph` parses source files via `tree-sitter` (Kotlin, Java, Groovy), `roxmltree`, `toml`, and `sqlparser`, attaches declaration spans where available (and file-level `1:1` anchors for exported Room JSON schemas), and models uncertainty explicitly:

- Internal 4-state knowledge: `declared | derived | heuristic | unresolved`, constrained in SQLite by a closed set of `ReasonCode` variants (`crates/analysis/src/provenance.rs`).
- MCP wire confidence: `exact` (`declared` / `derived`), `heuristic`, or `unresolved`.
- `projections` wire confidence: `authoritative` (`declared`), `derived`, or `inferred` (`heuristic` / `unresolved`).

---

## Architecture

```mermaid
flowchart LR
    Repo["Android Repository"] --> Fs["SafeFsReader (Unix openat / O_NOFOLLOW)"]
    Fs --> Analysis["crates/analysis (4 Pure Extractors: Gradle, Room, Manifest, DI)"]
    Analysis -->|"index orchestrator"| Store["crates/store (STRICT SQLite WAL + canonical_digest)"]
    Repo -.->|"optional git --no-optional-locks"| Store
    Fs -.->|"freshness check"| Fresh["Freshness (quick / --verify)"]
    Fresh -.-> Cli
    Fresh -.-> Mcp
    Store --> Cli["CLI Readers (query, diff, doctor)"]
    Store --> Mcp["Read-Only MCP Server (rmcp, 6 Tools, 32 KiB Cap)"]
    Analysis -->|"Stateless (no SQLite, no $HOME)"| Proj["projections-emit (--contract 1, protocolVersion 0)"]
    Proj -.->|"Invoked by runner via definitions"| Pack["githubnext/projections v0 Pack"]
```

- **`crates/analysis`**: Pure static extraction and domain resolution with zero filesystem I/O, SQLite, networking, or process spawning.
- **`crates/store`**: Canonical `STRICT` SQLite WAL schema (`PRAGMA user_version = 3`), incremental `canonical_digest` publication, coverage-aware DB-to-DB diff, and cursor-bound pagination.
- **`crates/android-graph`**: Unified binary owning `SafeFsReader` (`64 MiB` per-file cap), the `index` publishing orchestrator (`rayon` parallel extraction + optional `git` metadata capture), observational freshness checks, and all three frontends.

---

## Explicit v1 Scope & Closed-Grammar Guarantee

`android-graph` enforces a **closed v1 DSL grammar** with a **fail-loud diagnostic policy** — see **[`GRAMMAR.md`](./GRAMMAR.md)** for the authoritative specification across all four extractors (Gradle, Koin 4, Hilt/Dagger/JSR-330 & Metro DI, Room, and `AndroidManifest.xml`), identity-stability invariants, and lint/architecture adoption guidance. Out-of-grammar constructs emit explicit diagnostics from the closed `ReasonCode` set (`UNSUPPORTED_DSL`, `UNSUPPORTED_EXPRESSION`, `UNKNOWN_CONFIGURATION`, `UNRESOLVED_SYMBOL`, `DYNAMIC_CONTEXT_MUTATION`, etc.) rather than being silently dropped or guessed away.

| Domain | Exact (`declared` / `derived`) | Confidence-Tagged / Classified Caveats | Explicitly Out of v1 |
|---|---|---|---|
| **Gradle** | `settings.gradle[.kts]`, `build.gradle[.kts]`, `*.versions.toml` catalogs, `gradle.properties` key names only, direct project deps, config roles/scopes | Convention plugins with partial static visibility, conditional guards/substitutions, dynamic DSL expressions | Gradle/JVM execution, variant evaluation, runtime dependency resolution, external Maven coordinate trace nodes |
| **Room** | Exported Room schema JSON histories (`*.json`), tables, FTS4 metadata, columns, indices, PKs, FKs, ordered-prefix `hasSupportingIndex`, intra-snapshot diffs; plus `@Database`, DAO, and migration source-declaration analysis | Non-numeric stray files in history dirs emit classified export issues; missing declared schema roots can produce `presence: "absent"` in `projections` when no histories or unresolved export issues remain | Source-only schema reconstruction from `@Entity`/`@Database` without exported JSON, runtime `Migration` code execution |
| **Manifest** | Pre-merger source `AndroidManifest.xml` components (`activity`, `activity-alias`, `service`, `receiver`, `provider`), intent filters, paired `<data>` attrs, permissions, `tools:node` directives; in the `projections` frontend, `missing-required-api31` and `provider-legacy-default` are classified internally as `declared` (wire `authoritative`) | In the `projections` frontend, `resource`, `placeholder`, `invalid`, and unknown `android:exported` states (`exportedResolution: "unresolved"`) are classified internally as `unresolved` (wire `inferred`) | Full merged-manifest simulation, `android:protectionLevel` XML diffs (surfaced in `metadata.limitations` when unavailable) |
| **DI** | Kotlin Hilt/Dagger/JSR-330, Metro (`dev.zacsweers.metro`), & Koin declarations, qualifiers, bindings, requests, scope contributions, provenance spans (uninstalled/multi-component modules or containers can still be exact declarations even when strict single-card projection rejects them) | Conditional/ambiguous/duplicate registrations, multi-supertype `@ContributesBinding` without `binding<T>()`, unresolved `@Binds` aliases, Java DI coverage gaps | Bytecode/KSP/kapt generated graphs, full JVM type resolution, generic type queries (e.g. `Foo<Bar>`), backtick-escaped identifier queries |

### Security & Trust Model

- **Offline analysis & limited subprocess use**: Zero network calls and zero Gradle/JVM execution. `index` invokes `git --no-optional-locks rev-parse HEAD` and `status --porcelain` only when `.git` exists to populate optional metadata.
- **No source edits**: Source files are never modified, and default outputs stay in per-user cache storage (callers can explicitly pass `--db` or standalone `--out` inside a repo). Opening a WAL-mode SQLite DB read-only may recreate zero-byte `-wal` and `32 KiB` `-shm` sidecars; MCP never modifies indexed graph contents.
- **Symlink & TOCTOU safety**: Unix `openat`/`O_NOFOLLOW` traversal via `SafeFsReader`; non-Unix standalone repo access returns `UnsupportedPlatform`. `open_index` (used by `index` and standalone `projections-emit --repo`) allows contained in-repo symlinks, while `open_projections` (used by `--projections-stdin`) forbids all symlink traversal.
- **Hard bounds**: `64 MiB` single-file read cap, `256 KiB` inbound MCP line cap, `256 B` serialized JSON MCP request-ID cap (including quotes/escaping), `32,768 B` MCP `tools/call` response cap, `4` max concurrent blocking MCP query workers, and `serde(deny_unknown_fields)` on all MCP tool inputs.
- **Privacy hygiene**: CLI structured/text errors and MCP `graph_status` omit host filesystem paths; `android-manifest` omits `<meta-data android:value>` and raw XML excerpts.

---

## Installation

Build from source (requires a Rust toolchain supporting edition `2024`):

```sh
cargo build --release --locked
```

For a thinner, symbol-stripped binary (`lto = "thin"`, `strip = "symbols"`):

```sh
cargo build --profile dist --locked
```

Add the absolute path to `target/release` (or `target/dist`) to your `PATH` before running the bare `android-graph` commands below, or replace `android-graph` with the absolute path to the binary.

---

## Quickstart A — CLI

By default, index databases are stored in a per-user cache directory keyed by SHA-256 of the canonical repository root (override with `--db <path>`). Exit codes are `0` (success), `1` (runtime error or failing `doctor`), and `2` (usage error).

```sh
# 1. Index (or incrementally refresh) an Android repository
android-graph index --repo /path/to/android-app
android-graph index --repo /path/to/android-app --full --format json

# 2. Reverse-dependency blast radius (summary or specific impact bucket)
android-graph query --repo /path/to/android-app blast-radius :core:ui
android-graph query --repo /path/to/android-app blast-radius :core:ui \
  --target-kind module --section compile-abi --max-depth 3 --include-tests --limit 50

# 3. DI binding lookup (Hilt/Dagger/JSR-330, Metro, or Koin)
android-graph query --repo /path/to/android-app di AnalyticsHelper \
  --match-mode simple-name --family dagger --include-tests

# 4. Room schema diff within a snapshot (intentionally unpaginated in v1)
android-graph query --repo /path/to/android-app room-diff \
  --from-version 1 --to-version 2
# Narrow when multiple histories exist using --history-id, --export-root, or --database-fqn

# 5. Pre-merger AndroidManifest components and intent filters
android-graph query --repo /path/to/android-app manifest \
  --view components --component-kind activity --exported-only
android-graph query --repo /path/to/android-app manifest \
  --view intent-filters --action android.intent.action.VIEW --scheme https --limit 25

# 6. Two-pass dependency path trace (0..=30 hops: shortest exact-verified path first,
#    falling back to broader compatible paths, including heuristic and unresolved edges,
#    only if no exact path exists)
android-graph query --repo /path/to/android-app trace :app :core:model --max-hops 12

# 7. Snapshot health, unresolved reason breakdown, and full SHA-256 freshness check
android-graph query --repo /path/to/android-app status --verify --unresolved-limit 10

# 8. Coverage-aware DB-to-DB snapshot diff (text | json | markdown)
android-graph diff --base-db base.db --head-db head.db --format markdown

# 9. Repository discovery, index integrity, and freshness diagnostics
android-graph doctor --repo /path/to/android-app --verify --format json
```

All `query` subcommands accept global `--repo <PATH>`, `--db <DB>`, `--allow-relocated`, and `--format text|json`. Ordinary CLI `query` subcommands perform a fast metadata-only `.android-graph.toml` hash check against the snapshot; `status` runs a bounded `250 ms` metadata-only quick freshness check (or exact verification with `--verify`) and reports persisted `config_assumptions`. Non-`graph_status` MCP tools skip per-call freshness checks. Run `android-graph <command> --help` for full flag details.

---

## Quickstart B — `githubnext/projections` Android Pack

[`projections-pack/`](./projections-pack/) ships 6 stateless `protocolVersion: 0` / `--contract 1` definitions backed by `android-graph projections-emit` (zero SQLite, zero `$HOME`, zero Gradle execution). Tested against upstream `projections 0.13.0` (install the upstream [`githubnext/projections`](https://github.com/githubnext/projections) CLI separately; `projections-pack/` is bundled in release tarballs going forward).

Key strict-vs-exploration choices:

- **`android-gradle-modules`** (`inputs.completeness: "strict"`) ships `rules.yaml` encoding `:core`/`:feature` conventions (including required no-direct-core-to-feature and no-module-cycles rules) and rejects convention plugins or dynamic DSL (e.g. `nowinandroid`). For partial/convention-plugin repos, install `projections-pack/android-gradle-modules/projection.exploration.json` at `.projections/android-gradle-modules-exploration/projection.json` **without** `rules.yaml`.
- **`android-di`** (`dependency-injection/v0`) rejects unrepresentable graphs in **both** strict and exploration modes (e.g. multi-service Koin exposure via `bind`/`binds`, duplicate/ambiguous registrations, remaining Koin bindings via `UNSUPPORTED_DI_FAMILY`, Dagger/Hilt modules or Metro `@BindingContainer`s **with bindings** that are uninstalled or multi-component, unresolved aliases, or analyzer coverage-gap warnings). Use **`android-di-discovery`** (`graph/v0`) for lossless unified discovery.
- **`android-room-schema`** and **`android-manifest`** ship `rules.yaml` and `comparator.yaml` persisting `potentialDataLossChangeIds` and `potentialExternalExposureChangeIds`.

See [`projections-pack/README.md`](./projections-pack/README.md) for the full 6-projection matrix, `.github/projections/` path adjustments, and CI gate validation rules.

Copy the desired definitions into `.projections/` in an Android Git repository (note: `compare HEAD~1..HEAD` requires at least two commits). Review installed extractor commands and `PATH` resolution before passing `--trust`, which authorizes execution of the definition's extractor command:

```sh
projections list --json
projections show -p android-room-schema --trust --no-cache
projections compare HEAD~1..HEAD -p android-manifest --definition-revision working-tree --trust --no-cache --json
projections enforce -p android-gradle-modules --trust --json
```

Standalone extraction (without the `projections` CLI):

```sh
android-graph projections-emit --extractor modules --completeness exploration --repo /path/to/android-app
```

Pass `--html <file>` to `projections show` or `projections compare` for an interactive self-contained page. It opens offline from `file://` in desktop browsers (Chrome/Safari); in embedded webviews that block `file:`, serve the folder locally with `python3 -m http.server --bind 127.0.0.1`.

### Visual Output (`android/nowinandroid`)

Captured locally against `android/nowinandroid` (`2982e63`) with `projections 0.13.0` (zero proprietary code):

| Real PR #2142 DI Diff (`9398ea7`) | Room Schema (`NiaDatabase`) | Gradle Module DAG (36 modules) |
|---|---|---|
| ![nowinandroid PR 2142 DI diff](./docs/images/nowinandroid-pr2142-di-diff.png) | ![nowinandroid Room schema](./docs/images/nowinandroid-room-schema.png) | ![nowinandroid Gradle modules](./docs/images/nowinandroid-gradle-modules.png) |

Left: `ForYouViewModel` shifting from `managed_view_model` to `assisted_target` (`739` unchanged items hidden). Center: all 6 exported Room tables, PK/IX constraints, and FK edges. Right: 36-module `android-gradle-modules-exploration` dependency graph (`123` edges). See [`examples/nowinandroid/README.md`](./examples/nowinandroid/README.md) for CLI outputs, PR #2142 animated diffs, and reproduction steps.

---

## Quickstart C — Local Read-Only MCP Server

Pre-index your Android repository first (MCP never builds or modifies indexed graph contents):

```sh
android-graph index --repo /path/to/android-app
```

Supported MCP protocol versions: `2025-06-18` and `2025-11-25` (`rmcp = "=3.17.0"`). Exposed tools (read-only, non-destructive, idempotent, closed-world, `deny_unknown_fields`):

| Tool | Purpose |
|---|---|
| `module_blast_radius` | Reverse-dependency blast radius with impact buckets and unresolved cone |
| `find_di_binding` | Hilt/Dagger/JSR-330, Metro, & Koin binding lookup by nominal type |
| `room_schema_diff` | Intra-snapshot structural diff of exported Room schema JSON histories |
| `manifest_entrypoints` | Pre-merger manifest components and intent filters (paired `module` + `source_set`, same-filter `<data>`) |
| `trace_dependency_path` | Two-pass dependency path trace (shortest exact-verified path first, then broader fallback) |
| `graph_status` | Privacy-safe index counts, confidence breakdown, unresolved reasons, and observational freshness |

### Claude Code (`.mcp.json`)

```json
{
  "mcpServers": {
    "android_graph": {
      "command": "android-graph",
      "args": ["mcp", "serve", "--repo", "/path/to/android-app"]
    }
  }
}
```

### Codex CLI (`~/.codex/config.toml` or trusted-project `.codex/config.toml`)

```toml
[mcp_servers.android_graph]
command = "android-graph"
args = ["mcp", "serve", "--repo", "/path/to/android-app"]
```

(Project-scoped `.codex/config.toml` is loaded only for trusted projects; see the [Codex MCP docs](https://developers.openai.com/codex/mcp/).)

For stdio clients using a `mcpServers` JSON format with a custom DB location (such as Antigravity), append `"--db", "/path/to/graph.db"` to `args`; omit `--db` to reuse the default per-user cache database created by `index`.

> **Deferred MCP discovery:** In our 28-task Codex pilot, passive disclosure of `mcp__android_graph` (with attachment state unverified in-session) produced `0/28` recorded graph calls. A separate workflow that listed all six tools, instructed deferred-tool discovery, and prescribed graph-first inspection recorded calls on `28/28` tasks; both arms passed `26/28` tasks, while graph-first runs used `+55.5%` more tokens and `+19.9%` more accumulated completion duration. The experiment cannot isolate the effect of naming tools. Consider listing relevant tool names in `AGENTS.md` / `CLAUDE.md` for architecture questions without requiring graph-first execution.

---

## Benchmarks

> **Environment & Revision Disclosure:** Apple M4 Max (16 physical / 16 logical cores, `48.0 GiB` RAM, macOS `27.3` `arm64`, `rustc 1.100.1`, Python `3.15.3`, bundled SQLite target `3.55.0`). **`os_cache_control: unpurged`**, **`cache_residency: unknown_unverified`**. Measured on an earlier pre-release development snapshot (recorded as `bb91f32` in the verbatim result JSON files, prior to pre-release hardening, the rename from `android-graph-mcp` to `android-graph`, and squashing development history into the initial public commit); the harness recorded a prebuilt binary hash (`unknown_prebuilt_binary`) rather than building from source. See [`benchmarks/README.md`](./benchmarks/README.md) for binary size/hash, full distributions, and wire-mode results.

### Indexing, Incremental Re-Index, Storage & Memory

Randomized balanced blocks (`seed=20261228`, 1 warmup + 5 measured blocks) with matched same-tree controls. Five mutation scenarios were measured (`manifest`, `kt_di`, `gradle`, `pr_diff_5_files`, and `single_file_kt_comment_edit`); all five beat both same-tree controls in **5/5 blocks across all 3 corpora** (`150` paired comparisons total). Memory columns report the **median of 3 runs** via `/usr/bin/time -l` (bytes verified).

| Corpus (Commit) | Files | Nodes / Edges | `fresh_normal` med | `existing_noop` med | `manifest` edit (vs fresh / rebuild) | `kt_di` edit (vs fresh / rebuild) | `gradle` edit (vs fresh / rebuild) | `pr_diff_5_files` (vs fresh / rebuild) | DB Size (Vac) | Median Peak RSS / Footprint (3 runs, `fresh_normal`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `nowinandroid` (`2982e63cb691`) | 392 | 1,240 / 878 | 365.5 ms | 226.8 ms | 238.4 ms (`0.654×` / `0.614×`) | 307.6 ms (`0.844×` / `0.789×`) | 308.3 ms (`0.851×` / `0.794×`) | 311.8 ms (`0.858×` / `0.807×`) | 9.078 MiB (8.750) | 44.719 / 33.438 MiB |
| `thunderbird-android` (`fb74f0127de2`) | 4,090 | 3,585 / 3,155 | 2,865.6 ms | 1,736.3 ms | 1,791.2 ms (`0.630×` / `0.581×`) | 2,226.6 ms (`0.773×` / `0.704×`) | 2,200.3 ms (`0.771×` / `0.714×`) | 2,224.0 ms (`0.765×` / `0.710×`) | 42.648 MiB (42.098) | 181.812 / 155.157 MiB |
| `Signal-Android` (`c05596c69b6a`) | 7,221 | 489 / 496 | 2,394.3 ms | 1,300.7 ms | 1,318.1 ms (`0.550×` / `0.557×`) | 1,368.2 ms (`0.573×` / `0.578×`) | 1,367.1 ms (`0.573×` / `0.582×`) | 1,362.0 ms (`0.570×` / `0.578×`) | 32.070 MiB (31.906) | 232.000 / 204.172 MiB |

### Frontend Latencies (Representative Cases)

- Fresh-process `--version` (`n=20`): p50 `3.078 ms`. MCP handshake (`2025-06-18`, `n=5`): p50 `3.64–3.77 ms` across the 3 corpora.
- `projections-emit` standalone p50 (`n=5`, deterministic): `nowinandroid` `240.0–246.3 ms`; `thunderbird-android` `2,735.9–2,857.1 ms`; `Signal-Android` `5,571.7–5,837.3 ms` (`di_graph` discovers eligible files and emits `0 / 0` entities/rels on `Signal-Android`).
- `projections 0.13.0` CLI E2E on `nowinandroid` (`n=5`): `working-tree --no-cache` `1,029.2–1,070.8 ms`; `HEAD --no-cache` `1,340.0–1,395.1 ms`; `HEAD` cache-enabled after population `601.5–636.3 ms`.
- Persistent stdio MCP steady-state p50 (`n=30`; steady-state frames `2,170–19,373 B`, fresh-server first calls from `2,169 B`, all below `32,768 B`; `0 B` stderr). Workload class is noted because negative and empty-domain lookups avoid result work:

| Corpus | `module_blast_radius` MCP p50 | `find_di_binding` MCP p50 | `room_schema_diff` MCP p50 | `manifest_entrypoints` MCP p50 | `trace_dependency_path` MCP p50 | `graph_status` quick MCP / CLI p50 | `graph_status` (`verify=true`) MCP / CLI p50 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `nowinandroid` | 1.34 ms (pos) | 1.36 ms (pos) | 2.65 ms (diff) | 0.83 ms (page) | 1.34 ms (pos) | 42.30 / 48.95 ms (`1.2×`) | 125.58 / 134.16 ms (`1.1×`) |
| `thunderbird-android` | 2.76 ms (pos) | 6.15 ms (pos) | 0.67 ms (empty) | 1.12 ms (page) | 2.32 ms (pos) | 254.96 / 260.22 ms (`1.0×`) | 1,155.08 / 1,174.79 ms (`1.0×`) |
| `Signal-Android` | 1.28 ms (pos) | 0.71 ms (neg) | 0.65 ms (empty) | 1.59 ms (page) | 1.10 ms (pos) / 1.12 ms (neg) | 256.11 / 261.37 ms (`1.0×`) | 1,124.53 / 1,139.48 ms (`1.0×`) |

> **CLI vs MCP Freshness Confound:** Both CLI `query` and `mcp serve` reopen `QueryEngine::open` per call. On freshness-matched `graph_status` workloads, CLI/MCP is `1.0–1.2×`. Default non-`status` CLI `query` runs a `250 ms` quick freshness check (hitting the deadline on `176/176` calls on `thunderbird-android` and `Signal-Android`), driving the raw default CLI/MCP ratios of `19.0–405.0×` (the `405.0×` extreme is `Signal-Android` empty-domain `room_schema_diff`; positive lookups span `35.8–204.2×`).

Full results: [`benchmarks/README.md`](./benchmarks/README.md), [`benchmarks/results/indexing_results.json`](./benchmarks/results/indexing_results.json), and [`benchmarks/results/frontends_results.json`](./benchmarks/results/frontends_results.json).

---

## Controlled A/B Agent-Navigation Evaluation

Two separate paired A/B experiments (`112` total runs, never pooled) evaluated `codex-cli 0.179.0` (`gpt-6.3-astra`, `reasoning_effort=low`, `seed=20261228`, `--sandbox read-only`, `host_read_only_sandbox_exploratory`) on `28` raw-source-verified tasks (`nowinandroid`: `14`, `Signal-Android`: `14`) with the same prebuilt binary noted above. Execution windows and process topology differed: Experiment 1 ran two overlapping runner processes (`concurrency=1` each), while Experiment 2 ran one runner (`concurrency=2`). Task-specific JSON schemas exposed expected answer structure (so scores reflect navigation under structured scaffolding rather than unconstrained prose). Pre-indexing executed outside per-task durations and before both arms; OS page cache was unpurged and provider prefix cache was uncontrolled.

| Metric | Exp 2: `tool_catalog_disclosed` (56 runs, Active MCP) | Exp 1: `matched_disclosed` (56 runs, Passive Disclosed) |
|---|---|---|
| MCP Invoked (paired Treatment) | `28/28` (`37` calls: `36` ok, `1` error; `3/28` status-only, `25/28` architectural tool) | `0/28` (`0` calls; `mcp_attachment_state = "unknown"`) |
| Strict `exact_pass` (C / T / Δ) | `26/28` / `26/28` (`0.0 pp`; both=25, neither=1, T-only=1, C-only=1; McNemar `p=1.0000`) | `26/28` / `25/28` (`-3.6 pp`; both=25, neither=2, T-only=0, C-only=1) |
| Mean Assertion Score (C / T) | `98.5%` / `97.6%` | `98.5%` / `96.1%` |
| Rubric False Certainty — Overall (C / T) | `2/28` / `2/28` (`56/56` declared `established`) | `2/28` / `3/28` |
| Rubric False Certainty — Trap (C / T) | `1/6` / `0/6` | `1/6` / `1/6` |
| Total Tokens (C / T) | `1,115,399` / `1,734,220` (`+618,821`, `+55.5%`; higher `28/28`, paired med Δ `+26,634.5`, cached = `97.0%` of delta) | med `38,512` / `38,452` |
| Accumulated Completion Duration (C / T) | `362.69 s` / `434.84 s` (`+72.15 s`, `+19.9%`; slower `23/28`, paired med Δ `+2.78 s`) | med `12.67 s` / `12.32 s` |
| Shell Calls (C / T) | `55` / `51` (`-7.3%`; `0/28` eliminated shell calls) | `52` / `54` |

**Scope & caveats:**
- Experiment 2 compares two prescribed navigation workflows (shell-guided vs graph-first + source cross-check), not isolated MCP attachment. With 2 discordant pairs across 2 repositories (one stochastic run per arm), it cannot establish equivalence, non-inferiority, calibration gains, or isolated causal effects.
- Both Exp 2 discordant tasks involved contract/allowlist edges rather than architectural misunderstanding: `NIA-04` (C won: `@Binds` annotation line `27`/`32` vs `fun` line `28`/`33`, while Treatment explicitly caveated the exact method lines) and `SIG-11` (T won: Control cited a genuine seventh `SQLiteOpenHelper` subclass outside the grader's `app/src/main/java/` allowlist; both arms reported `0` Room DBs/schemas).
- `codex-cli 0.179.0` hard-enables `tool_search_always_defer_mcp_tools = true`; Exp 2 Treatment recorded `28` standalone tool wrappers (`0` in Control). Wrapper names and positions were not retained in JSONL, so while consistent with deferred discovery, discovery's exact share of the `+55.5%` token delta cannot be isolated from extra operations, prompts, schemas, and tool outputs.

Full reports and artifacts: [`evals/SUMMARY.md`](./evals/SUMMARY.md), [`evals/report.html`](./evals/report.html) (zero-CDN inline SVG), [`evals/results/engaged_all28_audit.md`](./evals/results/engaged_all28_audit.md), [`evals/results/nowinandroid_audit.md`](./evals/results/nowinandroid_audit.md), and [`evals/results/signal_audit.md`](./evals/results/signal_audit.md).

---

## Current Limitations

- **Pre-release benchmark & eval data**: Benchmarks and evals were collected on an earlier pre-release snapshot (prior to final hardening and the rename to `android-graph`) and only on macOS arm64.
- **Platform support**: Standalone `SafeFsReader` symlink-safe traversal targets Unix (`openat`/`O_NOFOLLOW`); non-Unix standalone access returns `UnsupportedPlatform`.
- **Coarse invalidation**: Whole-file `facts_hash` causes Kotlin/Java edits **that change extracted facts** to republish all 4 domains (comment-only edits on `thunderbird-android` and `Signal-Android` republished `[]`, while `nowinandroid`'s comment edit republished all 4); `manifest`-only edits republish only `manifest` while still running `gradle::resolve` in memory.
- **Analysis gaps**: Convention-plugin / dynamic Gradle DSL, Java DI binding extraction, source-only Room schema reconstruction without exported JSON, merged-manifest simulation, `android:protectionLevel` extraction/diffs, and external Maven coordinate trace nodes.
- **Frontend gaps**: CLI `query room-diff` is intentionally unpaginated; MCP reopens `QueryEngine::open` per call and exposes no per-call freshness flag on architectural queries.

Potential future directions (not implemented in v1) include narrower per-domain `facts_hash` invalidation, persistent read-handle reuse in MCP, optional freshness flags on architectural MCP tools, and Linux/multi-run/eager-discovery evaluations.

---

## Verification & Repository Layout

```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

When neither `PROJECTIONS_BIN` nor a `projections` executable on `PATH` is available, external-runner tests in `projections_cli_e2e` return early and count as passing unless `ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E=1` is set. To enforce external `projections 0.13.0` and corpus E2E checks:

```sh
ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E=1 \
PROJECTIONS_BIN=/path/to/projections \
ANDROID_GRAPH_CORPUS_DIR=/path/to/corpora \
cargo test --locked -p android-graph --test projections_cli_e2e
```

```text
crates/analysis/           Pure Gradle, Room, Manifest, and DI extractors + domain models
crates/store/              STRICT SQLite WAL schema, incremental digest, diff, query engine
crates/android-graph/      CLI binary, SafeFsReader, indexer, MCP server, projections-emit
projections-pack/          6 githubnext/projections v0 definitions, rules, and comparators
docs/ANDROID_SETUP.md      Copy-pasteable Android repository setup cookbook
docs/CONVENTIONS.md        Closed set of 6 commit, versioning, ADR, security, and review conventions
docs/adr/                  Architecture Decision Records capturing closed v1 invariants
examples/nowinandroid/     Real CLI, snapshot, and PR #2142 diff outputs on nowinandroid
benchmarks/                Reproducible indexing & frontend latency harnesses + JSON results
evals/                     28-task paired A/B harness, audits, SUMMARY.md, zero-CDN report.html
```

---

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([`LICENSE-APACHE`](./LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](./LICENSE-MIT))

at your option.
