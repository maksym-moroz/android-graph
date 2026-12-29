# `android-graph` Benchmarks

> *Note:* Recorded results in `results/*.json` were captured on an earlier pre-release development snapshot (before final hardening, the rename from `android-graph-mcp` to `android-graph`, and squashing development history into the initial public commit) and are preserved verbatim.

Reproducible, confound-aware benchmark suite covering **indexing & incremental re-index** ([`bench_indexing.py`](./bench_indexing.py) -> [`results/indexing_results.json`](./results/indexing_results.json), schema v3) and **frontend latencies** ([`bench_frontends.py`](./bench_frontends.py) -> [`results/frontends_results.json`](./results/frontends_results.json), schema v3) across three pinned public Android OSS repositories.

## Environment & Cache Disclosure

- **Hardware / OS**: Apple M4 Max (16 physical / 16 logical cores), 48.0 GiB RAM, macOS 27.3 (`Darwin 27.3.0`, `arm64`).
- **Toolchain**: `rustc 1.100.1 (20ddd0171 2026-11-25) (Homebrew)`, Python `3.15.3`, `git version 2.98.0`, declared `Cargo.toml` bundled SQLite target `3.55.0` (Python `sqlite3` `3.55.0`).
- **Binary**: `android-graph-mcp 0.1.0` (`31,266,096 B` / `29.818 MiB`; SHA-256 `6f8c9085e4ce0d20fd4b54c373840528c34b5bae4c7ed444e71ab17159aa4b45`). Both verbatim JSON result files record pre-release development commit `bb91f326c7dc3769ac5f16b8195e9d2e1b5639a1` (prior to pre-release hardening, the rename to `android-graph`, and squashing development history into the initial public commit). Neither harness compiles the binary; build provenance beyond path/hash is unknown. Post-build `strip` on a temporary release copy yields `26,637,888 B` (`25.404 MiB`, −14.8%); `[profile.dist]` uses `lto = "thin"` + `strip = "symbols"`, which is not identical to stripping a standard release binary.
- **OS Cache Control**: `os_cache_control: unpurged`, `cache_residency: unknown_unverified`. Unprivileged macOS cannot flush the unified OS page cache (`sudo purge` required). First-run and fresh-process timings are reported separately from warmed steady-state distributions, but filesystem cache residency remains unverified.
- **RSS Unit Verification**:
  - `bench_indexing.py` empirically verifies `/usr/bin/time -l` (`max_rss_bytes`, `peak_memory_footprint_bytes`: **bytes**, lifetime process HWM) via a 64 MiB page-touched probe.
  - `bench_frontends.py` empirically verifies **both** `/usr/bin/time -l` (**bytes**) and `ps -o rss= -p <pid>` (**KiB**, point-in-time resident set size converted to MiB; not comparable to lifetime HWM).
- **Clean-Room Hygiene**: Zero machine-specific absolute paths appear in `bench_frontends.py`, `frontends_results.json`, `indexing_results.json`, or this document; repositories are referenced by logical label only.

### Pinned Corpora

| Corpus | Commit | Date | Indexed Files | Nodes | Edges | Unresolved Diagnostics |
|---|---|---|---:|---:|---:|---:|
| `nowinandroid` | `2982e63cb691` | 2026-10-20 | 392 | 1,240 | 878 | 238 (238 warning) |
| `thunderbird-android` | `fb74f0127de2` | 2026-12-18 | 4,090 | 3,585 | 3,155 | 676 (16 info, 660 warning) |
| `Signal-Android` | `c05596c69b6a` | 2026-12-18 | 7,221 | 489 | 496 | 110 (110 warning) |

## Reproduction

Harnesses require macOS `/usr/bin/time -l` memory fields (Linux reruns require harness adaptation). Write to fresh output paths unless intentionally regenerating the checked-in artifacts:

```sh
cargo build --release --locked

python3 benchmarks/bench_indexing.py \
    --bin ./target/release/android-graph \
    --corpus-dir "$ANDROID_GRAPH_CORPUS_DIR" \
    --output /tmp/android-graph-indexing-results.json

python3 benchmarks/bench_frontends.py \
    --bin ./target/release/android-graph \
    --corpus-dir "$ANDROID_GRAPH_CORPUS_DIR" \
    --projections-bin "$PROJECTIONS_BIN" \
    --output /tmp/android-graph-frontends-results.json
```

---

## 1. Indexing, Incremental Re-Index, Storage & Memory (`indexing_results.json`, schema v3)

Randomized balanced blocks (`seed=20261228`, 1 warmup block + 5 measured blocks) on Git-isolated, index-refreshed disposable copies. Every mutation scenario includes matched absent-DB (`__fresh`) and existing-DB `--full` (`__rebuild`) controls on the exact same mutated tree.

| Corpus | `fresh_normal` med (min–max) | `existing_noop` med | `existing_full_rebuild` med | `manifest` edit (vs same-tree fresh / rebuild) | `kt_di` edit (vs same-tree fresh / rebuild) | `gradle` edit (vs same-tree fresh / rebuild) | `pr_diff_5_files` (vs same-tree fresh / rebuild) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `nowinandroid` | 365.5 ms (360.4–367.2) | 226.8 ms | 387.5 ms | 238.4 ms (0.654× / 0.614×) | 307.6 ms (0.844× / 0.789×) | 308.3 ms (0.851× / 0.794×) | 311.8 ms (0.858× / 0.807×) |
| `thunderbird-android` | 2,865.6 ms (2,863.8–2,930.7) | 1,736.3 ms | 3,076.8 ms | 1,791.2 ms (0.630× / 0.581×) | 2,226.6 ms (0.773× / 0.704×) | 2,200.3 ms (0.771× / 0.714×) | 2,224.0 ms (0.765× / 0.710×) |
| `Signal-Android` | 2,394.3 ms (2,380.1–2,402.8) | 1,300.7 ms | 2,362.1 ms | 1,318.1 ms (0.550× / 0.557×) | 1,368.2 ms (0.573× / 0.578×) | 1,367.1 ms (0.573× / 0.582×) | 1,362.0 ms (0.570× / 0.578×) |

Every incremental scenario (including `single_file_kt_comment_edit`) beat both matched same-tree controls in **5/5 blocks across all 3 corpora** (150 paired control comparisons total).

### Storage & Peak Memory (`/usr/bin/time -l`, bytes verified, median of 3 repeats)

| Corpus | Main DB Size | Post-exit WAL / SHM | Vacuum Copy | `fresh_normal` med peak RSS / footprint | `existing_noop` med peak RSS / footprint | `pr_diff_5_files` med peak RSS / footprint |
|---|---:|---:|---:|---:|---:|---:|
| `nowinandroid` | 9.078 MiB | 0 B / 32,768 B | 8.750 MiB | 44.719 / 33.438 MiB | 21.547 / 15.172 MiB | 39.000 / 29.016 MiB |
| `thunderbird-android` | 42.648 MiB | 0 B / 32,768 B | 42.098 MiB | 181.812 / 155.157 MiB | 85.219 / 79.016 MiB | 152.328 / 126.704 MiB |
| `Signal-Android` | 32.070 MiB | 0 B / 32,768 B | 31.906 MiB | 232.000 / 204.172 MiB | 141.531 / 135.375 MiB | 155.781 / 147.829 MiB |

- **Caveat (SQLite sidecars)**: After explicit WAL `TRUNCATE` checkpoint, both `-wal` and `-shm` disappear on all 3 corpora; opening a WAL-mode DB read-only recreates zero-byte `-wal` and 32 KiB `-shm`.
- **Caveat (Git stat cache)**: Copied `.git/index` files inflate `git --no-optional-locks status --porcelain`. Refreshing the disposable copy's index removed most (not all) overhead; a residual `1.120–1.287×` gap vs original repos remains.
- **Caveat (Domain invalidation)**: `manifest`-only edits republish only `['manifest']` (though `gradle::resolve` still runs in memory). Kotlin/Java edits that change extracted facts hash whole-file `facts_hash` including `facts.gradle`, republishing all 4 domains. On `nowinandroid`, a trailing comment edit republished all 4 domains; on `thunderbird-android` and `Signal-Android`, it republished `[]`.

---

## 2. Fresh-Process Baseline (`frontends_results.json`, schema v3)

`android-graph --version` (1 warmup discarded + `n=20`, OS cache unpurged):

| Min | p50 | Mean | p95 | p99 | Max |
|---:|---:|---:|---:|---:|---:|
| 2.760 ms | 3.078 ms | 3.104 ms | 3.508 ms | 3.730 ms | 3.785 ms |

End-of-suite reference drift probe (`nowinandroid/room_schema`, raw SHA-256 matched early run): early p50 `239.969 ms` vs end-of-suite p50 `252.370 ms` (`+12.401 ms`, `1.052×`, total suite duration `611.31 s`; host load avg `2.664 -> 4.060`).

---

## 3. `projections-emit` Stateless Subprocess Latency

1 separate first-run + 1 warmup block + 5 randomized balanced blocks (`n=5`, with block-level timestamps and load averages) + 3 dedicated `/usr/bin/time -l` RSS runs. Every run verified exit code, `protocolVersion == 0`, and both sorted-JSON and raw-byte SHA-256 determinism (`all_runs_deterministic_verified: true`); successful extractions additionally verified schema, presence, and exact counts, while expected failures verified the structured failure summary.

| Corpus | Case | Exit | First Run | p50 (min–max) | Output Bytes | Entities / Rels | Max RSS / Footprint (med) |
|---|---|---:|---:|---:|---:|---:|---:|
| `nowinandroid` | `modules_exploration` | 0 | 242.5 ms | 241.0 ms (239.1–274.1) | 189,434 B | 36 / 123 | 21.7 / 12.9 MiB |
| `nowinandroid` | `modules_strict_expected_failure` | 1 | 235.4 ms | 240.9 ms (236.9–262.9) | 3,976 B | — | 20.9 / 12.0 MiB |
| `nowinandroid` | `room_schema` | 0 | 237.4 ms | 240.0 ms (238.8–269.6) | 57,593 B | 38 / 45 | 21.1 / 12.1 MiB |
| `nowinandroid` | `manifest` | 0 | 235.8 ms | 240.4 ms (237.8–248.8) | 35,273 B | 49 / 24 | 20.4 / 11.5 MiB |
| `nowinandroid` | `di_strict_expected_failure` | 1 | 242.0 ms | 243.8 ms (240.6–247.4) | 581 B | — | 23.3 / 14.4 MiB |
| `nowinandroid` | `di_graph` | 0 | 243.1 ms | 246.3 ms (244.2–266.4) | 915,246 B | 396 / 362 | 27.9 / 18.9 MiB |
| `thunderbird-android` | `modules_exploration` | 0 | 2,616.0 ms | 2,735.9 ms (2,592.2–2,753.5) | 545,264 B | 152 / 695 | 67.2 / 59.0 MiB |
| `thunderbird-android` | `manifest` | 0 | 2,562.8 ms | 2,749.7 ms (2,585.5–2,923.4) | 152,880 B | 141 / 121 | 63.3 / 55.0 MiB |
| `thunderbird-android` | `di_graph` | 0 | 2,674.8 ms | 2,857.1 ms (2,692.2–2,920.6) | 6,596,983 B | 3,117 / 2,168 | 129.9 / 94.7 MiB |
| `Signal-Android` | `modules_exploration` | 0 | 5,743.3 ms | 5,571.7 ms (5,489.9–5,916.5) | 158,423 B | 63 / 248 | 102.8 / 93.3 MiB |
| `Signal-Android` | `manifest` | 0 | 5,488.7 ms | 5,837.3 ms (5,496.9–6,120.4) | 451,598 B | 417 / 418 | 106.3 / 94.5 MiB |
| `Signal-Android` | `di_graph` (`empty_supported_di_discovery_result`) | 0 | 5,531.8 ms | 5,802.3 ms (5,548.5–6,172.7) | 8,695 B | 0 / 0 | 117.1 / 94.0 MiB |

- `modules_strict_expected_failure` runs common extraction before rejecting (`240.9 ms` vs `241.0 ms` exploration) — not early-termination fail-fast.
- `di_strict_expected_failure` rejects ambiguous duplicate registrations instead of silently picking last-registration-wins.
- `Signal-Android` `di_graph` discovers eligible files and follows supported declared references while emitting `0 / 0` entities/relationships (`8,695 B`).

### Wire-Mode (`--projections-stdin --contract 1`) vs Standalone `--repo` (`nowinandroid`, `n=5`)

Real tracked-file inventory via `git --no-optional-locks ls-files -z` (`715` entries, tracked inventory listing `9.261 ms` excluding JSON encoding/write, `dirty: false`). Output matches standalone sorted-JSON hash across all 3 cases (`result.file` is 1 byte shorter due to omitted trailing newline). All single-use and shared-batch outputs verified against per-case raw reference hashes with zero unexpected stdout.

| Case | Standalone p50 | Prepared `stdin` p50 | Paired `stdin - standalone` med (faster/total) | Paired Ratio med | Single-Use E2E Wire p50 (`ls-files` + req + emit + read) |
|---|---:|---:|---:|---:|---:|
| `room_schema` | 256.8 ms | 223.1 ms | -34.9 ms (5/5) | 0.866× | 227.3 ms |
| `manifest` | 251.5 ms | 222.9 ms | -28.6 ms (5/5) | 0.886× | 229.8 ms |
| `modules_exploration` | 253.5 ms | 222.0 ms | -30.5 ms (5/5) | 0.879× | 226.8 ms |

Shared-inventory 3-projection batch (`1× ls-files` + `3× stdin` + reads vs `3× standalone`): **669.4 ms** vs **766.4 ms** (paired delta **-97.1 ms**, ratio **0.873×**, faster **5/5**).

### Real `projections 0.13.0` CLI End-to-End (`nowinandroid` disposable copy, `n=5`)

Git-isolated, index-refreshed copy (`git update-index -q --refresh` checked `rc=0`) with isolated `HOME`/`XDG_CACHE_HOME` and verified `PATH` resolution to the benchmarked binary. In a **separate untimed wrapper diagnostic** (different cache directory), **all 3 projections** showed the identical invocation pattern:
- `working-tree`: `--no-cache` -> `1`, first cache-enabled -> `1`, repeat cache-enabled -> `1` extractor invocation (no extraction reuse observed).
- `HEAD --definition-revision working-tree`: `--no-cache` -> `1`, first cache-enabled -> `1`, repeat cache-enabled -> `0` extractor invocations.

| Projection | `working-tree --no-cache` p50 | `HEAD --no-cache` p50 | `HEAD` cache-enabled after population p50 | Observed Digest (prefix) |
|---|---:|---:|---:|---|
| `android-room-schema` | 1,029.2 ms | 1,340.0 ms | 622.9 ms | `2cb21f08ab98` |
| `android-manifest` | 1,055.3 ms | 1,373.4 ms | 601.5 ms | `2c810417a078` |
| `android-gradle-modules-exploration` | 1,070.8 ms | 1,395.1 ms | 636.3 ms | `c21daf349dc1` |

Every run verified `format == "projections.extraction"`, `version == 0`, strict 64-hex `digest`, and independent sorted-JSON hash of `extraction`. Note: the timed `HEAD` cache-enabled speedup (~2.15–2.28× ratio of medians vs `HEAD --no-cache`) is consistent with persistent reuse verified in the separate diagnostic; the timed unwrapped binary itself does not emit hit/miss counters.

---

## 4. Persistent Stdio MCP (`mcp serve`) vs Default Cold CLI `query`

2 alternating independent sessions per corpus (Session 0: MCP -> CLI; Session 1: CLI -> MCP), `15` randomized balanced blocks per session for MCP (`n=30` total), `8` per session for CLI (`n=16` total). **Full domain semantic projection parity** (including snapshot `meta.identity`, Room `skipped_versions_preview`/`skipped_versions_total`, and documented MCP `provenance`/`confidence` normalization) verified on **every measured MCP and CLI response**, plus fresh-server calls. Zero stderr bytes (`0 B`) across all spawned MCP processes.

> **Important Confound Disclosure**: **BOTH** default CLI `query` and `mcp serve` reopen `QueryEngine::open(...)` on every call (`execute_tool_call` in `crates/android-graph/src/mcp/tools.rs:568`). The large ratio on non-`graph_status` tools is **not** persistent SQLite caching — it reflects shipping default contracts: CLI `query` unconditionally runs `assess_same_snapshot_freshness` (`250 ms` quick budget) on every **non-status** query subcommand (`crates/android-graph/src/query_cli.rs`), whereas non-`graph_status` MCP tools skip per-call freshness. Every measured non-status CLI invocation on `thunderbird-android` and `Signal-Android` reached the quick freshness deadline, covering **176/176 calls across 11 cases** (16/16 timeouts per case). On matched-freshness `graph_status` workloads, the ratio is **1.01–1.16×**.

- **Handshake** (`spawn -> initialize response + notification flush`, `n=5`, `310 B`, `protocolVersion: "2025-06-18"`): `3.64 ms` (`nowinandroid`), `3.69 ms` (`thunderbird-android`), `3.77 ms` (`Signal-Android`).
- **Process RSS (`ps -o rss=`, KiB verified, point-in-time)**: `nowinandroid`: idle5 `5.56`, sessions `5.52->21.02` / `5.56->20.89` MiB; `thunderbird-android`: idle5 `5.55`, sessions `5.55->32.14` / `5.53->32.06` MiB; `Signal-Android`: idle5 `5.50`, sessions `5.53->38.31` / `5.52->38.08` MiB.

| Corpus | Case (`workload_class`) | Fresh-Server 1st Answer (`n=1` per case) | MCP p50 / p95 / p99 (decoded) | Wire Bytes (steady-state) | Default CLI p50 | Ratio (CLI/MCP) | Freshness Matched? |
|---|---|---:|---:|---:|---:|---:|---|
| `nowinandroid` | `module_blast_radius` (`positive_lookup`) | 5.86 ms | 1.34 / 2.05 / 5.52 ms | 3,144–3,145 B | 50.18 ms | 37.5× | No |
| `nowinandroid` | `find_di_binding` (`positive_lookup`) | 6.39 ms | 1.36 / 1.77 / 1.84 ms | 5,544–5,545 B | 48.76 ms | 35.8× | No |
| `nowinandroid` | `room_schema_diff` (`structural_comparison`) | 6.96 ms | 2.65 / 3.03 / 3.07 ms | 5,580–5,581 B | 50.31 ms | 19.0× | No |
| `nowinandroid` | `manifest_entrypoints` (`paginated_enumeration`) | 5.23 ms | 0.83 / 1.37 / 1.63 ms | 4,152–4,153 B | 48.83 ms | 59.0× | No |
| `nowinandroid` | `trace_dependency_path` (`positive_path`) | 5.09 ms | 1.34 / 1.83 / 8.84 ms | 3,320–3,321 B | 49.56 ms | 36.9× | No |
| `nowinandroid` | `graph_status_quick` (`freshness_check`) | 46.81 ms | 42.30 / 43.71 / 45.64 ms | 3,378–3,379 B | 48.95 ms | 1.2× | **Yes** |
| `nowinandroid` | `graph_status_verify` (`freshness_check`) | 146.77 ms | 125.58 / 128.87 / 130.39 ms | 3,288–3,289 B | 134.16 ms | 1.1× | **Yes** |
| `thunderbird-android` | `module_blast_radius` (`positive_lookup`) | 6.61 ms | 2.76 / 3.53 / 3.77 ms | 3,286–3,287 B | 262.25 ms | 94.9× | No |
| `thunderbird-android` | `find_di_binding` (`positive_lookup`) | 9.96 ms | 6.15 / 7.12 / 7.30 ms | 11,422–11,423 B | 265.55 ms | 43.1× | No |
| `thunderbird-android` | `room_schema_diff` (`empty_domain`) | 5.05 ms | 0.67 / 1.21 / 1.55 ms | 2,170–2,171 B | 260.20 ms | 389.4× | No |
| `thunderbird-android` | `manifest_entrypoints` (`paginated_enumeration`) | 5.17 ms | 1.12 / 1.96 / 2.18 ms | 14,664–14,665 B | 260.69 ms | 233.0× | No |
| `thunderbird-android` | `trace_dependency_path` (`positive_path`) | 6.37 ms | 2.32 / 2.90 / 3.28 ms | 3,410–3,411 B | 262.10 ms | 112.8× | No |
| `thunderbird-android` | `graph_status_quick` (`freshness_check`) | 258.92 ms | 254.96 / 255.87 / 256.09 ms | 3,676–3,677 B | 260.22 ms | 1.0× | **Yes** |
| `thunderbird-android` | `graph_status_verify` (`freshness_check`) | 1,160.82 ms | 1,155.08 / 1,165.29 / 1,225.52 ms | 3,626–3,627 B | 1,174.79 ms | 1.0× | **Yes** |
| `Signal-Android` | `module_blast_radius` (`positive_lookup`) | 5.51 ms | 1.28 / 1.98 / 2.26 ms | 3,306–3,307 B | 261.99 ms | 204.2× | No |
| `Signal-Android` | `find_di_binding` (`negative_lookup`) | 5.04 ms | 0.71 / 1.32 / 1.34 ms | 2,870–2,871 B | 261.57 ms | 367.9× | No |
| `Signal-Android` | `room_schema_diff` (`empty_domain`) | 4.58 ms | 0.65 / 1.19 / 1.63 ms | 2,202–2,203 B | 261.41 ms | 405.0× | No |
| `Signal-Android` | `manifest_entrypoints` (`paginated_enumeration`) | 5.74 ms | 1.59 / 2.11 / 2.21 ms | 19,372–19,373 B | 262.40 ms | 165.4× | No |
| `Signal-Android` | `trace_dependency_path_negative` (`negative_path`) | 5.49 ms | 1.12 / 1.74 / 2.15 ms | 2,446–2,447 B | 261.92 ms | 233.7× | No |
| `Signal-Android` | `trace_dependency_path_positive` (`positive_path`) | 5.30 ms | 1.10 / 2.06 / 2.41 ms | 3,352–3,353 B | 262.02 ms | 237.3× | No |
| `Signal-Android` | `graph_status_quick` (`freshness_check`) | 260.51 ms | 256.11 / 256.82 / 256.97 ms | 3,394–3,395 B | 261.37 ms | 1.0× | **Yes** |
| `Signal-Android` | `graph_status_verify` (`freshness_check`) | 1,169.19 ms | 1,124.53 / 1,131.34 / 1,133.33 ms | 3,344–3,345 B | 1,139.48 ms | 1.0× | **Yes** |

- `Signal-Android` `manifest_entrypoints` page-2 cursor probe (`n=10`): `15` items, disjoint from page 1 (`True`), CLI `--cursor` parity verified (`True`), max wire frame `18,713 B`, `p50 = 1.305 ms`.
- Every MCP `tools/call` response frame is well below the `32,768 B` limit: steady-state `2,170–19,373 B`; including fresh-server first calls `2,169–19,373 B`.

## Honest Caveats

- **Descriptive tail quantiles**: At `n=30`, linear-interpolated `p99` has a `74.0%` probability (under an illustrative IID assumption) of observing zero true ≥99th-percentile draws; treat `p95`/`p99` as descriptive only, not SLAs.
- **Negative / empty-domain ratios**: The largest default CLI/MCP ratio (`405.0×`) is an empty-domain lookup (`room_schema_diff` `no_exports`) paired with the CLI's 250 ms quick-freshness timeout. For `positive_lookup` cases, the default ratio is `35.8–204.2×`.
- **Single-machine pilot & telemetry scope**: All measurements come from one macOS arm64 host. Block-level timestamps and load averages are recorded for `projections-emit` standalone; other sections record block-level orders/timestamps or session-level load averages.
