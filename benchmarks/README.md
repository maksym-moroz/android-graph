# `android-graph` Benchmarks (`v0.2.0`)

Reproducible, confound-aware benchmark suite covering **indexing & incremental re-index** ([`bench_indexing.py`](./bench_indexing.py) -> [`results/indexing_results.json`](./results/indexing_results.json), schema v3) and **frontend latencies** ([`bench_frontends.py`](./bench_frontends.py) -> [`results/frontends_results.json`](./results/frontends_results.json), schema v3) across three pinned public Android OSS repositories.

> **Host Load Disclosure**: Background system load was elevated during this run (`bench_indexing.py`: load avg `9.05 -> 22.81`; `bench_frontends.py`: `22.81 -> 4.56`). The end-of-suite `nowinandroid/room_schema` drift probe fell from `750.0 ms` to `351.7 ms` (`0.469×`) as host load dropped. Treat absolute latencies as upper-bound single-host measurements, and prefer paired ratios within each block.

## Environment & Cache Disclosure

- **Hardware / OS**: Apple M4 Max (16 physical / 16 logical cores), 48.0 GiB RAM, macOS 27.3 (`Darwin 27.3.0`, `arm64`).
- **Toolchain**: `rustc 1.101.0 (4fe83d837 2026-12-22) (Homebrew)`, Python `3.15.3`, `git version 2.98.0`, declared `Cargo.toml` bundled SQLite target `3.55.0` (Python `sqlite3` `3.55.0`).
- **Binary**: `android-graph 0.2.0` (`31,219,200 B` / `29.773 MiB`; SHA-256 `034372f7dbfdd306f88bb69017b17c42afaf0755feee2d2fc295b390b8c1058b`), built from commit `7acff20` (`release` profile). Post-build `strip` on a temporary release copy yields `26,706,096 B` (`25.469 MiB`, −14.5%); `[profile.dist]` uses `lto = "thin"` + `strip = "symbols"`, which is not identical to stripping a standard release binary.
- **Projections CLI**: `projections 0.13.0` (`56,107,056 B`; SHA-256 `051399b94a5329407b0d4288542b74ca1f9d21894de1cae370b9342a7a0aeeff`).
- **OS Cache Control**: `os_cache_control: unpurged`, `cache_residency: unknown_unverified`. Unprivileged macOS cannot flush the unified OS page cache (`sudo purge` required).
- **RSS Unit Verification**: `bench_indexing.py` empirically verifies `/usr/bin/time -l` (**bytes**, lifetime process HWM) via a 64 MiB page-touched probe; `bench_frontends.py` verifies both `/usr/bin/time -l` (**bytes**) and `ps -o rss=` (**KiB**, point-in-time resident set size).
- **Clean-Room Hygiene**: Zero machine-specific absolute paths appear in `bench_frontends.py`, `frontends_results.json`, `indexing_results.json`, or this document.

### Pinned Corpora

| Corpus | Commit | Date | Indexed Files | Nodes | Edges | Unresolved Diagnostics |
|---|---|---|---:|---:|---:|---:|
| `nowinandroid` | `2982e63cb691` | 2026-10-20 | 392 | 1,240 | 878 | 238 (238 warning) |
| `thunderbird-android` | `fb74f0127de2` | 2026-12-18 | 4,075 | 3,585 | 3,153 | 678 (16 info, 662 warning) |
| `Signal-Android` | `c05596c69b6a` | 2026-12-18 | 7,206 | 489 | 496 | 110 (110 warning) |

*(Compared to pre-release `0.1.0`, `thunderbird-android` and `Signal-Android` each index 15 fewer excluded/stale files, and `thunderbird-android` `di_graph` reflects Koin visibility/projection fixes in PRs `#9`–`#10`: `1,915` entities / `1,980` relationships vs `3,117` / `2,168`.)*

## Reproduction

Harnesses require macOS `/usr/bin/time -l` memory fields (Linux reruns require harness adaptation):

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
| `nowinandroid` | 611.8 ms (571.1–660.5) | 358.1 ms | 677.4 ms | 392.1 ms (0.623× / 0.555×) | 587.1 ms (1.000× / 0.930×) | 590.5 ms (1.029× / 1.005×) | 524.8 ms (0.964× / 0.900×) |
| `thunderbird-android` | 2,900.8 ms (2,843.3–4,607.0) | 1,923.1 ms | 3,109.7 ms | 1,982.6 ms (0.655× / 0.630×) | 2,309.2 ms (0.780× / 0.754×) | 2,429.8 ms (0.843× / 0.755×) | 2,255.5 ms (0.782× / 0.729×) |
| `Signal-Android` | 2,420.7 ms (2,408.5–2,719.5) | 1,377.3 ms | 2,392.2 ms | 1,374.4 ms (0.563× / 0.548×) | 1,431.5 ms (0.583× / 0.597×) | 1,442.7 ms (0.590× / 0.605×) | 1,508.4 ms (0.622× / 0.592×) |

Incremental scenarios beat matched same-tree controls in **137/150 paired block comparisons** across all 3 corpora.

### Storage & Peak Memory (`/usr/bin/time -l`, bytes verified, median of 3 repeats)

| Corpus | Main DB Size | Post-exit WAL / SHM | Vacuum Copy | `fresh_normal` med peak RSS / footprint | `existing_noop` med peak RSS / footprint | `pr_diff_5_files` med peak RSS / footprint |
|---|---:|---:|---:|---:|---:|---:|
| `nowinandroid` | 9.727 MiB | 0 B / 32,768 B | 9.426 MiB | 46.344 / 35.016 MiB | 22.297 / 15.922 MiB | 40.344 / 30.282 MiB |
| `thunderbird-android` | 39.062 MiB | 0 B / 32,768 B | 38.516 MiB | 175.375 / 148.954 MiB | 86.031 / 79.782 MiB | 145.828 / 119.969 MiB |
| `Signal-Android` | 32.246 MiB | 0 B / 32,768 B | 32.098 MiB | 230.984 / 201.422 MiB | 142.250 / 136.079 MiB | 156.125 / 148.094 MiB |

- **Trailing comment stability (`v0.2.0`)**: `single_file_kt_comment_edit` now republishes `[]` across all 3 corpora (`nowinandroid` -> `[]`, `thunderbird-android` -> `[]`, `Signal-Android` -> `[]`) — `nowinandroid` previously republished all 4 domains on `0.1.0`.
- **Caveat (Domain invalidation)**: `manifest`-only edits republish only `['manifest']` (though `gradle::resolve` still runs in memory). Semantic Kotlin/Java edits hash whole-file `facts_hash` including `facts.gradle`, republishing all 4 domains.
- **Caveat (SQLite sidecars)**: After explicit WAL `TRUNCATE` checkpoint, both `-wal` and `-shm` disappear on all 3 corpora; opening a WAL-mode DB read-only recreates zero-byte `-wal` and 32 KiB `-shm`.

---

## 2. Fresh-Process Baseline (`frontends_results.json`, schema v3)

`android-graph --version` (1 warmup discarded + `n=20`, OS cache unpurged):

| Min | p50 | Mean | p95 | p99 | Max |
|---:|---:|---:|---:|---:|---:|
| 5.624 ms | 6.178 ms | 6.282 ms | 6.901 ms | 7.179 ms | 7.248 ms |

End-of-suite reference drift probe (`nowinandroid/room_schema`, raw SHA-256 matched early run): early p50 `749.984 ms` vs end-of-suite p50 `351.731 ms` (`-398.254 ms`, `0.469×`, total suite duration `709.77 s`; host load avg `22.81 -> 4.56`).

---

## 3. `projections-emit` Stateless Subprocess Latency

| Corpus | Case | Exit | First Run | p50 (min–max) | Output Bytes | Entities / Rels | Max RSS / Footprint (med) |
|---|---|---:|---:|---:|---:|---:|---:|
| `nowinandroid` | `modules_exploration` | 0 | 587.1 ms | 711.9 ms (600.5–937.0) | 198,208 B | 36 / 123 | 23.2 / 14.2 MiB |
| `nowinandroid` | `modules_strict_expected_failure` | 1 | 553.1 ms | 839.9 ms (492.5–1,000.0) | 3,958 B | — | 22.1 / 13.1 MiB |
| `nowinandroid` | `room_schema` | 0 | 558.6 ms | 750.0 ms (455.6–1,051.1) | 57,593 B | 38 / 45 | 21.9 / 12.8 MiB |
| `nowinandroid` | `manifest` | 0 | 588.0 ms | 711.9 ms (548.1–997.7) | 35,273 B | 49 / 24 | 21.4 / 12.4 MiB |
| `nowinandroid` | `di_strict_expected_failure` | 1 | 672.7 ms | 743.0 ms (580.2–857.5) | 581 B | — | 24.0 / 15.0 MiB |
| `nowinandroid` | `di_graph` | 0 | 686.0 ms | 771.2 ms (464.3–959.3) | 948,249 B | 396 / 362 | 28.9 / 19.9 MiB |
| `thunderbird-android` | `modules_exploration` | 0 | 4,513.7 ms | 4,106.0 ms (3,371.5–4,580.1) | 594,513 B | 152 / 695 | 70.1 / 61.8 MiB |
| `thunderbird-android` | `manifest` | 0 | 4,852.4 ms | 3,389.6 ms (3,368.1–4,590.0) | 152,880 B | 141 / 121 | 66.5 / 58.2 MiB |
| `thunderbird-android` | `di_graph` | 0 | 5,739.5 ms | 3,963.9 ms (3,462.4–4,422.3) | 4,463,649 B | 1,915 / 1,980 | 117.2 / 85.0 MiB |
| `Signal-Android` | `modules_exploration` | 0 | 6,226.0 ms | 6,215.0 ms (6,098.4–7,471.1) | 176,781 B | 63 / 248 | 108.5 / 91.7 MiB |
| `Signal-Android` | `manifest` | 0 | 6,471.7 ms | 6,300.4 ms (6,172.9–7,265.0) | 451,598 B | 417 / 418 | 110.7 / 91.6 MiB |
| `Signal-Android` | `di_graph` | 0 | 6,997.2 ms | 6,514.0 ms (6,114.5–6,608.0) | 8,695 B | 0 / 0 | 123.1 / 96.3 MiB |

### Wire-Mode (`--projections-stdin --contract 1`) vs Standalone `--repo` (`nowinandroid`, `n=5`)

| Case | Standalone p50 | Prepared `stdin` p50 | Paired `stdin - standalone` med (faster/total) | Paired Ratio med | Single-Use E2E Wire p50 |
|---|---:|---:|---:|---:|---:|
| `room_schema` | 365.8 ms | 280.7 ms | -81.2 ms (5/5) | 0.777× | 273.3 ms |
| `manifest` | 361.7 ms | 282.1 ms | -79.6 ms (5/5) | 0.780× | 270.9 ms |
| `modules_exploration` | 351.6 ms | 275.5 ms | -82.8 ms (5/5) | 0.763× | 276.8 ms |

Shared-inventory 3-projection batch (`1× ls-files` + `3× stdin` + reads vs `3× standalone`): **799.7 ms** vs **1017.4 ms** (paired delta **-217.5 ms**, ratio **0.786×**, faster **5/5**).

### Real `projections 0.13.0` CLI End-to-End (`nowinandroid` disposable copy, `n=5`)

| Projection | `working-tree --no-cache` p50 | `HEAD --no-cache` p50 | `HEAD` cache-enabled after population p50 | Observed Digest (prefix) |
|---|---:|---:|---:|---|
| `android-room-schema` | 1,093.0 ms | 1,403.9 ms | 633.8 ms | `2cb21f08ab98` |
| `android-manifest` | 1,101.0 ms | 1,402.3 ms | 633.3 ms | `2c810417a078` |
| `android-gradle-modules-exploration` | 1,141.0 ms | 1,437.5 ms | 650.1 ms | `1e8d5d0fa037` |

---

## 4. Persistent Stdio MCP (`mcp serve`) vs Default Cold CLI `query`

> **Important Confound Disclosure**: Both default CLI `query` and `mcp serve` reopen `QueryEngine::open(...)` on every call. The large ratio on non-`graph_status` tools reflects shipping default freshness contracts: CLI `query` runs `assess_same_snapshot_freshness` (`250 ms` quick budget) on every non-status subcommand, whereas non-`graph_status` MCP tools skip per-call freshness. On `thunderbird-android` and `Signal-Android`, non-status CLI calls hit the quick freshness deadline on **0 calls across 11 cases**. On matched-freshness `graph_status` workloads, the ratio is **~1.0–1.2×**.

- **Handshake** (`spawn -> initialize + notification flush`, `n=5`, `protocolVersion: "2025-06-18"`): `3.57 ms` (`nowinandroid`), `3.62 ms` (`thunderbird-android`), `4.23 ms` (`Signal-Android`).

| Corpus | Case (`workload_class`) | Fresh-Server 1st Answer | MCP p50 / p95 / p99 (decoded) | Wire Bytes (steady-state) | Default CLI p50 | Ratio (CLI/MCP) | Freshness Matched? |
|---|---|---:|---:|---:|---:|---:|---|
| `nowinandroid` | `module_blast_radius` (`positive_lookup`) | 6.00 ms | 1.53 / 1.98 / 2.12 ms | 3,140–3,141 B | 48.63 ms | 31.8× | No |
| `nowinandroid` | `find_di_binding` (`positive_lookup`) | 5.83 ms | 1.40 / 1.90 / 1.90 ms | 5,540–5,541 B | 48.41 ms | 34.7× | No |
| `nowinandroid` | `room_schema_diff` (`structural_comparison`) | 7.25 ms | 2.65 / 3.24 / 3.31 ms | 5,576–5,577 B | 49.87 ms | 18.8× | No |
| `nowinandroid` | `manifest_entrypoints` (`paginated_enumeration`) | 5.56 ms | 0.86 / 1.29 / 1.36 ms | 4,148–4,149 B | 47.88 ms | 55.6× | No |
| `nowinandroid` | `trace_dependency_path` (`positive_path`) | 5.68 ms | 1.45 / 1.95 / 2.19 ms | 3,476–3,477 B | 48.43 ms | 33.5× | No |
| `nowinandroid` | `graph_status_quick` (`freshness_check`) | 47.81 ms | 42.60 / 43.75 / 44.39 ms | 3,374–3,375 B | 47.48 ms | 1.1× | **Yes** |
| `nowinandroid` | `graph_status_verify` (`freshness_check`) | 134.34 ms | 126.39 / 130.13 / 130.55 ms | 3,284–3,285 B | 134.04 ms | 1.1× | **Yes** |
| `thunderbird-android` | `module_blast_radius` (`positive_lookup`) | 7.14 ms | 3.18 / 4.05 / 4.20 ms | 3,292–3,293 B | 263.14 ms | 82.8× | No |
| `thunderbird-android` | `find_di_binding` (`positive_lookup`) | 10.10 ms | 6.47 / 7.19 / 7.81 ms | 10,680–10,681 B | 265.86 ms | 41.1× | No |
| `thunderbird-android` | `room_schema_diff` (`empty_domain`) | 5.43 ms | 0.76 / 1.54 / 1.69 ms | 2,176–2,177 B | 260.45 ms | 344.0× | No |
| `thunderbird-android` | `manifest_entrypoints` (`paginated_enumeration`) | 5.08 ms | 1.16 / 2.28 / 5.04 ms | 14,670–14,671 B | 260.90 ms | 225.0× | No |
| `thunderbird-android` | `trace_dependency_path` (`positive_path`) | 6.95 ms | 2.76 / 3.32 / 3.43 ms | 3,590–3,591 B | 262.47 ms | 95.0× | No |
| `thunderbird-android` | `graph_status_quick` (`freshness_check`) | 259.89 ms | 255.17 / 256.04 / 256.19 ms | 3,766–3,767 B | 260.52 ms | 1.0× | **Yes** |
| `thunderbird-android` | `graph_status_verify` (`freshness_check`) | 1167.16 ms | 1187.77 / 1254.40 / 1304.22 ms | 3,716–3,717 B | 1,195.64 ms | 1.0× | **Yes** |
| `Signal-Android` | `module_blast_radius` (`positive_lookup`) | 8.13 ms | 1.47 / 2.30 / 2.42 ms | 3,282–3,283 B | 263.07 ms | 178.4× | No |
| `Signal-Android` | `find_di_binding` (`negative_lookup`) | 5.53 ms | 0.77 / 1.65 / 1.90 ms | 2,846–2,847 B | 262.54 ms | 341.1× | No |
| `Signal-Android` | `room_schema_diff` (`empty_domain`) | 4.92 ms | 0.72 / 1.32 / 1.76 ms | 2,178–2,179 B | 262.10 ms | 364.9× | No |
| `Signal-Android` | `manifest_entrypoints` (`paginated_enumeration`) | 6.12 ms | 1.79 / 2.51 / 3.01 ms | 19,328–19,329 B | 263.12 ms | 147.2× | No |
| `Signal-Android` | `trace_dependency_path_negative` (`negative_path`) | 6.29 ms | 1.29 / 2.22 / 2.42 ms | 2,422–2,423 B | 262.76 ms | 204.3× | No |
| `Signal-Android` | `trace_dependency_path_positive` (`positive_path`) | 6.19 ms | 1.33 / 2.28 / 2.52 ms | 3,484–3,485 B | 262.93 ms | 197.7× | No |
| `Signal-Android` | `graph_status_quick` (`freshness_check`) | 261.29 ms | 256.63 / 257.42 / 257.54 ms | 3,370–3,371 B | 262.16 ms | 1.0× | **Yes** |
| `Signal-Android` | `graph_status_verify` (`freshness_check`) | 1139.60 ms | 1146.93 / 1222.13 / 1243.59 ms | 3,320–3,321 B | 1,195.82 ms | 1.0× | **Yes** |

- `Signal-Android` `manifest_entrypoints` page-2 cursor probe: `15` items, disjoint (`True`), CLI `--cursor` parity (`True`), max wire frame `18,669 B`, `p50 = 1.472 ms`.
- Every MCP `tools/call` response frame stays well below the `32,768 B` limit (`2,176–19,329 B` steady-state).
