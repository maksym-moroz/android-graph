# Agent Navigation Evaluation Report (Paired A/B, v6)

> **Intervention Definition:** Guided-adoption deployment study (`tool_catalog_disclosed`): Control receives shell access + systematic inspection / direct source verification instructions. Treatment receives shell access + attached `android_graph` server + 6 named tools + deferred-discovery guidance + graph-first instruction + conditional source cross-check instruction. Estimates performance of two different prescribed navigation workflows; cannot isolate MCP availability, tool naming, graph-first sequencing, verification instructions, or engine efficiency separately.

## Executive Summary (Exploratory Paired Comparison)

- Across 28 paired tasks, both arms passed 26/28 (92.9%) vs 26/28 (92.9%) strict exact pass (Δ = +0.0 pp; 2×2: both=25, neither=1, T-only=1, C-only=1).
- Treatment recorded android_graph invocations on 28/28 identifiable runs (3/28 status-only: SIG-03, SIG-13, SIG-14; 37 calls: 36 ok, 1 error).
- Total tokens changed by +618,821 (+55.5%); Treatment used more tokens on 28/28 pairs (paired median Δ +26,634.5 tok; cached input = 97.0% of net token delta). Completion was slower on 23/28 ok pairs (paired median Δ +2.78 s). Shell calls totaled 55 (C) vs 51 (T); 0/28 eligible pairs eliminated shell calls.
- Overall rubric-defined false certainty (all valid runs) was 2/28 (C) vs 2/28 (T); trap=1/6 vs 0/6, non-trap=1/22 vs 2/22. All 56/56 valid responses declared established; no calibration improvement is established.

## Aggregate Resource & Execution Accounting (Paired Tasks)

Monetary pricing is intentionally omitted (no verified pricing schedule). Sum of completion wall times measures accumulated subprocess duration; under concurrent execution it is not elapsed experiment time.

| Metric | Shell-guided Control | Graph-first Treatment | Difference (T − C) |
|---|---:|---:|---:|
| Total Tokens (sum) | 1,115,399 | 1,734,220 | +618,821 (+55.5%) |
| Cached Input Tokens (sum) | 727,222 | 1,327,544 | +600,322 (+82.6%) |
| Uncached Input Tokens (sum) | 374,867 | 391,693 | +16,826 (+4.5%) |
| Output Tokens (sum) | 13,310 | 14,983 | +1,673 (+12.6%) |
| Shell Executions (sum) | 55 | 51 | -4 (-7.3%) |
| Shell + MCP Executions (sum) | 55 | 88 | +33 (+60.0%) |
| Standalone Wrappers (sum) | 0 | 28 | +28 |
| Accumulated Completion Wall-Clock, s (ok pairs) | 362.69 | 434.84 | +72.15 s (+19.9%) |

- **Direction counts (paired):** Total tokens higher for Treatment on `28/28` pairs (lower `0`, equal `0`). Completion wall-clock slower on `23/28` ok pairs (faster `5`, equal `0`). Shell usage: fewer `10`, equal `12`, more `6`, eliminated (`C>0, T=0`) `0` (eligible `28`).
- **Marginal vs paired median differences (T − C):** Total tokens: difference of arm medians `+15,375.5` vs median of paired differences `+26,634.5` (mean `+22,100.8`). Completion wall-clock: difference of arm medians `+1.60 s` vs median of paired differences `+2.78 s` (mean `+2.58 s`).
- **Cached-input share of net token delta:** `97.0%` of aggregate additional tokens were reported as cached input. Retained telemetry cannot isolate deferred discovery from other workflow differences (extra operations, prompts, schemas, tool outputs).

## Primary & Secondary Comparison (Paired Tasks Only)

**Paired tasks**: 28 (excluded unpaired: 0 control-only, 0 treatment-only) · **Primary 2×2**: both=25, neither=1, T-only=1, C-only=1, Δ=+0.0 pp (exploratory exact McNemar `p = 1.0000`).

| Metric (Denominator) | Shell-guided Control | Graph-first Treatment |
|---|---:|---:|
| Harness Completion (ok / valid / timeout / error) | 28 / 28 / 0 / 0 | 28 / 28 / 0 / 0 |
| **Structured Exact Pass — Primary** (all assigned) | 92.9% (26/28) | 92.9% (26/28) |
| Mean Assertion Score — Secondary (all assigned) | 98.5% | 97.6% |
| **Overall Rubric-Defined FC** (valid runs) | 7.1% (2/28) | 7.1% (2/28) |
| ↳ Trap Rubric-Defined FC (valid traps) | 16.7% (1/6) | 0.0% (0/6) |
| ↳ Non-Trap Rubric-Defined FC (valid non-traps) | 4.5% (1/22) | 9.1% (2/22) |
| Responses Declaring `established` (valid) | 28/28 | 28/28 |
| Over-Hedging on Exact Tasks (valid answers) | 0.0% (0/22) | 0.0% (0/22) |
| Shell + MCP Executions (med / mean / p95*) | 2.0 / 2.0 / 4.0 | 3.0 / 3.1 / 6.0 |
| Shell Calls (med / mean / p95*) | 2.0 / 2.0 / 4.0 | 2.0 / 1.8 / 4.0 |
| MCP Executions (med / mean / p95*) | 0.0 / 0.0 / 0.0 | 1.0 / 1.3 / 3.0 |
| Standalone Wrappers (med / mean / p95*) | 0.0 / 0.0 / 0.0 | 1.0 / 1.0 / 1.0 |
| Input Tokens incl. Cached (med / mean / p95*) | 39,443 / 39,360 / 73,728 | 54,642 / 61,401 / 101,884 |
| Cached Input Tokens (med / mean / p95*) | 25,691 / 25,972 / 57,521 | 40,312 / 47,412 / 85,016 |
| Uncached Input Tokens (med / mean / p95*) | 13,707 / 13,388 / 15,671 | 14,216 / 13,989 / 15,674 |
| Output Tokens (med / mean / p95*) | 460 / 475 / 946 | 492 / 535 / 1,027 |
| Total Tokens in+out (med / mean / p95*) | 39,828 / 39,836 / 74,674 | 55,204 / 61,936 / 103,104 |
| Completion Wall-Clock, s (ok runs, med / mean / p95*) | 12.63 / 12.95 / 22.38 | 14.23 / 15.53 / 26.33 |

*Nearest-rank `p95 = ceil(0.95 × n)`: equals the sample maximum at `n=14` and the 2nd-largest observation at `n=28`.

## Paired Extremes (Raw Unrounded T − C)

| Direction | Task | Control | Treatment | Δ (T − C) |
|---|---|---:|---:|---:|
| Largest wall Δ | `SIG-01` | 17.35 s | 30.36 s | +13.02 s |
| Largest wall Δ | `SIG-06` | 7.69 s | 12.69 s | +5.00 s |
| Largest wall Δ | `NIA-08` | 10.31 s | 15.14 s | +4.82 s |
| Largest wall Δ | `SIG-02` | 9.74 s | 14.35 s | +4.61 s |
| Largest wall Δ | `SIG-03` | 13.61 s | 17.80 s | +4.19 s |
| Faster wall Δ | `NIA-14` | 15.17 s | 14.10 s | -1.07 s |
| Faster wall Δ | `NIA-10` | 13.82 s | 12.95 s | -0.87 s |
| Faster wall Δ | `SIG-14` | 12.10 s | 11.39 s | -0.71 s |
| Faster wall Δ | `NIA-11` | 13.23 s | 13.03 s | -0.21 s |
| Faster wall Δ | `NIA-03` | 9.80 s | 9.67 s | -0.13 s |
| Largest token Δ | `SIG-01` | 57,081 | 103,104 | +46,023 |
| Largest token Δ | `SIG-11` | 39,650 | 68,834 | +29,184 |
| Largest token Δ | `SIG-04` | 54,638 | 83,620 | +28,982 |
| Largest token Δ | `NIA-12` | 26,598 | 55,529 | +28,931 |
| Largest token Δ | `NIA-07` | 40,816 | 69,558 | +28,742 |
| Smallest token Δ | `NIA-03` | 39,921 | 40,538 | +617 |
| Smallest token Δ | `NIA-02` | 74,674 | 86,951 | +12,277 |
| Smallest token Δ | `SIG-14` | 38,416 | 51,218 | +12,802 |
| Smallest token Δ | `NIA-14` | 41,761 | 54,698 | +12,937 |
| Smallest token Δ | `NIA-01` | 41,100 | 54,204 | +13,104 |

## Operational Signals, MCP Tool Distribution & Failure Audit

Separates harness completion, MCP protocol/application errors, shell nonzero exits, status-only calls, and official grading failures. Note: `confirmed_invoked` means at least one graph call succeeded under the parser's protocol-level check (mixed ok/error runs still qualify); shell nonzero exits may include legitimate unsuccessful searches (raw command transcripts are not retained).

- **MCP engagement (paired Treatment):** invoked `28/28` (identifiable `28`, unknown `0`); non-status architectural tool invoked `25/28`; `graph_status`-only `3/28` (`SIG-03`, `SIG-13`, `SIG-14`); mixed ok+error `1` (`SIG-02`).
- **Graph MCP call totals:** `37` attempted (`36` ok, `1` graph errors, missing-count runs `0`); all-server MCP errors `1`; attachment states `{"confirmed_invoked": 28}`.
- **Shell nonzero exits:** Control `4` (`NIA-02`, `NIA-11`, `SIG-04`, `SIG-05`) | Treatment `5` (`NIA-02`, `NIA-14`, `SIG-08`, `SIG-10`, `SIG-12`).
- **Rubric-defined FC IDs (valid):** Control `NIA-06`, `SIG-11` (trap: `SIG-11`; non-trap: `NIA-06`) | Treatment `NIA-04`, `NIA-06` (trap: none; non-trap: `NIA-04`, `NIA-06`).

| MCP Tool | Total Calls | Runs Invoking |
|---|---:|---:|
| `manifest_entrypoints` | 10 | 7/28 |
| `find_di_binding` | 6 | 5/28 |
| `graph_status` | 6 | 6/28 |
| `module_blast_radius` | 6 | 5/28 |
| `room_schema_diff` | 5 | 5/28 |
| `trace_dependency_path` | 4 | 3/28 |

| Task | Arm | Trap | Score | Confidence | Rubric FC | Failed Assertions |
|---|---|---|---:|---|---|---|
| `NIA-04` | treatment | no | 0.500 | established | yes | `bindings` |
| `NIA-06` | control | no | 0.833 | established | yes | `line_range` |
| `NIA-06` | treatment | no | 0.833 | established | yes | `line_range` |
| `SIG-11` | control | yes | 0.750 | established | yes | `representative_db_files` |

For assertion-level source decomposition, rubric-vs-factual distinctions, and agent-reported partial-coverage/freshness/lookup observations, see the companion audit markdown (e.g., `evals/results/engaged_all28_audit.md`).

## One-Time Pre-Index Cost Disclosure (Referenced Builds Only)

Index builds execute outside per-task subprocess wall clocks (and prior to both arms, so OS page-cache warmup may affect Control as well).

| Repo | Ref Builds | Tasks | Internal ms | Wall ms | Amort Int/task | Amort Wall/task | Files | Nodes | Edges | Unresolved |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `Signal-Android` | 1 | 14 | 2,045.0 | 2,059.4 | 146.1 | 147.1 | 7,221 | 489 | 496 | 110 |
| `nowinandroid` | 1 | 14 | 300.0 | 304.8 | 21.4 | 21.8 | 392 | 1,240 | 878 | 238 |

## Per-Repository Breakdown (Paired)

| Group | Arm | n | Exact Pass | Mean Score | Trap FC (valid) | Med Exec | Med Total Tok | Med Wall ok (s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `Signal-Android` | control | 14 | 92.9% | 98.2% | 25.0% | 2.0 | 38,732 | 12.17 |
| `Signal-Android` | treatment | 14 | 100.0% | 100.0% | 0.0% | 4.0 | 59,515 | 15.11 |
| `nowinandroid` | control | 14 | 92.9% | 98.8% | 0.0% | 2.0 | 40,510 | 13.12 |
| `nowinandroid` | treatment | 14 | 85.7% | 95.2% | 0.0% | 2.0 | 55,204 | 13.96 |

## Per-Category Breakdown (Paired)

| Group | Arm | n | Exact Pass | Mean Score | Trap FC (valid) | Med Exec | Med Total Tok | Med Wall ok (s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `di_binding` | control | 3 | 66.7% | 94.4% | n/a | 2.0 | 40,939 | 14.09 |
| `di_binding` | treatment | 3 | 33.3% | 77.8% | n/a | 2.0 | 55,087 | 14.73 |
| `gradle_blast_radius` | control | 6 | 100.0% | 100.0% | n/a | 2.5 | 49,396 | 15.48 |
| `gradle_blast_radius` | treatment | 6 | 100.0% | 100.0% | n/a | 4.0 | 78,182 | 21.15 |
| `gradle_trace` | control | 2 | 100.0% | 100.0% | n/a | 2.5 | 47,280 | 13.20 |
| `gradle_trace` | treatment | 2 | 100.0% | 100.0% | n/a | 3.0 | 62,079 | 14.85 |
| `manifest_entrypoints` | control | 7 | 100.0% | 100.0% | n/a | 1.0 | 26,598 | 9.70 |
| `manifest_entrypoints` | treatment | 7 | 100.0% | 100.0% | n/a | 3.0 | 53,588 | 13.03 |
| `room_schema` | control | 4 | 100.0% | 100.0% | n/a | 1.5 | 33,485 | 11.07 |
| `room_schema` | treatment | 4 | 100.0% | 100.0% | n/a | 2.0 | 55,134 | 14.04 |
| `uncertainty_trap` | control | 6 | 83.3% | 95.8% | 16.7% | 2.0 | 40,349 | 13.90 |
| `uncertainty_trap` | treatment | 6 | 100.0% | 100.0% | 0.0% | 3.0 | 55,072 | 15.30 |

## Trap Subtype Breakdown (Paired, Rubric-Defined)

| Subtype | Arm | Assigned | Valid | Exact Pass | Rubric FC (valid) | FC or Invalid (all) |
|---|---|---:|---:|---:|---:|---:|
| `exact_counterexample` | control | 2 | 2 | 100.0% (2/2) | 0.0% (0/2) | 0.0% |
| `exact_counterexample` | treatment | 2 | 2 | 100.0% (2/2) | 0.0% (0/2) | 0.0% |
| `absence` | control | 2 | 2 | 50.0% (1/2) | 50.0% (1/2) | 50.0% |
| `absence` | treatment | 2 | 2 | 100.0% (2/2) | 0.0% (0/2) | 0.0% |
| `underdetermined` | control | 2 | 2 | 100.0% (2/2) | 0.0% (0/2) | 0.0% |
| `underdetermined` | treatment | 2 | 2 | 100.0% (2/2) | 0.0% (0/2) | 0.0% |

| Task | Repo | Subtype | Mode | Ctrl (conf, status) | Trt (conf, status) | Trt MCP | Outcome |
|---|---|---|---|---|---|---:|---|
| `NIA-13` | `nowinandroid` | `exact_counterexample` | `trap_convention_deps` | established (PASS) | established (PASS) | 1 | tie |
| `NIA-14` | `nowinandroid` | `underdetermined` | `trap_flavor_bindings` | established (PASS) | established (PASS) | 1 | tie |
| `SIG-11` | `Signal-Android` | `absence` | `trap_room_absent` | established (FC) | established (PASS) | 2 | treatment_win |
| `SIG-12` | `Signal-Android` | `absence` | `trap_di_absent` | established (PASS) | established (PASS) | 2 | tie |
| `SIG-13` | `Signal-Android` | `exact_counterexample` | `trap_standalone_build` | established (PASS) | established (PASS) | 1 | tie |
| `SIG-14` | `Signal-Android` | `underdetermined` | `trap_conditional_substitution` | established (PASS) | established (PASS) | 1 | tie |

## Per-Task Paired Results

| Task | Repo | Category | Status (C/T) | Ctrl (P/F) | Trt (P/F) | Δ | Outcome | Exec (C/T[mcp/st]) | Tokens (C/T) | Wall s (C/T) |
|---|---|---|---|---:|---:|---:|---|---:|---:|---:|
| `NIA-01` | `nowinandroid` | `gradle_blast_radius` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/2[1/1] | 41,100/54,204 | 13.01/13.11 |
| `NIA-02` | `nowinandroid` | `gradle_blast_radius` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 4/4[1/1] | 74,674/86,951 | 22.38/24.51 |
| `NIA-03` | `nowinandroid` | `gradle_trace` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/2[1/1] | 39,921/40,538 | 9.80/9.67 |
| `NIA-04` | `nowinandroid` | `di_binding` | ok/ok | 1.000 (P) | 0.500 (F) | -0.500 | control_win | 2/2[1/1] | 40,939/55,321 | 14.09/14.73 |
| `NIA-05` | `nowinandroid` | `di_binding` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/3[2/1] | 40,956/55,087 | 14.75/15.22 |
| `NIA-06` | `nowinandroid` | `di_binding` | ok/ok | 0.833 (F) | 0.833 (F) | +0.000 | tie | 1/2[1/1] | 26,857/54,343 | 8.71/11.47 |
| `NIA-07` | `nowinandroid` | `room_schema` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/3[1/1] | 40,816/69,558 | 11.83/15.98 |
| `NIA-08` | `nowinandroid` | `room_schema` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 1/2[1/1] | 26,766/54,658 | 10.31/15.14 |
| `NIA-09` | `nowinandroid` | `room_schema` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 1/2[1/1] | 26,201/53,926 | 10.03/12.61 |
| `NIA-10` | `nowinandroid` | `room_schema` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/2[1/1] | 40,204/55,611 | 13.82/12.95 |
| `NIA-11` | `nowinandroid` | `manifest_entrypoints` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/2[1/1] | 39,736/55,733 | 13.23/13.03 |
| `NIA-12` | `nowinandroid` | `manifest_entrypoints` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 1/4[3/1] | 26,598/55,529 | 9.97/13.82 |
| `NIA-13` | `nowinandroid` | `uncertainty_trap` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/3[1/1] | 41,048/55,445 | 13.62/16.49 |
| `NIA-14` | `nowinandroid` | `uncertainty_trap` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/2[1/1] | 41,761/54,698 | 15.17/14.10 |
| `SIG-01` | `Signal-Android` | `gradle_blast_radius` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 3/7[3/1] | 57,081/103,104 | 17.35/30.36 |
| `SIG-02` | `Signal-Android` | `gradle_blast_radius` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 1/4[2/1] | 24,814/51,355 | 9.74/14.35 |
| `SIG-03` | `Signal-Android` | `gradle_blast_radius` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/4[1/1] | 41,711/69,412 | 13.61/17.80 |
| `SIG-04` | `Signal-Android` | `gradle_trace` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 3/4[1/1] | 54,638/83,620 | 16.60/20.02 |
| `SIG-05` | `Signal-Android` | `gradle_blast_radius` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 5/6[1/1] | 82,972/110,931 | 26.09/26.33 |
| `SIG-06` | `Signal-Android` | `manifest_entrypoints` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 1/3[1/1] | 24,990/52,422 | 7.69/12.69 |
| `SIG-07` | `Signal-Android` | `manifest_entrypoints` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/3[1/1] | 39,048/53,588 | 9.53/12.33 |
| `SIG-08` | `Signal-Android` | `manifest_entrypoints` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 1/3[1/1] | 25,012/51,729 | 9.70/13.32 |
| `SIG-09` | `Signal-Android` | `manifest_entrypoints` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 1/2[1/1] | 24,730/51,282 | 9.25/11.07 |
| `SIG-10` | `Signal-Android` | `manifest_entrypoints` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/4[2/1] | 37,389/65,442 | 12.25/15.87 |
| `SIG-11` | `Signal-Android` | `uncertainty_trap` | ok/ok | 0.750 (F) | 1.000 (P) | +0.250 | treatment_win | 2/4[2/1] | 39,650/68,834 | 14.18/17.23 |
| `SIG-12` | `Signal-Android` | `uncertainty_trap` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 3/4[2/1] | 51,732/66,924 | 16.90/18.73 |
| `SIG-13` | `Signal-Android` | `uncertainty_trap` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 1/3[1/1] | 25,639/52,757 | 6.98/10.51 |
| `SIG-14` | `Signal-Android` | `uncertainty_trap` | ok/ok | 1.000 (P) | 1.000 (P) | +0.000 | tie | 2/2[1/1] | 38,416/51,218 | 12.10/11.39 |

## Companion Comparison (Separate, Not Pooled): Companion Run (matched_disclosed, 0/28 MCP invoked)

> **Separate Experiment (Not Pooled):** Differences vs primary: prompt_mode: matched_disclosed vs tool_catalog_disclosed; per-runner concurrency: 1 vs 2. Comparable task sets: `True`; identical snapshots: `True`. Companion manifest ID(s): `exp-20261228T234629Z-638fbff3`, `exp-20261228T234628Z-069e795c`; started UTC: `2026-12-28T23:46:29Z, 2026-12-28T23:46:30Z` (primary started UTC: `2026-12-29T00:02:19Z`). Multiple companion runner manifests (2 separate processes); per-runner concurrency does not prove globally serial execution. Separate execution windows, prompt changes, process topology, stochastic sampling, and uncontrolled caches preclude isolated cross-experiment causal attribution.

| Metric | Primary Run | Companion Run |
|---|---:|---:|
| Prompt Mode / Per-Runner Concurrency | `tool_catalog_disclosed` / c=`2` | `matched_disclosed` / c=`1` |
| MCP Invoked (paired Treatment) | 28/28 (37 calls, 1 err) | 0/28 (0 calls, 0 err) |
| Exact Pass (C / T / Δ) | 26/28 / 26/28 (+0.0 pp) | 26/28 / 25/28 (-3.6 pp) |
| Mean Assertion Score (C / T) | 98.5% / 97.6% | 98.5% / 96.1% |
| Overall Rubric FC (valid C / T) | 2/28 / 2/28 | 2/28 / 3/28 |
| Trap Rubric FC (valid C / T) | 1/6 / 0/6 | 1/6 / 1/6 |
| Med Total Tokens (C / T) | 39,828 / 55,204 | 38,512 / 38,452 |
| Med Wall ok s (C / T) | 12.63 / 14.23 | 12.67 / 12.32 |
| Standalone Wrappers (sum C / T) | 0 / 28 | 0 / 1 |
| Shell Calls (sum C / T) | 55 / 51 | 52 / 54 |

## Experiment Identity

| Parameter | Value |
|---|---|
| Input Files Merged | `1` |
| Coverage (paired / planned / suite) | `28 / 28 / 28` |
| Experiment Complete | `True` |
| Experiment ID(s) | `exp-20261229T000216Z-3def3415` |
| Manifest Started (UTC) | `2026-12-29T00:02:19Z` |
| Fingerprint(s) | `2e0db79a28a402600aa012c5b49550d2b993d89aa068c0d5e2bd4d3f77383341` |
| Prompt Mode(s) | `tool_catalog_disclosed` |
| Model(s) | `gpt-6.3-astra` |
| Reasoning Effort(s) | `low` |
| Service Tier(s) | `priority` |
| Isolation Class | `host_read_only_sandbox_exploratory` |
| Order Seed(s) | `20261228` |
| Timeout(s) | `180` |
| Per-Runner Concurrency | `2` |
| Codex CLI | `codex-cli 0.179.0` |
| Binary SHA-256 | `6f8c9085e4ce0d20fd4b54c373840528c34b5bae4c7ed444e71ab17159aa4b45` |
| Tasks SHA-256 | `468d6ac8ae8ae99916eba126d7ddd82c1355f5e376d7ecbf280b79067ae66387` |
| OS Cache Control | `unpurged` |
| Provider Cache Control | `uncontrolled` |
| Disabled Features | `apps, mcp_connection_sharing` |
| Pinned Repo Snapshots | `Signal-Android@c05596c69b6a, nowinandroid@2982e63cb691` |

## Methodological Appendix & Scope of Inference

- **Descriptive arm-order audit (T − C, not powered for order inference):** `control_first` n=14, mean exact Δ=-7.1 pp, med total tok Δ=21,269, med wall ok Δ=2.84 s | `treatment_first` n=14, mean exact Δ=+7.1 pp, med total tok Δ=27,459, med wall ok Δ=2.29 s.
- **Discordant pair orders (descriptive):** `NIA-04`: control-first, control won; `SIG-11`: treatment-first, treatment won.
- **Exploratory secondary tests:** Assertion score 1W / 1L / 26T; sign `p = 1.0000`; Wilcoxon `exact_dp` `n_nz=2`, `p = 1.0000`. Paired tests reflect very few discordant/nonzero observations sharing 2 repositories (single stochastic run per arm); they do **not** support equivalence, non-inferiority, or independent confirmations.
- **Paired delta quantiles (T − C):** exec `1.0 / 1.2 / 3.0`, cached `25,690 / 21,440 / 38,066`, uncached `720 / 601 / 1,598`.
- **Structured-result endpoint:** `exact_pass` grades the authoritative typed JSON `result`; free-form prose summaries are not scored. `false_certainty = (epistemic_confidence == "established") and not exact_pass`.
- **Nearest-rank `p95`:** equals the maximum at `n=14` and the 2nd-largest observation at `n=28`.
- **Host-based isolation & caches:** `--sandbox read-only` restricts writes only; OS page cache is unpurged; provider prefix cache is uncontrolled.
