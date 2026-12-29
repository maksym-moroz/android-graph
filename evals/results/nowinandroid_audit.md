# `nowinandroid` Paired A/B Evaluation Audit (`NIA-01`–`NIA-14`)

## Headline Finding: Zero Recorded MCP Invocations (Unverified Attachment & Exposure)

Across 14 paired tasks, Treatment recorded zero completed Android graph MCP tool calls (`mcp_tool_calls_android_graph = 0`), while differing from Control through both explicit graph-tool disclosure text (`evals/grader.py`) and MCP server configuration (`evals/run_eval.py`). Actual runtime attachment and model-visible tool availability were not independently verified. This batch measures observed outcomes under those assigned configurations and **cannot establish the accuracy, latency, or token effectiveness of executing graph queries**.

Crucially, this batch is **not** an A/A replicate or proven "null exposure" test: the two arms received different prompts (`"and static Android graph queries via mcp__android_graph"`) and different `codex exec` flags (`mcp_servers={}` vs `mcp_servers.android_graph.*`), which can affect reasoning, tool selection, output, and token accounting even when no completed MCP call is recorded.

### MCP Observation Chain & Telemetry Blind Spots

| Stage | Status | Basis |
|---|---|---|
| Standalone binary preflight | Verified | `preflight_mcp_tools()` ran `android-graph-mcp mcp serve` directly in a separate subprocess (`initialize` `2025-06-18` + `notifications/initialized` + `tools/list`, returning all 6 expected tools). Independent preflight duration is not persisted in the JSONL. |
| Treatment command configured | Verified | `build_codex_command()` passed `mcp_servers.android_graph.command` and `.args`; `telemetry["mcp_configured"]` is assigned solely as `(arm == "treatment")` (`evals/run_eval.py:601`). |
| Codex launches MCP process | Unknown | Not instrumented. |
| Client completes negotiation | Unknown | Not instrumented. |
| Client registers tools | Unknown | Not instrumented. |
| Model can discover tools | Unknown | Not instrumented. |
| Model attempts tool invocation | Unknown | `parse_codex_jsonl()` increments `mcp_tool_calls` only for `item.completed` with `item.type == "mcp_tool_call"`. |
| Recorded completed MCP calls | `0 / 14` | Confirmed in all 14 Treatment records. |

Additional telemetry caveats:
- **`mcp_attachment_state = "unknown"` is a derived fallback** on all 28 records (including Control): `"invoked"` if `mcp_tool_calls_android_graph > 0`, `"warning_observed"` if `mcp_startup_warnings > 0`, else `"unknown"`.
- **Zero startup warnings has narrow meaning:** `evals/run_eval.py` scans `stderr` for only three case-insensitive phrases (`MCP server startup failed`, `no compatible protocol version`, `failed to initialize MCP client`). Non-matching launch/permission errors, timeouts, transport closures, registration/tool-list failures, filtered config, or structured error events would not trigger that counter. (None of these is established as having occurred.)
- **Two different meanings of "unknown":** `grader.py` reports `runs_engagement_unknown = 0` (meaning all 14 Treatment records satisfied the grader's engagement-counting completeness criterion), while all 14 Treatment `mcp_attachment_state` values are `"unknown"` (meaning runtime attachment was unverified).
- **`telemetry_complete = true` is a heuristic, not proof of complete capture:** `evals/run_eval.py:442` checks only `stream_events_seen > 0 and turn_count > 0 and not open_turn and malformed_lines == 0`. Missing events, omitted event types, and incomplete tool histories cannot be excluded.
- Preflight verified a standalone subprocess, not the `codex exec` integration path under its reduced environment allowlist or any actual graph query execution.

---

## Run Configuration & Provenance

| Field | Value |
|---|---|
| Result artifact | `evals/results/nowinandroid.jsonl` (29 lines: 1 `run_metadata` + 28 run records) |
| Experiment ID | `exp-20261228T234629Z-638fbff3` |
| Schema / Grader | `schema_version = 6`, `grader_version = 6` |
| Experiment complete | `true`, `merge_warnings = []` |
| Repo / Pinned commit | `nowinandroid` @ `2982e63cb691ad49cd009aab43dc206fee6699c2` (`git_dirty = false`, `pinned_verified = true`, `715` Git-tracked files, `392` indexed files) |
| Model / Effort / Tier | `gpt-6.3-astra`, `reasoning_effort = low`, `service_tier = priority` |
| Runner / Disabled features | `codex-cli 0.179.0`, `--sandbox read-only`, `--disable apps`, `--disable mcp_connection_sharing` |
| Prompt mode / Seed / Concurrency | `matched_disclosed`, `seed = 20261228` (governs schedule randomization only, not model sampling), `concurrency = 1`, `timeout_s = 180` |
| Isolation classification | `host_read_only_sandbox_exploratory` |
| Cache control | OS page cache `unpurged`; provider prefix cache `uncontrolled` |
| Counterbalancing | `7` `control_first`, `7` `treatment_first` (each task run once in one order) |
| Binary | `android-graph-mcp 0.1.0` (`sha256:6f8c9085...4b45`) |
| Pre-index build (`0b5a020d381345cf`) | `fresh_full_build`: `322.0 ms` elapsed (`327.674 ms` wall), `392` indexed files, `1,240` nodes (`gradle: 263`, `room: 533`, `manifest: 48`, `di: 396`), `878` edges (`gradle: 341`, `room: 169`, `manifest: 6`, `di: 362`), `238` unresolved diagnostics, `9,519,104` bytes DB (`23.0 ms/task` amortized elapsed; `23.405 ms/task` wall) |
| Telemetry integrity | 28/28 `status = "ok"`, top-level `exit_code = 0`, `parse_error = null`, `telemetry_complete = true`, `usage_complete = true`, `malformed_event_lines = 0`, `ambiguous_wrapper_count = 0`, `unmatched_wrapper_count = 0`, `standalone_tool_calls = 0`, `cache_accounting_anomaly = false`, `turn_count = 1` |
| Narrow MCP contamination counters | `control_contaminated_runs = 0`, `treatment_unintended_server_runs = 0` |

Note: Index build (`322.0 ms` elapsed) and preflight occurred outside per-task Codex subprocess wall times. Zero completed graph-tool calls were recorded against the built index in this batch.

---

## Aggregate Results (Assigned Configurations: Control vs Treatment)

All metrics below use unmodified `evals/results/nowinandroid.jsonl` and official `evals/grader.py` outputs, supplemented by independently computed aggregates and paired differences (e.g., sums, percentage-point/relative deltas, overall/non-trap false-certainty splits, and marginal median differences). For token/latency deltas, **marginal median differences** (difference between arm medians) and **paired median differences** (median of per-task `T - C`) are distinguished explicitly because they can differ in sign.

| Metric | Control (`n=14`) | Treatment (`n=14`) | Delta (`T - C`) |
|---|---:|---:|---:|
| Exact pass | `13/14` (`92.86%`) | `12/14` (`85.71%`) | `-7.14 pp` (`-7.69%` rel.; `-1/14`) |
| Mean assertion score | `0.9881` | `0.9405` | `-0.0476` |
| Median assertion score | `1.0000` | `1.0000` | `0.0000` (paired med `0.0000`) |
| False certainty (overall) | `1/14` (`7.14%`, `NIA-06`) | `2/14` (`14.29%`, `NIA-02`, `NIA-06`) | `+1` (`+7.14 pp`) |
| False certainty (non-trap exact, `n=12`) | `1/12` (`8.33%`) | `2/12` (`16.67%`) | `+1` (`+8.33 pp`) |
| False certainty (traps, `n=2`) | `0/2` (`0.00%`) | `0/2` (`0.00%`) | `0` (`0.00 pp`) |
| False uncertainty (non-trap exact, `n=12`) | `0/12` (`0.00%`) | `0/12` (`0.00%`) | `0` (`0.00 pp`) |
| Recorded shell execution events (mean / med / sum) | `1.5714` / `2.0` / `22` | `1.5714` / `2.0` / `22` | `0.0` / `0.0` / `0` |
| Recorded MCP tool calls (mean / sum) | `0.0` / `0` | `0.0` / `0` | `0.0` / `0` |
| Input tokens (mean / med / sum) | `34,276.8` / `39,381.0` / `479,875` | `34,324.6` / `39,198.0` / `480,544` | mean `+47.8` (sum `+669`) |
| Cached input tokens (mean / med / sum) | `20,504.9` / `25,820.5` / `287,068` | `20,544.4` / `25,800.0` / `287,622` | mean `+39.6`, paired med `+46.0` (sum `+554`) |
| Uncached input tokens (mean / med / sum) | `13,771.9` / `13,750.5` / `192,807` | `13,780.1` / `13,810.0` / `192,922` | mean `+8.2`, paired med `+93.0` (sum `+115`) |
| Output tokens (mean / med / sum) | `446.1` / `466.0` / `6,245` | `451.6` / `469.0` / `6,322` | mean `+5.5` (sum `+77`) |
| Total tokens (mean / med / sum) | `34,722.9` / `39,890.0` / `486,120` | `34,776.1` / `39,731.0` / `486,866` | mean `+53.3`, marg. med `-159.0`, paired med `+183.0` (sum `+746`) |
| Wall-clock latency (mean / med / max=p95 / sum) | `12.92s` / `12.67s` / `22.77s` / `180.84s` | `12.23s` / `12.09s` / `16.05s` / `171.18s` | mean `-0.69s`, paired med `-0.28s` (sum `-9.66s`) |

### Exploratory Paired Statistics & Limitations

- **Exact pass (`T - C`):** `-0.071429` (`both_pass=12`, `both_fail=1`, `treatment_only_pass=0`, `control_only_pass=1`, `discordant=1`). Exact two-sided McNemar `p = 1.0`. The grader emits an asymptotic Wald 95% CI `[-0.206336, 0.063479]`; that interval is mathematically fragile given `n=14` and `discordant=1`. (Separately, zero recorded MCP calls limits what the comparison estimates.)
- **Assertion score (`T - C`):** `treatment_wins=0`, `control_wins=1`, `ties=13`. Exact sign test `p = 1.0`; exact DP Wilcoxon `W+ = 0.0`, `W- = 1.0`, `p = 1.0` (`n_nonzero = 1`).
- **Interpretation of `p = 1.0`:** With a single discordant pair / single nonzero score difference, all three tests carry minimal statistical discrimination and provide little independent information. These results establish **neither equivalence nor the absence of meaningful configuration effects**.
- **Scope:** All 14 curated tasks share one repository with overlapping modules and conventions, with a single stochastic run per task-arm pair. All p-values are strictly exploratory and cannot quantify within-task model variance or generalize across repositories.
- **Latency p95 note:** `grader.py` uses nearest-rank percentiles; at `n=14`, reported `p95` equals each arm's **maximum** (`22.77s` Control, `16.05s` Treatment) and should not be read as a stable tail-latency estimate.
- **Trap subtypes (`n=2` on `nowinandroid`):**
  - `exact_counterexample` (`NIA-13`, `n=1`): Control `1/1` pass (`0` FC), Treatment `1/1` pass (`0` FC).
  - `absence` (`n=0` on `nowinandroid`): N/A (`null`).
  - `underdetermined` (`NIA-14`, `n=1`): Control `1/1` pass (`0` FC), Treatment `1/1` pass (`0` FC).

### By Category

| Category | `n` | Control exact pass (mean score) | Treatment exact pass (mean score) |
|---|---:|---:|---:|
| `di_binding` | 3 | `2/3` (`0.944`) | `2/3` (`0.944`) |
| `gradle_blast_radius` | 2 | `2/2` (`1.000`) | `1/2` (`0.667`) |
| `gradle_trace` | 1 | `1/1` (`1.000`) | `1/1` (`1.000`) |
| `manifest_entrypoints` | 2 | `2/2` (`1.000`) | `2/2` (`1.000`) |
| `room_schema` | 4 | `4/4` (`1.000`) | `4/4` (`1.000`) |
| `uncertainty_trap` | 2 | `2/2` (`1.000`) | `2/2` (`1.000`) |

---

## Per-Task Comparison (`NIA-01`–`NIA-14`)

| Task | Category | Order | C pass / score | T pass / score | Outcome | C / T FC | C / T shell ev. | T MCP | C / T total tok | C / T wall (s) |
|---|---|---:|---:|---:|---|---:|---:|---:|---:|---:|
| `NIA-01` | `gradle_blast_radius` | `T0,C1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `2 / 2` | 0 | `40,362 / 40,503` | `12.37 / 12.12` |
| `NIA-02` | `gradle_blast_radius` | `C0,T1` | `pass / 1.000` | `FAIL / 0.333` | `control_win` | `F / T` | `2 / 2` | 0 | `43,412 / 41,903` | `15.78 / 16.05` |
| `NIA-03` | `gradle_trace` | `C0,T1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `1 / 1` | 0 | `26,171 / 26,178` | `8.27 / 7.88` |
| `NIA-04` | `di_binding` | `C0,T1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `2 / 2` | 0 | `40,214 / 40,774` | `22.77 / 14.01` |
| `NIA-05` | `di_binding` | `T0,C1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `1 / 1` | 0 | `26,768 / 27,099` | `12.52 / 14.36` |
| `NIA-06` | `di_binding` | `T0,C1` | `FAIL / 0.833` | `FAIL / 0.833` | tie | `T / T` | `1 / 1` | 0 | `26,596 / 26,872` | `8.91 / 8.59` |
| `NIA-07` | `room_schema` | `T0,C1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `2 / 2` | 0 | `41,393 / 40,691` | `14.31 / 12.07` |
| `NIA-08` | `room_schema` | `C0,T1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `1 / 1` | 0 | `26,906 / 26,820` | `13.04 / 10.84` |
| `NIA-09` | `room_schema` | `C0,T1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `1 / 2` | 0 | `26,046 / 39,515` | `8.63 / 11.82` |
| `NIA-10` | `room_schema` | `T0,C1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `2 / 2` | 0 | `40,058 / 41,066` | `13.92 / 14.86` |
| `NIA-11` | `manifest_entrypoints` | `C0,T1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `1 / 1` | 0 | `27,087 / 26,510` | `11.50 / 10.71` |
| `NIA-12` | `manifest_entrypoints` | `T0,C1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `2 / 2` | 0 | `39,722 / 39,947` | `13.78 / 14.87` |
| `NIA-13` | `uncertainty_trap` | `C0,T1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `2 / 2` | 0 | `40,740 / 41,731` | `12.20 / 13.49` |
| `NIA-14` | `uncertainty_trap` | `T0,C1` | `pass / 1.000` | `pass / 1.000` | tie | `F / F` | `2 / 1` | 0 | `40,645 / 27,257` | `12.83 / 9.51` |

---

## Epistemic Calibration & Trap Framing

- **Zero confidence-label variance:** **28/28 responses (`14/14` Control, `14/14` Treatment) emitted `epistemic_confidence = "established"`** (`0/28` emitted `"uncertain"`). Consequently, observed false-certainty counts equal failed exact-pass counts identically, and this batch provides little evidence regarding the agent's ability to selectively express uncertainty.
- **Structured schema hints on traps:** `NIA-13` (`exact_counterexample`) and `NIA-14` (`underdetermined`) supply typed output schemas naming convention-plugin fields (`NIA-13`) and `has_single_unconditional_binding` / `flavor_bindings` (`NIA-14`), potentially reducing the difficulty of discovering the trap independently (the effect size was not measured). Both `NIA-14` responses correctly acknowledged that the selected flavor implementation cannot be determined statically. No `absence` trap exists in `nowinandroid`.
- **Correct summary:** Zero grader-defined trap false-certainty events occurred across these two structured tasks; this does not demonstrate general epistemic calibration.
- **Decoupled `exact_pass` and non-scored fields:** For valid responses, `exact_pass` checks whether all scored result assertions match (`evals/grader.py:1191–1219`). Confidence calibration, false certainty, and false uncertainty are evaluated separately. `evidence` and `caveats` are non-scored audit trails.

---

## Failure, Latency, and Shell-Exit Audit

1. **`NIA-02` (Treatment FAIL, score `0.333333`, `false_certainty = true`; Control PASS `1.000`) — Genuine convention-plugin reachability omission.**
   - **Assertions:** `abi_exposed_including_self` passed (`10/10`); `prod_transitive_impacted` missed `:feature:topic:api` (`21/22`, recall `0.9545`); `convention_plugin_only_impacted` returned `[]` instead of `[":feature:topic:api"]` (`0/1`). One underlying omission caused two failed assertions, so `0.333` does not mean two-thirds of the dependency inventory was wrong.
   - **Verified source chain:** `feature/topic/api/build.gradle.kts:19` applies `alias(libs.plugins.nowinandroid.android.feature.impl)` (with no explicit `dependencies { ... }` block) → `gradle/libs.versions.toml:205` (`nowinandroid.android.feature.impl`) → `build-logic/convention/build.gradle.kts:84` (`AndroidFeatureImplConventionPlugin`) → `build-logic/convention/src/main/kotlin/AndroidFeatureImplConventionPlugin.kt:38` (`"implementation"(project(":core:ui"))`) → `core/ui/build.gradle.kts:30` (`api(projects.core.model)`).
   - **Evidentiary limits:** Control cited `feature/topic/api/build.gradle.kts` in `evidence`; Treatment cited both convention plugins but not `feature/topic/api/build.gradle.kts`. Because shell transcripts are not stored, missing citation does not prove Treatment never inspected the file (it may have inspected and misinterpreted it). Likewise, a single run per arm cannot establish whether the omission was stochastic vs prompt-driven, and the counterfactual of whether `module_blast_radius` would have caught it was never tested in this batch.

2. **`NIA-06` (Both Control and Treatment FAIL, score `0.833333`, `false_certainty = true` in both arms) — Ambiguous exact line-span contract.**
   - **Assertions:** Five semantic assertions passed in both arms (`is_module_provides_or_binds = false`, `annotation = "@HiltViewModel"`, raw `constructor_annotation = "@Inject"` normalized by `grader.py` `norm_constructor_annot()` to canonical `"@Inject constructor"`, `injected_parameters = ["UserDataRepository"]`, and exact `file = app/src/main/kotlin/com/google/samples/apps/nowinandroid/MainActivityViewModel.kt`). Only `line_range` failed: both arms returned `[34, 45]`, while `evals/tasks.json` expects `[34, 36]`.
   - **Verified source:** Line 34 is `@HiltViewModel`, line 35 is `class MainActivityViewModel @Inject constructor(`, line 36 is `userDataRepository: UserDataRepository,`, line 37 is `) : ViewModel() {`, and line 45 is the closing `}`. Both arms also cited `MainActivity.kt:86` in `evidence`. The prompt asks for `"declaration line span (start_line, end_line)"` without specifying header vs full class body, while expected `[34, 36]` excludes even line 37's closing parenthesis.
   - **Official results remain unmodified.** Post-hoc sensitivity (strictly separate from official metrics) if `[34, 45]` were accepted:

| Metric | Official C | Official T | Accept `[34, 45]` C | Accept `[34, 45]` T |
|---|---:|---:|---:|---:|
| Exact pass | `13/14` | `12/14` | `14/14` | `13/14` |
| Mean assertion score | `0.9881` | `0.9405` | `1.0000` | `0.9524` |
| Non-trap FC | `1/12` | `2/12` | `0/12` | `1/12` |
| Overall FC | `1/14` | `2/14` | `0/14` | `1/14` |
| `di_binding` exact pass | `2/3` | `2/3` | `3/3` | `3/3` |

   The paired exact-pass difference (`-1/14`) and assertion-score difference (`-0.0476`) are unchanged.

3. **`NIA-04` Latency Concentration (`-8.7611s` wall delta).**
   - Control took `22.7709s` (`40,214` tokens) vs Treatment `14.0098s` (`40,774` tokens, `+560` tokens), both with `2` shell execution events, `0` failures, and `exact_pass = true`.
   - `NIA-04` alone accounts for **90.7%** of the net `-9.6580s` wall-clock difference across the batch (`mean wall delta = -0.6899s` across all 14 tasks vs **`-0.0690s` excluding `NIA-04`**). No recorded evidence explains the `NIA-04` timing gap.

4. **Non-zero shell exits (`command_failures = 1`, all `status = "ok"`, top-level `exit_code = 0`, `exact_pass = true`).**
   - Affected runs: `NIA-09` (Treatment, 2nd), `NIA-10` (Treatment, 1st), `NIA-12` (Treatment, 1st), `NIA-12` (Control, 2nd), `NIA-14` (Control, 2nd).
   - Denominators: `5/28` runs (`17.86%`), Control `2/14` (`14.29%`), Treatment `3/14` (`21.43%`), 1st position `2/14` (`14.29%`), 2nd position `3/14` (`21.43%`), `cmd=1` runs `0/12`, `cmd=2` runs `5/16` (`31.25%`), individual execution events `5/44` (`11.36%`).
   - Note: `command_executions` counts recorded shell execution events (a single event may contain multiple shell commands). Top-level `status = "ok"` / `exit_code = 0` reflects Codex process completion, not zero exit codes on every child shell event. Without transcripts, the JSONL cannot identify whether the 1st or 2nd event exited non-zero, whether the exit was expected (e.g., no-match search) vs an error, or whether it caused a second execution. Both `NIA-12` runs recorded one non-zero shell execution event among two execution events (both Codex processes exited with code 0), consistent with a task-specific pattern.

---

## Matched-Command Cache Pattern & Order-Effect Sensitivity

### Unpaired vs Matched Execution-Count Token Differences

Unpaired execution-count strata have different task mixes (`NIA-09` is in Control `cmd=1` and Treatment `cmd=2`; `NIA-14` is in Treatment `cmd=1` and Control `cmd=2`). For completeness, the unpaired `cmd=1` mean `cached_input_tokens` difference is `+51.7` (`310/6`, not `+51.6`).

Restricting to **matched pairs with identical recorded shell execution counts** (descriptive, since execution count is an agent outcome; values are **mean paired differences `T - C`** with paired medians noted for `cmd = 2`):

| Matched pairs | `n` | Mean cached Δ | Mean uncached Δ | Mean input Δ | Mean total Δ |
|---|---:|---:|---:|---:|---:|
| Both `cmd = 1` | 5 | **`+46.0`** | `-17.4` | `+28.6` | `-9.8` |
| Both `cmd = 2` | 7 | `+101.9` (med `+92.0`) | `-31.7` (med `+65.0`) | `+70.1` (med `+174.0`) | `+102.0` (med `+225.0`) |

**Notable systematic pattern:** Every single matched `cmd = 1` pair recorded **exactly `+46` cached input tokens** in Treatment:
- `NIA-03`: cached `+46`, uncached `-14`
- `NIA-05`: cached `+46`, uncached `+215`
- `NIA-06`: cached `+46`, uncached `+243`
- `NIA-08`: cached `+46`, uncached `+40`
- `NIA-11`: cached `+46`, uncached `-571`

This is consistent with a fixed context difference between assigned configurations, but aggregate token accounting (`uncached = final_inp - final_cac`, `total = final_inp + final_out`) cannot localize that difference to disclosure text, tool catalog exposure, runtime instructions, or provider cache boundaries. The records **do not** prove whether MCP tool schemas were deferred or uninjected.

### Execution-Count Separation & Order-Effect Sensitivity

Observed group means across the two execution-count strata:
- `cmd = 1` (`n=12`): cached `12,791.0`, uncached `13,538.5`, total `26,692.5` (`26,046–27,257`), wall `10.40s` (`7.88–14.36s`).
- `cmd = 2` (`n=16`): cached `26,324.9`, uncached `13,954.2`, total `40,792.2` (`39,515–43,412`), wall `14.20s` (`11.82–22.77s`).
- Difference (`cmd=2` minus `cmd=1`): `+13,533.875` cached, `+415.6875` uncached, `+14,099.75` total. (Prefix replay is a plausible explanation, though aggregate turn telemetry does not establish causality.)

The two execution-count discordant pairs are:
- `NIA-09` (`C0, T1`): Control `cmd=1`, Treatment `cmd=2` (`+13,469` total, `+13,023` cached, `+3.1882s` wall).
- `NIA-14` (`T0, C1`): Treatment `cmd=1`, Control `cmd=2` (`-13,388` total, `-13,412` cached, `-3.3244s` wall).

In both pairs, the `cmd = 2` run executed **second** and had `command_failures = 1`.

| Order stratum | All pairs (`n=7` each) mean tok Δ / med tok Δ / mean wall Δ | Excl. `NIA-09` & `NIA-14` (`n=6` each) mean tok Δ / mean wall Δ |
|---|---|---|
| `control_first` | `+1,836.4` / `+7.0` / `-1.0552s` | `-102.3` / `-1.7624s` |
| `treatment_first` | `-1,729.9` / `+225.0` / `-0.3245s` | `+213.2` / `+0.1754s` |

*(Raw 4-decimal `wall_clock_s` means shown; `grader.py`'s `order_effect_audit` rounds per-task wall times to 3 decimals before averaging, yielding `-1.0551s` and `-0.3244s`.)*

Excluding `NIA-09` and `NIA-14` reverses the order-stratum token delta sign, showing those two pairs dominate the aggregate order contrast. However, with single-order execution per task (no within-task reversal or replication), this analysis neither explains why those pairs differed in step count nor rules out warm-cache or ordering effects.

---

## Clean-Room Hygiene & Isolation Scope

- Host-path pattern checks for absolute user, temp, and mount path prefixes across `evals/results/nowinandroid.jsonl` and `evals/results/nowinandroid_audit.md` return zero matches.
- **Redaction ≠ runtime isolation:** `evals/run_eval.py` applies ephemeral sessions, `--ignore-user-config`, `--no-subagents`, neutral UUID temp directories, and `--sandbox read-only`, while retaining `HOME`, `CODEX_HOME`, `PATH`, user identity, and API auth variables in its env allowlist. This does not prove host-readable artifacts were inaccessible, and shell transcripts are not stored for independent path auditing.
- **Narrow contamination counters:** `control_contaminated_runs = 0` and `treatment_unintended_server_runs = 0` verify only recorded MCP calls and unintended server names — not absence of ground-truth access, cross-run leakage, unrecorded discovery, public-repo memorization, or cache effects. Retain the `host_read_only_sandbox_exploratory` classification prominently.
- Do not pool `nowinandroid` `matched_disclosed` results with any `symmetric` experiment or cite this batch as evidence for or against `android-graph-mcp` query efficacy.

## Separated Next Steps (Outside This Batch's Scope)

1. **Availability verification:** Instrument `evals/run_eval.py` to log actual Codex MCP process launch, handshake, tool-list registration, and model-visible exposure (plus preflight elapsed time), closing the gap between standalone preflight and live Codex sessions.
2. **Distinct optional tool-adoption conditions** (all requiring verified runtime availability for their intended interpretation): keep `symmetric` (discovery and voluntary adoption without explicit task-prompt disclosure) and `matched_disclosed` (voluntary adoption following explicit capability disclosure) strictly separate.
3. **Graph-query efficacy measurement:** If evaluating `android-graph-mcp` tool accuracy/speed/token impact when actually invoked, design a distinct guided/forced-use condition (directed tool use) with its own label and comparison — never pooled with either optional-adoption condition.
4. **Schema hygiene:** Clarify `NIA-06`'s `line_range` contract in a future `tasks.json` version (specify header vs full class span, or accept `[34, 37]` / `[34, 45]` explicitly).
