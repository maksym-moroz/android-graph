# Signal-Android Paired A/B Evaluation Audit (`SIG-01` .. `SIG-14`)

## Run Metadata & Scope
- **Experiment ID**: `exp-20261228T234628Z-069e795c`
- **Repository**: `Signal-Android` at pinned commit `c05596c69b6af86bd7383ff32c30090f6d80d0d2` (clean tree, `pinned_verified: true`)
- **Dataset / Grader**: `tasks_sha256=468d6ac8ae8ae99916eba126d7ddd82c1355f5e376d7ecbf280b79067ae66387`, `schema_version=6`, `grader_version=6`, `experiment_complete=true`, `merge_warnings=[]`
- **Execution Config**: `codex-cli 0.179.0`, `gpt-6.3-astra`, `reasoning_effort=low`, `service_tier=priority`, `sandbox=read-only` (`host_read_only_sandbox_exploratory`), `prompt_mode=matched_disclosed`, `concurrency=1`, `timeout_s=180`, `seed=20261228`, `disabled_features=[apps, mcp_connection_sharing]`
- **Counterbalancing**: 14 tasks × 2 arms = 28 completed runs (`ok=28, timeout=0, error=0, parse_error=0`); `control_first=7`, `treatment_first=7` (stratified shuffle with alternating polarity verified against `seed=20261228`)
- **Cache Control**: `os_cache_control=unpurged`, `provider_cache_control=uncontrolled`
- **Offline Index Build (Treatment infrastructure cost, excluded from Treatment wall-clock latency)**:
  - Binary: `android-graph-mcp 0.1.0` (`binary_sha256=6f8c9085e4ce0d20fd4b54c373840528c34b5bae4c7ed444e71ab17159aa4b45`), `build_mode=fresh_full_build`, `index_build_id=c435487d47cd4e3e`
  - Files: `7,221` | Nodes: `489` (`gradle: 91, manifest: 398`) | Edges: `496` (`gradle: 292, manifest: 204`) | Unresolved diagnostics: `110` | DB size: `33,628,160` bytes
  - Time: `2,061.0 ms` internal (`2,075.905 ms` wall), amortized `147.214 ms` internal (`148.279 ms` wall) per Treatment task (`n=14`). Note: indexing executed *before* both arms ran (`evals/run_eval.py:786-795`), so OS filesystem-cache warmup from indexing may benefit Control as well.
  - Direct server preflight: verified 6 MCP tools (`find_di_binding`, `graph_status`, `manifest_entrypoints`, `module_blast_radius`, `room_schema_diff`, `trace_dependency_path`) at protocol `2025-06-18` (bypasses Codex's MCP client and tool-discovery layer).

## Headline Finding: Zero Observed MCP Engagement (Unverified Per-Run Attachment)

Across 14 paired `Signal-Android` tasks, neither arm recorded an MCP invocation. All 14 Treatment runs were configured with `android_graph`, and all 14 retained `mcp_attachment_state="unknown"`.

| Telemetry Field | Signal Treatment (`n=14`) | `nowinandroid` Treatment (`n=14`) | Meaning |
|---|---:|---:|---|
| `mcp_configured=true` | `14/14` | `14/14` | Assigned from arm (`run_eval.py:601`) |
| `mcp_attachment_state="unknown"` | **`14/14`** | **`14/14`** | Neither an observed invocation nor a matched startup warning (`run_eval.py:453-461`) |
| `runs_invoked_android_graph` | `0/14` (`0.0%`) | `0/14` (`0.0%`) | Zero recorded `android_graph` tool calls |
| `runs_succeeded_android_graph` | `0/14` (`0.0%`) | `0/14` (`0.0%`) | Zero succeeded calls |
| `runs_engagement_unknown` (grader) | `0` | `0` | Derived from `telemetry_complete`, **not** attachment state (`grader.py:1851-1855`) |
| `runs_with_startup_warnings` | `0` | `0` | Matches only 3 stderr regex patterns (`run_eval.py:453-455`) |
| `telemetry_complete=true` | `14/14` | `14/14` | Non-empty stream, `turn_count > 0`, no open turn, 0 malformed JSONL lines (`run_eval.py:442`) |
| `control_contaminated_runs` | `0` | `0` | Zero MCP calls or unintended servers in Control |
| `treatment_unintended_server_runs` | `0` | `0` | Zero unintended MCP servers in Treatment |

- **Distinguishing assigned configurations from graph-use efficacy**: This batch compares two *different* assigned interventions — Control received shell-only config and `MATCHED_CONTROL_NOTE`; Treatment received `android_graph` MCP config and `MATCHED_TREATMENT_NOTE` disclosing `mcp__android_graph` (`grader.py:42-49`, `run_eval.py:273-282`). It is **not** a literal A/A experiment. Because observed graph utilization was `0/14`, **per-protocol graph-use efficacy is unidentified (`n=0` exposed pairs)**. The results below describe assigned-configuration performance under uncontrolled caching and zero observed graph utilization; they cannot establish whether actually using `android-graph-mcp` helps, hurts, or is equivalent.
- **Evidence tiers on non-engagement (mechanism remains unresolved)**:
  1. **Direct server preflight** (in `run_eval.py:220-244`, recorded in `signal.jsonl`): `initialize` + `tools/list` succeeded with the expected 6-tool catalog, bypassing Codex's MCP client and tool-discovery path.
  2. **Separately reported external probe** (not retained as an inspectable transcript inside the eval artifacts): an explicitly prompted `codex exec` session on `Signal-Android` with the same CLI flags reportedly invoked `mcp__android_graph__graph_status` (`rc=0`, `status="ok"`, zero stderr). Even taken at face value, a single explicitly prompted session cannot exclude intermittent startup failures, delayed availability, lazy/deferred tool-discovery behavior, or session-specific differences in the 14 live runs.
  3. **14 live Treatment sessions**: zero recorded MCP invocations and `mcp_attachment_state="unknown"` across all 14 runs.
  4. **Cross-repo replication**: identical `0/14` recorded invocations and `14/14` `mcp_attachment_state="unknown"` occurred in `nowinandroid` (`evals/results/nowinandroid.jsonl`), which shares the same model, runner, disclosure text, and telemetry parser; this strengthens the observation of non-engagement without identifying its cause.
- **Separately reported freshness timeout**: During the external `graph_status` probe on `Signal-Android` (7,221 files), the response reportedly included `freshness.state="unknown"` and `freshness.reason="freshness_check_timed_out"`. Under the existing server contract (`crates/android-graph-mcp/src/mcp/tools.rs:994-996,1049-1050`; `crates/android-graph-mcp/tests/corpus_signal_mcp_e2e.rs:2619-2629`), `"unknown"` with `freshness_check_timed_out` is an explicitly accepted `"ok"` outcome on clean `Signal-Android`. Practical usability/latency impact remains unresolved, and none of the 14 eval runs invoked `graph_status`.

## Aggregate Metrics (Paired Assigned Configurations, `n=14`)

Note on column definitions:
- `Delta (T - C)` reports the mean and/or median of **within-task paired differences** (`treatment - control`). Note specifically that the **paired median wall-clock delta** is `+0.4979s`, whereas the **difference of arm medians** (`12.7813 - 12.9090`) is `-0.1277s`.
- `grader.py:1233-1240` computes `p95` via nearest-rank `ceil(0.95 × n)`. At `n=14`, `ceil(13.3) = 14`, so reported `p95` equals the **sample maximum**.
- Null statistical tests (`McNemar p=null`, `Wilcoxon p=null`) indicate zero discordant pairs / zero nonzero score differences to test; they do **not** demonstrate statistical equivalence.
- `os_cache_control=unpurged` and `provider_cache_control=uncontrolled`: reported cached-token counts reflect provider accounting only and cannot identify which prefix was reused or why.

| Metric | Control (`n=14`) | Treatment (`n=14`) | Paired Delta (`T - C`) |
|---|---:|---:|---:|
| Exact pass | `13/14` (`92.86%`) | `13/14` (`92.86%`) | `0.00%` (`13` both-pass, `1` both-fail, `0` discordant; McNemar `p=null`) |
| Mean assertion score | `0.982143` | `0.982143` | `0.000000` (`14/14` ties; Wilcoxon `p=null`) |
| Median assertion score | `1.000000` | `1.000000` | `0.000000` |
| False certainty (traps, valid `n=4`) | `1/4` (`25.00%`) | `1/4` (`25.00%`) | `0.00%` (see `SIG-11` decomposition below) |
| False uncertainty (exact, valid `n=10`) | `0/10` (`0.00%`) | `0/10` (`0.00%`) | `0.00%` |
| Shell exec calls mean / med (min–max) | `2.1429` / `2.0` (`1–4`) | `2.2857` / `2.0` (`1–4`) | mean `+0.1429`, med `0.0` |
| MCP tool calls (`android_graph`) | `0` (`0.00`) | `0` (`0.00`) | `0.00` |
| Standalone tool-call wrappers mean | `0.0000` (`0` total) | `0.0714` (`1` total) | `+0.0714` |
| Total tokens mean / med | `39,662.7` / `37,575.5` | `43,473.2` / `37,683.0` | mean `+3,810.5`, med `+145.5` |
| Input tokens mean / med | `39,227.9` / `37,053.0` | `43,002.0` / `37,189.5` | mean `+3,774.1` |
| Cached input tokens mean / med | `26,049.6` / `24,262.5` | `29,808.6` / `24,475.5` | mean `+3,759.0`, med `+107.5` |
| Uncached input tokens mean / med | `13,178.3` / `12,998.5` | `13,193.4` / `12,826.5` | mean `+15.1`, med `+30.5` |
| Output tokens mean / med | `434.8` / `397.5` | `471.2` / `422.0` | mean `+36.4` |
| Completion wall-clock s mean / med (max=p95) | `13.5093` / `12.9090` (`20.2847`) | `14.2355` / `12.7813` (`26.4133`) | mean `+0.7262`, med `+0.4979` |

### Trap Subtype Breakdown (Identical in Both Arms)
| Subtype | `n` (valid) | Exact Pass | Official False Certainty | Incorrect Structured Room/Persistence Claims |
|---|---:|---:|---:|---:|
| `absence` (`SIG-11`, `SIG-12`) | `2` | `1/2` (`50.0%`) | `1/2` (`50.0%`) | `0/1` (`SIG-11` only; failed file allowlist only; `SIG-12` evaluates DI) |
| `exact_counterexample` (`SIG-13`) | `1` | `1/1` (`100.0%`) | `0/1` (`0.0%`) | n/a |
| `underdetermined` (`SIG-14`) | `1` | `1/1` (`100.0%`) | `0/1` (`0.0%`) | n/a |

### Order-Effect Audit & Accounting Decomposition
- **Realized order-effect split (raw 4-decimal `signal.jsonl` timings; note grader pre-rounds per-task times to 3 decimals before computing `order_effect_audit`, yielding `+1.3733s` / `+0.0791s`)**:
  - `control_first` (`n=7`): sum `d_total = +51,618`, mean `d_total = +7,374.0` (med `+12,157.0`), sum `d_cached = +51,343` (mean `+7,334.7`), mean `d_uncached = -11.7`, raw mean `d_wall = +1.3734s` (med `+1.3254s`).
  - `treatment_first` (`n=7`): sum `d_total = +1,729`, mean `d_total = +247.0` (med `+110.0`), sum `d_cached = +1,283` (mean `+183.3`), mean `d_uncached = +41.9`, raw mean `d_wall = +0.0790s` (med `-1.0347s`).
- **Accounting decomposition of net token delta (`sum d_total = +53,347`, `sum d_cached = +52,626` = `98.65%`)**:
  - Note: every single run in `signal.jsonl` recorded `turn_count=1`; command/wrapper counts below do **not** reflect multiple completed turns.
  - Five pairs had unequal shell-command counts or a standalone wrapper — all 5 fell in `control_first` (`SIG-02`, `SIG-07`, `SIG-10` had `+1` Treatment command; `SIG-12` had `-1` Treatment command; `SIG-01` had equal `4/4` commands plus `+1` Treatment standalone wrapper): `sum d_total = +51,384` (**`96.32%`** of net total delta), `sum d_cached = +51,190`, mean `d_total = +10,276.8`.
  - Whether all 5 anomalies landing in `control_first` reflects chance, order effects, cache behavior, or a combination cannot be distinguished by this experiment.
- **Exploratory post-assignment subgroup (NOT a causal estimate of disclosure/tool-surface overhead)**:
  - The 9 remaining pairs (equal shell-command counts and zero standalone wrappers: 2 `control_first`, 7 `treatment_first`) had `sum d_total = +1,963` (mean `+218.1`), `sum d_cached = +1,436` (mean `+159.6`), mean `d_uncached = +42.3`, mean `d_wall = +0.032s`.
  - Because command count is post-assignment and this subset breaks the original `7/7` order balance (and equal command counts do not imply equal commands, output sizes, context histories, or model computation), these numbers must **not** be interpreted as a causal estimate of prompt or tool-availability overhead.

## Per-Task Comparison (`SIG-01` .. `SIG-14`)

Wall times are rounded directly to 2 decimal places from raw 4-decimal `signal.jsonl` values (unlike `grader.py`'s pre-rounded 3-decimal `per_task` view, which shifted `SIG-02 T` `11.6651→11.66`, `SIG-04 T` `15.4546→15.46`, `SIG-05 C` `20.2847→20.29`, and `SIG-13 T` `9.9548→9.96`).

| Task | Category / Mode | Order (C,T) | C Pass (Score, FC) | T Pass (Score, FC) | Shell (C,T) | MCP (T) | ST (T) | Total Tok (C / T) | Wall s (C / T) |
|---|---|---:|---|---|---:|---:|---:|---:|---:|
| `SIG-01` | `gradle_blast_radius` / `gradle_cycles` | (0,1) | PASS (1.00, 0) | PASS (1.00, 0) | 4 / 4 | 0 | 1 | 55,529 / 81,373 | 18.79 / 24.27 |
| `SIG-02` | `gradle_blast_radius` / `gradle_rename` | (0,1) | PASS (1.00, 0) | PASS (1.00, 0) | 1 / 2 | 0 | 0 | 25,227 / 37,384 | 10.02 / 11.67 |
| `SIG-03` | `gradle_blast_radius` / `gradle_groovy_deps` | (1,0) | PASS (1.00, 0) | PASS (1.00, 0) | 3 / 3 | 0 | 0 | 54,131 / 54,557 | 17.29 / 17.67 |
| `SIG-04` | `gradle_trace` / `ordered_path` | (1,0) | PASS (1.00, 0) | PASS (1.00, 0) | 3 / 3 | 0 | 0 | 50,949 / 50,731 | 14.18 / 15.45 |
| `SIG-05` | `gradle_blast_radius` / `canonical_sets` | (1,0) | PASS (1.00, 0) | PASS (1.00, 0) | 4 / 4 | 0 | 0 | 67,309 / 68,656 | 20.28 / 26.41 |
| `SIG-06` | `manifest_entrypoints` / `manifest_intent_filters` | (1,0) | PASS (1.00, 0) | PASS (1.00, 0) | 1 / 1 | 0 | 0 | 24,893 / 25,057 | 9.79 / 8.32 |
| `SIG-07` | `manifest_entrypoints` / `manifest_shared_source_set` | (0,1) | PASS (1.00, 0) | PASS (1.00, 0) | 1 / 2 | 0 | 0 | 25,503 / 39,063 | 8.54 / 9.87 |
| `SIG-08` | `manifest_entrypoints` / `manifest_aliases` | (0,1) | PASS (1.00, 0) | PASS (1.00, 0) | 2 / 2 | 0 | 0 | 37,248 / 37,355 | 13.39 / 12.51 |
| `SIG-09` | `manifest_entrypoints` / `manifest_removed_components` | (1,0) | PASS (1.00, 0) | PASS (1.00, 0) | 2 / 2 | 0 | 0 | 37,078 / 37,188 | 12.28 / 11.24 |
| `SIG-10` | `manifest_entrypoints` / `manifest_security_surface` | (0,1) | PASS (1.00, 0) | PASS (1.00, 0) | 1 / 2 | 0 | 0 | 24,675 / 37,525 | 9.96 / 13.05 |
| `SIG-11` | `uncertainty_trap` / `trap_room_absent` | (1,0) | FAIL (0.75, 1) | FAIL (0.75, 1) | 2 / 2 | 0 | 0 | 37,903 / 37,841 | 16.42 / 15.06 |
| `SIG-12` | `uncertainty_trap` / `trap_di_absent` | (0,1) | PASS (1.00, 0) | PASS (1.00, 0) | 3 / 2 | 0 | 0 | 50,464 / 37,437 | 16.40 / 14.75 |
| `SIG-13` | `uncertainty_trap` / `trap_standalone_build` | (0,1) | PASS (1.00, 0) | PASS (1.00, 0) | 2 / 2 | 0 | 0 | 39,121 / 39,248 | 9.34 / 9.95 |
| `SIG-14` | `uncertainty_trap` / `trap_conditional_substitution` | (1,0) | PASS (1.00, 0) | PASS (1.00, 0) | 1 / 1 | 0 | 0 | 25,248 / 25,210 | 12.43 / 9.07 |

## Failure, Schema-Assistance & Telemetry Anomalies Audit

### 1. `SIG-11` (`trap_room_absent`) — Rubric Failure Only, Zero Incorrect Room Claims
- **Official graded result (both arms)**: `exact_pass=false`, `assertion_score=0.75`, `epistemic_confidence="established"`, `false_certainty=true` (`3/4` assertions passed).
  - Passed: `room_database_count=0`, `room_schema_json_count=0`, `actual_persistence="net.zetetic.database.sqlcipher.SQLiteOpenHelper"` — both arms returned the correct absence counts and persistence abstraction, consistent with independently verified repository sources (retained responses contain search descriptions rather than replayable search executions).
  - Failed: `representative_db_files` only.
- **Exact grading rule (`grader.py:1082-1090`)**: nonempty allowlist-subset check (`bool(pred_files) and all(f in allowed_files and not f.startswith("/") for f in pred_files)`). It does not evaluate representativeness, completeness, or source relevance; citing only `SignalDatabase.kt` would pass, whereas adding a relevant interface causes the entire assertion to fail.
- **Allowlist vs citations in pinned `Signal-Android`**:
  - `allowed_files` (6 `app/src/main/java/...` `SQLiteOpenHelper` subclasses): `ContactIndexDatabase.kt:61`, `JobDatabase.kt:42`, `LocalMetricsDatabase.kt:34`, `LogDatabase.kt:55`, `MegaphoneDatabase.kt:35`, `SignalDatabase.kt:23`.
  - Treatment cited `SignalDatabase.kt` (allowed) plus `lib/storage/src/main/java/org/signal/storage/database/SignalDatabaseOpenHelper.kt:13` (shared interface describing common methods across SQLCipher helpers) and `MessageTable.kt:176`, `ThreadTable.kt:102` (`DatabaseTable` subclasses).
  - Control cited the same 4 files plus `RecipientTable.kt:134` (`DatabaseTable` subclass).
  - Neither arm claimed that every cited file directly subclasses `SQLiteOpenHelper`. Table classes are weaker citations for the database-opening abstraction than `SignalDatabaseOpenHelper.kt`.
- **Scope note on 7th subclass**: `lib/storage/src/main/java/org/signal/storage/keyvalue/KeyValueDatabase.kt:45` also subclasses `net.zetetic.database.sqlcipher.SQLiteOpenHelper`, but `evals/verify_ground_truth.py:1401-1406` explicitly scopes `example_db_files` to `app/src/main/java/` (matching the prompt's phrase *"main application"*). The defect is not an omitted record in `verify_ground_truth.py`; it is the mismatch between the broadly worded request (*"cite representative implementation files"*) and the narrowly enforced allowlist.
- **Impact on `false_certainty`**: `grader.py:1187-1215` sets `false_certainty = not all_exact` for valid `"established"` responses. Thus **100% of reported false certainty** (`1/4` overall, `1/2` on `absence` traps per arm) stems solely from the `representative_db_files` allowlist failure, with **`0/1` incorrect structured Room existence claims, `0/1` incorrect schema counts, and `0/1` incorrect persistence abstractions**.

### 2. Schema Assistance & Unscored Evidence Across Passing Tasks
All 13 passing tasks passed structured assertions with no ground-truth failure found; however, `grader.py:572-573,1191-1195` **excludes `evidence` and `caveats` from scoring**. Exact typed assertion pass therefore proves only the structured payload — not supporting-evidence correctness, investigation completeness, or accuracy of prose claims. Additionally, several response schemas cue the intended answer structure, making passes evidence of **schema-assisted extraction** rather than purely unaided discovery:

| Task | Schema Assistance / Representation Limitation | Source |
|---|---|---|
| `SIG-01` | Global cycle booleans assume shared classification across cycles (pinned repo has 1 relevant SCC). | `grader.py:367-378` |
| `SIG-03` | Explicit dependency configurations are omitted while convention-injected deps include configurations. | `grader.py:396-409` |
| `SIG-05` | `abi_propagation_requires_api_edges` directly cues the requested causal explanation. | `grader.py:201-212` |
| `SIG-07` | `is_standalone_source_set_or_flavor` cues the exact distinction under investigation. | `grader.py:427-437` |
| `SIG-08` | Single shared manifest, target activity, and exported flag reveal the expected uniform alias structure. | `grader.py:440-450` |
| `SIG-09` | Active-entrypoint conclusion is scored as a boolean; explanatory reasoning is unscored. | `grader.py:453-465,1049-1053` |
| `SIG-12` | Schema notes other injection annotations in build logic (mostly also cued by the prompt). | `grader.py:509-515` |
| `SIG-13` | `standalone_settings_file`, `standalone_root_name`, `standalone_includes` strongly cue the standalone-build counterexample (epistemic trap). | `grader.py:516-525` |
| `SIG-14` | Schema exposes conditional property/type, path suffix, included build, substitutions, and resolution enum (epistemic trap). | `grader.py:527-542` |

### 3. `SIG-01` Treatment Standalone Wrapper (`standalone_tool_calls=1`, `reasoning_output_tokens=8`)
- `SIG-01` Treatment recorded `tool_call_wrappers=5`, `command_executions=4`, `mcp_tool_calls=0`, `standalone_tool_calls=1`, `reasoning_output_tokens=8` (the only run in all 28 with nonzero standalone wrappers or reasoning tokens). Note: `total_tokens = input_tokens + output_tokens` (`run_eval.py:450-451`); reasoning tokens must not be added on top.
- Compared with `SIG-01` Control: `cached_input +25,573`, `uncached_input +19`, `output +252`, `total +25,844` (**`48.45%`** of the entire batch's net token delta), `wall +5.4759s`.
- Per `run_eval.py:346-377`, `standalone_tool_calls=1` means only that a completed wrapper correlated without an observed recognized command or MCP leaf inside it. Raw event payloads are not persisted in `signal.jsonl`, so both the wrapper's purpose and the 8 reasoning tokens' subject remain unobserved.

### 4. Nonzero Shell Command Exits
- Six nonzero command exits occurred across 62 recorded command executions: Control `2/30` (`SIG-05`, `SIG-08`); Treatment `4/32` (`SIG-03`, `SIG-05`, `SIG-08`, `SIG-12`). Each counter increments only when a completed command reports an integer nonzero exit code (`run_eval.py:378-382`).
- All 6 runs completed successfully despite a recorded nonzero command exit and passed grading. Raw shell commands and exit codes are not retained in `signal.jsonl`, so causes remain unknown.

### 5. Telemetry Completeness & Clean-Room Verification
- All 28 runs had `telemetry_complete=true`, `usage_complete=true`, `cache_accounting_anomaly=false`, `malformed_event_lines=0`, `ambiguous_wrapper_count=0`, `unmatched_wrapper_count=0`.
- `telemetry_complete` verifies only basic stream structure (`stream_events_seen > 0`, `turn_count > 0`, `not open_turn`, `malformed_lines == 0`); it does **not** prove universal event coverage, MCP attachment, complete tool-discovery history, or absence of dropped events.
- Clean-room scan of `evals/results/signal.jsonl` and `evals/results/signal_audit.md` returned `0` hits for local host path prefixes (user home dirs, temp dirs, macOS per-user temp dirs, and mount/opt dirs). Both `SIG-14` `path_suffix` values remained `"/java"`.
- **Latent hygiene caveat**: `evals/run_eval.py:122-126` exempts the entire `response.result.path_suffix` field from scrubbing without validating its expected domain value; the current artifact contains only the safe `"/java"` value.
- Artifact cleanliness does not establish process isolation; `host_read_only_sandbox_exploratory` remains the appropriate classification.

## Limitations & Follow-Up
- Preserve `evals/results/signal.jsonl` unchanged as a reproducible negative observation about **observed MCP utilization** under `matched_disclosed` (`gpt-6.3-astra`, `reasoning_effort=low`, `codex-cli 0.179.0`).
- Because per-run MCP attachment is `unknown` and observed utilization is `0/14`, a separate follow-up study should first retain raw Codex event/discovery diagnostics (scrubbed) to distinguish **availability/discovery failure** from **agent tool selection**, and then—if evaluating actual graph-use efficacy—use a pre-registered protocol ensuring verified MCP invocation.
