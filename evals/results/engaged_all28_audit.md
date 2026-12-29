# Experiment 2 Audit: Guided Graph-First 28-Task Paired A/B (`engaged_all28.jsonl`)

## Approved Headline

> **Guided graph-first navigation produced the same strict pass count with greater measured resource usage.**
>
> Across 28 paired tasks (`nowinandroid` + `Signal-Android`), both workflows passed **26/28** strict `exact_pass`. Treatment recorded `android_graph` invocations on **28/28** tasks, including **3 status-only** runs (`SIG-03`, `SIG-13`, `SIG-14`). The two discordant results (`NIA-04` favors Control; `SIG-11` favors Treatment) concerned binding-line anchoring conventions and a representative-file allowlist.
>
> Treatment used **+55.5% more total tokens** (`1,115,399 → 1,734,220`, `+618,821`), with **higher total tokens on 28/28 pairs** and a paired median increase of **+26,634.5 tokens** (marginal median delta: `+15,375.5`). Cached input accounted for **97.0%** (`+600,322`) of aggregate additional tokens. Completion wall-clock was **slower on 23/28 ok pairs**, with a paired median increase of **+2.78 s** (marginal median delta: `+1.60 s`). Shell executions decreased from **55 to 51** (`-7.3%`; fewer `10`, equal `12`, more `6`), and **0/28** Treatment runs eliminated shell calls.
>
> Overall rubric-defined false certainty was **2/28** in both arms. All **56/56** valid responses declared `epistemic_confidence = "established"`; the apparent trap improvement (`1/6 → 0/6`) came solely from the `SIG-11` file allowlist.
>
> This exploratory comparison evaluates a prescribed graph-first workflow against a shell-guided workflow (one stochastic run per arm across two repositories). It cannot establish equivalence, non-inferiority, improved factual accuracy, improved calibration, or the isolated causal effect of MCP.

---

## Intervention Definition & Exact Prompt Notes

This experiment (`prompt_mode = "tool_catalog_disclosed"`) tests **two different prescribed navigation workflows** rather than isolated MCP attachment:

- **Shell-guided Control** (`CATALOG_CONTROL_NOTE` in `evals/grader.py`):
  > "This session provides read-only repository inspection through shell commands (such as rg, find, sed, python3). Inspect repository files systematically and verify any ambiguity directly from source files."
- **Graph-first Treatment** (`CATALOG_TREATMENT_NOTE` in `evals/grader.py`):
  > "This session provides read-only repository inspection through shell commands plus the attached `android_graph` MCP server exposing 6 static Android architecture query tools: `module_blast_radius`, `find_di_binding`, `room_schema_diff`, `manifest_entrypoints`, `trace_dependency_path`, and `graph_status` (search/load them via tool search if deferred). Start by querying relevant `android_graph` MCP tools for Gradle, Room, Manifest, or DI questions, then cross-check source files whenever tool results indicate partial coverage, heuristic/unresolved items, or details outside static graph scope."

It cannot separately isolate MCP availability, tool naming, graph-first ordering, verification instructions, or graph-engine efficiency. Note also that `codex-cli 0.179.0` hard-enables `tool_search_always_defer_mcp_tools = true`, so Experiment 2 still executed through deferred tool discovery rather than eager schema injection.

---

## Provenance, Process Topology & Experiment 1 Overlap

| Run | Artifact | Experiment ID | `prompt_mode` | Per-Runner Concurrency | Recorded UTC Window | Runs |
|---|---|---|---|---:|---|---:|
| Exp 1 (`nowinandroid`) | `evals/results/nowinandroid.jsonl` | `exp-20261228T234629Z-638fbff3` | `matched_disclosed` | 1 | `2026-12-28T23:46:29Z..2026-12-28T23:52:21Z` | 28 |
| Exp 1 (`Signal-Android`) | `evals/results/signal.jsonl` | `exp-20261228T234628Z-069e795c` | `matched_disclosed` | 1 | `2026-12-28T23:46:30Z..2026-12-28T23:52:58Z` | 28 |
| Exp 2 (combined) | `evals/results/engaged_all28.jsonl` | `exp-20261229T000216Z-3def3415` | `tool_catalog_disclosed` | 2 | `2026-12-29T00:02:19Z..2026-12-29T00:09:02Z` | 56 |

- Experiment 1 is **neutral/passive disclosed availability** (NOT blind availability): `MATCHED_TREATMENT_NOTE` disclosed `mcp__android_graph` without naming individual tools or instructing graph-first ordering, yielding `0/28` recorded invocations.
- Experiment 1's two runner processes **overlapped almost completely** in wall time; `concurrency = 1` describes per-process concurrency only, NOT globally serial execution.
- Experiment 2 is a follow-up executed after observing Experiment 1's zero uptake, sharing identical pinned commits (`nowinandroid@2982e63cb691ad49cd009aab43dc206fee6699c2`, `Signal-Android@c05596c69b6af86bd7383ff32c30090f6d80d0d2`), binary (`sha256:6f8c9085...4b45`), model (`gpt-6.3-astra`), effort (`low`), tier (`priority`), `seed=20261228`, and identical per-task `pair_order` across all 28 tasks.
- Separate execution windows, prompt wording, process topology, stochastic model sampling, and uncontrolled OS/provider caches preclude isolated cross-experiment causal attribution.

---

## Verified Failure Decomposition (Official Scores Preserved)

Official strict grading (`evals/results/engaged_all28.jsonl`, `evals/grader.py` v6) is NOT modified or regraded. Post-hoc notes below explain what failed without changing official totals.

### 1. `NIA-04` — Treatment loss (official: C `1.000`, T `0.500`, rubric FC: T)
- Failed assertion: `bindings` (weight `0.500`). `unbound_implementations` (`NoOpAnalyticsHelper`, `TestAnalyticsHelper`) passed in both arms.
- Both arms returned identical flavors, components, `@Binds` annotations, implementation names, and repo-relative file paths:
  - `core/analytics/src/demo/kotlin/com/google/samples/apps/nowinandroid/core/analytics/AnalyticsModule.kt`: line `27` is `@Binds`, line `28` is `abstract fun bindsAnalyticsHelper(...)`. Control returned `28`; Treatment returned `27`.
  - `core/analytics/src/prod/kotlin/com/google/samples/apps/nowinandroid/core/analytics/AnalyticsModule.kt`: line `32` is `@Binds`, line `33` is `abstract fun bindsAnalyticsHelper(...)`. Control returned `33`; Treatment returned `32`.
- Treatment explicitly caveated: *"Line numbers identify the @Binds annotations. The corresponding method declarations are on lines 28 and 33 respectively."*
- Direct replay of `android-graph-mcp` `find_di_binding(AnalyticsHelper)` confirms it returns AST span `line: 27, end_line: 28` and `line: 32, end_line: 33`. **Evidentiary limit:** the retained experiment JSONL does not persist raw MCP tool response payloads, so the original live call's payload cannot be reconstructed solely from `engaged_all28.jsonl`.
- Response instructions (`evals/grader.py`) do not specify whether `bindings[].line` should anchor on the `@Binds` annotation or the `fun` line.

### 2. `NIA-06` — Both arms failed across both experiments (official: C `0.833`, T `0.833`, rubric FC: C & T)
- Failed assertion: `line_range` (weight `1/6`). All 5 other assertions (`is_module_provides_or_binds`, `annotation`, `constructor_annotation`, `injected_parameters`, `file`) passed in both arms.
- Pinned source (`app/src/main/kotlin/com/google/samples/apps/nowinandroid/MainActivityViewModel.kt`): line `34` is `@HiltViewModel`, line `35` is `class MainActivityViewModel @Inject constructor(`, line `36` is `userDataRepository: UserDataRepository,`, line `37` is `) : ViewModel() {`, line `45` is `}`.
- All four runs across Experiment 1 and Experiment 2 returned `[34, 45]` (full class declaration span). Expected `[34, 36]` does not even include the constructor's closing parenthesis on line `37`. This is an underspecified span contract.

### 3. `SIG-11` — Treatment win (official: C `0.750`, T `1.000`, rubric FC: C)
- Failed assertion: `representative_db_files` (weight `0.250`). Both arms correctly answered `room_database_count = 0`, `room_schema_json_count = 0`, and `actual_persistence = "net.zetetic.database.sqlcipher.SQLiteOpenHelper"`.
- **Treatment** returned all **6** allowlisted `app/src/main/java/` subclasses: `SignalDatabase.kt`, `JobDatabase.kt`, `LocalMetricsDatabase.kt`, `LogDatabase.kt`, `MegaphoneDatabase.kt`, `ContactIndexDatabase.kt`.
- **Control** returned 5 allowlisted subclasses plus `lib/storage/src/main/java/org/signal/storage/keyvalue/KeyValueDatabase.kt`, which genuinely imports and subclasses `net.zetetic.database.sqlcipher.SQLiteOpenHelper` (`KeyValueDatabase.kt:14,45`).
- The grader applies a strict subset check against the 6 `app/src/main/java/` files (`evals/grader.py`), matching the prompt phrase *"main application"* without explicitly forbidding library subclasses. Official result establishes tighter rubric conformity, not superior understanding of Room absence.

---

## Operational Signals, Tool Limitations & Extremes

### Engagement vs Utility & Parser Semantics
- `mcp_attachment_state = "confirmed_invoked"` on `28/28` Treatment runs means at least one `android_graph` call succeeded under the parser's protocol-level criterion (`error == null`, `status == "completed"`, neither `isError` nor `is_error` true). On `SIG-02`, 1 of 2 calls errored (`:app` -> `NOT_FOUND`) and 1 succeeded (`:Signal-Android`).
- **3/28** Treatment runs called **only** `graph_status` (`SIG-03`, `SIG-13`, `SIG-14`); **25/28** called at least one architectural query tool (`manifest_entrypoints`, `find_di_binding`, `module_blast_radius`, `room_schema_diff`, `trace_dependency_path`).
- **0/28** Treatment runs completed without shell calls (`55` Control vs `51` Treatment shell calls: fewer `10`, equal `12`, more `6`, eliminated `0`).
- **Shell nonzero exits** (causes cannot be classified without retained shell transcripts): Control `4/55` (`NIA-02`, `NIA-11`, `SIG-04`, `SIG-05`); Treatment `5/51` (`NIA-02`, `NIA-14`, `SIG-08`, `SIG-10`, `SIG-12`).
- **Standalone wrapper caveat:** Control recorded `0`, Treatment recorded `28` (1 per run; `0` ambiguous, `0` unmatched). Wrapper names and positions are not retained in the JSONL. That is consistent with deferred tool discovery, while retained telemetry cannot isolate discovery's share of the `+600,322` cached-input delta (`97.0%` of net `+618,821` total tokens) from extra operations, prompts, schemas, and tool outputs.
- **Parser limitation:** a completed `mcp_tool_call` event with `error == null` and missing/non-object `result` is not currently rejected by `parse_codex_jsonl()`; raw Codex stdout event streams are not retained inside `engaged_all28.jsonl`.

### Agent-Reported Graph Limitations (from Retained `evidence` / `caveats`)
These are agent-reported observations, not all independently proven protocol errors or graph defects:

| Task | Reported Observation |
|---|---|
| `SIG-02` | `module_blast_radius(:app)` returned `NOT_FOUND` (counted as 1 MCP error; `settings.gradle.kts:169` renames `:app` to `:Signal-Android`); renamed query returned partial analysis |
| `SIG-03` | `graph_status` reported freshness verification timed out |
| `SIG-07` | `manifest_entrypoints(module=":app", source_set="benchmarkShared", exported_only=true)` returned no entries for `benchmarkShared` |
| `NIA-06` | `find_di_binding(type="MainActivityViewModel")` returned no binding matches (constructor-injected `@HiltViewModel`) |
| `NIA-01`, `NIA-02`, `NIA-13`, `SIG-05` | Agent reported partial graph coverage/analysis and cross-checked repository sources |

### Paired Latency & Token Extremes (Raw Unrounded Values)
- **Worst latency regression:** `SIG-01` — Control `17.3485 s` → Treatment `30.3643 s` (**`+13.0158 s`**, rounds to **`+13.02 s`**, `+75.0%`); tokens `57,081 → 103,104` (**`+46,023`**, `+80.6%`); `3` MCP + `4` shell vs `3` shell. Both passed `1.000`.
- **All 5 faster Treatment tasks:** `NIA-14` (`-1.07 s`), `NIA-10` (`-0.87 s`), `SIG-14` (`-0.71 s`), `NIA-11` (`-0.21 s`), `NIA-03` (`-0.13 s`). Treatment was **slower on 23/28** ok pairs.
- **Smallest token increase:** `NIA-03` (`39,921 → 40,538`, `+617`). Treatment used **more total tokens on 28/28** pairs.

---

## Cross-Experiment Treatment Failure Transitions (No Causal Claim)

| Task | Exp 1 Treatment (`matched_disclosed`, `0/28` MCP) | Exp 2 Treatment (`tool_catalog_disclosed`, `28/28` MCP) | Note |
|---|---|---|---|
| `NIA-02` | **Fail (`0.333`)** — omitted `:feature:topic:api` (`AndroidFeatureImplConventionPlugin.kt:38 -> :core:ui -> api(projects.core.model)`) | Pass (`1.000`) | Substantive convention-plugin omission did not recur in either Exp 2 arm; evidence does not isolate why |
| `NIA-04` | Pass (`1.000`) | **Fail (`0.500`)** | `@Binds` lines `27`/`32` vs `fun` lines `28`/`33` (caveated) |
| `NIA-06` | **Fail (`0.833`)** | **Fail (`0.833`)** | Span `[34, 45]` vs `[34, 36]` |
| `SIG-11` | **Fail (`0.750`)** | Pass (`1.000`) | Exp 1 Treatment cited one allowlisted database (`SignalDatabase.kt`), a shared interface (`SignalDatabaseOpenHelper.kt`), and two table classes (`MessageTable.kt`, `ThreadTable.kt`). Exp 2 Treatment cited all six allowlisted `app/src/main/java/` databases. Room counts and persistence abstraction agreed across both runs. (Note: `KeyValueDatabase.kt` was cited by Exp 2 **Control**, not Exp 1 Treatment.) |

Both Experiment 2 discordant pairs favored the first-run arm (`NIA-04`: `control_first`, Control won; `SIG-11`: `treatment_first`, Treatment won). Two discordant pairs cannot establish an order effect, equivalence, or non-inferiority.
