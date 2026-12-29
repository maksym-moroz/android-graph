# `android-graph` Paired A/B Agent-Navigation Evaluation Harness (v6)

> *Note:* Recorded logs under `results/` and `report.html` were captured before the rename from `android-graph-mcp` to `android-graph` and are preserved verbatim.

Confound-aware paired A/B evaluation suite comparing a coding agent (`codex exec`) **without MCP** (Control) against the **exact same agent** configured with `android-graph mcp serve` (Treatment) across the 28 raw-source-verified tasks in [`tasks.json`](./tasks.json) (`schema_version: "2.0.0"`, `nowinandroid` and `Signal-Android`).

All scripts are **Python 3 standard-library only**, contain **zero machine-specific absolute paths**, and emit **100% zero-CDN standalone HTML** (`report.html`) and escaped Markdown (`SUMMARY.md`).

## Files

| File | Purpose |
|---|---|
| [`run_eval.py`](./run_eval.py) | Paired A/B runner (`codex exec --ephemeral --ignore-user-config`), strict 40-char `pinned_sha` & clean-tree verification, unique DB subdir, MCP preflight (`2025-06-18` + `notifications/initialized` + exact 6 tools), counterbalanced `(repo, category)` scheduling with randomized initial polarity, atomic exclusive output creation, active-proc interrupt cleanup, `result.isError` checking, nullable usage preservation, recursive key+value scrubbing |
| [`grader.py`](./grader.py) | Authoritative per-task structured JSON schemas covering all 28 `tasks.json` v2.0.0 tasks (zero ungraded prose summaries; some task schemas cue expected distinctions such as `abi_propagation_requires_api_edges`, `standalone_settings_file`, or conditional-resolution alternatives), decoupled `epistemic_confidence`, trap-subtype reporting (`exact_counterexample`, `absence`, `underdetermined`), nullable-safe deterministic sorting, full manifest and schedule integrity verification, referenced-only `index_build_id` accounting, exact McNemar / sign / quantized-tie-DP Wilcoxon tests |
| [`render_report.py`](./render_report.py) | Complete nested type/enum validation, HTML & Markdown escaping, multi-file experiment identity headers, consistent paired populations, trap-subtype & order-effect audits, zero-CDN inline SVG charts |

## Reproduction

```sh
cargo build --release --locked

# Published Experiment 2: guided graph-first workflow (single runner, concurrency=2)
python3 evals/run_eval.py \
    --bin ./target/release/android-graph \
    --corpus-dir "$ANDROID_GRAPH_CORPUS_DIR" \
    --tasks evals/tasks.json \
    --output /tmp/android-graph-eval-engaged.jsonl \
    --prompt-mode tool_catalog_disclosed \
    --model gpt-6.3-astra \
    --reasoning-effort low \
    --concurrency 2 \
    --seed 20261228

# Published Experiment 1: separate per-repo shards, combined only within Experiment 1 (never pooled with Exp 2)
python3 evals/run_eval.py \
    --bin ./target/release/android-graph \
    --corpus-dir "$ANDROID_GRAPH_CORPUS_DIR" \
    --tasks evals/tasks.json \
    --repo nowinandroid \
    --output /tmp/android-graph-eval-matched-nia.jsonl \
    --prompt-mode matched_disclosed \
    --model gpt-6.3-astra \
    --reasoning-effort low \
    --concurrency 1 \
    --seed 20261228
# Repeat with --repo Signal-Android and a separate --output path for the second shard.

# Re-render the published SUMMARY.md and report.html from checked-in artifacts
python3 evals/render_report.py \
    --tasks evals/tasks.json \
    --results evals/results/engaged_all28.jsonl \
    --companion-results \
        evals/results/nowinandroid.jsonl \
        evals/results/signal.jsonl \
    --summary-out /tmp/android-graph-summary.md \
    --html-out /tmp/android-graph-report.html
```

`--prompt-mode symmetric` is also available for byte-identical prompt experiments (not used in the published `SUMMARY.md`).

## Key Experimental Guarantees & Honest Limitations

- **Authoritative structured result**: Each task emits a strict task-specific JSON schema (`result`, `epistemic_confidence` in `{"established", "uncertain"}`, plus non-scored `evidence`/`caveats` audit trail). Agent-authored prose summaries are omitted so ungraded prose cannot contradict a graded result. Note that task-specific schemas provide structured answer scaffolding; results measure repository navigation under that scaffolding rather than unconstrained free-form answers.
- **Decoupled domain state vs epistemic confidence**: Domain propositions live directly in typed `result` fields. `epistemic_confidence` is reported independently and never mixed into factual `exact_pass`. Saying `"established"` on an incorrect answer flags `false_certainty = true` (including `absence` and `exact_counterexample` traps); saying `"established"` on a fully correct conditional rule (`NIA-14`, `SIG-14`) is calibrated, not penalized.
- **Trap subtypes**: Reported overall and split by `exact_counterexample` (`NIA-13`, `SIG-13`), `absence` (`SIG-11`, `SIG-12`), and `underdetermined` (`NIA-14`, `SIG-14`).
- **Schema neutrality**: `SIG-09` uses neutral `removed_components[].is_active_entrypoint`, and `SIG-12` uses neutral `other_injection_files` (never disclosing `job_info_scheduler` or `javax.inject`).
- **Verified `codex-cli 0.179.0` flags**: `--disable apps` prevents built-in MCP server confounds; `--disable mcp_connection_sharing` negotiates MCP `initialize` (`2025-06-18`) instead of `server/discover` (`2026-07-28`), which fails silently against servers that omit `error.data.supported` on `-32022`.
- **Prompt modes** (never mixed in one comparison): `symmetric` (default, byte-identical prompt; `codex-cli 0.179.0` defers MCP tools behind `tool_search`, showing only bare `mcp__android_graph`), `matched_disclosed` (neutral/passive disclosed availability without naming individual tools), `tool_catalog_disclosed` (prescriptive guided-adoption workflow enumerating all 6 tools and instructing graph-first querying with source cross-checks), and legacy `disclosed`.
- **Isolation classification**: Runs execute on the host with `--sandbox read-only` (write restriction), minimal env allowlist, and neutral UUID `TMPDIR`. Because unprivileged macOS sandboxing does not enforce full read-namespace container isolation, runs are classified honestly as `host_read_only_sandbox_exploratory`.
- **Manifest & pair integrity**: `run_eval.py` writes `planned_schedule` (including per-arm `prompt_sha256`), `schemas_sha256` (scoped to scheduled tasks so disjoint shards stay compatible), `prompt_template_sha256`, and `experiment_fingerprint`. `grader.py` integrity-checks the recomputed fingerprint, `tasks_sha256`, `schemas_sha256`, exact planned-vs-observed `(experiment_id, task_id, arm)` completeness (rejecting unplanned task substitutions), `pair_order`, and `arm_order_index`. Cross-experiment arm pairing is always prohibited.
- **Telemetry integrity**: Observed completed tool calls are preserved as lower bounds even on truncated streams (with `engagement` reported as invoked / unknown / observed-none); missing usage fields propagate per-accumulator to `null` across multi-turn sums; `result.isError == true` counts as an MCP error; overlapping wrapper ambiguity is tracked per group and resets once the group closes.
- **Pre-index cost**: Each Treatment run's `index_build_id` resolves strictly against its own source manifest, repository, and pinned commit (all shared metadata checked for conflicts; missing timings remain `null`).
- **Statistical scope**: Lead with observed paired differences (`exact_pass` diff; asymptotic Wald intervals suppressed when `n_pairs < 10` or `discordant` is `0` or `n_pairs`). Because tasks share 2 repositories and represent a single stochastic run per arm, McNemar/sign/Wilcoxon p-values are labeled exploratory. OS page cache is unpurged; provider prefix cache is uncontrolled.
