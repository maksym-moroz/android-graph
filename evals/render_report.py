#!/usr/bin/env python3
"""Zero-CDN standalone HTML and Markdown report generator (versioned dynamically).

Strictly validates complete report structure (including nested statuses, finite
numbers, and non-negative integer counts), escapes ALL HTML and Markdown untrusted
text (preventing markup injection in both formats), renders complete experiment
manifest identity across all merged inputs, computes shared completeness-aware
resource/operational/failure accounting for both output formats, and enforces
consistent paired denominators across every comparative table and inline SVG chart.

Standard-library only. Zero external network references, fonts, scripts, or CDNs.
"""

from __future__ import annotations

import argparse
import html
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import grader  # noqa: E402

_ALLOWED_STATUSES = {"ok", "timeout", "error"}
_ALLOWED_OUTCOMES = {"treatment_win", "control_win", "tie"}


def _req_int(value: Any, name: str, min_val: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_val:
        raise ValueError(f"Expected int >= {min_val} for {name}, got {value!r}")
    return value


def _opt_num(value: Any, name: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise ValueError(f"Expected finite number or null for {name}, got {value!r}")
    return float(value)


def _check_stat_dict(stat: Any, name: str) -> None:
    if stat is None:
        return
    if not isinstance(stat, dict):
        raise ValueError(f"{name} must be an object")
    if "n" in stat:
        _req_int(stat["n"], f"{name}.n")
    if "missing" in stat:
        _req_int(stat["missing"], f"{name}.missing")
    for k in ("mean", "median", "p95", "min", "max"):
        if k in stat:
            _opt_num(stat[k], f"{name}.{k}")


def _check_arm_dict(s: Any, name: str) -> None:
    if not isinstance(s, dict):
        raise ValueError(f"{name} must be an object")
    for k in (
        "n_assigned", "n_ok", "n_valid_response", "n_timeout", "n_error", "n_parse_errors",
        "exact_pass_count", "n_traps_assigned", "n_traps_valid", "false_certainty_traps_valid_count",
        "n_exact_assigned", "n_exact_valid", "false_uncertainty_valid_count",
    ):
        if k in s:
            _req_int(s[k], f"{name}.{k}")
    for k in (
        "exact_pass_rate", "mean_assertion_score", "median_assertion_score",
        "false_certainty_traps_valid_rate", "false_certainty_or_fail_traps_rate",
        "false_uncertainty_valid_rate",
    ):
        if k in s:
            _opt_num(s[k], f"{name}.{k}")
    for k in (
        "tool_exec_calls", "tool_calls_shell", "tool_calls_mcp", "standalone_tool_calls",
        "input_tokens", "cached_input_tokens", "uncached_input_tokens", "output_tokens",
        "total_tokens", "completion_wall_clock_s", "attempted_wall_clock_s",
    ):
        if k in s:
            _check_stat_dict(s[k], f"{name}.{k}")


def validate_report(report: dict[str, Any]) -> None:
    if not isinstance(report, dict):
        raise ValueError("Report must be a JSON object")
    sv = _req_int(report.get("schema_version"), "schema_version", min_val=1)
    if sv != grader.SCHEMA_VERSION:
        raise ValueError(f"Unsupported report schema_version={sv}; expected {grader.SCHEMA_VERSION}")
    for k in ("suite_total_tasks", "planned_tasks"):
        if k in report:
            _req_int(report[k], k)
    if "experiment_complete" in report and not isinstance(report["experiment_complete"], bool):
        raise ValueError("experiment_complete must be boolean")

    paired = report.get("paired") or {}
    if not isinstance(paired, dict):
        raise ValueError("paired must be an object")
    for k in ("n_paired_tasks", "n_unpaired_control_only", "n_unpaired_treatment_only"):
        if k in paired:
            _req_int(paired[k], f"paired.{k}")

    prim = paired.get("primary_exact_pass_diff") or {}
    for k in ("both_pass", "both_fail", "treatment_only_pass", "control_only_pass", "discordant"):
        if k in prim:
            _req_int(prim[k], f"prim.{k}")
    for k in ("treatment_minus_control", "mcnemar_exact_two_sided_p"):
        if k in prim:
            _opt_num(prim[k], f"prim.{k}")

    sec = paired.get("secondary_assertion_score") or {}
    for k in ("treatment_wins", "control_wins", "ties"):
        if k in sec:
            _req_int(sec[k], f"sec.{k}")
    _opt_num(sec.get("sign_test_exact_two_sided_p"), "sec.sign_test_exact_two_sided_p")

    eng = report.get("treatment_mcp_engagement") or {}
    for k in (
        "runs_invoked_android_graph", "runs_succeeded_android_graph", "runs_engagement_unknown",
        "runs_with_startup_warnings", "control_contaminated_runs",
        "treatment_unintended_server_runs", "total_treatment_runs",
    ):
        if k in eng:
            _req_int(eng[k], f"eng.{k}")

    wil = sec.get("wilcoxon_treatment_minus_control") or {}
    if wil:
        if not isinstance(wil, dict):
            raise ValueError("sec.wilcoxon_treatment_minus_control must be object")
        if "n_nonzero" in wil:
            _req_int(wil["n_nonzero"], "wil.n_nonzero")
        for k in ("w_pos", "w_neg", "p_value"):
            if k in wil:
                _opt_num(wil[k], f"wil.{k}")

    for repo, info in (report.get("index_cost_disclosure") or {}).items():
        if not isinstance(info, dict):
            raise ValueError(f"index_cost_disclosure.{repo} must be object")
        for k in ("n_referenced_builds", "n_treatment_tasks", "total_files", "nodes_total", "edges_total", "unresolved_diagnostics"):
            if k in info and info[k] is not None:
                _req_int(info[k], f"index_cost_disclosure.{repo}.{k}")
        for k in ("total_elapsed_ms", "total_wall_clock_ms", "amortized_elapsed_ms_per_task", "amortized_wall_ms_per_task"):
            if k in info:
                _opt_num(info[k], f"index_cost_disclosure.{repo}.{k}")

    for arm, s in (report.get("paired_by_arm") or {}).items():
        _check_arm_dict(s, f"paired_by_arm.{arm}")
        for st, sd in (s.get("trap_by_subtype") or {}).items():
            if not isinstance(sd, dict):
                raise ValueError(f"paired_by_arm.{arm}.trap_by_subtype.{st} must be object")
            for k in ("n_assigned", "n_valid", "exact_pass_count", "false_certainty_valid_count"):
                if k in sd:
                    _req_int(sd[k], f"paired_by_arm.{arm}.trap_by_subtype.{st}.{k}")
            for k in ("exact_pass_rate", "false_certainty_valid_rate", "false_certainty_or_fail_rate"):
                if k in sd:
                    _opt_num(sd[k], f"paired_by_arm.{arm}.trap_by_subtype.{st}.{k}")
    for grp_key in ("by_repo", "by_category"):
        for gname, arms in (report.get(grp_key) or {}).items():
            for arm, s in arms.items():
                _check_arm_dict(s, f"{grp_key}.{gname}.{arm}")

    for lbl, oa in (paired.get("order_effect_audit") or {}).items():
        if not isinstance(oa, dict):
            raise ValueError(f"order_effect_audit.{lbl} must be object")
        _req_int(oa.get("n_pairs", 0), f"order_effect_audit.{lbl}.n_pairs")
        _opt_num(oa.get("exact_pass_delta_mean"), f"order_effect_audit.{lbl}.exact_pass_delta_mean")
        for sk in ("total_tokens_delta", "cached_tokens_delta", "uncached_tokens_delta", "completion_wall_s_delta"):
            if sk in oa:
                _check_stat_dict(oa[sk], f"order_effect_audit.{lbl}.{sk}")

    for idx, r in enumerate(paired.get("per_task") or []):
        if not isinstance(r, dict):
            raise ValueError(f"paired.per_task[{idx}] must be object")
        for sk in ("control_status", "treatment_status"):
            if r.get(sk) is not None and r[sk] not in _ALLOWED_STATUSES:
                raise ValueError(f"paired.per_task[{idx}].{sk} invalid status: {r[sk]!r}")
        if r.get("outcome") is not None and r["outcome"] not in _ALLOWED_OUTCOMES:
            raise ValueError(f"paired.per_task[{idx}].outcome invalid: {r['outcome']!r}")
        for nk in ("control_score", "treatment_score", "score_delta", "control_wall_s", "treatment_wall_s"):
            if nk in r:
                _opt_num(r[nk], f"paired.per_task[{idx}].{nk}")


def _esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


def _md_cell(text: Any) -> str:
    """Escape raw HTML and Markdown control characters for safe table/heading rendering."""
    s = str(text).replace("\r", " ").replace("\n", " ")
    return (
        s.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("`", "\\`")
    )


def _md_code(text: Any) -> str:
    """Safe inline code span (handles edge backticks, pipes, and HTML angle brackets)."""
    s = str(text).replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    ticks = "`"
    while ticks in s:
        ticks += "`"
    if s.startswith("`") or s.endswith("`") or (s.startswith(" ") and s.endswith(" ") and len(s) >= 2):
        return f"{ticks} {s} {ticks}"
    return f"{ticks}{s}{ticks}"


def _md_code_list(items: list[str]) -> str:
    return ", ".join(_md_code(x) for x in items) if items else "none"


def _fmt_pct(val: float | None, digits: int = 1) -> str:
    return "n/a" if val is None else f"{val * 100:.{digits}f}%"


def _fmt_pct_signed(val: float | None, digits: int = 1) -> str:
    return "n/a" if val is None else f"{val * 100:+.{digits}f}%"


def _fmt_pp(val: float | None, digits: int = 1) -> str:
    return "n/a" if val is None else f"{val * 100:+.{digits}f} pp"


def _fmt_num(val: float | int | None, digits: int = 1) -> str:
    if val is None:
        return "n/a"
    if isinstance(val, int) and not isinstance(val, bool):
        return f"{val:,}"
    return f"{float(val):,.{digits}f}"


def _fmt_signed(val: float | int | None, digits: int = 1) -> str:
    if val is None:
        return "n/a"
    if isinstance(val, int) and not isinstance(val, bool):
        return f"{val:+,}"
    return f"{float(val):+,.{digits}f}"


def _fmt_stat_triple(stat: dict[str, Any] | None, digits: int = 1) -> str:
    if not stat or not stat.get("n"):
        miss = stat.get("missing", 0) if stat else 0
        return f"n/a (miss={miss})" if miss else "n/a"
    base = f"{_fmt_num(stat.get('median'), digits)} / {_fmt_num(stat.get('mean'), digits)} / {_fmt_num(stat.get('p95'), digits)}"
    miss = stat.get("missing") or 0
    return f"{base} [n={stat['n']}, miss={miss}]" if miss else base


def _fmt_p(val: float | None) -> str:
    if val is None:
        return "n/a"
    return "<0.0001" if val < 0.0001 else f"{val:.4f}"


def _opt_int_tel(run: dict[str, Any], key: str, *, require_complete: bool = True) -> int | None:
    tel = run.get("telemetry")
    if not isinstance(tel, dict):
        return None
    if require_complete and tel.get("telemetry_complete") is not True:
        return None
    v = tel.get(key)
    if v is None or isinstance(v, bool) or not isinstance(v, int):
        return None
    return v


def _sum_complete(runs: list[dict[str, Any]], key: str, *, require_usage: bool = False) -> tuple[int | None, int, int]:
    """Sum telemetry field requiring telemetry_complete=True (and usage_complete=True when requested)."""
    vals: list[int] = []
    missing = 0
    for g in runs:
        tel = g.get("telemetry") if isinstance(g.get("telemetry"), dict) else {}
        if tel.get("telemetry_complete") is not True:
            missing += 1
            continue
        if require_usage and tel.get("usage_complete") is not True:
            missing += 1
            continue
        v = _opt_int_tel(g, key, require_complete=True)
        if v is None:
            missing += 1
        else:
            vals.append(v)
    if not vals:
        return None, 0, missing
    return sum(vals), len(vals), missing


def _pair_deltas(vals: list[float]) -> dict[str, float | int | None]:
    if not vals:
        return {"n": 0, "mean": None, "median": None, "min": None, "max": None}
    return {
        "n": len(vals),
        "mean": round(statistics.mean(vals), 4),
        "median": round(statistics.median(vals), 4),
        "min": round(min(vals), 4),
        "max": round(max(vals), 4),
    }


def _meta_val_list(report: dict[str, Any], field: str) -> str:
    vals = list(dict.fromkeys(str(m.get(field)) for m in (report.get("run_metadata") or []) if m.get(field) is not None))
    return " | ".join(vals) if vals else "n/a"


def _meta_unique_values(report: dict[str, Any], field: str) -> list[str]:
    return list(dict.fromkeys(str(m.get(field)) for m in (report.get("run_metadata") or []) if m.get(field) is not None))


def _meta_utc_window(report: dict[str, Any]) -> str:
    starts = sorted(dict.fromkeys(str(m["started_at"]) for m in (report.get("run_metadata") or []) if m.get("started_at")))
    return ", ".join(starts) if starts else "n/a"


def _arm_labels(report: dict[str, Any]) -> tuple[str, str]:
    pmodes = set(_meta_unique_values(report, "prompt_mode"))
    if pmodes == {"tool_catalog_disclosed"}:
        return "Shell-guided Control", "Graph-first Treatment"
    if pmodes == {"matched_disclosed"}:
        return "Control (no MCP)", "Treatment (disclosed MCP)"
    return "Control (no MCP)", "Treatment (android_graph)"


def _prompt_mode_desc(report: dict[str, Any]) -> str:
    pmodes = set(_meta_unique_values(report, "prompt_mode"))
    if pmodes == {"tool_catalog_disclosed"}:
        return (
            "Guided-adoption deployment study (`tool_catalog_disclosed`): "
            "Control receives shell access + systematic inspection / direct source verification instructions. "
            "Treatment receives shell access + attached `android_graph` server + 6 named tools + deferred-discovery guidance + "
            "graph-first instruction + conditional source cross-check instruction. "
            "Estimates performance of two different prescribed navigation workflows; cannot isolate MCP availability, "
            "tool naming, graph-first sequencing, verification instructions, or engine efficiency separately."
        )
    if pmodes == {"matched_disclosed"}:
        return (
            "Neutral/passive disclosed availability (`matched_disclosed`): "
            "Control receives a neutral shell-only note; Treatment receives a matched note disclosing `mcp__android_graph` "
            "without naming individual tools or instructing graph-first ordering."
        )
    return f"Prompt mode(s): {', '.join(sorted(pmodes)) or 'n/a'}."


def _compute_analysis(report: dict[str, Any]) -> dict[str, Any]:
    """Single shared completeness-aware analysis model used identically by Markdown and HTML."""
    paired = report.get("paired") or {}
    per_task = paired.get("per_task") or []
    paired_ids = {str(r["task_id"]) for r in per_task}
    graded_runs = report.get("graded_runs") or []
    ctrl_runs = [g for g in graded_runs if g.get("arm") == "control" and str(g.get("task_id")) in paired_ids]
    trt_runs = [g for g in graded_runs if g.get("arm") == "treatment" and str(g.get("task_id")) in paired_ids]
    ctrl_by_id = {str(g["task_id"]): g for g in ctrl_runs}
    trt_by_id = {str(g["task_id"]): g for g in trt_runs}

    tool_calls: dict[str, int] = {}
    tool_runs: dict[str, int] = {}
    att_states: dict[str, int] = {}
    status_only_tasks: list[str] = []
    non_status_tasks: list[str] = []
    mixed_success_tasks: list[str] = []
    total_graph_calls = total_graph_ok = total_graph_err = 0
    total_all_mcp_err = 0
    graph_calls_missing = 0

    for tid in sorted(paired_ids):
        g = trt_by_id.get(tid)
        if not g:
            continue
        tel = g.get("telemetry") if isinstance(g.get("telemetry"), dict) else {}
        st = str(tel.get("mcp_attachment_state") or "unknown")
        att_states[st] = att_states.get(st, 0) + 1
        # Preserve observed completed MCP invocations as lower bounds even on incomplete streams (matching grader.py).
        c_att = _opt_int_tel(g, "mcp_tool_calls_android_graph", require_complete=False)
        c_ok = _opt_int_tel(g, "mcp_tool_calls_android_graph_ok", require_complete=False)
        c_all_err = _opt_int_tel(g, "mcp_tool_errors", require_complete=False)
        if c_att is None or c_ok is None:
            graph_calls_missing += 1
        else:
            total_graph_calls += c_att
            total_graph_ok += c_ok
            g_err = max(0, c_att - c_ok)
            total_graph_err += g_err
            if c_ok > 0 and g_err > 0:
                mixed_success_tasks.append(tid)
        if c_all_err is not None:
            total_all_mcp_err += c_all_err

        used = tel.get("mcp_tools_used")
        if isinstance(used, dict) and used:
            pos_tools = [str(k) for k, v in used.items() if isinstance(v, int) and not isinstance(v, bool) and v > 0]
            for tname, cnt in used.items():
                if isinstance(cnt, int) and not isinstance(cnt, bool) and cnt > 0:
                    tool_calls[str(tname)] = tool_calls.get(str(tname), 0) + cnt
                    tool_runs[str(tname)] = tool_runs.get(str(tname), 0) + 1
            # Only classify status-only vs architectural when telemetry stream is complete!
            if tel.get("telemetry_complete") is True:
                if pos_tools == ["graph_status"]:
                    status_only_tasks.append(tid)
                elif pos_tools:
                    non_status_tasks.append(tid)

    # Completeness-aware paired shell counts & directions (require telemetry_complete=True on BOTH arms).
    shell_pairs: list[tuple[int, int]] = []
    for tid in sorted(paired_ids):
        cs = _opt_int_tel(ctrl_by_id[tid], "command_executions", require_complete=True) if tid in ctrl_by_id else None
        ts = _opt_int_tel(trt_by_id[tid], "command_executions", require_complete=True) if tid in trt_by_id else None
        if cs is not None and ts is not None:
            shell_pairs.append((cs, ts))
    shell_fewer = sum(1 for c, t in shell_pairs if t < c)
    shell_equal = sum(1 for c, t in shell_pairs if t == c)
    shell_more = sum(1 for c, t in shell_pairs if t > c)
    shell_eliminated = sum(1 for c, t in shell_pairs if c > 0 and t == 0)

    # Shell nonzero exits (require telemetry_complete=True).
    ctrl_shell_nz_calls, _, ctrl_shell_nz_miss = _sum_complete(ctrl_runs, "command_failures")
    trt_shell_nz_calls, _, trt_shell_nz_miss = _sum_complete(trt_runs, "command_failures")
    ctrl_shell_nz_tasks = sorted(str(g["task_id"]) for g in ctrl_runs if (_opt_int_tel(g, "command_failures", require_complete=True) or 0) > 0)
    trt_shell_nz_tasks = sorted(str(g["task_id"]) for g in trt_runs if (_opt_int_tel(g, "command_failures", require_complete=True) or 0) > 0)

    # Completeness-aware resource sums (suppress differences whenever either arm has missing/incomplete records!).
    ctrl_shell_sum, _, ctrl_shell_miss = _sum_complete(ctrl_runs, "command_executions")
    trt_shell_sum, _, trt_shell_miss = _sum_complete(trt_runs, "command_executions")
    if ctrl_shell_miss > 0 or trt_shell_miss > 0:
        ctrl_shell_sum = trt_shell_sum = None
    ctrl_st_sum, _, ctrl_st_miss = _sum_complete(ctrl_runs, "standalone_tool_calls")
    trt_st_sum, _, trt_st_miss = _sum_complete(trt_runs, "standalone_tool_calls")
    if ctrl_st_miss > 0 or trt_st_miss > 0:
        ctrl_st_sum = trt_st_sum = None
    ctrl_mcp_sum, _, ctrl_mcp_miss = _sum_complete(ctrl_runs, "mcp_tool_calls_android_graph")
    trt_mcp_complete_sum, _, trt_mcp_miss = _sum_complete(trt_runs, "mcp_tool_calls_android_graph")
    trt_exec_sum = (trt_shell_sum + trt_mcp_complete_sum) if (trt_shell_sum is not None and trt_mcp_complete_sum is not None and trt_mcp_miss == 0) else None
    ctrl_exec_sum = (ctrl_shell_sum + ctrl_mcp_sum) if (ctrl_shell_sum is not None and ctrl_mcp_sum is not None and ctrl_mcp_miss == 0) else None
    raw_wall_by_task = {
        tid: (
            float(ctrl_by_id[tid]["wall_clock_s"]) if (tid in ctrl_by_id and isinstance(ctrl_by_id[tid].get("wall_clock_s"), (int, float)) and not isinstance(ctrl_by_id[tid].get("wall_clock_s"), bool)) else None,
            float(trt_by_id[tid]["wall_clock_s"]) if (tid in trt_by_id and isinstance(trt_by_id[tid].get("wall_clock_s"), (int, float)) and not isinstance(trt_by_id[tid].get("wall_clock_s"), bool)) else None,
        )
        for tid in paired_ids
    }

    tok_sums: dict[str, dict[str, Any]] = {}
    for tk in ("total_tokens", "input_tokens", "cached_input_tokens", "uncached_input_tokens", "output_tokens"):
        cs, cn, cm = _sum_complete(ctrl_runs, tk, require_usage=True)
        ts, tn, tm = _sum_complete(trt_runs, tk, require_usage=True)
        diff = (ts - cs) if (cs is not None and ts is not None and cm == 0 and tm == 0) else None
        pct = (diff / cs) if (diff is not None and cs and cs > 0) else None
        tok_sums[tk] = {"ctrl": cs, "trt": ts, "diff": diff, "pct": pct, "ctrl_miss": cm, "trt_miss": tm, "n_c": cn, "n_t": tn}

    cached_share_of_total_delta: float | None = None
    td = tok_sums["total_tokens"]["diff"]
    cd = tok_sums["cached_input_tokens"]["diff"]
    if td is not None and cd is not None and td != 0:
        cached_share_of_total_delta = cd / td

    # Completeness-aware paired token & wall-clock differences (strictly requiring status == "ok" for wall).
    tok_pairs: list[tuple[str, int, int, int]] = []
    wall_pairs: list[tuple[str, float, float, float]] = []
    for tid in sorted(paired_ids):
        cg, tg = ctrl_by_id.get(tid), trt_by_id.get(tid)
        if not cg or not tg:
            continue
        ctel = cg.get("telemetry") if isinstance(cg.get("telemetry"), dict) else {}
        ttel = tg.get("telemetry") if isinstance(tg.get("telemetry"), dict) else {}
        if ctel.get("usage_complete") is True and ttel.get("usage_complete") is True:
            cv, tv = _opt_int_tel(cg, "total_tokens"), _opt_int_tel(tg, "total_tokens")
            if cv is not None and tv is not None:
                tok_pairs.append((tid, cv, tv, tv - cv))
        if cg.get("status") == "ok" and tg.get("status") == "ok":
            cw, tw = cg.get("wall_clock_s"), tg.get("wall_clock_s")
            if isinstance(cw, (int, float)) and isinstance(tw, (int, float)) and not isinstance(cw, bool) and not isinstance(tw, bool):
                wall_pairs.append((tid, float(cw), float(tw), float(tw) - float(cw)))

    tok_more = sum(1 for *_, d in tok_pairs if d > 0)
    tok_less = sum(1 for *_, d in tok_pairs if d < 0)
    tok_equal = sum(1 for *_, d in tok_pairs if d == 0)
    wall_slower = sum(1 for *_, d in wall_pairs if d > 0)
    wall_faster = sum(1 for *_, d in wall_pairs if d < 0)
    wall_equal = sum(1 for *_, d in wall_pairs if d == 0)
    ctrl_wall_sum = sum(cw for _, cw, _, _ in wall_pairs) if len(wall_pairs) == len(paired_ids) and paired_ids else None
    trt_wall_sum = sum(tw for _, _, tw, _ in wall_pairs) if len(wall_pairs) == len(paired_ids) and paired_ids else None
    wall_sum_diff = (trt_wall_sum - ctrl_wall_sum) if (ctrl_wall_sum is not None and trt_wall_sum is not None) else None
    wall_sum_pct = (wall_sum_diff / ctrl_wall_sum) if (wall_sum_diff is not None and ctrl_wall_sum and ctrl_wall_sum > 0) else None

    # Marginal vs paired median comparisons.
    ctrl_tok_med = ((report.get("paired_by_arm") or {}).get("control") or {}).get("total_tokens", {}).get("median")
    trt_tok_med = ((report.get("paired_by_arm") or {}).get("treatment") or {}).get("total_tokens", {}).get("median")
    marg_tok_med_diff = (float(trt_tok_med) - float(ctrl_tok_med)) if (ctrl_tok_med is not None and trt_tok_med is not None) else None
    ctrl_wall_med = ((report.get("paired_by_arm") or {}).get("control") or {}).get("completion_wall_clock_s", {}).get("median")
    trt_wall_med = ((report.get("paired_by_arm") or {}).get("treatment") or {}).get("completion_wall_clock_s", {}).get("median")
    marg_wall_med_diff = (float(trt_wall_med) - float(ctrl_wall_med)) if (ctrl_wall_med is not None and trt_wall_med is not None) else None

    paired_tok_stats = _pair_deltas([float(d) for *_, d in tok_pairs])
    paired_wall_stats = _pair_deltas([d for *_, d in wall_pairs])

    # Extremes (computed directly from raw unrounded values).
    wall_slowest = sorted(wall_pairs, key=lambda x: (-x[3], x[0]))[:5]
    wall_fastest = sorted([x for x in wall_pairs if x[3] < 0], key=lambda x: (x[3], x[0]))[:5]
    tok_highest = sorted(tok_pairs, key=lambda x: (-x[3], x[0]))[:5]
    tok_lowest = sorted(tok_pairs, key=lambda x: (x[3], x[0]))[:5]

    # Rubric-defined false certainty (preserving invalid/None separately — never coerced via bool(None)!).
    def _fc_stats(runs: list[dict[str, Any]]) -> dict[str, Any]:
        valid = [g for g in runs if g.get("valid_response") is True]
        n_est = sum(1 for g in valid if g.get("epistemic_confidence") == "established")
        fc_all = sorted(str(g["task_id"]) for g in valid if g.get("false_certainty") is True)
        traps_v = [g for g in valid if g.get("is_uncertainty_trap") is True]
        nontraps_v = [g for g in valid if g.get("is_uncertainty_trap") is not True]
        fc_trap = sorted(str(g["task_id"]) for g in traps_v if g.get("false_certainty") is True)
        fc_nontrap = sorted(str(g["task_id"]) for g in nontraps_v if g.get("false_certainty") is True)
        return {
            "n_valid": len(valid),
            "n_established": n_est,
            "fc_all_ids": fc_all,
            "fc_all_count": len(fc_all),
            "fc_all_rate": (len(fc_all) / len(valid)) if valid else None,
            "n_trap_valid": len(traps_v),
            "fc_trap_ids": fc_trap,
            "fc_trap_count": len(fc_trap),
            "fc_trap_rate": (len(fc_trap) / len(traps_v)) if traps_v else None,
            "n_nontrap_valid": len(nontraps_v),
            "fc_nontrap_ids": fc_nontrap,
            "fc_nontrap_count": len(fc_nontrap),
            "fc_nontrap_rate": (len(fc_nontrap) / len(nontraps_v)) if nontraps_v else None,
        }

    fc_ctrl = _fc_stats(ctrl_runs)
    fc_trt = _fc_stats(trt_runs)

    failures: list[dict[str, Any]] = []
    for g in sorted(ctrl_runs + trt_runs, key=lambda x: (str(x["task_id"]), str(x["arm"]))):
        if not g.get("exact_pass"):
            failed_keys = sorted(k for k, v in (g.get("assertions") or {}).items() if isinstance(v, dict) and not v.get("exact"))
            fc_raw = g.get("false_certainty")
            fc_label = "n/a" if fc_raw is None else ("yes" if fc_raw else "no")
            failures.append({
                "task_id": str(g["task_id"]),
                "arm": str(g["arm"]),
                "is_trap": bool(g.get("is_uncertainty_trap")),
                "score": float(g.get("assertion_score") or 0.0),
                "confidence": str(g.get("epistemic_confidence") or "n/a"),
                "fc_label": fc_label,
                "failed_assertions": failed_keys,
            })

    # Order split on discordant pairs (descriptive only).
    discordant_orders = []
    for r in per_task:
        if r.get("control_pass") != r.get("treatment_pass"):
            c_idx = r.get("control_order_index")
            t_idx = r.get("treatment_order_index")
            winner = "treatment" if r.get("treatment_pass") else "control"
            first_arm = "control" if c_idx == 0 else ("treatment" if t_idx == 0 else "unknown")
            discordant_orders.append({"task_id": str(r["task_id"]), "first_arm": first_arm, "winner": winner})

    eng = report.get("treatment_mcp_engagement") or {}
    n_trt_assigned = int(eng.get("total_treatment_runs") or 0)
    n_trt_unk = int(eng.get("runs_engagement_unknown") or 0)
    n_trt_ident = max(0, n_trt_assigned - n_trt_unk)

    return {
        "n_paired": len(paired_ids),
        "n_trt_assigned": n_trt_assigned,
        "n_trt_ident": n_trt_ident,
        "n_trt_unk": n_trt_unk,
        "total_graph_calls": total_graph_calls,
        "total_graph_ok": total_graph_ok,
        "total_graph_err": total_graph_err,
        "total_all_mcp_err": total_all_mcp_err,
        "graph_calls_missing": graph_calls_missing,
        "mixed_success_tasks": mixed_success_tasks,
        "att_states": dict(sorted(att_states.items())),
        "status_only_tasks": status_only_tasks,
        "non_status_tasks": non_status_tasks,
        "tool_calls": dict(sorted(tool_calls.items(), key=lambda kv: (-kv[1], kv[0]))),
        "tool_runs": dict(sorted(tool_runs.items())),
        "shell_pairs_n": len(shell_pairs),
        "shell_fewer": shell_fewer,
        "shell_equal": shell_equal,
        "shell_more": shell_more,
        "shell_eliminated": shell_eliminated,
        "ctrl_shell_sum": ctrl_shell_sum,
        "trt_shell_sum": trt_shell_sum,
        "ctrl_shell_miss": ctrl_shell_miss,
        "trt_shell_miss": trt_shell_miss,
        "ctrl_exec_sum": ctrl_exec_sum,
        "trt_exec_sum": trt_exec_sum,
        "ctrl_st_sum": ctrl_st_sum,
        "trt_st_sum": trt_st_sum,
        "ctrl_st_miss": ctrl_st_miss,
        "trt_st_miss": trt_st_miss,
        "ctrl_shell_nz_calls": ctrl_shell_nz_calls,
        "trt_shell_nz_calls": trt_shell_nz_calls,
        "ctrl_shell_nz_miss": ctrl_shell_nz_miss,
        "trt_shell_nz_miss": trt_shell_nz_miss,
        "ctrl_shell_nz_tasks": ctrl_shell_nz_tasks,
        "trt_shell_nz_tasks": trt_shell_nz_tasks,
        "tok_sums": tok_sums,
        "cached_share_of_total_delta": cached_share_of_total_delta,
        "tok_pairs_n": len(tok_pairs),
        "tok_more": tok_more,
        "tok_less": tok_less,
        "tok_equal": tok_equal,
        "wall_pairs_n": len(wall_pairs),
        "wall_slower": wall_slower,
        "wall_faster": wall_faster,
        "wall_equal": wall_equal,
        "ctrl_wall_sum": ctrl_wall_sum,
        "trt_wall_sum": trt_wall_sum,
        "wall_sum_diff": wall_sum_diff,
        "wall_sum_pct": wall_sum_pct,
        "marg_tok_med_diff": marg_tok_med_diff,
        "marg_wall_med_diff": marg_wall_med_diff,
        "paired_tok_stats": paired_tok_stats,
        "paired_wall_stats": paired_wall_stats,
        "wall_slowest": wall_slowest,
        "wall_fastest": wall_fastest,
        "tok_highest": tok_highest,
        "tok_lowest": tok_lowest,
        "fc_ctrl": fc_ctrl,
        "fc_trt": fc_trt,
        "failures": failures,
        "discordant_orders": discordant_orders,
        "raw_wall_by_task": raw_wall_by_task,
    }


def _build_companion_model(primary: dict[str, Any], companion: dict[str, Any], companion_label: str | None) -> dict[str, Any]:
    """Build dynamic, verified side-by-side companion comparison model (never pooled)."""
    pa = _compute_analysis(primary)
    ca = _compute_analysis(companion)
    p_modes = _meta_val_list(primary, "prompt_mode")
    c_modes = _meta_val_list(companion, "prompt_mode")
    c_eng = companion.get("treatment_mcp_engagement") or {}
    c_inv = int(c_eng.get("runs_invoked_android_graph") or 0)
    c_tot = int(c_eng.get("total_treatment_runs") or 0)
    if companion_label:
        label = companion_label
    else:
        label = f"Companion Run ({c_modes}, {c_inv}/{c_tot} MCP invoked)"

    p_tasks = {str(r["task_id"]) for r in (primary.get("paired") or {}).get("per_task") or []}
    c_tasks = {str(r["task_id"]) for r in (companion.get("paired") or {}).get("per_task") or []}
    same_tasks = (p_tasks == c_tasks)
    diffs: list[str] = []
    for field, lbl in (
        ("prompt_mode", "prompt_mode"),
        ("concurrency", "per-runner concurrency"),
        ("model", "model"),
        ("reasoning_effort", "reasoning_effort"),
        ("service_tier", "service_tier"),
        ("binary_sha256", "binary"),
        ("tasks_sha256", "tasks"),
    ):
        pv = _meta_unique_values(primary, field)
        cv = _meta_unique_values(companion, field)
        if pv != cv:
            diffs.append(f"{lbl}: {', '.join(cv) or 'n/a'} vs {', '.join(pv) or 'n/a'}")
    p_snaps = {str(r): str(v.get("git_sha") if isinstance(v, dict) else v) for m in (primary.get("run_metadata") or []) for r, v in (m.get("repo_snapshots") or {}).items()}
    c_snaps = {str(r): str(v.get("git_sha") if isinstance(v, dict) else v) for m in (companion.get("run_metadata") or []) for r, v in (m.get("repo_snapshots") or {}).items()}
    same_snaps = (p_snaps == c_snaps)
    if not same_snaps:
        diffs.append("repo_snapshots differ")

    c_metas = companion.get("run_metadata") or []
    c_eids = [str(m.get("experiment_id")) for m in c_metas if m.get("experiment_id")]
    overlap_note = ""
    if len(c_metas) > 1:
        overlap_note = f"Multiple companion runner manifests ({len(c_metas)} separate processes); per-runner concurrency does not prove globally serial execution."

    return {
        "label": label,
        "p_modes": p_modes,
        "c_modes": c_modes,
        "same_tasks": same_tasks,
        "same_snaps": same_snaps,
        "diffs": diffs,
        "c_eids": c_eids,
        "c_utc": _meta_utc_window(companion),
        "p_utc": _meta_utc_window(primary),
        "overlap_note": overlap_note,
        "pa": pa,
        "ca": ca,
        "p_ctrl": (primary.get("paired_by_arm") or {}).get("control") or {},
        "p_trt": (primary.get("paired_by_arm") or {}).get("treatment") or {},
        "c_ctrl": (companion.get("paired_by_arm") or {}).get("control") or {},
        "c_trt": (companion.get("paired_by_arm") or {}).get("treatment") or {},
        "p_prim": (primary.get("paired") or {}).get("primary_exact_pass_diff") or {},
        "c_prim": (companion.get("paired") or {}).get("primary_exact_pass_diff") or {},
        "p_eng": primary.get("treatment_mcp_engagement") or {},
        "c_eng": c_eng,
    }


def _headline_text(report: dict[str, Any], a: dict[str, Any]) -> list[str]:
    paired = report.get("paired") or {}
    prim = paired.get("primary_exact_pass_diff") or {}
    ctrl = (report.get("paired_by_arm") or {}).get("control") or {}
    trt = (report.get("paired_by_arm") or {}).get("treatment") or {}
    eng = report.get("treatment_mcp_engagement") or {}
    n = a["n_paired"]
    tok_pct = _fmt_pct_signed(a["tok_sums"]["total_tokens"]["pct"])
    cached_share = _fmt_pct(a["cached_share_of_total_delta"])
    c_sh = _fmt_num(a["ctrl_shell_sum"], 0) if a["ctrl_shell_sum"] is not None else "n/a"
    t_sh = _fmt_num(a["trt_shell_sum"], 0) if a["trt_shell_sum"] is not None else "n/a"
    inv = int(eng.get("runs_invoked_android_graph") or 0)
    n_est_tot = a["fc_ctrl"]["n_established"] + a["fc_trt"]["n_established"]
    n_val_tot = a["fc_ctrl"]["n_valid"] + a["fc_trt"]["n_valid"]
    est_phrase = f"All {n_est_tot}/{n_val_tot}" if (n_val_tot > 0 and n_est_tot == n_val_tot) else f"{n_est_tot}/{n_val_tot}"
    return [
        f"Across {n} paired tasks, both arms passed {ctrl.get('exact_pass_count', 0)}/{n} ({_fmt_pct(ctrl.get('exact_pass_rate'))}) vs {trt.get('exact_pass_count', 0)}/{n} ({_fmt_pct(trt.get('exact_pass_rate'))}) strict exact pass (Δ = {_fmt_pp(prim.get('treatment_minus_control'))}; 2×2: both={prim.get('both_pass', 0)}, neither={prim.get('both_fail', 0)}, T-only={prim.get('treatment_only_pass', 0)}, C-only={prim.get('control_only_pass', 0)}).",
        f"Treatment recorded android_graph invocations on {inv}/{a['n_trt_ident']} identifiable runs ({len(a['status_only_tasks'])}/{n} status-only: {', '.join(a['status_only_tasks']) or 'none'}; {a['total_graph_calls']} calls: {a['total_graph_ok']} ok, {a['total_graph_err']} error).",
        f"Total tokens changed by {_fmt_signed(a['tok_sums']['total_tokens']['diff'], 0)} ({tok_pct}); Treatment used more tokens on {a['tok_more']}/{a['tok_pairs_n']} pairs (paired median Δ {_fmt_signed(a['paired_tok_stats']['median'], 1)} tok; cached input = {cached_share} of net token delta). Completion was slower on {a['wall_slower']}/{a['wall_pairs_n']} ok pairs (paired median Δ {_fmt_signed(a['paired_wall_stats']['median'], 2)} s). Shell calls totaled {c_sh} (C) vs {t_sh} (T); {a['shell_eliminated']}/{a['shell_pairs_n']} eligible pairs eliminated shell calls.",
        f"Overall rubric-defined false certainty (all valid runs) was {a['fc_ctrl']['fc_all_count']}/{a['fc_ctrl']['n_valid']} (C) vs {a['fc_trt']['fc_all_count']}/{a['fc_trt']['n_valid']} (T); trap={a['fc_ctrl']['fc_trap_count']}/{a['fc_ctrl']['n_trap_valid']} vs {a['fc_trt']['fc_trap_count']}/{a['fc_trt']['n_trap_valid']}, non-trap={a['fc_ctrl']['fc_nontrap_count']}/{a['fc_ctrl']['n_nontrap_valid']} vs {a['fc_trt']['fc_nontrap_count']}/{a['fc_trt']['n_nontrap_valid']}. {est_phrase} valid responses declared established; no calibration improvement is established.",
    ]


def _all_meta_rows(report: dict[str, Any]) -> list[tuple[str, str]]:
    metas = report.get("run_metadata") or []
    paired = report.get("paired") or {}
    rows: list[tuple[str, str]] = [
        ("Input Files Merged", str(len(metas))),
        ("Coverage (paired / planned / suite)", f"{paired.get('n_paired_tasks', 0)} / {report.get('planned_tasks', 0)} / {report.get('suite_total_tasks', 0)}"),
        ("Experiment Complete", str(bool(report.get("experiment_complete", False)))),
    ]
    if not metas:
        return rows
    for field, label in (
        ("experiment_id", "Experiment ID(s)"),
        ("started_at", "Manifest Started (UTC)"),
        ("experiment_fingerprint", "Fingerprint(s)"),
        ("prompt_mode", "Prompt Mode(s)"),
        ("model", "Model(s)"),
        ("reasoning_effort", "Reasoning Effort(s)"),
        ("service_tier", "Service Tier(s)"),
        ("isolation_classification", "Isolation Class"),
        ("seed", "Order Seed(s)"),
        ("timeout_s", "Timeout(s)"),
        ("concurrency", "Per-Runner Concurrency"),
        ("codex_version", "Codex CLI"),
        ("binary_sha256", "Binary SHA-256"),
        ("tasks_sha256", "Tasks SHA-256"),
        ("os_cache_control", "OS Cache Control"),
        ("provider_cache_control", "Provider Cache Control"),
    ):
        vals = _meta_unique_values(report, field)
        if vals:
            rows.append((label, " | ".join(vals)))
    feats = list(dict.fromkeys(", ".join(str(x) for x in (m.get("codex_disabled_features") or [])) for m in metas if m.get("codex_disabled_features")))
    if feats:
        rows.append(("Disabled Features", " | ".join(feats)))
    snaps_all: dict[str, set[str]] = {}
    for m in metas:
        for r, info in (m.get("repo_snapshots") or {}).items():
            snaps_all.setdefault(str(r), set()).add(str(info.get("git_sha") if isinstance(info, dict) else info)[:12])
    if snaps_all:
        rows.append(("Pinned Repo Snapshots", ", ".join(f"{r}@{'/'.join(sorted(shas))}" for r, shas in sorted(snaps_all.items()))))
    return rows


def _banner_messages(report: dict[str, Any]) -> list[str]:
    msgs: list[str] = []
    eng = report.get("treatment_mcp_engagement") or {}
    for w in report.get("merge_warnings") or []:
        msgs.append(f"HETEROGENEOUS MERGE: {w}")
    if not report.get("experiment_complete", False):
        msgs.append(f"INCOMPLETE EXPERIMENT: {report.get('paired', {}).get('n_paired_tasks', 0)} paired tasks vs {report.get('planned_tasks', 0)} planned.")
    if (eng.get("control_contaminated_runs") or 0) > 0:
        msgs.append(f"CONTROL CONTAMINATION: {eng['control_contaminated_runs']} Control run(s) executed MCP tools or saw unintended servers.")
    if (eng.get("treatment_unintended_server_runs") or 0) > 0:
        msgs.append(f"UNINTENDED SERVERS: {eng['treatment_unintended_server_runs']} Treatment run(s) saw unintended MCP servers.")
    if (eng.get("total_treatment_runs") or 0) > 0:
        total_t = int(eng["total_treatment_runs"])
        unk_t = int(eng.get("runs_engagement_unknown") or 0)
        ident_t = total_t - unk_t
        inv_t = int(eng.get("runs_invoked_android_graph") or 0)
        if ident_t == 0:
            msgs.append(f"MCP ENGAGEMENT UNAVAILABLE: all {total_t} Treatment run(s) have incomplete/unknown telemetry.")
        elif inv_t == 0:
            msgs.append(f"ZERO MCP ENGAGEMENT: android_graph invoked in 0 / {ident_t} identifiable Treatment runs (unknown: {unk_t}, startup warnings: {eng.get('runs_with_startup_warnings', 0)}).")
    oa = (report.get("paired") or {}).get("order_effect_audit") or {}
    c_first = int((oa.get("control_first") or {}).get("n_pairs") or 0)
    t_first = int((oa.get("treatment_first") or {}).get("n_pairs") or 0)
    if (c_first + t_first) >= 4 and abs(c_first - t_first) > 2:
        msgs.append(f"ORDER IMBALANCE: realized arm order is C-first={c_first} vs T-first={t_first}.")
    return msgs


def _trap_status_label(passed: bool, fc: bool | None) -> str:
    if fc is None:
        return "n/a"
    if fc:
        return "FC"
    return "PASS" if passed else "FAIL"


def _fmt_svg_val(val: float, fmt: str) -> str:
    if fmt == "pct1":
        return f"{val:.1f}%"
    if fmt == "int":
        return f"{val:,.0f}"
    if fmt == "k2":
        return f"{val:.2f}k" if abs(val) < 10.0 else f"{val:.1f}k"
    if fmt == "sec2":
        return f"{val:.2f}s"
    if fmt == "num1":
        return f"{val:.1f}"
    return f"{val:.2f}"


def _svg_grouped_bar(
    title: str,
    categories: list[str],
    ctrl_vals: list[float | None],
    trt_vals: list[float | None],
    *,
    ctrl_label: str = "Control",
    trt_label: str = "Treatment",
    unit: str = "",
    max_val: float | None = None,
    val_fmt: str = "num1",
) -> str:
    w, h = 540, 232
    pad_l, pad_r, pad_t, pad_b = 58, 16, 36, 52
    plot_w, plot_h = w - pad_l - pad_r, h - pad_t - pad_b
    finite = [float(v) for v in [*ctrl_vals, *trt_vals] if v is not None]
    peak = max_val if max_val is not None else (max(finite) if finite else 1.0)
    peak = peak if peak > 0 else 1.0
    n = max(1, len(categories))
    group_w = plot_w / n
    bar_w = min(40.0, group_w * 0.32)

    parts = [
        f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="{_esc(title)}">',
        f'<text x="{w / 2:.1f}" y="20" text-anchor="middle" class="chart-title">{_esc(title)}</text>',
    ]
    for frac in (0.0, 0.5, 1.0):
        y = pad_t + plot_h * (1.0 - frac)
        lbl = f"{peak * frac:,.0f}{unit}" if peak >= 10 else f"{peak * frac:.1f}{unit}"
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w - pad_r}" y2="{y:.1f}" class="grid" />')
        parts.append(f'<text x="{pad_l - 6}" y="{y + 4:.1f}" text-anchor="end" class="axis-lbl">{_esc(lbl)}</text>')

    for idx, cat in enumerate(categories):
        cx = pad_l + group_w * (idx + 0.5)
        for offset, val, cls in ((-bar_w - 3, ctrl_vals[idx], "bar-ctrl"), (3, trt_vals[idx], "bar-trt")):
            if val is None:
                parts.append(f'<text x="{cx + offset + bar_w / 2:.1f}" y="{pad_t + plot_h - 6:.1f}" text-anchor="middle" class="na-lbl">n/a</text>')
            else:
                bh = max(0.0, val) / peak * plot_h
                by = pad_t + plot_h - bh
                vlbl = _fmt_svg_val(float(val), val_fmt)
                parts.append(f'<rect x="{cx + offset:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="3" class="{cls}" />')
                parts.append(f'<text x="{cx + offset + bar_w / 2:.1f}" y="{by - 4:.1f}" text-anchor="middle" class="val-lbl">{_esc(vlbl)}</text>')
        parts.append(f'<text x="{cx:.1f}" y="{pad_t + plot_h + 18:.1f}" text-anchor="middle" class="cat-lbl">{_esc(cat)}</text>')

    lx, ly = pad_l, h - 10
    parts.append(f'<rect x="{lx}" y="{ly - 9}" width="10" height="10" rx="2" class="bar-ctrl" />')
    parts.append(f'<text x="{lx + 14}" y="{ly}" class="legend-lbl">{_esc(ctrl_label)}</text>')
    parts.append(f'<rect x="{lx + 160}" y="{ly - 9}" width="10" height="10" rx="2" class="bar-trt" />')
    parts.append(f'<text x="{lx + 174}" y="{ly}" class="legend-lbl">{_esc(trt_label)}</text>')
    parts.append("</svg>")
    return "\n".join(parts)


def render_markdown(
    report: dict[str, Any],
    *,
    companion: dict[str, Any] | None = None,
    companion_label: str | None = None,
) -> str:
    validate_report(report)
    if companion is not None:
        validate_report(companion)
    a = _compute_analysis(report)
    c_lbl, t_lbl = _arm_labels(report)
    arm_src = report.get("paired_by_arm") or {}
    ctrl = arm_src.get("control") or {}
    trt = arm_src.get("treatment") or {}
    paired = report.get("paired") or {}
    prim = paired.get("primary_exact_pass_diff") or {}
    sec = paired.get("secondary_assertion_score") or {}
    wil = sec.get("wilcoxon_treatment_minus_control") or {}
    deltas = paired.get("paired_deltas_treatment_minus_control") or {}
    order_audit = paired.get("order_effect_audit") or {}
    eng = report.get("treatment_mcp_engagement") or {}
    idx_disc = report.get("index_cost_disclosure") or {}
    n_est_h = a["fc_ctrl"]["n_established"] + a["fc_trt"]["n_established"]
    n_val_h = a["fc_ctrl"]["n_valid"] + a["fc_trt"]["n_valid"]
    est_phrase_h = f"All {n_est_h}/{n_val_h}" if (n_val_h > 0 and n_est_h == n_val_h) else f"{n_est_h}/{n_val_h}"
    trap_fc_fails = [f for f in a["failures"] if f["is_trap"] and f["fc_label"] == "yes"]
    trap_note_h = (
        f"Trap rubric-defined FC entries: "
        + ", ".join(f'{_esc(f["task_id"])} ({_esc(f["arm"])}: {_esc(", ".join(f["failed_assertions"]))})' for f in trap_fc_fails)
        + ". "
        if trap_fc_fails
        else "No trap rubric-defined FC entries. "
    )
    audit_link_html = ' Detailed source decomposition: <a href="results/engaged_all28_audit.md">results/engaged_all28_audit.md</a>.' if any("tool_catalog_disclosed" == str(m.get("prompt_mode")) for m in (report.get("run_metadata") or [])) else ""
    ver = _req_int(report["schema_version"], "schema_version", min_val=1)

    lines = [f"# Agent Navigation Evaluation Report (Paired A/B, v{ver})", ""]
    for b in _banner_messages(report):
        lines.append(f"> **WARNING:** {_md_cell(b)}")
        lines.append("")

    lines.append(f"> **Intervention Definition:** {_prompt_mode_desc(report)}")
    lines.append("")
    lines.extend(["## Executive Summary (Exploratory Paired Comparison)", ""])
    for hl in _headline_text(report, a):
        lines.append(f"- {hl}")
    lines.append("")

    lines.extend([
        "## Aggregate Resource & Execution Accounting (Paired Tasks)", "",
        "Monetary pricing is intentionally omitted (no verified pricing schedule). "
        "Sum of completion wall times measures accumulated subprocess duration; under concurrent execution it is not elapsed experiment time.",
        "",
        "| Metric | " + _md_cell(c_lbl) + " | " + _md_cell(t_lbl) + " | Difference (T − C) |",
        "|---|---:|---:|---:|",
    ])
    for tk, tlbl in (
        ("total_tokens", "Total Tokens (sum)"),
        ("cached_input_tokens", "Cached Input Tokens (sum)"),
        ("uncached_input_tokens", "Uncached Input Tokens (sum)"),
        ("output_tokens", "Output Tokens (sum)"),
    ):
        ts = a["tok_sums"][tk]
        pct_s = f" ({_fmt_pct_signed(ts['pct'])})" if ts["pct"] is not None else ""
        lines.append(f"| {tlbl} | {_fmt_num(ts['ctrl'], 0)} | {_fmt_num(ts['trt'], 0)} | {_fmt_signed(ts['diff'], 0)}{pct_s} |")
    sh_diff = (a["trt_shell_sum"] - a["ctrl_shell_sum"]) if (a["ctrl_shell_sum"] is not None and a["trt_shell_sum"] is not None) else None
    sh_pct = f" ({_fmt_pct_signed(sh_diff / a['ctrl_shell_sum'])})" if (sh_diff is not None and a["ctrl_shell_sum"]) else ""
    ex_diff = (a["trt_exec_sum"] - a["ctrl_exec_sum"]) if (a["ctrl_exec_sum"] is not None and a["trt_exec_sum"] is not None) else None
    ex_pct = f" ({_fmt_pct_signed(ex_diff / a['ctrl_exec_sum'])})" if (ex_diff is not None and a["ctrl_exec_sum"]) else ""
    lines.extend([
        f"| Shell Executions (sum) | {_fmt_num(a['ctrl_shell_sum'], 0)} | {_fmt_num(a['trt_shell_sum'], 0)} | {_fmt_signed(sh_diff, 0)}{sh_pct} |",
        f"| Shell + MCP Executions (sum) | {_fmt_num(a['ctrl_exec_sum'], 0)} | {_fmt_num(a['trt_exec_sum'], 0)} | {_fmt_signed(ex_diff, 0)}{ex_pct} |",
        f"| Standalone Wrappers (sum) | {_fmt_num(a['ctrl_st_sum'], 0)} | {_fmt_num(a['trt_st_sum'], 0)} | {_fmt_signed((a['trt_st_sum'] - a['ctrl_st_sum']) if (a['ctrl_st_sum'] is not None and a['trt_st_sum'] is not None) else None, 0)} |",
        f"| Accumulated Completion Wall-Clock, s (ok pairs) | {_fmt_num(a['ctrl_wall_sum'], 2)} | {_fmt_num(a['trt_wall_sum'], 2)} | {_fmt_signed(a['wall_sum_diff'], 2)} s ({_fmt_pct_signed(a['wall_sum_pct'])}) |",
        "",
        f"- **Direction counts (paired):** Total tokens higher for Treatment on `{a['tok_more']}/{a['tok_pairs_n']}` pairs (lower `{a['tok_less']}`, equal `{a['tok_equal']}`). "
        f"Completion wall-clock slower on `{a['wall_slower']}/{a['wall_pairs_n']}` ok pairs (faster `{a['wall_faster']}`, equal `{a['wall_equal']}`). "
        f"Shell usage: fewer `{a['shell_fewer']}`, equal `{a['shell_equal']}`, more `{a['shell_more']}`, eliminated (`C>0, T=0`) `{a['shell_eliminated']}` (eligible `{a['shell_pairs_n']}`).",
        f"- **Marginal vs paired median differences (T − C):** Total tokens: difference of arm medians `{_fmt_signed(a['marg_tok_med_diff'], 1)}` vs median of paired differences `{_fmt_signed(a['paired_tok_stats']['median'], 1)}` (mean `{_fmt_signed(a['paired_tok_stats']['mean'], 1)}`). "
        f"Completion wall-clock: difference of arm medians `{_fmt_signed(a['marg_wall_med_diff'], 2)} s` vs median of paired differences `{_fmt_signed(a['paired_wall_stats']['median'], 2)} s` (mean `{_fmt_signed(a['paired_wall_stats']['mean'], 2)} s`).",
        f"- **Cached-input share of net token delta:** `{_fmt_pct(a['cached_share_of_total_delta'])}` of aggregate additional tokens were reported as cached input. Retained telemetry cannot isolate deferred discovery from other workflow differences (extra operations, prompts, schemas, tool outputs).",
        "",
    ])

    lines.extend([
        "## Primary & Secondary Comparison (Paired Tasks Only)", "",
        f"**Paired tasks**: {paired.get('n_paired_tasks', 0)} "
        f"(excluded unpaired: {paired.get('n_unpaired_control_only', 0)} control-only, {paired.get('n_unpaired_treatment_only', 0)} treatment-only) · "
        f"**Primary 2×2**: both={prim.get('both_pass', 0)}, neither={prim.get('both_fail', 0)}, T-only={prim.get('treatment_only_pass', 0)}, C-only={prim.get('control_only_pass', 0)}, Δ={_fmt_pp(prim.get('treatment_minus_control'))} (exploratory exact McNemar `p = {_fmt_p(prim.get('mcnemar_exact_two_sided_p'))}`).",
        "",
        f"| Metric (Denominator) | {_md_cell(c_lbl)} | {_md_cell(t_lbl)} |",
        "|---|---:|---:|",
        f"| Harness Completion (ok / valid / timeout / error) | {ctrl.get('n_ok', 0)} / {ctrl.get('n_valid_response', 0)} / {ctrl.get('n_timeout', 0)} / {ctrl.get('n_error', 0)} | {trt.get('n_ok', 0)} / {trt.get('n_valid_response', 0)} / {trt.get('n_timeout', 0)} / {trt.get('n_error', 0)} |",
        f"| **Structured Exact Pass — Primary** (all assigned) | {_fmt_pct(ctrl.get('exact_pass_rate'))} ({ctrl.get('exact_pass_count', 0)}/{ctrl.get('n_assigned', 0)}) | {_fmt_pct(trt.get('exact_pass_rate'))} ({trt.get('exact_pass_count', 0)}/{trt.get('n_assigned', 0)}) |",
        f"| Mean Assertion Score — Secondary (all assigned) | {_fmt_pct(ctrl.get('mean_assertion_score'))} | {_fmt_pct(trt.get('mean_assertion_score'))} |",
        f"| **Overall Rubric-Defined FC** (valid runs) | {_fmt_pct(a['fc_ctrl']['fc_all_rate'])} ({a['fc_ctrl']['fc_all_count']}/{a['fc_ctrl']['n_valid']}) | {_fmt_pct(a['fc_trt']['fc_all_rate'])} ({a['fc_trt']['fc_all_count']}/{a['fc_trt']['n_valid']}) |",
        f"| ↳ Trap Rubric-Defined FC (valid traps) | {_fmt_pct(a['fc_ctrl']['fc_trap_rate'])} ({a['fc_ctrl']['fc_trap_count']}/{a['fc_ctrl']['n_trap_valid']}) | {_fmt_pct(a['fc_trt']['fc_trap_rate'])} ({a['fc_trt']['fc_trap_count']}/{a['fc_trt']['n_trap_valid']}) |",
        f"| ↳ Non-Trap Rubric-Defined FC (valid non-traps) | {_fmt_pct(a['fc_ctrl']['fc_nontrap_rate'])} ({a['fc_ctrl']['fc_nontrap_count']}/{a['fc_ctrl']['n_nontrap_valid']}) | {_fmt_pct(a['fc_trt']['fc_nontrap_rate'])} ({a['fc_trt']['fc_nontrap_count']}/{a['fc_trt']['n_nontrap_valid']}) |",
        f"| Responses Declaring `established` (valid) | {a['fc_ctrl']['n_established']}/{a['fc_ctrl']['n_valid']} | {a['fc_trt']['n_established']}/{a['fc_trt']['n_valid']} |",
        f"| Over-Hedging on Exact Tasks (valid answers) | {_fmt_pct(ctrl.get('false_uncertainty_valid_rate'))} ({ctrl.get('false_uncertainty_valid_count', 0)}/{ctrl.get('n_exact_valid', 0)}) | {_fmt_pct(trt.get('false_uncertainty_valid_rate'))} ({trt.get('false_uncertainty_valid_count', 0)}/{trt.get('n_exact_valid', 0)}) |",
        f"| Shell + MCP Executions (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('tool_exec_calls'))} | {_fmt_stat_triple(trt.get('tool_exec_calls'))} |",
        f"| Shell Calls (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('tool_calls_shell'))} | {_fmt_stat_triple(trt.get('tool_calls_shell'))} |",
        f"| MCP Executions (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('tool_calls_mcp'))} | {_fmt_stat_triple(trt.get('tool_calls_mcp'))} |",
        f"| Standalone Wrappers (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('standalone_tool_calls'))} | {_fmt_stat_triple(trt.get('standalone_tool_calls'))} |",
        f"| Input Tokens incl. Cached (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('input_tokens'), 0)} | {_fmt_stat_triple(trt.get('input_tokens'), 0)} |",
        f"| Cached Input Tokens (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('cached_input_tokens'), 0)} | {_fmt_stat_triple(trt.get('cached_input_tokens'), 0)} |",
        f"| Uncached Input Tokens (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('uncached_input_tokens'), 0)} | {_fmt_stat_triple(trt.get('uncached_input_tokens'), 0)} |",
        f"| Output Tokens (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('output_tokens'), 0)} | {_fmt_stat_triple(trt.get('output_tokens'), 0)} |",
        f"| Total Tokens in+out (med / mean / p95*) | {_fmt_stat_triple(ctrl.get('total_tokens'), 0)} | {_fmt_stat_triple(trt.get('total_tokens'), 0)} |",
        f"| Completion Wall-Clock, s (ok runs, med / mean / p95*) | {_fmt_stat_triple(ctrl.get('completion_wall_clock_s'), 2)} | {_fmt_stat_triple(trt.get('completion_wall_clock_s'), 2)} |",
        "",
        "*Nearest-rank `p95 = ceil(0.95 × n)`: equals the sample maximum at `n=14` and the 2nd-largest observation at `n=28`.",
        "",
    ])

    # Extremes table (from raw unrounded paired differences).
    lines.extend([
        "## Paired Extremes (Raw Unrounded T − C)", "",
        "| Direction | Task | Control | Treatment | Δ (T − C) |",
        "|---|---|---:|---:|---:|",
    ])
    for tid, cw, tw, dw in a["wall_slowest"]:
        lines.append(f"| Largest wall Δ | {_md_code(tid)} | {cw:.2f} s | {tw:.2f} s | {dw:+.2f} s |")
    for tid, cw, tw, dw in a["wall_fastest"]:
        lines.append(f"| Faster wall Δ | {_md_code(tid)} | {cw:.2f} s | {tw:.2f} s | {dw:+.2f} s |")
    for tid, cv, tv, dv in a["tok_highest"]:
        lines.append(f"| Largest token Δ | {_md_code(tid)} | {cv:,} | {tv:,} | {dv:+,} |")
    for tid, cv, tv, dv in a["tok_lowest"]:
        lines.append(f"| Smallest token Δ | {_md_code(tid)} | {cv:,} | {tv:,} | {dv:+,} |")
    lines.append("")

    # Always render operational accounting (even at zero uptake!).
    lines.extend([
        "## Operational Signals, MCP Tool Distribution & Failure Audit", "",
        "Separates harness completion, MCP protocol/application errors, shell nonzero exits, status-only calls, and official grading failures. "
        "Note: `confirmed_invoked` means at least one graph call succeeded under the parser's protocol-level check (mixed ok/error runs still qualify); "
        "shell nonzero exits may include legitimate unsuccessful searches (raw command transcripts are not retained).",
        "",
        f"- **MCP engagement (paired Treatment):** invoked `{eng.get('runs_invoked_android_graph', 0)}/{a['n_trt_assigned']}` (identifiable `{a['n_trt_ident']}`, unknown `{a['n_trt_unk']}`); "
        f"non-status architectural tool invoked `{len(a['non_status_tasks'])}/{a['n_trt_assigned']}`; "
        f"`graph_status`-only `{len(a['status_only_tasks'])}/{a['n_trt_assigned']}` ({_md_code_list(a['status_only_tasks'])}); "
        f"mixed ok+error `{len(a['mixed_success_tasks'])}` ({_md_code_list(a['mixed_success_tasks'])}).",
        f"- **Graph MCP call totals:** `{a['total_graph_calls']}` attempted (`{a['total_graph_ok']}` ok, `{a['total_graph_err']}` graph errors, missing-count runs `{a['graph_calls_missing']}`); all-server MCP errors `{a['total_all_mcp_err']}`; attachment states {_md_code(json.dumps(a['att_states']))}.",
        f"- **Shell nonzero exits:** Control `{_fmt_num(a['ctrl_shell_nz_calls'], 0)}` ({_md_code_list(a['ctrl_shell_nz_tasks'])}) | Treatment `{_fmt_num(a['trt_shell_nz_calls'], 0)}` ({_md_code_list(a['trt_shell_nz_tasks'])}).",
        f"- **Rubric-defined FC IDs (valid):** Control {_md_code_list(a['fc_ctrl']['fc_all_ids'])} (trap: {_md_code_list(a['fc_ctrl']['fc_trap_ids'])}; non-trap: {_md_code_list(a['fc_ctrl']['fc_nontrap_ids'])}) | "
        f"Treatment {_md_code_list(a['fc_trt']['fc_all_ids'])} (trap: {_md_code_list(a['fc_trt']['fc_trap_ids'])}; non-trap: {_md_code_list(a['fc_trt']['fc_nontrap_ids'])}).",
        "",
    ])
    if a["tool_calls"]:
        lines.extend(["| MCP Tool | Total Calls | Runs Invoking |", "|---|---:|---:|"])
        for tname, cnt in a["tool_calls"].items():
            lines.append(f"| {_md_code(tname)} | {cnt} | {a['tool_runs'].get(tname, 0)}/{a['n_paired']} |")
        lines.append("")
    if a["failures"]:
        lines.extend(["| Task | Arm | Trap | Score | Confidence | Rubric FC | Failed Assertions |", "|---|---|---|---:|---|---|---|"])
        for f in a["failures"]:
            lines.append(
                f"| {_md_code(f['task_id'])} | {_md_cell(f['arm'])} | {'yes' if f['is_trap'] else 'no'} | "
                f"{f['score']:.3f} | {_md_cell(f['confidence'])} | {_md_cell(f['fc_label'])} | "
                f"{_md_code(', '.join(f['failed_assertions']))} |"
            )
        lines.extend([
            "",
            "For assertion-level source decomposition, rubric-vs-factual distinctions, and agent-reported partial-coverage/freshness/lookup observations, see the companion audit markdown (e.g., `evals/results/engaged_all28_audit.md`).",
            "",
        ])
    else:
        lines.extend(["No official grading failures in paired tasks.", ""])

    if idx_disc:
        lines.extend([
            "## One-Time Pre-Index Cost Disclosure (Referenced Builds Only)", "",
            "Index builds execute outside per-task subprocess wall clocks (and prior to both arms, so OS page-cache warmup may affect Control as well).",
            "",
            "| Repo | Ref Builds | Tasks | Internal ms | Wall ms | Amort Int/task | Amort Wall/task | Files | Nodes | Edges | Unresolved |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for repo, info in sorted(idx_disc.items()):
            lines.append(
                f"| {_md_code(repo)} | {_md_cell(info.get('n_referenced_builds', 0))} | {_md_cell(info.get('n_treatment_tasks', 0))} | "
                f"{_fmt_num(info.get('total_elapsed_ms'), 1)} | {_fmt_num(info.get('total_wall_clock_ms'), 1)} | "
                f"{_fmt_num(info.get('amortized_elapsed_ms_per_task'), 1)} | {_fmt_num(info.get('amortized_wall_ms_per_task'), 1)} | "
                f"{_fmt_num(info.get('total_files'), 0)} | {_fmt_num(info.get('nodes_total'), 0)} | "
                f"{_fmt_num(info.get('edges_total'), 0)} | {_fmt_num(info.get('unresolved_diagnostics'), 0)} |"
            )
        lines.append("")

    for heading, groups in (("Per-Repository Breakdown (Paired)", report.get("by_repo") or {}), ("Per-Category Breakdown (Paired)", report.get("by_category") or {})):
        if groups:
            lines.extend([f"## {heading}", "", "| Group | Arm | n | Exact Pass | Mean Score | Trap FC (valid) | Med Exec | Med Total Tok | Med Wall ok (s) |", "|---|---|---:|---:|---:|---:|---:|---:|---:|"])
            for g, arms in sorted(groups.items()):
                for arm in ("control", "treatment"):
                    s = arms.get(arm)
                    if s:
                        lines.append(
                            f"| {_md_code(g)} | {_md_cell(arm)} | {s['n_assigned']} | {_fmt_pct(s.get('exact_pass_rate'))} | "
                            f"{_fmt_pct(s.get('mean_assertion_score'))} | {_fmt_pct(s.get('false_certainty_traps_valid_rate'))} | "
                            f"{_fmt_num((s.get('tool_exec_calls') or {}).get('median'), 1)} | "
                            f"{_fmt_num((s.get('total_tokens') or {}).get('median'), 0)} | "
                            f"{_fmt_num((s.get('completion_wall_clock_s') or {}).get('median'), 2)} |"
                        )
            lines.append("")

    per_task = paired.get("per_task") or []
    traps = [r for r in per_task if r.get("is_uncertainty_trap")]
    if traps:
        lines.extend(["## Trap Subtype Breakdown (Paired, Rubric-Defined)", "", "| Subtype | Arm | Assigned | Valid | Exact Pass | Rubric FC (valid) | FC or Invalid (all) |", "|---|---|---:|---:|---:|---:|---:|"])
        for st in ("exact_counterexample", "absence", "underdetermined"):
            for arm_lbl, arm_d in (("control", ctrl), ("treatment", trt)):
                sd = (arm_d.get("trap_by_subtype") or {}).get(st) or {}
                lines.append(
                    f"| {_md_code(st)} | {_md_cell(arm_lbl)} | {sd.get('n_assigned', 0)} | {sd.get('n_valid', 0)} | "
                    f"{_fmt_pct(sd.get('exact_pass_rate'))} ({sd.get('exact_pass_count', 0)}/{sd.get('n_assigned', 0)}) | "
                    f"{_fmt_pct(sd.get('false_certainty_valid_rate'))} ({sd.get('false_certainty_valid_count', 0)}/{sd.get('n_valid', 0)}) | "
                    f"{_fmt_pct(sd.get('false_certainty_or_fail_rate'))} |"
                )
        lines.extend(["", "| Task | Repo | Subtype | Mode | Ctrl (conf, status) | Trt (conf, status) | Trt MCP | Outcome |", "|---|---|---|---|---|---|---:|---|"])
        for r in traps:
            lines.append(
                f"| {_md_code(r['task_id'])} | {_md_code(r['repo'])} | {_md_code(r.get('trap_subtype') or 'n/a')} | {_md_code(r['grading_mode'])} | "
                f"{_md_cell(r['control_confidence'])} ({_trap_status_label(bool(r['control_pass']), r['control_false_certainty'])}) | "
                f"{_md_cell(r['treatment_confidence'])} ({_trap_status_label(bool(r['treatment_pass']), r['treatment_false_certainty'])}) | "
                f"{_fmt_num(r.get('treatment_mcp_calls'), 0)} | {_md_cell(r['outcome'])} |"
            )
        lines.append("")

    if per_task:
        lines.extend(["## Per-Task Paired Results", "", "| Task | Repo | Category | Status (C/T) | Ctrl (P/F) | Trt (P/F) | Δ | Outcome | Exec (C/T[mcp/st]) | Tokens (C/T) | Wall s (C/T) |", "|---|---|---|---|---:|---:|---:|---|---:|---:|---:|"])
        for r in per_task:
            raw_cw, raw_tw = a["raw_wall_by_task"].get(str(r["task_id"]), (r.get("control_wall_s"), r.get("treatment_wall_s")))
            lines.append(
                f"| {_md_code(r['task_id'])} | {_md_code(r['repo'])} | {_md_code(r['category'])} | "
                f"{_md_cell(r['control_status'])}/{_md_cell(r['treatment_status'])} | "
                f"{r['control_score']:.3f} ({'P' if r['control_pass'] else 'F'}) | "
                f"{r['treatment_score']:.3f} ({'P' if r['treatment_pass'] else 'F'}) | "
                f"{r['score_delta']:+.3f} | {_md_cell(r['outcome'])} | "
                f"{_fmt_num(r.get('control_exec_calls'), 0)}/{_fmt_num(r.get('treatment_exec_calls'), 0)}"
                f"[{_fmt_num(r.get('treatment_mcp_calls'), 0)}/{_fmt_num(r.get('treatment_standalone_calls'), 0)}] | "
                f"{_fmt_num(r.get('control_total_tokens'), 0)}/{_fmt_num(r.get('treatment_total_tokens'), 0)} | "
                f"{_fmt_num(raw_cw, 2)}/{_fmt_num(raw_tw, 2)} |"
            )
        lines.append("")

    if companion is not None:
        cm = _build_companion_model(report, companion, companion_label)
        pa, ca = cm["pa"], cm["ca"]
        lines.extend([
            f"## Companion Comparison (Separate, Not Pooled): {_md_cell(cm['label'])}", "",
            f"> **Separate Experiment (Not Pooled):** Differences vs primary: {_md_cell('; '.join(cm['diffs']) or 'none')}. "
            f"Comparable task sets: `{cm['same_tasks']}`; identical snapshots: `{cm['same_snaps']}`. "
            f"Companion manifest ID(s): {_md_code_list(cm['c_eids'])}; started UTC: {_md_code(cm['c_utc'])} (primary started UTC: {_md_code(cm['p_utc'])}). "
            f"{_md_cell(cm['overlap_note'])} "
            "Separate execution windows, prompt changes, process topology, stochastic sampling, and uncontrolled caches preclude isolated cross-experiment causal attribution.",
            "",
            "| Metric | Primary Run | Companion Run |",
            "|---|---:|---:|",
            f"| Prompt Mode / Per-Runner Concurrency | {_md_code(cm['p_modes'])} / c={_md_code(_meta_val_list(report, 'concurrency'))} | {_md_code(cm['c_modes'])} / c={_md_code(_meta_val_list(companion, 'concurrency'))} |",
            f"| MCP Invoked (paired Treatment) | {cm['p_eng'].get('runs_invoked_android_graph', 0)}/{pa['n_trt_ident']} ({pa['total_graph_calls']} calls, {pa['total_graph_err']} err) | {cm['c_eng'].get('runs_invoked_android_graph', 0)}/{ca['n_trt_ident']} ({ca['total_graph_calls']} calls, {ca['total_graph_err']} err) |",
            f"| Exact Pass (C / T / Δ) | {cm['p_ctrl'].get('exact_pass_count', 0)}/{cm['p_ctrl'].get('n_assigned', 0)} / {cm['p_trt'].get('exact_pass_count', 0)}/{cm['p_trt'].get('n_assigned', 0)} ({_fmt_pp(cm['p_prim'].get('treatment_minus_control'))}) | {cm['c_ctrl'].get('exact_pass_count', 0)}/{cm['c_ctrl'].get('n_assigned', 0)} / {cm['c_trt'].get('exact_pass_count', 0)}/{cm['c_trt'].get('n_assigned', 0)} ({_fmt_pp(cm['c_prim'].get('treatment_minus_control'))}) |",
            f"| Mean Assertion Score (C / T) | {_fmt_pct(cm['p_ctrl'].get('mean_assertion_score'))} / {_fmt_pct(cm['p_trt'].get('mean_assertion_score'))} | {_fmt_pct(cm['c_ctrl'].get('mean_assertion_score'))} / {_fmt_pct(cm['c_trt'].get('mean_assertion_score'))} |",
            f"| Overall Rubric FC (valid C / T) | {pa['fc_ctrl']['fc_all_count']}/{pa['fc_ctrl']['n_valid']} / {pa['fc_trt']['fc_all_count']}/{pa['fc_trt']['n_valid']} | {ca['fc_ctrl']['fc_all_count']}/{ca['fc_ctrl']['n_valid']} / {ca['fc_trt']['fc_all_count']}/{ca['fc_trt']['n_valid']} |",
            f"| Trap Rubric FC (valid C / T) | {pa['fc_ctrl']['fc_trap_count']}/{pa['fc_ctrl']['n_trap_valid']} / {pa['fc_trt']['fc_trap_count']}/{pa['fc_trt']['n_trap_valid']} | {ca['fc_ctrl']['fc_trap_count']}/{ca['fc_ctrl']['n_trap_valid']} / {ca['fc_trt']['fc_trap_count']}/{ca['fc_trt']['n_trap_valid']} |",
            f"| Med Total Tokens (C / T) | {_fmt_num((cm['p_ctrl'].get('total_tokens') or {}).get('median'), 0)} / {_fmt_num((cm['p_trt'].get('total_tokens') or {}).get('median'), 0)} | {_fmt_num((cm['c_ctrl'].get('total_tokens') or {}).get('median'), 0)} / {_fmt_num((cm['c_trt'].get('total_tokens') or {}).get('median'), 0)} |",
            f"| Med Wall ok s (C / T) | {_fmt_num((cm['p_ctrl'].get('completion_wall_clock_s') or {}).get('median'), 2)} / {_fmt_num((cm['p_trt'].get('completion_wall_clock_s') or {}).get('median'), 2)} | {_fmt_num((cm['c_ctrl'].get('completion_wall_clock_s') or {}).get('median'), 2)} / {_fmt_num((cm['c_trt'].get('completion_wall_clock_s') or {}).get('median'), 2)} |",
            f"| Standalone Wrappers (sum C / T) | {_fmt_num(pa['ctrl_st_sum'], 0)} / {_fmt_num(pa['trt_st_sum'], 0)} | {_fmt_num(ca['ctrl_st_sum'], 0)} / {_fmt_num(ca['trt_st_sum'], 0)} |",
            f"| Shell Calls (sum C / T) | {_fmt_num(pa['ctrl_shell_sum'], 0)} / {_fmt_num(pa['trt_shell_sum'], 0)} | {_fmt_num(ca['ctrl_shell_sum'], 0)} / {_fmt_num(ca['trt_shell_sum'], 0)} |",
            "",
        ])

    lines.extend(["## Experiment Identity", "", "| Parameter | Value |", "|---|---|"])
    for lbl, val in _all_meta_rows(report):
        lines.append(f"| {_md_cell(lbl)} | {_md_code(val)} |")
    lines.extend([
        "",
        "## Methodological Appendix & Scope of Inference", "",
        f"- **Descriptive arm-order audit (T − C, not powered for order inference):** "
        f"`control_first` n={((order_audit.get('control_first') or {}).get('n_pairs', 0))}, mean exact Δ={_fmt_pp((order_audit.get('control_first') or {}).get('exact_pass_delta_mean'))}, "
        f"med total tok Δ={_fmt_num(((order_audit.get('control_first') or {}).get('total_tokens_delta') or {}).get('median'), 0)}, "
        f"med wall ok Δ={_fmt_num(((order_audit.get('control_first') or {}).get('completion_wall_s_delta') or {}).get('median'), 2)} s | "
        f"`treatment_first` n={((order_audit.get('treatment_first') or {}).get('n_pairs', 0))}, mean exact Δ={_fmt_pp((order_audit.get('treatment_first') or {}).get('exact_pass_delta_mean'))}, "
        f"med total tok Δ={_fmt_num(((order_audit.get('treatment_first') or {}).get('total_tokens_delta') or {}).get('median'), 0)}, "
        f"med wall ok Δ={_fmt_num(((order_audit.get('treatment_first') or {}).get('completion_wall_s_delta') or {}).get('median'), 2)} s.",
        f"- **Discordant pair orders (descriptive):** " + ("; ".join(f"{_md_code(d['task_id'])}: {d['first_arm']}-first, {d['winner']} won" for d in a["discordant_orders"]) or "none") + ".",
        f"- **Exploratory secondary tests:** Assertion score {sec.get('treatment_wins', 0)}W / {sec.get('control_wins', 0)}L / {sec.get('ties', 0)}T; "
        f"sign `p = {_fmt_p(sec.get('sign_test_exact_two_sided_p'))}`; Wilcoxon `{_md_cell(wil.get('method', 'n/a'))}` `n_nz={wil.get('n_nonzero', 0)}`, `p = {_fmt_p(wil.get('p_value'))}`. "
        "Paired tests reflect very few discordant/nonzero observations sharing 2 repositories (single stochastic run per arm); they do **not** support equivalence, non-inferiority, or independent confirmations.",
        f"- **Paired delta quantiles (T − C):** exec `{_fmt_stat_triple(deltas.get('tool_exec_calls'), 1)}`, cached `{_fmt_stat_triple(deltas.get('cached_input_tokens'), 0)}`, uncached `{_fmt_stat_triple(deltas.get('uncached_input_tokens'), 0)}`.",
        "- **Structured-result endpoint:** `exact_pass` grades the authoritative typed JSON `result`; free-form prose summaries are not scored. `false_certainty = (epistemic_confidence == \"established\") and not exact_pass`.",
        "- **Nearest-rank `p95`:** equals the maximum at `n=14` and the 2nd-largest observation at `n=28`.",
        "- **Host-based isolation & caches:** `--sandbox read-only` restricts writes only; OS page cache is unpurged; provider prefix cache is uncontrolled.",
        "",
    ])
    return "\n".join(lines)


def render_html(
    report: dict[str, Any],
    *,
    companion: dict[str, Any] | None = None,
    companion_label: str | None = None,
) -> str:
    validate_report(report)
    if companion is not None:
        validate_report(companion)
    a = _compute_analysis(report)
    c_lbl, t_lbl = _arm_labels(report)
    arm_src = report.get("paired_by_arm") or {}
    ctrl, trt = arm_src.get("control") or {}, arm_src.get("treatment") or {}
    paired = report.get("paired") or {}
    prim = paired.get("primary_exact_pass_diff") or {}
    sec = paired.get("secondary_assertion_score") or {}
    wil = sec.get("wilcoxon_treatment_minus_control") or {}
    order_audit = paired.get("order_effect_audit") or {}
    eng = report.get("treatment_mcp_engagement") or {}
    idx_disc = report.get("index_cost_disclosure") or {}
    per_task = paired.get("per_task") or []

    def _med(d, k):
        v = (d.get(k) or {}).get("median")
        return float(v) if v is not None else None

    def _p95(d, k):
        v = (d.get(k) or {}).get("p95")
        return float(v) if v is not None else None

    def _pct_o(v):
        return v * 100.0 if v is not None else None

    def _k_o(v):
        return v / 1000.0 if v is not None else None

    chart_acc = _svg_grouped_bar(
        "Accuracy & Rubric-Defined FC (%)",
        ["Exact Pass", "Mean Assert.", "Overall FC", "Trap FC"],
        [_pct_o(ctrl.get("exact_pass_rate")), _pct_o(ctrl.get("mean_assertion_score")), _pct_o(a["fc_ctrl"]["fc_all_rate"]), _pct_o(a["fc_ctrl"]["fc_trap_rate"])],
        [_pct_o(trt.get("exact_pass_rate")), _pct_o(trt.get("mean_assertion_score")), _pct_o(a["fc_trt"]["fc_all_rate"]), _pct_o(a["fc_trt"]["fc_trap_rate"])],
        ctrl_label=c_lbl, trt_label=t_lbl, unit="%", max_val=100.0, val_fmt="pct1",
    )
    chart_calls = _svg_grouped_bar(
        "Median Calls (Executions & Standalone Wrappers)",
        ["Exec Total", "Shell", "MCP", "Standalone"],
        [_med(ctrl, "tool_exec_calls"), _med(ctrl, "tool_calls_shell"), _med(ctrl, "tool_calls_mcp"), _med(ctrl, "standalone_tool_calls")],
        [_med(trt, "tool_exec_calls"), _med(trt, "tool_calls_shell"), _med(trt, "tool_calls_mcp"), _med(trt, "standalone_tool_calls")],
        ctrl_label=c_lbl, trt_label=t_lbl, val_fmt="num1",
    )
    chart_tokens = _svg_grouped_bar(
        "Median Token Usage (thousands, 2-dec below 10k)",
        ["Input (incl. cache)", "Uncached In", "Output", "Total (in+out)"],
        [_k_o(_med(ctrl, "input_tokens")), _k_o(_med(ctrl, "uncached_input_tokens")), _k_o(_med(ctrl, "output_tokens")), _k_o(_med(ctrl, "total_tokens"))],
        [_k_o(_med(trt, "input_tokens")), _k_o(_med(trt, "uncached_input_tokens")), _k_o(_med(trt, "output_tokens")), _k_o(_med(trt, "total_tokens"))],
        ctrl_label=c_lbl, trt_label=t_lbl, unit="k", val_fmt="k2",
    )
    chart_lat = _svg_grouped_bar(
        "Completion Wall-Clock (s, ok runs, nearest-rank p95)",
        ["Median", "p95"],
        [_med(ctrl, "completion_wall_clock_s"), _p95(ctrl, "completion_wall_clock_s")],
        [_med(trt, "completion_wall_clock_s"), _p95(trt, "completion_wall_clock_s")],
        ctrl_label=c_lbl, trt_label=t_lbl, unit="s", val_fmt="sec2",
    )

    banners_html = "".join(f'<div class="banner-warn"><strong>Warning:</strong> {_esc(b)}</div>' for b in _banner_messages(report))
    headlines_html = "".join(f"<li>{_esc(h)}</li>" for h in _headline_text(report, a))
    meta_html = "".join(f"<tr><th>{_esc(lbl)}</th><td><code>{_esc(val)}</code></td></tr>" for lbl, val in _all_meta_rows(report))

    sh_diff_h = (a["trt_shell_sum"] - a["ctrl_shell_sum"]) if (a["ctrl_shell_sum"] is not None and a["trt_shell_sum"] is not None) else None
    sh_pct_h = f" ({_fmt_pct_signed(sh_diff_h / a['ctrl_shell_sum'])})" if (sh_diff_h is not None and a["ctrl_shell_sum"]) else ""
    ex_diff_h = (a["trt_exec_sum"] - a["ctrl_exec_sum"]) if (a["ctrl_exec_sum"] is not None and a["trt_exec_sum"] is not None) else None
    ex_pct_h = f" ({_fmt_pct_signed(ex_diff_h / a['ctrl_exec_sum'])})" if (ex_diff_h is not None and a["ctrl_exec_sum"]) else ""
    res_rows_html = "".join([
        f'<tr><td>Total Tokens (sum)</td><td class="num">{_esc(_fmt_num(a["tok_sums"]["total_tokens"]["ctrl"], 0))}</td><td class="num">{_esc(_fmt_num(a["tok_sums"]["total_tokens"]["trt"], 0))}</td><td class="num">{_esc(_fmt_signed(a["tok_sums"]["total_tokens"]["diff"], 0))} ({_esc(_fmt_pct_signed(a["tok_sums"]["total_tokens"]["pct"]))})</td></tr>',
        f'<tr><td>Cached Input Tokens (sum)</td><td class="num">{_esc(_fmt_num(a["tok_sums"]["cached_input_tokens"]["ctrl"], 0))}</td><td class="num">{_esc(_fmt_num(a["tok_sums"]["cached_input_tokens"]["trt"], 0))}</td><td class="num">{_esc(_fmt_signed(a["tok_sums"]["cached_input_tokens"]["diff"], 0))} ({_esc(_fmt_pct_signed(a["tok_sums"]["cached_input_tokens"]["pct"]))})</td></tr>',
        f'<tr><td>Uncached Input Tokens (sum)</td><td class="num">{_esc(_fmt_num(a["tok_sums"]["uncached_input_tokens"]["ctrl"], 0))}</td><td class="num">{_esc(_fmt_num(a["tok_sums"]["uncached_input_tokens"]["trt"], 0))}</td><td class="num">{_esc(_fmt_signed(a["tok_sums"]["uncached_input_tokens"]["diff"], 0))} ({_esc(_fmt_pct_signed(a["tok_sums"]["uncached_input_tokens"]["pct"]))})</td></tr>',
        f'<tr><td>Output Tokens (sum)</td><td class="num">{_esc(_fmt_num(a["tok_sums"]["output_tokens"]["ctrl"], 0))}</td><td class="num">{_esc(_fmt_num(a["tok_sums"]["output_tokens"]["trt"], 0))}</td><td class="num">{_esc(_fmt_signed(a["tok_sums"]["output_tokens"]["diff"], 0))} ({_esc(_fmt_pct_signed(a["tok_sums"]["output_tokens"]["pct"]))})</td></tr>',
        f'<tr><td>Shell Executions (sum)</td><td class="num">{_esc(_fmt_num(a["ctrl_shell_sum"], 0))}</td><td class="num">{_esc(_fmt_num(a["trt_shell_sum"], 0))}</td><td class="num">{_esc(_fmt_signed(sh_diff_h, 0))}{_esc(sh_pct_h)}</td></tr>',
        f'<tr><td>Shell + MCP Executions (sum)</td><td class="num">{_esc(_fmt_num(a["ctrl_exec_sum"], 0))}</td><td class="num">{_esc(_fmt_num(a["trt_exec_sum"], 0))}</td><td class="num">{_esc(_fmt_signed(ex_diff_h, 0))}{_esc(ex_pct_h)}</td></tr>',
        f'<tr><td>Standalone Wrappers (sum)</td><td class="num">{_esc(_fmt_num(a["ctrl_st_sum"], 0))}</td><td class="num">{_esc(_fmt_num(a["trt_st_sum"], 0))}</td><td class="num">{_esc(_fmt_signed((a["trt_st_sum"] - a["ctrl_st_sum"]) if (a["ctrl_st_sum"] is not None and a["trt_st_sum"] is not None) else None, 0))}</td></tr>',
        f'<tr><td>Accumulated Completion Time (ok pairs, s)</td><td class="num">{_esc(_fmt_num(a["ctrl_wall_sum"], 2))}</td><td class="num">{_esc(_fmt_num(a["trt_wall_sum"], 2))}</td><td class="num">{_esc(_fmt_signed(a["wall_sum_diff"], 2))} s ({_esc(_fmt_pct_signed(a["wall_sum_pct"]))})</td></tr>',
    ])

    ext_rows_html = "".join(
        [f'<tr><td>Largest wall Δ</td><td><code>{_esc(tid)}</code></td><td class="num">{cw:.2f} s</td><td class="num">{tw:.2f} s</td><td class="num">{dw:+.2f} s</td></tr>' for tid, cw, tw, dw in a["wall_slowest"]]
        + [f'<tr><td>Faster wall Δ</td><td><code>{_esc(tid)}</code></td><td class="num">{cw:.2f} s</td><td class="num">{tw:.2f} s</td><td class="num">{dw:+.2f} s</td></tr>' for tid, cw, tw, dw in a["wall_fastest"]]
        + [f'<tr><td>Largest token Δ</td><td><code>{_esc(tid)}</code></td><td class="num">{cv:,}</td><td class="num">{tv:,}</td><td class="num">{dv:+,}</td></tr>' for tid, cv, tv, dv in a["tok_highest"]]
        + [f'<tr><td>Smallest token Δ</td><td><code>{_esc(tid)}</code></td><td class="num">{cv:,}</td><td class="num">{tv:,}</td><td class="num">{dv:+,}</td></tr>' for tid, cv, tv, dv in a["tok_lowest"]]
    )

    mcp_tool_rows = "".join(
        f'<tr><td><code>{_esc(tname)}</code></td><td class="num">{_esc(cnt)}</td><td class="num">{_esc(a["tool_runs"].get(tname, 0))}/{_esc(a["n_paired"])}</td></tr>'
        for tname, cnt in a["tool_calls"].items()
    )
    fail_rows = "".join(
        f'<tr><td><code>{_esc(f["task_id"])}</code></td><td>{_esc(f["arm"])}</td><td>{"yes" if f["is_trap"] else "no"}</td>'
        f'<td class="num">{f["score"]:.3f}</td><td>{_esc(f["confidence"])}</td><td>{_esc(f["fc_label"])}</td>'
        f'<td><code>{_esc(", ".join(f["failed_assertions"]))}</code></td></tr>'
        for f in a["failures"]
    )

    idx_html = "".join(
        f'<tr><td><code>{_esc(r)}</code></td><td class="num">{_esc(i.get("n_referenced_builds", 0))}</td>'
        f'<td class="num">{_esc(i.get("n_treatment_tasks", 0))}</td><td class="num">{_esc(_fmt_num(i.get("total_elapsed_ms"), 1))}</td>'
        f'<td class="num">{_esc(_fmt_num(i.get("total_wall_clock_ms"), 1))}</td><td class="num">{_esc(_fmt_num(i.get("amortized_elapsed_ms_per_task"), 1))}</td>'
        f'<td class="num">{_esc(_fmt_num(i.get("amortized_wall_ms_per_task"), 1))}</td><td class="num">{_esc(_fmt_num(i.get("total_files"), 0))}</td></tr>'
        for r, i in sorted(idx_disc.items())
    )

    def _grp(groups: dict[str, Any]) -> str:
        return "".join(
            f'<tr><td><code>{_esc(g)}</code></td><td>{_esc(arm)}</td><td class="num">{_esc(s["n_assigned"])}</td>'
            f'<td class="num">{_esc(_fmt_pct(s.get("exact_pass_rate")))}</td><td class="num">{_esc(_fmt_pct(s.get("mean_assertion_score")))}</td>'
            f'<td class="num">{_esc(_fmt_pct(s.get("false_certainty_traps_valid_rate")))}</td>'
            f'<td class="num">{_esc(_fmt_num((s.get("tool_exec_calls") or {}).get("median"), 1))}</td>'
            f'<td class="num">{_esc(_fmt_num((s.get("total_tokens") or {}).get("median"), 0))}</td>'
            f'<td class="num">{_esc(_fmt_num((s.get("completion_wall_clock_s") or {}).get("median"), 2))}</td></tr>'
            for g, arms in sorted(groups.items())
            for arm in ("control", "treatment")
            if (s := arms.get(arm))
        )

    trap_sub_html = "".join(
        f'<tr><td><code>{_esc(st)}</code></td><td>{_esc(arm_lbl)}</td>'
        f'<td class="num">{_esc(((arm_d.get("trap_by_subtype") or {}).get(st) or {}).get("n_assigned", 0))}</td>'
        f'<td class="num">{_esc(((arm_d.get("trap_by_subtype") or {}).get(st) or {}).get("n_valid", 0))}</td>'
        f'<td class="num">{_esc(_fmt_pct(((arm_d.get("trap_by_subtype") or {}).get(st) or {}).get("exact_pass_rate")))}</td>'
        f'<td class="num">{_esc(_fmt_pct(((arm_d.get("trap_by_subtype") or {}).get(st) or {}).get("false_certainty_valid_rate")))}</td>'
        f'<td class="num">{_esc(_fmt_pct(((arm_d.get("trap_by_subtype") or {}).get(st) or {}).get("false_certainty_or_fail_rate")))}</td></tr>'
        for st in ("exact_counterexample", "absence", "underdetermined")
        for arm_lbl, arm_d in (("control", ctrl), ("treatment", trt))
    )

    task_html = "".join(
        f'<tr><td><code>{_esc(r["task_id"])}</code>{" <span class=\"badge-trap\">trap</span>" if r.get("is_uncertainty_trap") else ""}</td>'
        f'<td><code>{_esc(r["repo"])}</code></td><td><code>{_esc(r["category"])}</code></td>'
        f'<td>{_esc(r["control_status"])}/{_esc(r["treatment_status"])}</td>'
        f'<td class="num">{r["control_score"]:.3f} ({"P" if r["control_pass"] else "F"})</td>'
        f'<td class="num">{r["treatment_score"]:.3f} ({"P" if r["treatment_pass"] else "F"})</td>'
        f'<td class="num">{r["score_delta"]:+.3f}</td>'
        f'<td><span class="badge {"badge-win" if r["outcome"] == "treatment_win" else ("badge-loss" if r["outcome"] == "control_win" else "badge-tie")}">{_esc(r["outcome"].replace("_", " "))}</span></td>'
        f'<td class="num">{_esc(_fmt_num(r.get("control_exec_calls"), 0))}/{_esc(_fmt_num(r.get("treatment_exec_calls"), 0))} [{_esc(_fmt_num(r.get("treatment_mcp_calls"), 0))}m/{_esc(_fmt_num(r.get("treatment_standalone_calls"), 0))}s]</td>'
        f'<td class="num">{_esc(_fmt_num(r.get("control_total_tokens"), 0))}/{_esc(_fmt_num(r.get("treatment_total_tokens"), 0))}</td>'
        f'<td class="num">{_esc(_fmt_num(a["raw_wall_by_task"].get(str(r["task_id"]), (r.get("control_wall_s"), r.get("treatment_wall_s")))[0], 2))}/{_esc(_fmt_num(a["raw_wall_by_task"].get(str(r["task_id"]), (r.get("control_wall_s"), r.get("treatment_wall_s")))[1], 2))}</td></tr>'
        for r in per_task
    )

    companion_html = ""
    if companion is not None:
        cm = _build_companion_model(report, companion, companion_label)
        pa, ca = cm["pa"], cm["ca"]
        companion_html = (
            f'<h2>Companion Comparison (Separate, Not Pooled): {_esc(cm["label"])}</h2>'
            f'<div class="banner-warn"><strong>Separate Experiment (Not Pooled):</strong> {_esc("; ".join(cm["diffs"]) or "identical settings")}. '
            f'Comparable tasks: <code>{_esc(cm["same_tasks"])}</code> · Identical snapshots: <code>{_esc(cm["same_snaps"])}</code> · '
            f'Companion ID(s): <code>{_esc(", ".join(cm["c_eids"]))}</code> · UTC: <code>{_esc(cm["c_utc"])}</code> (primary: <code>{_esc(cm["p_utc"])}</code>). '
            f'{_esc(cm["overlap_note"])} Separate execution windows, prompt changes, process topology, stochastic sampling, and uncontrolled caches preclude isolated cross-experiment causal attribution.</div>'
            f'<div class="card"><table><thead><tr><th>Metric</th><th class="num">Primary Run</th><th class="num">Companion Run</th></tr></thead><tbody>'
            f'<tr><td>MCP Invoked (paired Treatment)</td><td class="num">{_esc(cm["p_eng"].get("runs_invoked_android_graph", 0))}/{_esc(pa["n_trt_ident"])} ({_esc(pa["total_graph_calls"])} calls, {_esc(pa["total_graph_err"])} err)</td><td class="num">{_esc(cm["c_eng"].get("runs_invoked_android_graph", 0))}/{_esc(ca["n_trt_ident"])} ({_esc(ca["total_graph_calls"])} calls, {_esc(ca["total_graph_err"])} err)</td></tr>'
            f'<tr><td>Exact Pass (C / T / Δ)</td><td class="num">{_esc(cm["p_ctrl"].get("exact_pass_count", 0))}/{_esc(cm["p_ctrl"].get("n_assigned", 0))} / {_esc(cm["p_trt"].get("exact_pass_count", 0))}/{_esc(cm["p_trt"].get("n_assigned", 0))} ({_esc(_fmt_pp(cm["p_prim"].get("treatment_minus_control")))})</td><td class="num">{_esc(cm["c_ctrl"].get("exact_pass_count", 0))}/{_esc(cm["c_ctrl"].get("n_assigned", 0))} / {_esc(cm["c_trt"].get("exact_pass_count", 0))}/{_esc(cm["c_trt"].get("n_assigned", 0))} ({_esc(_fmt_pp(cm["c_prim"].get("treatment_minus_control")))})</td></tr>'
            f'<tr><td>Mean Assertion Score (C / T)</td><td class="num">{_esc(_fmt_pct(cm["p_ctrl"].get("mean_assertion_score")))} / {_esc(_fmt_pct(cm["p_trt"].get("mean_assertion_score")))}</td><td class="num">{_esc(_fmt_pct(cm["c_ctrl"].get("mean_assertion_score")))} / {_esc(_fmt_pct(cm["c_trt"].get("mean_assertion_score")))}</td></tr>'
            f'<tr><td>Overall Rubric FC (valid C / T)</td><td class="num">{_esc(pa["fc_ctrl"]["fc_all_count"])}/{_esc(pa["fc_ctrl"]["n_valid"])} / {_esc(pa["fc_trt"]["fc_all_count"])}/{_esc(pa["fc_trt"]["n_valid"])}</td><td class="num">{_esc(ca["fc_ctrl"]["fc_all_count"])}/{_esc(ca["fc_ctrl"]["n_valid"])} / {_esc(ca["fc_trt"]["fc_all_count"])}/{_esc(ca["fc_trt"]["n_valid"])}</td></tr>'
            f'<tr><td>Trap Rubric FC (valid C / T)</td><td class="num">{_esc(pa["fc_ctrl"]["fc_trap_count"])}/{_esc(pa["fc_ctrl"]["n_trap_valid"])} / {_esc(pa["fc_trt"]["fc_trap_count"])}/{_esc(pa["fc_trt"]["n_trap_valid"])}</td><td class="num">{_esc(ca["fc_ctrl"]["fc_trap_count"])}/{_esc(ca["fc_ctrl"]["n_trap_valid"])} / {_esc(ca["fc_trt"]["fc_trap_count"])}/{_esc(ca["fc_trt"]["n_trap_valid"])}</td></tr>'
            f'<tr><td>Med Total Tokens (C / T)</td><td class="num">{_esc(_fmt_num((cm["p_ctrl"].get("total_tokens") or {}).get("median"), 0))} / {_esc(_fmt_num((cm["p_trt"].get("total_tokens") or {}).get("median"), 0))}</td><td class="num">{_esc(_fmt_num((cm["c_ctrl"].get("total_tokens") or {}).get("median"), 0))} / {_esc(_fmt_num((cm["c_trt"].get("total_tokens") or {}).get("median"), 0))}</td></tr>'
            f'<tr><td>Med Wall ok s (C / T)</td><td class="num">{_esc(_fmt_num((cm["p_ctrl"].get("completion_wall_clock_s") or {}).get("median"), 2))} / {_esc(_fmt_num((cm["p_trt"].get("completion_wall_clock_s") or {}).get("median"), 2))}</td><td class="num">{_esc(_fmt_num((cm["c_ctrl"].get("completion_wall_clock_s") or {}).get("median"), 2))} / {_esc(_fmt_num((cm["c_trt"].get("completion_wall_clock_s") or {}).get("median"), 2))}</td></tr>'
            f'<tr><td>Standalone Wrappers (sum C / T)</td><td class="num">{_esc(_fmt_num(pa["ctrl_st_sum"], 0))} / {_esc(_fmt_num(pa["trt_st_sum"], 0))}</td><td class="num">{_esc(_fmt_num(ca["ctrl_st_sum"], 0))} / {_esc(_fmt_num(ca["trt_st_sum"], 0))}</td></tr>'
            f'<tr><td>Shell Calls (sum C / T)</td><td class="num">{_esc(_fmt_num(pa["ctrl_shell_sum"], 0))} / {_esc(_fmt_num(pa["trt_shell_sum"], 0))}</td><td class="num">{_esc(_fmt_num(ca["ctrl_shell_sum"], 0))} / {_esc(_fmt_num(ca["trt_shell_sum"], 0))}</td></tr>'
            f'</tbody></table></div>'
        )

    order_html = "".join(
        f'<tr><td><code>{_esc(l)}</code></td><td class="num">{_esc((order_audit.get(l) or {}).get("n_pairs", 0))}</td>'
        f'<td class="num">{_esc(_fmt_pp((order_audit.get(l) or {}).get("exact_pass_delta_mean")))}</td>'
        f'<td class="num">{_esc(_fmt_num(((order_audit.get(l) or {}).get("total_tokens_delta") or {}).get("median"), 0))}</td>'
        f'<td class="num">{_esc(_fmt_num(((order_audit.get(l) or {}).get("cached_tokens_delta") or {}).get("median"), 0))}</td>'
        f'<td class="num">{_esc(_fmt_num(((order_audit.get(l) or {}).get("uncached_tokens_delta") or {}).get("median"), 0))}</td>'
        f'<td class="num">{_esc(_fmt_num(((order_audit.get(l) or {}).get("completion_wall_s_delta") or {}).get("median"), 2))}</td></tr>'
        for l in ("control_first", "treatment_first")
    )

    n_est_h = a["fc_ctrl"]["n_established"] + a["fc_trt"]["n_established"]
    n_val_h = a["fc_ctrl"]["n_valid"] + a["fc_trt"]["n_valid"]
    est_phrase_h = f"All {n_est_h}/{n_val_h}" if (n_val_h > 0 and n_est_h == n_val_h) else f"{n_est_h}/{n_val_h}"
    trap_fc_fails = [f for f in a["failures"] if f["is_trap"] and f["fc_label"] == "yes"]
    trap_note_h = (
        f"Trap rubric-defined FC entries: "
        + ", ".join(f'{_esc(f["task_id"])} ({_esc(f["arm"])}: {_esc(", ".join(f["failed_assertions"]))})' for f in trap_fc_fails)
        + ". "
        if trap_fc_fails
        else "No trap rubric-defined FC entries. "
    )
    audit_link_html = ' Detailed source decomposition: <a href="results/engaged_all28_audit.md">results/engaged_all28_audit.md</a>.' if any("tool_catalog_disclosed" == str(m.get("prompt_mode")) for m in (report.get("run_metadata") or [])) else ""
    ver = _req_int(report["schema_version"], "schema_version", min_val=1)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>android-graph Paired A/B Agent Evaluation (v{_esc(ver)})</title>
<style>
  :root {{ --bg:#f6f8fa; --card:#fff; --ink:#1f2328; --muted:#59636e; --border:#d0d7de; --ctrl:#6e7781; --trt:#0969da; --win-bg:#dafbe1; --win-fg:#116329; --loss-bg:#ffebe9; --loss-fg:#82071e; --warn-bg:#fff8c5; --warn-bd:#d4a72c; --info-bg:#ddf4ff; --info-bd:#54aeff; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--ink); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; }}
  .wrap {{ max-width:1240px; margin:0 auto; }}
  h1 {{ font-size:22px; margin:0 0 6px; }} h2 {{ font-size:16px; margin:22px 0 8px; }}
  .subtitle {{ color:var(--muted); margin:0 0 12px; }}
  .banner-info {{ background:var(--info-bg); border:1px solid var(--info-bd); border-radius:6px; padding:10px 14px; margin-bottom:12px; font-size:13px; }}
  .banner-warn {{ background:var(--warn-bg); border:1px solid var(--warn-bd); border-radius:6px; padding:10px 14px; margin-bottom:12px; font-size:13px; }}
  .exec-list {{ margin:0; padding-left:20px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(195px,1fr)); gap:12px; margin:14px 0 16px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:12px 14px; }}
  .kpi-lbl {{ font-size:12px; color:var(--muted); margin-bottom:4px; }} .kpi-val {{ font-size:18px; font-weight:600; }} .kpi-sub {{ font-size:11.5px; color:var(--muted); margin-top:2px; }}
  .charts {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(490px,1fr)); gap:14px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; overflow-x:auto; margin-bottom:12px; }}
  svg.chart {{ width:100%; height:auto; display:block; }}
  .chart-title {{ font-size:13px; font-weight:600; fill:var(--ink); }} .grid {{ stroke:#e6eaef; stroke-width:1; }}
  .axis-lbl,.cat-lbl,.legend-lbl {{ font-size:11px; fill:var(--muted); }} .na-lbl {{ font-size:10px; fill:var(--muted); font-style:italic; }}
  .val-lbl {{ font-size:10px; fill:var(--ink); font-weight:600; }} .bar-ctrl {{ fill:var(--ctrl); }} .bar-trt {{ fill:var(--trt); }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th,td {{ padding:5px 8px; border-bottom:1px solid var(--border); text-align:left; white-space:nowrap; }}
  th {{ background:#f3f6f9; font-weight:600; }} td.num,th.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:11.5px; }}
  .badge {{ display:inline-block; padding:1px 7px; border-radius:999px; font-size:11px; font-weight:600; }}
  .badge-win {{ background:var(--win-bg); color:var(--win-fg); }} .badge-loss {{ background:var(--loss-bg); color:var(--loss-fg); }} .badge-tie {{ background:#eaeef2; color:var(--muted); }}
  .badge-trap {{ display:inline-block; padding:0 5px; border-radius:4px; font-size:10px; background:var(--warn-bg); border:1px solid var(--warn-bd); color:#4d2d00; margin-left:4px; }}
  .meta-note {{ font-size:12px; color:var(--muted); margin-top:10px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>android-graph — Paired A/B Agent Evaluation (v{_esc(ver)})</h1>
  <p class="subtitle">Zero-CDN standalone · {_esc(c_lbl)} vs {_esc(t_lbl)} · {_esc(paired.get("n_paired_tasks", 0))}/{_esc(report.get("planned_tasks", 0))} paired tasks</p>
  {banners_html}
  <div class="banner-info"><strong>Intervention Definition:</strong> {_esc(_prompt_mode_desc(report))}</div>
  <div class="card"><ul class="exec-list">{headlines_html}</ul></div>
  <div class="kpis">
    <div class="kpi"><div class="kpi-lbl">Structured Exact Pass (Primary)</div><div class="kpi-val">{_esc(ctrl.get("exact_pass_count", 0))}/{_esc(ctrl.get("n_assigned", 0))} vs {_esc(trt.get("exact_pass_count", 0))}/{_esc(trt.get("n_assigned", 0))}</div><div class="kpi-sub">Δ {_esc(_fmt_pp(prim.get("treatment_minus_control")))} · 2×2: {_esc(prim.get("both_pass", 0))}/{_esc(prim.get("both_fail", 0))}/{_esc(prim.get("treatment_only_pass", 0))}T/{_esc(prim.get("control_only_pass", 0))}C · p={_esc(_fmt_p(prim.get("mcnemar_exact_two_sided_p")))} (expl.)</div></div>
    <div class="kpi"><div class="kpi-lbl">Total Tokens (sum &amp; paired Δ)</div><div class="kpi-val">{_esc(_fmt_pct_signed(a["tok_sums"]["total_tokens"]["pct"]))} ({_esc(a["tok_more"])}/{_esc(a["tok_pairs_n"])} higher)</div><div class="kpi-sub">paired med Δ {_esc(_fmt_signed(a["paired_tok_stats"]["median"], 1))} · marg Δ {_esc(_fmt_signed(a["marg_tok_med_diff"], 1))} · cached {_esc(_fmt_pct(a["cached_share_of_total_delta"]))} of Δ</div></div>
    <div class="kpi"><div class="kpi-lbl">Completion Time (paired Δ, ok)</div><div class="kpi-val">{_esc(_fmt_signed(a["paired_wall_stats"]["median"], 2))} s ({_esc(a["wall_slower"])}/{_esc(a["wall_pairs_n"])} slower)</div><div class="kpi-sub">sum {_esc(_fmt_pct_signed(a["wall_sum_pct"]))} · marg Δ {_esc(_fmt_signed(a["marg_wall_med_diff"], 2))} s</div></div>
    <div class="kpi"><div class="kpi-lbl">Overall Rubric-Defined FC (valid)</div><div class="kpi-val">{_esc(a["fc_ctrl"]["fc_all_count"])}/{_esc(a["fc_ctrl"]["n_valid"])} vs {_esc(a["fc_trt"]["fc_all_count"])}/{_esc(a["fc_trt"]["n_valid"])}</div><div class="kpi-sub">trap {_esc(a["fc_ctrl"]["fc_trap_count"])}/{_esc(a["fc_ctrl"]["n_trap_valid"])} vs {_esc(a["fc_trt"]["fc_trap_count"])}/{_esc(a["fc_trt"]["n_trap_valid"])} · non-trap {_esc(a["fc_ctrl"]["fc_nontrap_count"])}/{_esc(a["fc_ctrl"]["n_nontrap_valid"])} vs {_esc(a["fc_trt"]["fc_nontrap_count"])}/{_esc(a["fc_trt"]["n_nontrap_valid"])}</div></div>
    <div class="kpi"><div class="kpi-lbl">android_graph MCP (paired)</div><div class="kpi-val">{_esc(eng.get("runs_invoked_android_graph", 0))}/{_esc(a["n_trt_ident"])} ({_esc(len(a["status_only_tasks"]))} status-only)</div><div class="kpi-sub">{_esc(a["total_graph_calls"])} calls ({_esc(a["total_graph_ok"])} ok, {_esc(a["total_graph_err"])} err) · {_esc(a["shell_eliminated"])} shell eliminated</div></div>
  </div>
  <h2>Aggregate Resource &amp; Execution Accounting (Paired Tasks)</h2>
  <div class="card"><table><thead><tr><th>Metric</th><th class="num">{_esc(c_lbl)}</th><th class="num">{_esc(t_lbl)}</th><th class="num">Difference (T − C)</th></tr></thead><tbody>{res_rows_html}</tbody></table>
  <p class="meta-note">Harness completion (ok/valid/timeout/error): C={_esc(ctrl.get("n_ok", 0))}/{_esc(ctrl.get("n_valid_response", 0))}/{_esc(ctrl.get("n_timeout", 0))}/{_esc(ctrl.get("n_error", 0))}, T={_esc(trt.get("n_ok", 0))}/{_esc(trt.get("n_valid_response", 0))}/{_esc(trt.get("n_timeout", 0))}/{_esc(trt.get("n_error", 0))}. Shell direction: fewer={_esc(a["shell_fewer"])}, equal={_esc(a["shell_equal"])}, more={_esc(a["shell_more"])}, eliminated (C&gt;0, T=0)={_esc(a["shell_eliminated"])} (eligible={_esc(a["shell_pairs_n"])}). Cached-input share of net token delta: {_esc(_fmt_pct(a["cached_share_of_total_delta"]))}; retained telemetry cannot isolate deferred discovery from other workflow differences (extra operations, prompts, schemas, tool outputs). Marginal vs paired med Δ: tokens {_esc(_fmt_signed(a["marg_tok_med_diff"], 1))} vs {_esc(_fmt_signed(a["paired_tok_stats"]["median"], 1))}; wall {_esc(_fmt_signed(a["marg_wall_med_diff"], 2))} s vs {_esc(_fmt_signed(a["paired_wall_stats"]["median"], 2))} s. Monetary pricing omitted. Accumulated completion time is not elapsed experiment duration under concurrency.</p></div>
  <div class="charts"><div class="card">{chart_acc}</div><div class="card">{chart_calls}</div><div class="card">{chart_tokens}</div><div class="card">{chart_lat}</div></div>
  <p class="meta-note">{trap_note_h}{_esc(est_phrase_h)} valid responses declared <code>established</code>. <code>false_certainty = (epistemic_confidence == "established") and not exact_pass</code>.{audit_link_html}</p>
  <h2>Paired Extremes (Raw Unrounded T − C)</h2><div class="card"><table><thead><tr><th>Direction</th><th>Task</th><th class="num">Control</th><th class="num">Treatment</th><th class="num">Δ (T − C)</th></tr></thead><tbody>{ext_rows_html}</tbody></table></div>
  <h2>Operational Signals, MCP Tool Distribution &amp; Failure Audit</h2>
  <div class="card"><p class="subtitle">Graph MCP: {_esc(a["total_graph_calls"])} calls ({_esc(a["total_graph_ok"])} ok, {_esc(a["total_graph_err"])} graph err) · Status-only: <code>{_esc(", ".join(a["status_only_tasks"]) or "none")}</code> · Mixed ok+err: <code>{_esc(", ".join(a["mixed_success_tasks"]) or "none")}</code> · Shell nonzero exits: C={_esc(_fmt_num(a["ctrl_shell_nz_calls"], 0))} ({_esc(", ".join(a["ctrl_shell_nz_tasks"]) or "none")}), T={_esc(_fmt_num(a["trt_shell_nz_calls"], 0))} ({_esc(", ".join(a["trt_shell_nz_tasks"]) or "none")})</p>
  <table><thead><tr><th>MCP Tool</th><th class="num">Total Calls</th><th class="num">Runs Invoking</th></tr></thead><tbody>{mcp_tool_rows or '<tr><td colspan="3">Zero MCP tool calls recorded.</td></tr>'}</tbody></table><br />
  <table><thead><tr><th>Task</th><th>Arm</th><th>Trap</th><th class="num">Score</th><th>Confidence</th><th>Rubric FC</th><th>Failed Assertions</th></tr></thead><tbody>{fail_rows or '<tr><td colspan="7">No official grading failures.</td></tr>'}</tbody></table></div>
  <h2>Pre-Index Cost Disclosure (Referenced Builds)</h2><div class="card"><table><thead><tr><th>Repo</th><th class="num">Builds</th><th class="num">Tasks</th><th class="num">Internal ms</th><th class="num">Wall ms</th><th class="num">Amort Int/task</th><th class="num">Amort Wall/task</th><th class="num">Files</th></tr></thead><tbody>{idx_html or '<tr><td colspan="8">No referenced builds.</td></tr>'}</tbody></table></div>
  <h2>Per-Repository Breakdown (Paired)</h2><div class="card"><table><thead><tr><th>Repo</th><th>Arm</th><th class="num">n</th><th class="num">Exact Pass</th><th class="num">Mean Score</th><th class="num">Trap FC</th><th class="num">Med Exec</th><th class="num">Med Tok</th><th class="num">Med Wall ok (s)</th></tr></thead><tbody>{_grp(report.get("by_repo") or {}) or '<tr><td colspan="9">None.</td></tr>'}</tbody></table></div>
  <h2>Per-Category Breakdown (Paired)</h2><div class="card"><table><thead><tr><th>Category</th><th>Arm</th><th class="num">n</th><th class="num">Exact Pass</th><th class="num">Mean Score</th><th class="num">Trap FC</th><th class="num">Med Exec</th><th class="num">Med Tok</th><th class="num">Med Wall ok (s)</th></tr></thead><tbody>{_grp(report.get("by_category") or {}) or '<tr><td colspan="9">None.</td></tr>'}</tbody></table></div>
  <h2>Trap Subtype Breakdown (Paired, Rubric-Defined)</h2><div class="card"><table><thead><tr><th>Subtype</th><th>Arm</th><th class="num">Assigned</th><th class="num">Valid</th><th class="num">Exact Pass</th><th class="num">Rubric FC (valid)</th><th class="num">FC or Invalid</th></tr></thead><tbody>{trap_sub_html}</tbody></table></div>
  <h2>Per-Task Paired Comparison</h2><div class="card"><table><thead><tr><th>Task</th><th>Repo</th><th>Category</th><th>Status (C/T)</th><th class="num">Control</th><th class="num">Treatment</th><th class="num">Δ</th><th>Outcome</th><th class="num">Exec (C/T)</th><th class="num">Tokens (C/T)</th><th class="num">Wall s (C/T)</th></tr></thead><tbody>{task_html or '<tr><td colspan="11">No paired tasks.</td></tr>'}</tbody></table></div>
  {companion_html}
  <h2>Experiment Identity</h2><div class="card"><table><tbody>{meta_html}</tbody></table></div>
  <h2>Methodological Appendix</h2><div class="card">
  <table><thead><tr><th>Order Stratum</th><th class="num">Pairs</th><th class="num">Mean Exact Δ</th><th class="num">Med Total Δ</th><th class="num">Med Cached Δ</th><th class="num">Med Uncached Δ</th><th class="num">Med Wall ok Δ (s)</th></tr></thead><tbody>{order_html}</tbody></table>
  <p class="meta-note">Exploratory secondary tests: assertion score {_esc(sec.get("treatment_wins", 0))}W/{_esc(sec.get("control_wins", 0))}L/{_esc(sec.get("ties", 0))}T · sign p={_esc(_fmt_p(sec.get("sign_test_exact_two_sided_p")))} · Wilcoxon {_esc(wil.get("method", "n/a"))} n_nz={_esc(wil.get("n_nonzero", 0))}, p={_esc(_fmt_p(wil.get("p_value")))}. No equivalence, non-inferiority, or isolated causal MCP claim is supported. Nearest-rank p95 equals max at n=14 and 2nd-largest at n=28. Host read-only sandbox restricts writes only. OS cache unpurged; provider cache uncontrolled. Zero external network assets.</p></div>
</div>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render SUMMARY.md and zero-CDN report.html (v6).")
    parser.add_argument("--tasks", type=Path, default=None)
    parser.add_argument("--results", nargs="+", type=Path, default=None)
    parser.add_argument("--graded", type=Path, default=None)
    parser.add_argument("--companion-results", nargs="+", type=Path, default=None, help="Optional separate companion experiment JSONL file(s) shown side-by-side (never pooled).")
    parser.add_argument("--companion-label", default=None, help="Optional label override; auto-generated from metadata and observed uptake if omitted.")
    parser.add_argument("--summary-out", type=Path, required=True)
    parser.add_argument("--html-out", type=Path, required=True)
    args = parser.parse_args(argv)

    if args.graded:
        report = json.loads(args.graded.read_text(encoding="utf-8"))
    elif args.tasks and args.results:
        tasks, repos, tasks_sha = grader.load_tasks_document(args.tasks)
        records, metas = grader.load_jsonl_bundle(args.results)
        report = grader.evaluate(tasks, records, metas, tasks_sha256=tasks_sha, repo_metadata=repos)
    else:
        parser.error("Provide either --graded or both --tasks and --results.")

    companion_report: dict[str, Any] | None = None
    if args.companion_results:
        if not args.tasks:
            parser.error("--companion-results requires --tasks.")
        tasks, repos, tasks_sha = grader.load_tasks_document(args.tasks)
        c_recs, c_metas = grader.load_jsonl_bundle(args.companion_results)
        companion_report = grader.evaluate(tasks, c_recs, c_metas, tasks_sha256=tasks_sha, repo_metadata=repos)

    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.html_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(render_markdown(report, companion=companion_report, companion_label=args.companion_label), encoding="utf-8")
    args.html_out.write_text(render_html(report, companion=companion_report, companion_label=args.companion_label), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
