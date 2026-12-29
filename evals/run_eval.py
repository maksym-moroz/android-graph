#!/usr/bin/env python3
"""Paired A/B agent-navigation evaluation runner (v4).

Runs real `codex exec --ephemeral --ignore-user-config` invocations in `--sandbox read-only`:
  - Control: identical flags, `-c 'mcp_servers={}'`
  - Treatment: identical flags + `android_graph` stdio MCP server backed by a pre-indexed DB

v4 integrity guarantees:
  - Enforces exact full 40-char `pinned_sha` and clean working tree (unless `--allow-unpinned`).
  - Uses per-task strict structured JSON schema from `grader.py` v4 (zero hints, zero prose channel).
  - Persists full `planned_schedule` (with per-arm expected prompt SHA-256), `schemas_sha256`,
    `prompt_template_sha256`, and verifiable `experiment_fingerprint`.
  - Randomizes initial counterbalanced polarity while maintaining exact 50/50 split per repo.
  - Exclusive atomic output creation (`open("x")`) unless `--overwrite`.
  - Tracks active subprocess groups for immediate cleanup on parent interrupt.
  - Missing usage fields stay `None` (never coerced to `0`); checks `result.isError`.
  - Item-ID / overlap-safe wrapper correlation (records `ambiguous_wrapper_count` when overlapping).
  - Neutral UUID temp dirs, minimal env allowlist, recursive key+value scrubbing before truncation,
    and clean-room assertion (checking home dirs and macOS `/private/var/folders/`).

Standard-library only. Zero hardcoded machine-specific paths.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import grader  # noqa: E402

SCHEMA_VERSION = 6

DEFAULT_MODEL = "gpt-6.3-astra"
DEFAULT_REASONING_EFFORT = "low"
DEFAULT_SERVICE_TIER = "priority"
DEFAULT_TIMEOUT_S = 180
DEFAULT_CONCURRENCY = 1
DEFAULT_SEED = 20261228
DEFAULT_DISABLED_FEATURES = ("apps", "mcp_connection_sharing")
EXPECTED_MCP_TOOLS = (
    "find_di_binding",
    "graph_status",
    "manifest_entrypoints",
    "module_blast_radius",
    "room_schema_diff",
    "trace_dependency_path",
)

# Re-export canonical prompt builders from grader.py (single source of truth).
build_prompt = grader.build_prompt
_prompt_template_sha = grader.prompt_template_sha256
_sha256_text = grader.sha256_text

_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "CODEX_HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TERM",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
)

_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[^/\s\"']+")
_TMP_EVAL_RE = re.compile(r"/tmp/[^/\s\"']+(?:/[^/\s\"']*)*")
_VAR_FOLDERS_RE = re.compile(r"/(?:private/)?var/folders/[^/\s\"']+/[^/\s\"']+/[^/\s\"']+")
_MOUNT_PATH_RE = re.compile(r"/(?:Volumes|opt)/[^/\s\"']+(?:/[^/\s\"']*)*")

_active_procs_lock = threading.Lock()
_active_procs: set[subprocess.Popen[str]] = set()
_cancel_event = threading.Event()


def _toml_quote(value: str) -> str:
    return json.dumps(value)


def _toml_array(values: list[str]) -> str:
    return "[" + ", ".join(_toml_quote(v) for v in values) + "]"


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scrub_str(text: str, forbidden_prefixes: list[str]) -> str:
    out = text
    for prefix in sorted({p for p in forbidden_prefixes if p}, key=len, reverse=True):
        out = out.replace(prefix, "<redacted>")
    out = _HOME_PATH_RE.sub("<user-home>", out)
    out = _TMP_EVAL_RE.sub("<tmp-dir>", out)
    out = _VAR_FOLDERS_RE.sub("<tmp-var>", out)
    out = _MOUNT_PATH_RE.sub("<local-path>", out)
    return out


def _scrub_recursive(value: Any, forbidden_prefixes: list[str], *, _path: tuple[str, ...] = ()) -> Any:
    if isinstance(value, str):
        # Strictly exempt ONLY the typed domain field `response.result.path_suffix` (e.g. SIG-14 '/java').
        if _path == ("response", "result", "path_suffix"):
            return value
        return _scrub_str(value, forbidden_prefixes)
    if isinstance(value, list):
        return [_scrub_recursive(v, forbidden_prefixes, _path=_path) for v in value]
    if isinstance(value, dict):
        return {_scrub_str(str(k), forbidden_prefixes): _scrub_recursive(v, forbidden_prefixes, _path=_path + (str(k),)) for k, v in value.items()}
    return value


def _assert_clean_room(serialized: str, forbidden_prefixes: list[str]) -> None:
    if _HOME_PATH_RE.search(serialized) or _VAR_FOLDERS_RE.search(serialized) or _MOUNT_PATH_RE.search(serialized) or _TMP_EVAL_RE.search(serialized):
        raise RuntimeError("Clean-room check failed: local host path leaked in serialized output")
    for p in forbidden_prefixes:
        if p and p in serialized:
            raise RuntimeError("Clean-room check failed: configured local runtime path leaked in serialized output")


def _minimal_env(run_tmp: Path) -> dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
    env["TMPDIR"] = str(run_tmp)
    env["TMP"] = str(run_tmp)
    env["TEMP"] = str(run_tmp)
    return env


def _probe_cmd_version(cmd: list[str], redact_prefixes: list[str]) -> str | None:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        out = (proc.stdout or proc.stderr or "").strip()
        if not out:
            return None
        # Scrub BEFORE truncating so partial path prefixes cannot survive!
        return _scrub_str(out.splitlines()[0].strip(), redact_prefixes)[:128]
    except (OSError, subprocess.SubprocessError):
        return None


def verify_pinned_repo(repo_dir: Path, repo_label: str, repo_meta: dict[str, Any], *, allow_unpinned: bool = False) -> dict[str, Any]:
    head_proc = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=10, check=False)
    if head_proc.returncode != 0:
        raise RuntimeError(f"Repository {repo_label!r} is not a readable git checkout")
    actual_sha = head_proc.stdout.strip()

    status_proc = subprocess.run(["git", "-C", str(repo_dir), "status", "--porcelain"], capture_output=True, text=True, timeout=10, check=False)
    if status_proc.returncode != 0:
        raise RuntimeError(f"git status failed for {repo_label!r}")
    if status_proc.stdout.strip():
        raise RuntimeError(f"Repository {repo_label!r} working tree is dirty; clean checkout required")

    pinned = repo_meta.get("pinned_sha")
    if isinstance(pinned, str) and pinned.strip():
        if len(pinned.strip()) != 40 or actual_sha != pinned.strip():
            raise RuntimeError(f"Repository {repo_label!r} HEAD mismatch: expected pinned_sha={pinned.strip()}, got {actual_sha}")
        verified = True
    elif allow_unpinned:
        verified = False
    else:
        raise RuntimeError(f"Repository {repo_label!r} missing required 40-char pinned_sha (pass --allow-unpinned for pilot runs)")

    return {"git_sha": actual_sha, "git_dirty": False, "pinned_verified": verified}


def index_repo(binary: Path, repo_dir: Path, db_path: Path, snap_info: dict[str, Any], timeout_s: int = 120) -> dict[str, Any]:
    if db_path.exists():
        raise RuntimeError("Refusing to overwrite an existing DB path; use a unique experiment DB directory")
    cmd = [str(binary), "index", "--repo", str(repo_dir), "--db", str(db_path), "--full", "--format", "json"]
    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    wall_ms = (time.monotonic() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"Indexing failed for repo label={repo_dir.name} (rc={proc.returncode})")
    data = json.loads(proc.stdout)
    nodes_by = data.get("node_counts_by_domain") or {}
    edges_by = data.get("edge_counts_by_domain") or {}
    raw_elapsed = data.get("elapsed_ms")
    return {
        "index_build_id": uuid.uuid4().hex[:16],
        "git_commit": snap_info["git_sha"],
        "git_dirty": snap_info["git_dirty"],
        "pinned_verified": snap_info["pinned_verified"],
        "os_cache_control": "unpurged",
        "build_mode": "fresh_full_build",
        "elapsed_ms": round(float(raw_elapsed), 3) if isinstance(raw_elapsed, (int, float)) else None,
        "wall_clock_ms": round(wall_ms, 3),
        "total_files": int(data.get("total_files", 0)),
        "nodes_total": int(sum(int(v) for v in nodes_by.values())),
        "edges_total": int(sum(int(v) for v in edges_by.values())),
        "node_counts_by_domain": nodes_by,
        "edge_counts_by_domain": edges_by,
        "unresolved_diagnostics": int(data.get("unresolved_diagnostics", 0)),
        "db_size_bytes": db_path.stat().st_size if db_path.exists() else None,
    }


def preflight_mcp_tools(binary: Path, repo_dir: Path, db_path: Path) -> list[str]:
    payload = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "eval-preflight", "version": "1.0"}}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    ]) + "\n"
    proc = subprocess.run([str(binary), "mcp", "serve", "--repo", str(repo_dir), "--db", str(db_path)], input=payload, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"MCP preflight failed for repo label={repo_dir.name} (rc={proc.returncode})")
    negotiated_proto: str | None = None
    tools: list[str] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("id") == 1 and "result" in msg:
            negotiated_proto = msg["result"].get("protocolVersion")
        elif msg.get("id") == 2 and "result" in msg:
            tools = sorted(t["name"] for t in (msg["result"].get("tools") or []))
    if negotiated_proto != "2025-06-18":
        raise RuntimeError(f"MCP preflight unexpected protocolVersion={negotiated_proto!r} for {repo_dir.name}")
    if tuple(tools) != EXPECTED_MCP_TOOLS:
        raise RuntimeError(f"MCP preflight tool catalog mismatch for {repo_dir.name}: got {tools}")
    return tools


def build_codex_command(
    *,
    arm: str,
    model: str,
    reasoning_effort: str,
    service_tier: str,
    disabled_features: tuple[str, ...],
    schema_path: Path,
    repo_dir: Path,
    last_msg_path: Path,
    binary: Path | None = None,
    db_path: Path | None = None,
    codex_bin: str = "codex",
) -> list[str]:
    cmd = [
        codex_bin, "exec", "--ephemeral", "--ignore-user-config", "--no-subagents",
        "--sandbox", "read-only", "--skip-git-repo-check", "--json",
    ]
    for feat in disabled_features:
        cmd.extend(["--disable", feat])
    cmd.extend([
        "-m", model,
        "-c", f"model_reasoning_effort={_toml_quote(reasoning_effort)}",
        "-c", f"service_tier={_toml_quote(service_tier)}",
        "-c", 'approval_policy="never"',
    ])
    if arm == "control":
        cmd.extend(["-c", "mcp_servers={}"])
    elif arm == "treatment":
        if binary is None or db_path is None:
            raise ValueError("Treatment arm requires binary and db_path")
        mcp_args = ["mcp", "serve", "--repo", str(repo_dir), "--db", str(db_path)]
        cmd.extend([
            "-c", f"mcp_servers.android_graph.command={_toml_quote(str(binary))}",
            "-c", f"mcp_servers.android_graph.args={_toml_array(mcp_args)}",
        ])
    else:
        raise ValueError(f"Unknown arm: {arm!r}")
    cmd.extend(["--output-schema", str(schema_path), "-C", str(repo_dir), "-o", str(last_msg_path), "-"])
    return cmd


def _opt_int_field(d: dict[str, Any], key: str) -> int | None:
    if key not in d or d[key] is None:
        return None
    v = d[key]
    if isinstance(v, bool) or not isinstance(v, int):
        return None
    return v


def parse_codex_jsonl(stdout_text: str, stderr_text: str, redact_prefixes: list[str] | None = None) -> dict[str, Any]:
    """Parse codex exec --json preserving observed lower bounds, per-field usage completeness, and per-group wrapper ambiguity."""
    prefixes = redact_prefixes or []
    command_executions = 0
    command_failures = 0
    mcp_tool_calls = 0
    mcp_tool_calls_android_graph = 0
    mcp_tool_calls_android_graph_ok = 0
    mcp_tool_errors = 0
    unintended_mcp_servers: set[str] = set()
    mcp_tools_used: dict[str, int] = {}

    tool_call_wrappers = 0
    standalone_tool_calls = 0
    ambiguous_wrapper_count = 0
    unmatched_wrapper_count = 0
    # Each entry: [item_id, has_leaf, is_ambiguous]
    open_wrappers: list[list[Any]] = []
    malformed_lines = 0
    turn_count = 0
    open_turn = False
    stream_events_seen = 0

    usage_seen = False
    inp_ok = cac_ok = out_ok = cw_ok = rsn_ok = True
    cache_anomaly = False
    sum_inp = sum_cac = sum_cw = sum_out = sum_rsn = 0
    final_agent_message: str | None = None

    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            malformed_lines += 1
            continue
        if not isinstance(ev, dict):
            malformed_lines += 1
            continue

        stream_events_seen += 1
        ev_type = ev.get("type")
        item = ev.get("item") or {}
        itype = item.get("type")
        item_id = item.get("id") if isinstance(item.get("id"), str) else None

        if ev_type == "item.started":
            if itype == "tool_call":
                if open_wrappers:
                    # Mark every wrapper in the overlapping group ambiguous (resets once group closes!).
                    for ow in open_wrappers:
                        ow[2] = True
                open_wrappers.append([item_id, False, len(open_wrappers) > 0])
            elif itype in ("command_execution", "mcp_tool_call"):
                if len(open_wrappers) == 1:
                    open_wrappers[0][1] = True
                elif len(open_wrappers) > 1:
                    for ow in open_wrappers:
                        ow[2] = True
        elif ev_type == "item.completed":
            if itype == "tool_call":
                tool_call_wrappers += 1
                match_idx = None
                if item_id is not None:
                    for idx, ow in enumerate(open_wrappers):
                        if ow[0] == item_id:
                            match_idx = idx
                            break
                elif len(open_wrappers) == 1:
                    match_idx = 0
                if match_idx is None:
                    unmatched_wrapper_count += 1
                else:
                    _, has_leaf, is_ambig = open_wrappers.pop(match_idx)
                    if is_ambig:
                        ambiguous_wrapper_count += 1
                    elif not has_leaf:
                        standalone_tool_calls += 1
            elif itype == "command_execution":
                command_executions += 1
                rc = item.get("exit_code")
                if isinstance(rc, int) and rc != 0:
                    command_failures += 1
            elif itype == "mcp_tool_call":
                mcp_tool_calls += 1
                server = str(item.get("server") or "unknown")
                tool = str(item.get("tool") or "unknown")
                res_obj = item.get("result")
                is_app_error = isinstance(res_obj, dict) and (res_obj.get("isError") is True or res_obj.get("is_error") is True)
                ok = item.get("error") is None and item.get("status") == "completed" and (not is_app_error)
                if server == "android_graph":
                    mcp_tool_calls_android_graph += 1
                    if ok:
                        mcp_tool_calls_android_graph_ok += 1
                    safe_tool = tool if tool in EXPECTED_MCP_TOOLS else "other_tool"
                    mcp_tools_used[safe_tool] = mcp_tools_used.get(safe_tool, 0) + 1
                else:
                    unintended_mcp_servers.add(_scrub_str(server, prefixes)[:64])
                if not ok:
                    mcp_tool_errors += 1
            elif itype == "agent_message" and item.get("phase") == "final_answer":
                txt = item.get("text")
                if isinstance(txt, str):
                    final_agent_message = txt
        elif ev_type == "turn.started":
            open_turn = True
        elif ev_type == "turn.completed":
            open_turn = False
            turn_count += 1
            usage = ev.get("usage")
            if isinstance(usage, dict):
                usage_seen = True
                u_inp = _opt_int_field(usage, "input_tokens")
                u_cac = _opt_int_field(usage, "cached_input_tokens")
                u_cw = _opt_int_field(usage, "cache_write_input_tokens")
                u_out = _opt_int_field(usage, "output_tokens")
                u_rsn = _opt_int_field(usage, "reasoning_output_tokens")
                if u_inp is None:
                    inp_ok = False
                else:
                    sum_inp += u_inp
                if u_cac is None:
                    cac_ok = False
                else:
                    sum_cac += u_cac
                if u_out is None:
                    out_ok = False
                else:
                    sum_out += u_out
                if u_cw is None:
                    cw_ok = False
                else:
                    sum_cw += u_cw
                if u_rsn is None:
                    rsn_ok = False
                else:
                    sum_rsn += u_rsn
                if u_inp is not None and u_cac is not None and u_cac > u_inp:
                    cache_anomaly = True
            else:
                inp_ok = cac_ok = out_ok = cw_ok = rsn_ok = False

    telemetry_complete = (stream_events_seen > 0 and turn_count > 0 and not open_turn and malformed_lines == 0)
    # Propagate incomplete/unfinished turn status into usage_complete and token fields
    # so truncated runs never pollute ordinary token summaries as lower bounds!
    final_inp = sum_inp if (telemetry_complete and usage_seen and inp_ok) else None
    final_cac = sum_cac if (telemetry_complete and usage_seen and cac_ok) else None
    final_out = sum_out if (telemetry_complete and usage_seen and out_ok) else None
    final_cw = sum_cw if (telemetry_complete and usage_seen and cw_ok) else None
    final_rsn = sum_rsn if (telemetry_complete and usage_seen and rsn_ok) else None
    uncached = (final_inp - final_cac) if (final_inp is not None and final_cac is not None and not cache_anomaly) else None
    total = (final_inp + final_out) if (final_inp is not None and final_out is not None) else None

    mcp_startup_warnings = len(
        re.findall(r"MCP server startup failed|no compatible protocol version|failed to initialize MCP client", stderr_text, flags=re.IGNORECASE)
    )
    if mcp_tool_calls_android_graph_ok > 0:
        attachment_state = "confirmed_invoked"
    elif mcp_tool_calls_android_graph > 0:
        attachment_state = "invoked_error_only"
    elif mcp_startup_warnings > 0:
        attachment_state = "warning_observed"
    else:
        attachment_state = "unknown"

    return {
        "telemetry_complete": telemetry_complete,
        "turn_count": turn_count,
        "malformed_event_lines": malformed_lines,
        "tool_call_wrappers": tool_call_wrappers,
        "standalone_tool_calls": standalone_tool_calls,
        "ambiguous_wrapper_count": ambiguous_wrapper_count,
        "unmatched_wrapper_count": unmatched_wrapper_count,
        # Observed completed call counts preserved as lower bounds even if stream truncated!
        "command_executions": command_executions,
        "command_failures": command_failures,
        "mcp_tool_calls": mcp_tool_calls,
        "mcp_tool_calls_android_graph": mcp_tool_calls_android_graph,
        "mcp_tool_calls_android_graph_ok": mcp_tool_calls_android_graph_ok,
        "mcp_tool_errors": mcp_tool_errors,
        "mcp_attachment_state": attachment_state,
        "unintended_mcp_servers": sorted(unintended_mcp_servers),
        "mcp_tools_used": dict(sorted(mcp_tools_used.items())),
        "mcp_startup_warnings": mcp_startup_warnings,
        "usage_complete": (telemetry_complete and usage_seen and inp_ok and cac_ok and out_ok and not cache_anomaly),
        "cache_accounting_anomaly": cache_anomaly,
        "input_tokens": final_inp,
        "cached_input_tokens": final_cac,
        "uncached_input_tokens": uncached,
        "cache_write_input_tokens": final_cw,
        "output_tokens": final_out,
        "reasoning_output_tokens": final_rsn,
        "total_tokens": total,
        "final_agent_message": final_agent_message,
    }


def _kill_proc_group(proc: subprocess.Popen[str]) -> tuple[str, str]:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        out, err = proc.communicate(timeout=5)
        return out or "", err or ""
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except (OSError, subprocess.SubprocessError):
            pass
        return "", ""


def _kill_all_active() -> None:
    with _active_procs_lock:
        procs = list(_active_procs)
    for p in procs:
        if p.poll() is None:
            _kill_proc_group(p)


def run_single(
    *,
    experiment_id: str,
    experiment_fingerprint: str,
    task: dict[str, Any],
    arm: str,
    arm_order_index: int,
    pair_order: list[str],
    repo_dir: Path,
    binary: Path,
    db_path: Path | None,
    index_build_id: str | None,
    work_dir: Path,
    model: str,
    reasoning_effort: str,
    service_tier: str,
    disabled_features: tuple[str, ...],
    prompt_mode: str,
    timeout_s: int,
    codex_bin: str,
    redact_prefixes: list[str],
) -> dict[str, Any]:
    tid = str(task["id"])
    repo_label = str(task["repo"])
    prompt_text = build_prompt(task, arm, prompt_mode)
    prompt_sha = _sha256_text(prompt_text)

    # Neutral UUID temp dir (never embeds task_id or arm in filesystem path).
    run_tmp = work_dir / f"r_{uuid.uuid4().hex}"
    run_tmp.mkdir(parents=True, exist_ok=True)
    schema_path = run_tmp / "schema.json"
    schema_path.write_text(json.dumps(grader.task_response_schema(task), indent=2), encoding="utf-8")
    last_msg_path = run_tmp / "out.json"

    cmd = build_codex_command(
        arm=arm, model=model, reasoning_effort=reasoning_effort, service_tier=service_tier,
        disabled_features=disabled_features, schema_path=schema_path, repo_dir=repo_dir,
        last_msg_path=last_msg_path, binary=binary if arm == "treatment" else None,
        db_path=db_path if arm == "treatment" else None, codex_bin=codex_bin,
    )

    started_at = _utc_now_iso()
    t0 = time.monotonic()
    stdout_text = ""
    stderr_text = ""
    status = "error"
    exit_code: int | None = None
    error_code: str | None = None

    proc: subprocess.Popen[str] | None = None
    try:
        with _active_procs_lock:
            if _cancel_event.is_set():
                raise KeyboardInterrupt("run cancelled before subprocess start")
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=_minimal_env(run_tmp), start_new_session=True)
            _active_procs.add(proc)
        stdout_text, stderr_text = proc.communicate(input=prompt_text, timeout=timeout_s)
        exit_code = proc.returncode
        if exit_code == 0:
            status = "ok"
        else:
            status = "error"
            error_code = f"nonzero_exit_{exit_code}"
    except subprocess.TimeoutExpired:
        status = "timeout"
        error_code = f"timeout_after_{timeout_s}s"
        if proc is not None:
            stdout_text, stderr_text = _kill_proc_group(proc)
    except BaseException:
        if proc is not None and proc.poll() is None:
            _kill_proc_group(proc)
        raise
    finally:
        if proc is not None:
            with _active_procs_lock:
                _active_procs.discard(proc)

    wall_clock_s = round(time.monotonic() - t0, 4)
    finished_at = _utc_now_iso()
    telemetry = parse_codex_jsonl(stdout_text, stderr_text, redact_prefixes)
    fallback_msg = telemetry.pop("final_agent_message", None)
    telemetry["mcp_configured"] = (arm == "treatment")

    if status == "ok" and telemetry["turn_count"] == 0:
        status = "error"
        error_code = "missing_turn_completed"

    raw_last: str | None = None
    if last_msg_path.exists():
        raw_last = last_msg_path.read_text(encoding="utf-8", errors="replace").strip()
    elif fallback_msg:
        raw_last = fallback_msg.strip()

    parsed_response: dict[str, Any] | None = None
    parse_error: str | None = None
    if status == "ok":
        parsed_response, parse_error = grader.parse_agent_response(raw_last, task=task)

    record = {
        "record_type": "eval_result",
        "schema_version": SCHEMA_VERSION,
        "experiment_id": experiment_id,
        "experiment_fingerprint": experiment_fingerprint,
        "index_build_id": index_build_id if arm == "treatment" else None,
        "task_id": tid,
        "repo": repo_label,
        "category": task.get("category", "uncategorized"),
        "is_uncertainty_trap": bool(task.get("is_uncertainty_trap", False)),
        "arm": arm,
        "arm_order_index": arm_order_index,
        "pair_order": pair_order,
        "prompt_mode": prompt_mode,
        "prompt_sha256": prompt_sha,
        "started_at": started_at,
        "finished_at": finished_at,
        "wall_clock_s": wall_clock_s,
        "status": status,
        "exit_code": exit_code,
        "error_code": error_code,
        "parse_error": parse_error,
        "response": parsed_response,
        "telemetry": telemetry,
    }
    return _scrub_recursive(record, redact_prefixes)


def build_counterbalanced_schedule(tasks: list[dict[str, Any]], seed: int) -> list[tuple[dict[str, Any], list[str]]]:
    rng = random.Random(seed)
    by_stratum: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for t in tasks:
        by_stratum[(str(t["repo"]), str(t.get("category", "uncategorized")))].append(t)

    assigned_orders: dict[str, list[str]] = {}
    repo_flip: dict[str, int] = {}
    for repo in sorted({str(t["repo"]) for t in tasks}):
        # Randomize starting polarity per repo while keeping exact 50/50 balance!
        repo_flip[repo] = rng.randint(0, 1)

    for (repo, _cat) in sorted(by_stratum.keys()):
        group = list(by_stratum[(repo, _cat)])
        rng.shuffle(group)
        for task in group:
            assigned_orders[str(task["id"])] = ["control", "treatment"] if (repo_flip[repo] % 2 == 0) else ["treatment", "control"]
            repo_flip[repo] += 1

    shuffled_tasks = list(tasks)
    rng.shuffle(shuffled_tasks)
    return [(t, assigned_orders[str(t["id"])]) for t in shuffled_tasks]


def _resolve_repo_dir(corpus_dir: Path, repo_label: str) -> Path:
    candidate = corpus_dir / repo_label
    if not candidate.is_dir():
        raise FileNotFoundError(f"Repository directory not found for label {repo_label!r} under corpus dir")
    return candidate.resolve()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run paired A/B agent-navigation evals against android-graph.")
    parser.add_argument("--bin", type=Path, default=Path(os.environ["ANDROID_GRAPH_BIN"]) if os.environ.get("ANDROID_GRAPH_BIN") else None)
    parser.add_argument("--corpus-dir", type=Path, default=Path(os.environ["ANDROID_GRAPH_CORPUS_DIR"]) if os.environ.get("ANDROID_GRAPH_CORPUS_DIR") else None)
    parser.add_argument("--tasks", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--overwrite", action="store_true")
    parser.add_argument("--allow-unpinned", action="store_true", help="Allow pilot runs on datasets lacking 40-char pinned_sha.")
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--reasoning-effort", default=DEFAULT_REASONING_EFFORT, choices=("low", "medium", "high", "xhigh"))
    parser.add_argument("--service-tier", default=DEFAULT_SERVICE_TIER)
    parser.add_argument("--prompt-mode", default="symmetric", choices=("symmetric", "matched_disclosed", "tool_catalog_disclosed", "disclosed"))
    parser.add_argument("--repo", action="append", default=None)
    parser.add_argument("--task-ids", nargs="+", default=None)
    parser.add_argument("--concurrency", type=int, default=DEFAULT_CONCURRENCY)
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--codex-bin", default="codex")
    parser.add_argument("--db-dir", type=Path, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    if args.concurrency < 1:
        parser.error("--concurrency must be >= 1")
    if args.timeout < 10:
        parser.error("--timeout must be >= 10")
    if args.bin is None or args.corpus_dir is None:
        parser.error("--bin and --corpus-dir (or env vars) are required.")

    binary = args.bin.resolve()
    corpus_dir = args.corpus_dir.resolve()
    if not binary.is_file():
        parser.error("Binary not found.")
    if not corpus_dir.is_dir():
        parser.error("Corpus directory does not exist.")

    all_tasks, repo_meta_map, tasks_sha = grader.load_tasks_document(args.tasks)
    repo_filter = set(args.repo) if args.repo else None
    id_filter = set(args.task_ids) if args.task_ids else None
    # Generate canonical counterbalanced schedule over ALL tasks FIRST so sharded
    # execution produces IDENTICAL per-task arm assignments to a full-suite run!
    full_scheduled = build_counterbalanced_schedule(all_tasks, args.seed)
    scheduled = [
        (t, order)
        for t, order in full_scheduled
        if (repo_filter is None or t.get("repo") in repo_filter)
        and (id_filter is None or t.get("id") in id_filter)
    ]
    tasks = [t for t, _ in scheduled]
    if not scheduled:
        parser.error("No tasks matched filters.")
    repos_needed = sorted({str(t["repo"]) for t in tasks})
    repo_dirs = {r: _resolve_repo_dir(corpus_dir, r) for r in repos_needed}

    ctrl_first = sum(1 for _, o in scheduled if o[0] == "control")
    trt_first = sum(1 for _, o in scheduled if o[0] == "treatment")
    per_repo_balance = {
        r: {
            "control_first": sum(1 for t, o in scheduled if t["repo"] == r and o[0] == "control"),
            "treatment_first": sum(1 for t, o in scheduled if t["repo"] == r and o[0] == "treatment"),
        }
        for r in repos_needed
    }

    planned_schedule = [
        {
            "task_id": str(t["id"]),
            "repo": str(t["repo"]),
            "category": str(t.get("category", "uncategorized")),
            "pair_order": order,
            "control_prompt_sha256": _sha256_text(build_prompt(t, "control", args.prompt_mode)),
            "treatment_prompt_sha256": _sha256_text(build_prompt(t, "treatment", args.prompt_mode)),
        }
        for t, order in scheduled
    ]

    if args.dry_run:
        sys.stdout.write(json.dumps({
            "dry_run": True, "model": args.model, "reasoning_effort": args.reasoning_effort,
            "service_tier": args.service_tier, "prompt_mode": args.prompt_mode, "seed": args.seed,
            "concurrency": args.concurrency, "timeout_s": args.timeout,
            "balance": {"control_first": ctrl_first, "treatment_first": trt_first, "by_repo": per_repo_balance},
            "n_tasks": len(scheduled), "n_runs": len(scheduled) * 2, "planned_schedule": planned_schedule,
        }, indent=2) + "\n")
        return 0

    experiment_id = f"exp-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    bin_sha = grader.file_sha256(binary)
    schemas_sha = grader.schemas_digest(tasks)
    prompt_tpl_sha = _prompt_template_sha(args.prompt_mode)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    open_mode = "w" if args.overwrite else "x"  # Atomic exclusive creation prevents overwrite races!
    write_lock = threading.Lock()

    with args.output.open(open_mode, encoding="utf-8") as out_fh:
        with tempfile.TemporaryDirectory(prefix="agmcp-eval-") as tmp_root:
            tmp_path = Path(tmp_root)
            db_parent = args.db_dir.resolve() if args.db_dir else (tmp_path / "dbs")
            db_root = db_parent / experiment_id
            db_root.mkdir(parents=True, exist_ok=False)

            redact_prefixes = [str(corpus_dir), str(binary.parent), str(db_parent), str(tmp_path), str(args.output.resolve().parent)]
            codex_version = _probe_cmd_version([args.codex_bin, "--version"], redact_prefixes)
            bin_version = _probe_cmd_version([str(binary), "--version"], redact_prefixes)

            index_metrics: dict[str, Any] = {}
            db_paths: dict[str, Path] = {}
            repo_snaps: dict[str, Any] = {}
            mcp_tools_by_repo: dict[str, list[str]] = {}
            for repo_label in repos_needed:
                snap_info = verify_pinned_repo(repo_dirs[repo_label], repo_label, repo_meta_map.get(repo_label) or {}, allow_unpinned=args.allow_unpinned)
                db_path = db_root / f"{repo_label}.sqlite"
                idx_info = index_repo(binary, repo_dirs[repo_label], db_path, snap_info)
                tools = preflight_mcp_tools(binary, repo_dirs[repo_label], db_path)
                repo_snaps[repo_label] = snap_info
                index_metrics[repo_label] = idx_info
                db_paths[repo_label] = db_path
                mcp_tools_by_repo[repo_label] = tools
                sys.stderr.write(f"[preflight] {repo_label} ({snap_info['git_sha'][:12]}): {idx_info['total_files']} files in {idx_info['elapsed_ms']} ms (wall {idx_info['wall_clock_ms']} ms); MCP tools={len(tools)}\n")

            metadata_record: dict[str, Any] = {
                "record_type": "run_metadata",
                "schema_version": SCHEMA_VERSION,
                "grader_version": grader.GRADER_VERSION,
                "experiment_id": experiment_id,
                "tasks_sha256": tasks_sha,
                "schemas_sha256": schemas_sha,
                "prompt_template_sha256": prompt_tpl_sha,
                "schedule_sha256": grader.compute_schedule_digest(planned_schedule),
                "started_at": _utc_now_iso(),
                "model": args.model,
                "reasoning_effort": args.reasoning_effort,
                "service_tier": args.service_tier,
                "sandbox": "read-only",
                "isolation_classification": "host_read_only_sandbox_exploratory",
                "prompt_mode": args.prompt_mode,
                "seed": args.seed,
                "timeout_s": args.timeout,
                "concurrency": args.concurrency,
                "codex_version": codex_version,
                "codex_disabled_features": list(DEFAULT_DISABLED_FEATURES),
                "binary_version": bin_version,
                "binary_sha256": bin_sha,
                "os_cache_control": "unpurged",
                "provider_cache_control": "uncontrolled",
                "order_balance": {"control_first": ctrl_first, "treatment_first": trt_first, "by_repo": per_repo_balance},
                "n_tasks": len(scheduled),
                "repos": repos_needed,
                "repo_snapshots": repo_snaps,
                "mcp_tools_verified": mcp_tools_by_repo,
                "index_metrics": index_metrics,
                "planned_schedule": planned_schedule,
            }
            experiment_fingerprint = grader.compute_experiment_fingerprint(metadata_record)
            metadata_record["experiment_fingerprint"] = experiment_fingerprint
            metadata_record = _scrub_recursive(metadata_record, redact_prefixes)

            meta_line = json.dumps(metadata_record)
            _assert_clean_room(meta_line, redact_prefixes)
            out_fh.write(meta_line + "\n")
            out_fh.flush()

            def _run_pair(item: tuple[dict[str, Any], list[str]]) -> None:
                task, pair_order = item
                repo_label = str(task["repo"])
                for idx, arm in enumerate(pair_order):
                    if _cancel_event.is_set():
                        return
                    rec = run_single(
                        experiment_id=experiment_id, experiment_fingerprint=experiment_fingerprint,
                        task=task, arm=arm, arm_order_index=idx, pair_order=pair_order,
                        repo_dir=repo_dirs[repo_label], binary=binary, db_path=db_paths[repo_label],
                        index_build_id=index_metrics[repo_label]["index_build_id"], work_dir=tmp_path,
                        model=args.model, reasoning_effort=args.reasoning_effort, service_tier=args.service_tier,
                        disabled_features=DEFAULT_DISABLED_FEATURES, prompt_mode=args.prompt_mode,
                        timeout_s=args.timeout, codex_bin=args.codex_bin, redact_prefixes=redact_prefixes,
                    )
                    if _cancel_event.is_set():
                        return
                    line = json.dumps(rec)
                    _assert_clean_room(line, redact_prefixes)
                    with write_lock:
                        out_fh.write(line + "\n")
                        out_fh.flush()
                    tel = rec["telemetry"]
                    sys.stderr.write(
                        f"[done] {rec['task_id']} ({arm}#{idx}) status={rec['status']} "
                        f"valid={rec['response'] is not None} wall={rec['wall_clock_s']:.2f}s "
                        f"cmd={tel['command_executions']} mcp={tel['mcp_tool_calls_android_graph']} "
                        f"st={tel['standalone_tool_calls']} tok={tel['total_tokens']}\n"
                    )

            _cancel_event.clear()
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
                futures = [pool.submit(_run_pair, item) for item in scheduled]
                try:
                    for fut in concurrent.futures.as_completed(futures):
                        fut.result()
                except BaseException:
                    _cancel_event.set()
                    for fut in futures:
                        fut.cancel()
                    _kill_all_active()
                    raise

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
