#!/usr/bin/env python3
"""Confound-aware frontend latency benchmark harness (`android-graph`, schema v2).

Measures user-facing and runner-facing frontends of the compiled release binary
across the 3 pinned Android OSS corpora (`nowinandroid`, `thunderbird-android`,
`Signal-Android`) without mutating source repositories:

1. Fresh-process baseline (`--version`, unpurged OS cache).
2. `projections-emit` stateless subprocess latency across all 3 corpora:
   - Standalone `--repo` (including expected strict Gradle failure and strict
     `--view di` failure on `nowinandroid`, plus `di --view graph` discovery on
     all 3 corpora).
   - Separate first-run + 1 discarded warmup block + randomized balanced blocks
     + dedicated `/usr/bin/time -l` RSS pass (unit-verified in bytes).
   - Full envelope, schema, presence, exact failure-class, canonical JSON
     SHA-256, and per-transport raw-byte SHA-256 validation on every run.
3. Paired wire-mode (`--projections-stdin --contract 1` -> `result.file`) vs
   standalone `--repo` on `nowinandroid` using real `git ls-files -z` tracked
   inventory, publishing three distinct measurements:
   - Prepared-inventory extractor comparison (paired per-block deltas & ratios).
   - Single-use wire invocation (inventory + request + emit + read result file).
   - Shared-inventory 3-projection batch (1 inventory + 3 emits + reads).
4. Real `projections 0.13.0` CLI end-to-end on a Git-isolated, index-refreshed
   disposable copy of `nowinandroid` (isolated `HOME`/`XDG_CACHE_HOME`):
   - Untimed invocation-counter diagnostic proving `working-tree` misses the
     persistent cache while `HEAD --definition-revision working-tree` hits it.
   - Randomized balanced blocks comparing `working-tree --no-cache`,
     `HEAD --no-cache`, and `HEAD` (verified persistent cache hit).
   - Strict 64-hex digest + independent extraction SHA-256 validation.
5. Persistent stdio MCP (`mcp serve`) vs default cold CLI `query` across 2
   independent alternating sessions (MCP-first then CLI-first) per corpus:
   - Independent fresh-server spawn per tool (`spawn_to_first_useful_answer_ms`
     and `first_request_ms`), completely separate from steady-state sessions.
   - Full semantic domain projection comparison (every item, module, binding,
     change, path hop, and count — excluding only explicitly listed volatile
     metadata) on EVERY measured MCP and CLI response.
   - Explicit freshness policy disclosure (`QueryEngine::open` runs per call on
     BOTH CLI and MCP; CLI runs `assess_same_snapshot_freshness` with a 250 ms
     quick deadline on every subcommand, whereas non-status MCP tools skip it).
   - Freshness outcome stratification (never crashing on legitimate 250 ms
     deadline crossings).
   - Matched `transport_to_bytes_ms` and `decoded_answer_ms` timing boundaries.
   - Workload class tagging (`positive_lookup`, `negative_lookup`,
     `empty_domain`, `positive_path`, `negative_path`, `structural_comparison`,
     `paginated_enumeration`, `freshness_check`), including page-2 cursor
     continuation on `Signal-Android`.
   - End-of-suite reference drift probe on `nowinandroid` (`room_schema`).

Clean-room usage:
    python3 benchmarks/bench_frontends.py \\
        --bin ./target/release/android-graph \\
        --corpus-dir "$ANDROID_GRAPH_CORPUS_DIR" \\
        --projections-bin "$PROJECTIONS_BIN" \\
        --output benchmarks/results/frontends_results.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import selectors
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_REPOS = ("nowinandroid", "thunderbird-android", "Signal-Android")
PINNED_COMMITS: dict[str, str] = {
    "nowinandroid": "2982e63cb691ad49cd009aab43dc206fee6699c2",
    "thunderbird-android": "fb74f0127de29166a8b7838a359fc05e28d10583",
    "Signal-Android": "c05596c69b6a575b0e7d6781f90866cf02a0d38b",
}
MAX_MCP_WIRE_BYTES = 32_768
MAX_PROJECTIONS_OUTPUT_BYTES = 134_217_728
PROTOCOL_VERSION_MCP = "2025-06-18"
CLI_QUICK_TIMEOUT_MS = 250
MCP_REQUEST_TIMEOUT_SEC = 30.0
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _abs_prefix(*parts: str) -> str:
    return "/" + "/".join(parts)


LEAK_PREFIXES = (
    _abs_prefix("Users", ""),
    _abs_prefix("home", ""),
    _abs_prefix("var", "folders", ""),
    _abs_prefix("private", "var", "folders", ""),
    _abs_prefix("tmp", "android-graph-"),
    _abs_prefix("private", "tmp", "android-graph-"),
    _abs_prefix("tmp", "android-graph-mcp-"),
    _abs_prefix("private", "tmp", "android-graph-mcp-"),
)


@dataclass(frozen=True)
class ProjectionsCase:
    case_id: str
    extractor: str
    view: str | None
    completeness: str | None
    expected_rc: int
    expected_schema: str | None
    expected_presence: str | None
    expected_entities: int | None
    expected_relationships: int | None
    expected_failure_substr: str | None = None
    note: str = ""

    def cli_args(self) -> list[str]:
        args = ["--extractor", self.extractor]
        if self.view is not None:
            args.extend(["--view", self.view])
        if self.completeness is not None:
            args.extend(["--completeness", self.completeness])
        return args


@dataclass(frozen=True)
class QueryCase:
    case_id: str
    tool_name: str
    workload_class: str
    mcp_args: dict[str, Any]
    cli_args: tuple[str, ...]
    expected: dict[str, Any]
    note: str = ""
    paginate_second_page: bool = False


def _clean_env(extra_path_prefix: Path | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    if extra_path_prefix is not None:
        env["PATH"] = f"{extra_path_prefix}:{env.get('PATH', '')}"
    return env


def _derive_seed(base: int, tag: str) -> int:
    digest = hashlib.sha256(f"{base}:{tag}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sorted_json_sha256(obj: Any) -> str:
    """Deterministic Python sorted-key JSON hash (NOT RFC 8785)."""
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256_bytes(raw)


def scan_for_path_leaks(obj: Any, trail: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, str):
        for prefix in LEAK_PREFIXES:
            if prefix in obj:
                hits.append(f"{trail}: matched forbidden prefix")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(scan_for_path_leaks(item, f"{trail}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            hits.extend(scan_for_path_leaks(k, f"{trail}.<key>"))
            hits.extend(scan_for_path_leaks(v, f"{trail}.{k}"))
    return hits


def sanitize_error_text(text: str, limit: int = 300) -> str:
    out = text[:limit]
    for prefix in LEAK_PREFIXES:
        if prefix in out:
            out = out.replace(prefix, "<LOCAL_PATH>/")
    return out


def linear_percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        raise ValueError("Cannot compute percentile of empty list")
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = (len(sorted_values) - 1) * (pct / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return sorted_values[lo]
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (pos - lo)


def summarize_ms(values: list[float], *, include_p99: bool = True) -> dict[str, Any]:
    s = sorted(values)
    n = len(values)
    out: dict[str, Any] = {
        "n": n,
        "min_ms": round(s[0], 3),
        "p50_ms": round(statistics.median(s), 3),
        "mean_ms": round(statistics.fmean(s), 3),
        "p95_ms": round(linear_percentile(s, 95.0), 3),
        "max_ms": round(s[-1], 3),
        "range_ms": round(s[-1] - s[0], 3),
        "stdev_ms": round(statistics.stdev(s), 3) if n >= 2 else 0.0,
        "percentile_method": "linear_interpolation_descriptive",
        "iid_p95_tail_miss_prob_pct": round((0.95 ** n) * 100.0, 1),
        "values_ms": [round(v, 3) for v in values],
    }
    if include_p99:
        out["p99_ms"] = round(linear_percentile(s, 99.0), 3)
        out["iid_p99_tail_miss_prob_pct"] = round((0.99 ** n) * 100.0, 1)
    return out


def parse_macos_time_l(stderr_text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"unit_source": "macos_bsd_time_l_bytes"}
    patterns = {
        "max_rss_bytes": r"^\s*(\d+)\s+maximum resident set size\s*$",
        "peak_memory_footprint_bytes": r"^\s*(\d+)\s+peak memory footprint\s*$",
        "page_reclaims": r"^\s*(\d+)\s+page reclaims\s*$",
        "page_faults": r"^\s*(\d+)\s+page faults\s*$",
    }
    for key, pat in patterns.items():
        m = re.search(pat, stderr_text, re.MULTILINE)
        if m:
            out[key] = int(m.group(1))
    for req in ("max_rss_bytes", "peak_memory_footprint_bytes"):
        if req not in out:
            raise RuntimeError(f"Missing required /usr/bin/time -l field: {req}")
    out["max_rss_mib"] = round(out["max_rss_bytes"] / (1024.0 * 1024.0), 3)
    out["peak_memory_footprint_mib"] = round(
        out["peak_memory_footprint_bytes"] / (1024.0 * 1024.0), 3
    )
    return out


def verify_time_l_units() -> dict[str, Any]:
    alloc_bytes = 64 * 1024 * 1024
    ctrl = parse_macos_time_l(
        subprocess.run(
            ["/usr/bin/time", "-l", sys.executable, "-c", "pass"],
            text=True,
            capture_output=True,
            check=True,
        ).stderr
    )
    probe_code = (
        f"b = bytearray({alloc_bytes}); "
        f"b[0:{alloc_bytes}:4096] = b'\\x01' * ({alloc_bytes // 4096})"
    )
    probe = parse_macos_time_l(
        subprocess.run(
            ["/usr/bin/time", "-l", sys.executable, "-c", probe_code],
            text=True,
            capture_output=True,
            check=True,
        ).stderr
    )
    rss_delta = probe["max_rss_bytes"] - ctrl["max_rss_bytes"]
    fp_delta = probe["peak_memory_footprint_bytes"] - ctrl["peak_memory_footprint_bytes"]
    lo, hi = int(alloc_bytes * 0.85), int(alloc_bytes * 2.0)
    if not (lo <= rss_delta <= hi):
        raise RuntimeError(f"/usr/bin/time -l max_rss_bytes delta out of range: {rss_delta}")
    if not (lo <= fp_delta <= hi):
        raise RuntimeError(f"/usr/bin/time -l peak_memory_footprint_bytes delta out of range: {fp_delta}")
    return {
        "probe_alloc_bytes": alloc_bytes,
        "control_max_rss_bytes": ctrl["max_rss_bytes"],
        "probe_max_rss_bytes": probe["max_rss_bytes"],
        "max_rss_delta_bytes": rss_delta,
        "control_peak_footprint_bytes": ctrl["peak_memory_footprint_bytes"],
        "probe_peak_footprint_bytes": probe["peak_memory_footprint_bytes"],
        "peak_footprint_delta_bytes": fp_delta,
        "confirmed_unit": "bytes",
        "page_touch_stride_bytes": 4096,
    }


def read_ps_rss_kib(pid: int) -> int:
    proc = subprocess.run(
        ["ps", "-o", "rss=", "-p", str(pid)],
        text=True,
        capture_output=True,
        check=True,
    )
    raw = proc.stdout.strip()
    if not raw or not raw.isdigit():
        raise RuntimeError(f"Unexpected `ps -o rss=` output for pid {pid}: {raw!r}")
    return int(raw)


def verify_ps_rss_units() -> dict[str, Any]:
    alloc_bytes = 64 * 1024 * 1024
    code = (
        "import sys; "
        f"b = bytearray({alloc_bytes}); "
        f"b[0:{alloc_bytes}:4096] = b'\\x01' * ({alloc_bytes // 4096}); "
        "print('READY', flush=True); "
        "sys.stdin.readline()"
    )
    ctrl_proc = subprocess.Popen(
        [sys.executable, "-c", "import sys; print('READY', flush=True); sys.stdin.readline()"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    probe_proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        if ctrl_proc.stdout is None or probe_proc.stdout is None:
            raise RuntimeError("Failed to open stdout pipes for ps RSS probe")
        if ctrl_proc.stdout.readline().strip() != "READY":
            raise RuntimeError("Control RSS probe did not signal READY")
        if probe_proc.stdout.readline().strip() != "READY":
            raise RuntimeError("Allocation RSS probe did not signal READY")
        ctrl_kib = read_ps_rss_kib(ctrl_proc.pid)
        probe_kib = read_ps_rss_kib(probe_proc.pid)
        delta_kib = probe_kib - ctrl_kib
        delta_bytes = delta_kib * 1024
        lo, hi = int(alloc_bytes * 0.85), int(alloc_bytes * 2.0)
        if not (lo <= delta_bytes <= hi):
            raise RuntimeError(f"`ps -o rss=` delta (assuming KiB) out of range: {delta_bytes}")
        return {
            "probe_alloc_bytes": alloc_bytes,
            "control_rss_kib": ctrl_kib,
            "probe_rss_kib": probe_kib,
            "delta_kib": delta_kib,
            "delta_bytes_assuming_kib": delta_bytes,
            "confirmed_unit": "KiB",
            "note": "`ps -o rss=` reports point-in-time resident set size in KiB (NOT lifetime HWM peak).",
        }
    finally:
        for p in (ctrl_proc, probe_proc):
            if p.stdin is not None:
                p.stdin.close()
            p.wait(timeout=10)


def collect_environment(
    bin_path: Path,
    harness_repo_root: Path,
    projections_bin: Path | None,
) -> dict[str, Any]:
    env = _clean_env()
    meta: dict[str, Any] = {
        "os": f"{platform.system()} {platform.release()}",
        "arch": platform.machine(),
        "platform_label": (
            f"macOS {platform.machine()}"
            if sys.platform == "darwin"
            else f"{platform.system()} {platform.machine()}"
        ),
        "cpu_cores_logical": os.cpu_count(),
        "python_version": platform.python_version(),
        "load_avg_start": [round(x, 3) for x in os.getloadavg()],
    }
    if sys.platform == "darwin":
        for key, sysctl_name in (
            ("cpu_model", "machdep.cpu.brand_string"),
            ("cpu_cores_physical", "hw.physicalcpu"),
            ("ram_bytes", "hw.memsize"),
        ):
            r = subprocess.run(["sysctl", "-n", sysctl_name], text=True, capture_output=True)
            if r.returncode == 0 and r.stdout.strip():
                val = r.stdout.strip()
                meta[key] = int(val) if key != "cpu_model" else val
        if "ram_bytes" in meta:
            meta["ram_gib"] = round(meta["ram_bytes"] / (1024.0 ** 3), 2)
        sw = subprocess.run(["sw_vers", "-productVersion"], text=True, capture_output=True)
        if sw.returncode == 0 and sw.stdout.strip():
            meta["macos_version"] = sw.stdout.strip()

    for key, cmd in (
        ("rustc_version", ["rustc", "--version"]),
        ("git_version", ["git", "--version"]),
    ):
        r = subprocess.run(cmd, env=env, text=True, capture_output=True)
        if r.returncode == 0:
            meta[key] = r.stdout.strip()

    ver_r = subprocess.run([str(bin_path), "--version"], env=env, text=True, capture_output=True, check=True)
    bin_bytes = bin_path.stat().st_size
    meta["binary_version"] = ver_r.stdout.strip()
    meta["binary"] = {
        "bytes": bin_bytes,
        "mib": round(bin_bytes / (1024.0 * 1024.0), 3),
        "sha256": sha256_file(bin_path),
        "build_provenance": "unknown_prebuilt_binary (not compiled by harness)",
    }

    if projections_bin is not None:
        pv = subprocess.run([str(projections_bin), "--version"], env=env, text=True, capture_output=True, check=True)
        meta["projections_cli"] = {
            "version": pv.stdout.strip(),
            "bytes": projections_bin.stat().st_size,
            "sha256": sha256_file(projections_bin),
        }

    pack_hashes: dict[str, str] = {}
    for rel in (
        "android-room-schema/projection.json",
        "android-manifest/projection.json",
        "android-gradle-modules/projection.exploration.json",
        "android-gradle-modules/projection.json",
        "android-di/projection.json",
        "android-di-discovery/projection.json",
    ):
        fp = harness_repo_root / "projections-pack" / rel
        if fp.is_file():
            pack_hashes[rel] = sha256_file(fp)

    head_r = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(harness_repo_root), "rev-parse", "HEAD"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    status_r = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(harness_repo_root), "status", "--porcelain"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    meta["provenance"] = {
        "harness_sha256": sha256_file(Path(__file__).resolve()),
        "cargo_lock_sha256": sha256_file(harness_repo_root / "Cargo.lock"),
        "projections_pack_sha256": pack_hashes,
        "tool_repo_git_commit": head_r.stdout.strip(),
        "tool_repo_tracked_clean": all(
            line.startswith("?? ") for line in status_r.stdout.splitlines() if line.strip()
        ),
        "env_control": "GIT_* stripped; other host environment variables inherited except isolated HOME/XDG_CACHE_HOME in projections CLI section.",
    }
    return meta


def repo_git_info(repo_path: Path, repo_label: str, *, require_pinned: bool) -> dict[str, Any]:
    env = _clean_env()
    commit = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_path), "rev-parse", "HEAD"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    date = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_path), "show", "-s", "--format=%cs", "HEAD"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_path), "status", "--porcelain"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    is_clean = status.strip() == ""
    if not is_clean:
        raise RuntimeError(f"Corpus {repo_label} working tree is not clean before benchmark")
    expected = PINNED_COMMITS.get(repo_label)
    if require_pinned and expected is not None and not commit.startswith(expected[:12]):
        raise RuntimeError(
            f"Corpus {repo_label} commit mismatch: got {commit[:12]}, expected {expected[:12]}"
        )
    return {
        "git_commit": commit,
        "git_commit_date": date,
        "clean_before": is_clean,
        "expected_commit_matched": (expected is None or commit.startswith(expected[:12])),
    }


def verify_repo_clean_after(repo_path: Path, repo_label: str, initial_commit: str) -> bool:
    env = _clean_env()
    commit = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_path), "rev-parse", "HEAD"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    status = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_path), "status", "--porcelain"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    if commit != initial_commit or status.strip() != "":
        raise RuntimeError(f"Corpus {repo_label} state changed during benchmark!")
    return True


def projections_cases_for_repo(repo: str) -> list[ProjectionsCase]:
    if repo == "nowinandroid":
        return [
            ProjectionsCase(
                case_id="modules_exploration",
                extractor="modules",
                view=None,
                completeness="exploration",
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=36,
                expected_relationships=123,
            ),
            ProjectionsCase(
                case_id="modules_strict_expected_failure",
                extractor="modules",
                view=None,
                completeness="strict",
                expected_rc=1,
                expected_schema=None,
                expected_presence=None,
                expected_entities=None,
                expected_relationships=None,
                expected_failure_substr="strict Gradle extraction failed",
                note="Structured strict-mode rejection after common extraction (not early-termination fail-fast).",
            ),
            ProjectionsCase(
                case_id="room_schema",
                extractor="room-schema",
                view=None,
                completeness=None,
                expected_rc=0,
                expected_schema="database/v0",
                expected_presence="present",
                expected_entities=38,
                expected_relationships=45,
            ),
            ProjectionsCase(
                case_id="manifest",
                extractor="manifest",
                view=None,
                completeness=None,
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=49,
                expected_relationships=24,
            ),
            ProjectionsCase(
                case_id="di_strict_expected_failure",
                extractor="di",
                view="di",
                completeness=None,
                expected_rc=1,
                expected_schema=None,
                expected_presence=None,
                expected_entities=None,
                expected_relationships=None,
                expected_failure_substr="rejected ambiguous duplicate binding",
                note="Strict single-card DI view rejects duplicate registration instead of last-registration-wins.",
            ),
            ProjectionsCase(
                case_id="di_graph",
                extractor="di",
                view="graph",
                completeness=None,
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=396,
                expected_relationships=362,
            ),
        ]
    if repo == "thunderbird-android":
        return [
            ProjectionsCase(
                case_id="modules_exploration",
                extractor="modules",
                view=None,
                completeness="exploration",
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=152,
                expected_relationships=695,
            ),
            ProjectionsCase(
                case_id="manifest",
                extractor="manifest",
                view=None,
                completeness=None,
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=141,
                expected_relationships=121,
            ),
            ProjectionsCase(
                case_id="di_graph",
                extractor="di",
                view="graph",
                completeness=None,
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=1915,
                expected_relationships=1980,
            ),
        ]
    if repo == "Signal-Android":
        return [
            ProjectionsCase(
                case_id="modules_exploration",
                extractor="modules",
                view=None,
                completeness="exploration",
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=63,
                expected_relationships=248,
            ),
            ProjectionsCase(
                case_id="manifest",
                extractor="manifest",
                view=None,
                completeness=None,
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=417,
                expected_relationships=418,
            ),
            ProjectionsCase(
                case_id="di_graph",
                extractor="di",
                view="graph",
                completeness=None,
                expected_rc=0,
                expected_schema="graph/v0",
                expected_presence="present",
                expected_entities=0,
                expected_relationships=0,
                note="empty_supported_di_discovery_result: extractor emitted 0 entities / 0 relationships (full scan cost baseline).",
            ),
        ]
    raise ValueError(f"Unsupported repo: {repo}")


def query_cases_for_repo(repo: str) -> list[QueryCase]:
    if repo == "nowinandroid":
        return [
            QueryCase(
                case_id="module_blast_radius",
                tool_name="module_blast_radius",
                workload_class="positive_lookup",
                mcp_args={"target": ":core:model"},
                cli_args=("blast-radius", ":core:model", "--include-tests", "--limit", "15"),
                expected={
                    "distinct_affected_modules": 22,
                    "compile_abi_impact": 22,
                    "runtime_impact": 22,
                },
            ),
            QueryCase(
                case_id="find_di_binding",
                tool_name="find_di_binding",
                workload_class="positive_lookup",
                mcp_args={"type": "AnalyticsHelper"},
                cli_args=("di", "AnalyticsHelper", "--limit", "15"),
                expected={"lookup_outcome": "multiple", "distinct_match_count": 2, "items_len": 2},
            ),
            QueryCase(
                case_id="room_schema_diff",
                tool_name="room_schema_diff",
                workload_class="structural_comparison",
                mcp_args={},
                cli_args=("room-diff",),
                expected={
                    "mode": "comparison",
                    "from_version": 13,
                    "to_version": 14,
                    "structural_changes_len": 3,
                },
            ),
            QueryCase(
                case_id="manifest_entrypoints",
                tool_name="manifest_entrypoints",
                workload_class="paginated_enumeration",
                mcp_args={"exported_only": True},
                cli_args=("manifest", "--exported-only", "--limit", "15"),
                expected={"items_len": 2, "has_more": False},
            ),
            QueryCase(
                case_id="trace_dependency_path",
                tool_name="trace_dependency_path",
                workload_class="positive_path",
                mcp_args={"from": ":app", "to": ":core:model"},
                cli_args=("trace", ":app", ":core:model"),
                expected={"found": True, "shortest_length": 1, "stop_reason": "FOUND"},
            ),
            QueryCase(
                case_id="graph_status_quick",
                tool_name="graph_status",
                workload_class="freshness_check",
                mcp_args={"verify": False},
                cli_args=("status", "--unresolved-limit", "10"),
                expected={"status": "ok", "check": "stored_files_bounded"},
            ),
            QueryCase(
                case_id="graph_status_verify",
                tool_name="graph_status",
                workload_class="freshness_check",
                mcp_args={"verify": True},
                cli_args=("status", "--verify", "--unresolved-limit", "10"),
                expected={"status": "ok", "check": "full_inventory_digest", "freshness_state": "fresh"},
            ),
        ]
    if repo == "thunderbird-android":
        return [
            QueryCase(
                case_id="module_blast_radius",
                tool_name="module_blast_radius",
                workload_class="positive_lookup",
                mcp_args={"target": ":core:featureflag"},
                cli_args=("blast-radius", ":core:featureflag", "--include-tests", "--limit", "15"),
                expected={
                    "distinct_affected_modules": 45,
                    "compile_abi_impact": 18,
                    "runtime_impact": 45,
                },
            ),
            QueryCase(
                case_id="find_di_binding",
                tool_name="find_di_binding",
                workload_class="positive_lookup",
                mcp_args={"type": "CatalogFeatureFlagProvider"},
                cli_args=("di", "CatalogFeatureFlagProvider", "--limit", "15"),
                expected={"lookup_outcome": "multiple", "distinct_match_count": 5, "items_len": 5},
            ),
            QueryCase(
                case_id="room_schema_diff",
                tool_name="room_schema_diff",
                workload_class="empty_domain",
                mcp_args={},
                cli_args=("room-diff",),
                expected={"mode": "no_exports"},
                note="Empty-domain baseline: corpus has no exported Room schemas.",
            ),
            QueryCase(
                case_id="manifest_entrypoints",
                tool_name="manifest_entrypoints",
                workload_class="paginated_enumeration",
                mcp_args={"exported_only": True},
                cli_args=("manifest", "--exported-only", "--limit", "15"),
                expected={"items_len": 11, "has_more": False},
            ),
            QueryCase(
                case_id="trace_dependency_path",
                tool_name="trace_dependency_path",
                workload_class="positive_path",
                mcp_args={"from": ":app-thunderbird", "to": ":core:featureflag"},
                cli_args=("trace", ":app-thunderbird", ":core:featureflag"),
                expected={"found": True, "shortest_length": 1, "stop_reason": "FOUND"},
            ),
            QueryCase(
                case_id="graph_status_quick",
                tool_name="graph_status",
                workload_class="freshness_check",
                mcp_args={"verify": False},
                cli_args=("status", "--unresolved-limit", "10"),
                expected={"status": "ok", "check": "stored_files_bounded"},
            ),
            QueryCase(
                case_id="graph_status_verify",
                tool_name="graph_status",
                workload_class="freshness_check",
                mcp_args={"verify": True},
                cli_args=("status", "--verify", "--unresolved-limit", "10"),
                expected={"status": "ok", "check": "full_inventory_digest", "freshness_state": "fresh"},
            ),
        ]
    if repo == "Signal-Android":
        return [
            QueryCase(
                case_id="module_blast_radius",
                tool_name="module_blast_radius",
                workload_class="positive_lookup",
                mcp_args={"target": ":core:ui"},
                cli_args=("blast-radius", ":core:ui", "--include-tests", "--limit", "15"),
                expected={
                    "distinct_affected_modules": 23,
                    "compile_abi_impact": 22,
                    "runtime_impact": 23,
                },
            ),
            QueryCase(
                case_id="find_di_binding",
                tool_name="find_di_binding",
                workload_class="negative_lookup",
                mcp_args={"type": "SignalService"},
                cli_args=("di", "SignalService", "--limit", "15"),
                expected={"lookup_outcome": "missing", "distinct_match_count": 0, "items_len": 0},
                note="Negative lookup on empty supported DI discovery result.",
            ),
            QueryCase(
                case_id="room_schema_diff",
                tool_name="room_schema_diff",
                workload_class="empty_domain",
                mcp_args={},
                cli_args=("room-diff",),
                expected={"mode": "no_exports"},
                note="Empty-domain baseline: corpus has no exported Room schemas.",
            ),
            QueryCase(
                case_id="manifest_entrypoints",
                tool_name="manifest_entrypoints",
                workload_class="paginated_enumeration",
                mcp_args={"exported_only": True},
                cli_args=("manifest", "--exported-only", "--limit", "15"),
                expected={"items_len": 15, "has_more": True},
                note="Page 1 of exported components (paginated under 32,768 B wire cap).",
                paginate_second_page=True,
            ),
            QueryCase(
                case_id="trace_dependency_path_negative",
                tool_name="trace_dependency_path",
                workload_class="negative_path",
                mcp_args={"from": ":core:ui", "to": ":screener"},
                cli_args=("trace", ":core:ui", ":screener"),
                expected={"found": False, "shortest_length": None, "stop_reason": "EXHAUSTED"},
            ),
            QueryCase(
                case_id="trace_dependency_path_positive",
                tool_name="trace_dependency_path",
                workload_class="positive_path",
                mcp_args={"from": ":screener", "to": ":core:ui"},
                cli_args=("trace", ":screener", ":core:ui"),
                expected={"found": True, "shortest_length": 1, "stop_reason": "FOUND"},
            ),
            QueryCase(
                case_id="graph_status_quick",
                tool_name="graph_status",
                workload_class="freshness_check",
                mcp_args={"verify": False},
                cli_args=("status", "--unresolved-limit", "10"),
                expected={"status": "ok", "check": "stored_files_bounded"},
            ),
            QueryCase(
                case_id="graph_status_verify",
                tool_name="graph_status",
                workload_class="freshness_check",
                mcp_args={"verify": True},
                cli_args=("status", "--verify", "--unresolved-limit", "10"),
                expected={"status": "ok", "check": "full_inventory_digest", "freshness_state": "fresh"},
            ),
        ]
    raise ValueError(f"Unsupported repo: {repo}")


def bench_version_fresh_process(bin_path: Path, trials: int, t_suite_start: int) -> dict[str, Any]:
    env = _clean_env()
    warm = subprocess.run([str(bin_path), "--version"], env=env, capture_output=True, text=True, check=True)
    if not warm.stdout.startswith("android-graph "):
        raise RuntimeError(f"Unexpected --version output: {warm.stdout!r}")
    samples: list[float] = []
    timestamps_s: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter_ns()
        p = subprocess.run([str(bin_path), "--version"], env=env, capture_output=True, text=True, check=True)
        t1 = time.perf_counter_ns()
        if p.stdout != warm.stdout:
            raise RuntimeError(f"Inconsistent --version output: {p.stdout!r}")
        samples.append((t1 - t0) / 1e6)
        timestamps_s.append(round((t0 - t_suite_start) / 1e9, 3))
    return {
        "command": "android-graph --version",
        "warmup_discarded": 1,
        "note": "Fresh-process invocation latency after prior --version and binary hash (OS cache unpurged).",
        "output": warm.stdout.strip(),
        "timestamps_rel_s": timestamps_s,
        "wall_ms": summarize_ms(samples, include_p99=True),
    }


def _verify_projections_payload(case: ProjectionsCase, rc: int, raw_bytes: bytes) -> dict[str, Any]:
    if rc != case.expected_rc:
        raise RuntimeError(
            f"projections-emit {case.case_id} rc mismatch: expected {case.expected_rc}, got {rc}; "
            f"body={sanitize_error_text(raw_bytes.decode('utf-8', errors='replace'))}"
        )
    obj = json.loads(raw_bytes.decode("utf-8"))
    if obj.get("protocolVersion") != 0:
        raise RuntimeError(f"{case.case_id}: unexpected protocolVersion={obj.get('protocolVersion')}")
    if case.expected_rc == 0:
        if obj.get("schema") != case.expected_schema:
            raise RuntimeError(
                f"{case.case_id}: schema mismatch expected={case.expected_schema!r} got={obj.get('schema')!r}"
            )
        if obj.get("presence") != case.expected_presence:
            raise RuntimeError(
                f"{case.case_id}: presence mismatch expected={case.expected_presence!r} got={obj.get('presence')!r}"
            )
        ents = obj.get("entities")
        rels = obj.get("relationships")
        if not isinstance(ents, list) or not isinstance(rels, list):
            raise RuntimeError(f"{case.case_id}: entities/relationships missing")
        if case.expected_entities is not None and len(ents) != case.expected_entities:
            raise RuntimeError(f"{case.case_id}: entity count {len(ents)} != {case.expected_entities}")
        if case.expected_relationships is not None and len(rels) != case.expected_relationships:
            raise RuntimeError(f"{case.case_id}: rel count {len(rels)} != {case.expected_relationships}")
        meta = obj.get("metadata", {})
        return {
            "exit_code": rc,
            "bytes": len(raw_bytes),
            "presence": obj.get("presence"),
            "schema": obj.get("schema"),
            "entities": len(ents),
            "relationships": len(rels),
            "limitations_count": len(meta.get("limitations", [])) if isinstance(meta, dict) else None,
            "sorted_json_sha256": sorted_json_sha256(obj),
            "raw_sha256": sha256_bytes(raw_bytes),
        }
    failure = obj.get("failure")
    if not isinstance(failure, dict) or not isinstance(failure.get("summary"), str):
        raise RuntimeError(f"{case.case_id}: missing structured failure summary")
    summary = failure["summary"]
    if case.expected_failure_substr and case.expected_failure_substr not in summary:
        raise RuntimeError(
            f"{case.case_id}: unexpected failure summary: {sanitize_error_text(summary)}"
        )
    return {
        "exit_code": rc,
        "bytes": len(raw_bytes),
        "failure_summary": summary,
        "warnings_count": len(obj.get("warnings", [])),
        "sorted_json_sha256": sorted_json_sha256(obj),
        "raw_sha256": sha256_bytes(raw_bytes),
    }


def bench_projections_emit_repo(
    bin_path: Path,
    repo: str,
    repo_path: Path,
    *,
    trials: int,
    rss_trials: int,
    seed: int,
    t_suite_start: int,
) -> dict[str, Any]:
    env = _clean_env()
    cases = projections_cases_for_repo(repo)
    rng = random.Random(_derive_seed(seed, f"pe:{repo}"))
    first_run: dict[str, dict[str, Any]] = {}
    ref_meta: dict[str, dict[str, Any]] = {}
    raw_hashes_seen: dict[str, set[str]] = {c.case_id: set() for c in cases}
    sorted_hashes_seen: dict[str, set[str]] = {c.case_id: set() for c in cases}
    samples: dict[str, list[float]] = {c.case_id: [] for c in cases}
    block_orders: list[list[str]] = []
    block_loads: list[list[float]] = []
    block_starts_s: list[float] = []

    def record(cid: str, meta: dict[str, Any]) -> None:
        raw_hashes_seen[cid].add(meta["raw_sha256"])
        sorted_hashes_seen[cid].add(meta["sorted_json_sha256"])
        if meta["sorted_json_sha256"] != ref_meta[cid]["sorted_json_sha256"]:
            raise RuntimeError(f"{repo}/{cid}: sorted_json_sha256 drift detected")
        if meta["raw_sha256"] != ref_meta[cid]["raw_sha256"]:
            raise RuntimeError(f"{repo}/{cid}: raw_sha256 drift detected")

    # 1. Separate first-run (before harness warmup; OS page cache unpurged)
    for c in cases:
        cmd = [str(bin_path), "projections-emit", "--repo", str(repo_path)] + c.cli_args()
        t0 = time.perf_counter_ns()
        p = subprocess.run(cmd, env=env, capture_output=True, timeout=180)
        t1 = time.perf_counter_ns()
        meta = _verify_projections_payload(c, p.returncode, p.stdout)
        ref_meta[c.case_id] = meta
        raw_hashes_seen[c.case_id].add(meta["raw_sha256"])
        sorted_hashes_seen[c.case_id].add(meta["sorted_json_sha256"])
        first_run[c.case_id] = {
            "wall_ms": round((t1 - t0) / 1e6, 3),
            "exit_code": p.returncode,
            "bytes": len(p.stdout),
            "t_rel_s": round((t0 - t_suite_start) / 1e9, 3),
        }

    # 2. One discarded randomized warmup block
    warm_order = list(cases)
    rng.shuffle(warm_order)
    for c in warm_order:
        cmd = [str(bin_path), "projections-emit", "--repo", str(repo_path)] + c.cli_args()
        p = subprocess.run(cmd, env=env, capture_output=True, timeout=180)
        meta = _verify_projections_payload(c, p.returncode, p.stdout)
        record(c.case_id, meta)

    # 3. Randomized balanced measured blocks
    for _ in range(trials):
        order = list(cases)
        rng.shuffle(order)
        block_orders.append([c.case_id for c in order])
        block_loads.append([round(x, 3) for x in os.getloadavg()])
        block_starts_s.append(round((time.perf_counter_ns() - t_suite_start) / 1e9, 3))
        for c in order:
            cmd = [str(bin_path), "projections-emit", "--repo", str(repo_path)] + c.cli_args()
            t0 = time.perf_counter_ns()
            p = subprocess.run(cmd, env=env, capture_output=True, timeout=180)
            t1 = time.perf_counter_ns()
            meta = _verify_projections_payload(c, p.returncode, p.stdout)
            record(c.case_id, meta)
            samples[c.case_id].append((t1 - t0) / 1e6)

    # 4. Separate dedicated `/usr/bin/time -l` RSS pass (validated identically!)
    rss_stats: dict[str, dict[str, Any]] = {}
    for c in cases:
        cmd = ["/usr/bin/time", "-l", str(bin_path), "projections-emit", "--repo", str(repo_path)] + c.cli_args()
        max_rss_vals: list[int] = []
        fp_vals: list[int] = []
        for _ in range(rss_trials):
            p = subprocess.run(cmd, env=env, capture_output=True, timeout=180)
            meta = _verify_projections_payload(c, p.returncode, p.stdout)
            record(c.case_id, meta)
            parsed = parse_macos_time_l(p.stderr.decode("utf-8", errors="replace"))
            max_rss_vals.append(parsed["max_rss_bytes"])
            fp_vals.append(parsed["peak_memory_footprint_bytes"])
        rss_stats[c.case_id] = {
            "n": rss_trials,
            "max_rss_bytes_values": max_rss_vals,
            "max_rss_mib_median": round(statistics.median(max_rss_vals) / (1024.0 * 1024.0), 3),
            "max_rss_mib_max": round(max(max_rss_vals) / (1024.0 * 1024.0), 3),
            "peak_footprint_bytes_values": fp_vals,
            "peak_footprint_mib_median": round(statistics.median(fp_vals) / (1024.0 * 1024.0), 3),
            "peak_footprint_mib_max": round(max(fp_vals) / (1024.0 * 1024.0), 3),
            "unit_source": "macos_bsd_time_l_bytes",
        }

    out_cases: dict[str, Any] = {}
    for c in cases:
        entry: dict[str, Any] = {
            "extractor": c.extractor,
            "view": c.view,
            "completeness": c.completeness,
            "first_run": first_run[c.case_id],
            "wall_ms": summarize_ms(samples[c.case_id], include_p99=False),
            "output": ref_meta[c.case_id],
            "memory": rss_stats[c.case_id],
            "sorted_json_sha256_unique_count": len(sorted_hashes_seen[c.case_id]),
            "raw_sha256_unique_count": len(raw_hashes_seen[c.case_id]),
            "all_runs_deterministic_verified": (
                len(sorted_hashes_seen[c.case_id]) == 1 and len(raw_hashes_seen[c.case_id]) == 1
            ),
        }
        if c.note:
            entry["note"] = c.note
        out_cases[c.case_id] = entry

    return {
        "warmup_blocks_discarded": 1,
        "measured_blocks": trials,
        "rss_repeats": rss_trials,
        "block_orders": block_orders,
        "block_starts_rel_s": block_starts_s,
        "block_load_avgs": block_loads,
        "cases": out_cases,
    }


def _git_ls_files_inventory(repo_path: Path) -> tuple[list[str], float]:
    env = _clean_env()
    t0 = time.perf_counter_ns()
    p = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_path), "ls-files", "-z"],
        env=env,
        capture_output=True,
        check=True,
    )
    entries = sorted(x.decode("utf-8") for x in p.stdout.split(b"\0") if x)
    dt_ms = (time.perf_counter_ns() - t0) / 1e6
    return entries, dt_ms


def bench_stdin_vs_standalone_nia(
    bin_path: Path,
    harness_repo_root: Path,
    nia_path: Path,
    nia_commit: str,
    *,
    trials: int,
    seed: int,
    t_suite_start: int,
) -> dict[str, Any]:
    """Paired wire-mode (`git ls-files -z` inventory) vs standalone `--repo` on `nowinandroid`."""
    env = _clean_env()
    specs = [
        ProjectionsCase("room_schema", "room-schema", None, None, 0, "database/v0", "present", 38, 45),
        ProjectionsCase("manifest", "manifest", None, None, 0, "graph/v0", "present", 49, 24),
        ProjectionsCase(
            "modules_exploration", "modules", None, "exploration", 0, "graph/v0", "present", 36, 123
        ),
    ]
    def_files = {
        "room_schema": "android-room-schema/projection.json",
        "manifest": "android-manifest/projection.json",
        "modules_exploration": "android-gradle-modules/projection.exploration.json",
    }
    rng = random.Random(_derive_seed(seed, "stdin:nowinandroid"))

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        # Verify repo is clean so dirty: false matches reality.
        status = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(nia_path), "status", "--porcelain"],
            env=env,
            text=True,
            capture_output=True,
            check=True,
        ).stdout
        is_dirty = status.strip() != ""
        if is_dirty:
            raise RuntimeError("nowinandroid working tree must be clean for wire-mode comparison")

        files, inv_ms_initial = _git_ls_files_inventory(nia_path)
        files_json = td_path / "files.json"
        files_json_bytes = json.dumps(files).encode("utf-8")
        files_json.write_bytes(files_json_bytes)
        inv_digest = sha256_bytes("\n".join(files).encode("utf-8"))

        def build_req(case: ProjectionsCase, target_files_json: Path, out_file: Path) -> bytes:
            def_obj = json.loads(
                (harness_repo_root / "projections-pack" / def_files[case.case_id]).read_text(encoding="utf-8")
            )
            req_obj = {
                "protocolVersion": 0,
                "projection": {"id": def_obj["id"], "definition": def_obj},
                "repository": {
                    "mode": "materialized",
                    "root": str(nia_path),
                    "revision": {"kind": "commit", "ref": "HEAD", "commit": nia_commit, "dirty": is_dirty},
                    "project": "",
                    "files": {"file": str(target_files_json)},
                },
                "capabilities": {"trusted": True, "network": False},
                "result": {"file": str(out_file), "maxBytes": MAX_PROJECTIONS_OUTPUT_BYTES},
            }
            return json.dumps(req_obj).encode("utf-8")

        requests: dict[str, bytes] = {}
        out_files: dict[str, Path] = {}
        for c in specs:
            of = td_path / f"{c.case_id}.result.json"
            out_files[c.case_id] = of
            requests[c.case_id] = build_req(c, files_json, of)

        def run_one(mode: str, c: ProjectionsCase) -> tuple[float, dict[str, Any]]:
            if mode == "standalone":
                cmd = [str(bin_path), "projections-emit", "--repo", str(nia_path)] + c.cli_args()
                t0 = time.perf_counter_ns()
                p = subprocess.run(cmd, env=env, capture_output=True, timeout=180)
                t1 = time.perf_counter_ns()
                meta = _verify_projections_payload(c, p.returncode, p.stdout)
                return (t1 - t0) / 1e6, meta
            of = out_files[c.case_id]
            if of.exists():
                of.unlink()
            cmd = [str(bin_path), "projections-emit", "--contract", "1", "--projections-stdin"] + c.cli_args()
            t0 = time.perf_counter_ns()
            p = subprocess.run(cmd, env=env, input=requests[c.case_id], capture_output=True, timeout=180)
            if p.returncode != 0 or not of.exists():
                raise RuntimeError(f"stdin {c.case_id} failed rc={p.returncode} exists={of.exists()}")
            raw = of.read_bytes()
            t1 = time.perf_counter_ns()
            if p.stdout:
                raise RuntimeError(f"stdin {c.case_id} emitted unexpected stdout bytes={len(p.stdout)}")
            meta = _verify_projections_payload(c, p.returncode, raw)
            return (t1 - t0) / 1e6, meta

        # Warmup block
        items = [(m, c) for c in specs for m in ("standalone", "stdin")]
        rng.shuffle(items)
        ref_meta: dict[tuple[str, str], dict[str, Any]] = {}
        for mode, c in items:
            _, meta = run_one(mode, c)
            ref_meta[(c.case_id, mode)] = meta

        # Strict cross-transport canonical equality check!
        for c in specs:
            if (
                ref_meta[(c.case_id, "standalone")]["sorted_json_sha256"]
                != ref_meta[(c.case_id, "stdin")]["sorted_json_sha256"]
            ):
                raise RuntimeError(f"Standalone vs stdin sorted_json_sha256 mismatch on {c.case_id}")

        # (a) Paired prepared-inventory extractor blocks
        sa_samples: dict[str, list[float]] = {c.case_id: [] for c in specs}
        st_samples: dict[str, list[float]] = {c.case_id: [] for c in specs}
        block_orders: list[list[str]] = []
        block_starts_s: list[float] = []
        for _ in range(trials):
            order = list(items)
            rng.shuffle(order)
            block_orders.append([f"{c.case_id}:{m}" for m, c in order])
            block_starts_s.append(round((time.perf_counter_ns() - t_suite_start) / 1e9, 3))
            for mode, c in order:
                dt_ms, meta = run_one(mode, c)
                if meta["raw_sha256"] != ref_meta[(c.case_id, mode)]["raw_sha256"]:
                    raise RuntimeError(f"raw_sha256 drift in {mode}/{c.case_id}")
                (sa_samples if mode == "standalone" else st_samples)[c.case_id].append(dt_ms)

        # (b) End-to-end single-use wire invocation (inventory + request build + emit + read result file)
        single_use_ms: dict[str, list[float]] = {c.case_id: [] for c in specs}
        single_use_orders: list[str] = []
        for _ in range(trials):
            order = list(specs)
            rng.shuffle(order)
            for c in order:
                single_use_orders.append(c.case_id)
                fj = td_path / f"single_{c.case_id}.files.json"
                of = td_path / f"single_{c.case_id}.result.json"
                if of.exists():
                    of.unlink()
                t0 = time.perf_counter_ns()
                flist, _ = _git_ls_files_inventory(nia_path)
                fj.write_bytes(json.dumps(flist).encode("utf-8"))
                req_b = build_req(c, fj, of)
                cmd = [str(bin_path), "projections-emit", "--contract", "1", "--projections-stdin"] + c.cli_args()
                p = subprocess.run(cmd, env=env, input=req_b, capture_output=True, timeout=180)
                if p.returncode != 0 or not of.exists():
                    raise RuntimeError(f"single-use wire {c.case_id} failed")
                raw = of.read_bytes()
                t1 = time.perf_counter_ns()
                if p.stdout:
                    raise RuntimeError(f"single-use wire {c.case_id} emitted unexpected stdout bytes={len(p.stdout)}")
                meta = _verify_projections_payload(c, p.returncode, raw)
                if meta["raw_sha256"] != ref_meta[(c.case_id, "stdin")]["raw_sha256"]:
                    raise RuntimeError(f"single-use wire {c.case_id} raw_sha256 mismatch")
                single_use_ms[c.case_id].append((t1 - t0) / 1e6)

        # (c) Shared-inventory 3-projection batch (1x inventory + 3x stdin emit + reads vs 3x standalone)
        batch_wire_ms: list[float] = []
        batch_standalone_ms: list[float] = []
        batch_orders: list[list[str]] = []
        for _ in range(trials):
            modes = ["wire_batch", "standalone_3x"]
            rng.shuffle(modes)
            batch_orders.append(list(modes))
            for m in modes:
                if m == "wire_batch":
                    fj = td_path / "batch.files.json"
                    t0 = time.perf_counter_ns()
                    flist, _ = _git_ls_files_inventory(nia_path)
                    fj.write_bytes(json.dumps(flist).encode("utf-8"))
                    outputs: list[tuple[ProjectionsCase, int, bytes, bytes]] = []
                    for c in specs:
                        of = td_path / f"batch_{c.case_id}.result.json"
                        if of.exists():
                            of.unlink()
                        req_b = build_req(c, fj, of)
                        cmd = [str(bin_path), "projections-emit", "--contract", "1", "--projections-stdin"] + c.cli_args()
                        p = subprocess.run(cmd, env=env, input=req_b, capture_output=True, timeout=180)
                        outputs.append((c, p.returncode, of.read_bytes(), p.stdout))
                    t1 = time.perf_counter_ns()
                    for c, rc, raw, out_stdout in outputs:
                        if out_stdout:
                            raise RuntimeError(f"batch wire {c.case_id} emitted unexpected stdout bytes={len(out_stdout)}")
                        meta = _verify_projections_payload(c, rc, raw)
                        if meta["raw_sha256"] != ref_meta[(c.case_id, "stdin")]["raw_sha256"]:
                            raise RuntimeError(f"batch wire {c.case_id} raw_sha256 mismatch")
                    batch_wire_ms.append((t1 - t0) / 1e6)
                else:
                    t0 = time.perf_counter_ns()
                    outputs_sa: list[tuple[ProjectionsCase, int, bytes]] = []
                    for c in specs:
                        cmd = [str(bin_path), "projections-emit", "--repo", str(nia_path)] + c.cli_args()
                        p = subprocess.run(cmd, env=env, capture_output=True, timeout=180)
                        outputs_sa.append((c, p.returncode, p.stdout))
                    t1 = time.perf_counter_ns()
                    for c, rc, raw in outputs_sa:
                        meta = _verify_projections_payload(c, rc, raw)
                        if meta["raw_sha256"] != ref_meta[(c.case_id, "standalone")]["raw_sha256"]:
                            raise RuntimeError(f"batch standalone {c.case_id} raw_sha256 mismatch")
                    batch_standalone_ms.append((t1 - t0) / 1e6)

        cases_out: dict[str, Any] = {}
        for c in specs:
            sa = sa_samples[c.case_id]
            st = st_samples[c.case_id]
            paired_deltas = [w - s for s, w in zip(sa, st, strict=True)]
            paired_ratios = [w / s for s, w in zip(sa, st, strict=True)]
            cases_out[c.case_id] = {
                "standalone_wall_ms": summarize_ms(sa, include_p99=False),
                "stdin_prepared_wall_ms": summarize_ms(st, include_p99=False),
                "single_use_wire_e2e_wall_ms": summarize_ms(single_use_ms[c.case_id], include_p99=False),
                "standalone_bytes": ref_meta[(c.case_id, "standalone")]["bytes"],
                "stdin_result_file_bytes": ref_meta[(c.case_id, "stdin")]["bytes"],
                "stdin_request_bytes": len(requests[c.case_id]),
                "paired_delta_wire_minus_standalone_ms": {
                    "values_ms": [round(x, 3) for x in paired_deltas],
                    "median_ms": round(statistics.median(paired_deltas), 3),
                    "min_ms": round(min(paired_deltas), 3),
                    "max_ms": round(max(paired_deltas), 3),
                    "wire_faster_count": sum(1 for x in paired_deltas if x < 0),
                    "total_pairs": len(paired_deltas),
                },
                "paired_ratio_wire_over_standalone": {
                    "values": [round(x, 4) for x in paired_ratios],
                    "median": round(statistics.median(paired_ratios), 4),
                    "min": round(min(paired_ratios), 4),
                    "max": round(max(paired_ratios), 4),
                },
                "sorted_json_equal_standalone_vs_stdin": True,
                "byte_diff_standalone_minus_stdin": (
                    ref_meta[(c.case_id, "standalone")]["bytes"]
                    - ref_meta[(c.case_id, "stdin")]["bytes"]
                ),
            }

        batch_deltas = [w - s for s, w in zip(batch_standalone_ms, batch_wire_ms, strict=True)]
        batch_ratios = [w / s for s, w in zip(batch_standalone_ms, batch_wire_ms, strict=True)]
        return {
            "repo": "nowinandroid",
            "inventory_source": "git --no-optional-locks ls-files -z",
            "inventory_entries": len(files),
            "inventory_sha256": inv_digest,
            "inventory_files_json_bytes": len(files_json_bytes),
            "tracked_inventory_listing_ms": round(inv_ms_initial, 3),
            "revision_dirty": is_dirty,
            "warmup_blocks_discarded": 1,
            "measured_blocks": trials,
            "block_orders": block_orders,
            "block_starts_rel_s": block_starts_s,
            "single_use_order": single_use_orders,
            "batch_orders": batch_orders,
            "all_wire_and_batch_hashes_verified": True,
            "note": "Prepared stdin excludes inventory listing, files.json encoding, and request serialization; single-use and shared-batch include them plus result file reads. Wire emits 1 fewer byte than standalone (trailing newline).",
            "cases": cases_out,
            "shared_inventory_3_projection_batch": {
                "standalone_3x_wall_ms": summarize_ms(batch_standalone_ms, include_p99=False),
                "wire_batch_wall_ms": summarize_ms(batch_wire_ms, include_p99=False),
                "paired_delta_wire_minus_standalone_ms": {
                    "values_ms": [round(x, 3) for x in batch_deltas],
                    "median_ms": round(statistics.median(batch_deltas), 3),
                    "min_ms": round(min(batch_deltas), 3),
                    "max_ms": round(max(batch_deltas), 3),
                    "wire_faster_count": sum(1 for x in batch_deltas if x < 0),
                    "total_pairs": len(batch_deltas),
                },
                "paired_ratio_wire_over_standalone": {
                    "values": [round(x, 4) for x in batch_ratios],
                    "median": round(statistics.median(batch_ratios), 4),
                    "min": round(min(batch_ratios), 4),
                    "max": round(max(batch_ratios), 4),
                },
            },
        }


def _copy_and_isolate_git_repo(src: Path, dst: Path) -> dict[str, Any]:
    shutil.copytree(src, dst, symlinks=True)
    git_entry = dst / ".git"
    if not git_entry.is_dir() or git_entry.is_symlink():
        raise RuntimeError("Disposable checkout .git must be a real directory (not a linked worktree pointer)")
    env = _clean_env()
    toplevel = Path(
        subprocess.run(["git", "-C", str(dst), "rev-parse", "--show-toplevel"], env=env, text=True, capture_output=True, check=True).stdout.strip()
    ).resolve()
    git_dir = Path(
        subprocess.run(["git", "-C", str(dst), "rev-parse", "--absolute-git-dir"], env=env, text=True, capture_output=True, check=True).stdout.strip()
    ).resolve()
    dst_res = dst.resolve()
    if toplevel != dst_res or not git_dir.is_relative_to(dst_res):
        raise RuntimeError("Disposable Git isolation check failed")
    status_before_refresh = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(dst), "status", "--porcelain"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    subprocess.run(["git", "-C", str(dst), "update-index", "-q", "--refresh"], env=env, capture_output=True, check=True)
    status_after_refresh = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(dst), "status", "--porcelain"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    if status_after_refresh.strip() != "":
        raise RuntimeError("Disposable repo not clean after git index refresh")
    return {
        "isolation_verified": True,
        "git_index_refreshed": True,
        "status_clean_before_refresh": status_before_refresh.strip() == "",
        "status_clean_after_refresh": status_after_refresh.strip() == "",
    }


def bench_projections_cli_e2e(
    bin_path: Path,
    projections_bin: Path,
    harness_repo_root: Path,
    nia_path: Path,
    *,
    trials: int,
    seed: int,
    t_suite_start: int,
) -> dict[str, Any]:
    """Measure `projections 0.13.0` CLI with verified persistent-cache behavior."""
    rng = random.Random(_derive_seed(seed, "projcli:nowinandroid"))
    proj_ids = [
        ("android-room-schema", 38, 45),
        ("android-manifest", 49, 24),
        ("android-gradle-modules-exploration", 36, 123),
    ]

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        proj_repo = td_path / "nowinandroid-proj"
        git_iso = _copy_and_isolate_git_repo(nia_path, proj_repo)

        dotp = proj_repo / ".projections"
        dotp.mkdir()
        shutil.copytree(harness_repo_root / "projections-pack" / "android-room-schema", dotp / "android-room-schema")
        shutil.copytree(harness_repo_root / "projections-pack" / "android-manifest", dotp / "android-manifest")
        mod_exp = dotp / "android-gradle-modules-exploration"
        mod_exp.mkdir()
        shutil.copy2(
            harness_repo_root / "projections-pack" / "android-gradle-modules" / "projection.exploration.json",
            mod_exp / "projection.json",
        )
        post_install_status = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(proj_repo), "status", "--porcelain"],
            env=_clean_env(),
            text=True,
            capture_output=True,
            check=True,
        ).stdout.splitlines()

        iso_home = td_path / "home"
        iso_cache = td_path / "xdg-cache"
        iso_home.mkdir()
        iso_cache.mkdir()

        # Verify PATH resolution invokes the exact benchmarked binary!
        env = _clean_env(extra_path_prefix=bin_path.parent)
        env["HOME"] = str(iso_home)
        env["XDG_CACHE_HOME"] = str(iso_cache)
        resolved = shutil.which("android-graph", path=env["PATH"])
        if resolved is None or Path(resolved).resolve() != bin_path.resolve():
            raise RuntimeError(
                f"PATH resolution mismatch for `android-graph`; cannot guarantee runner invokes --bin"
            )

        # Untimed diagnostic: verify extractor invocation counts for ALL 3 projections (separate wrapper env/cache).
        wrap_dir = td_path / "wrapbin"
        wrap_dir.mkdir()
        counter_file = td_path / "extractor_calls.log"
        wrapper = wrap_dir / "android-graph"
        wrapper.write_text(
            f"#!/bin/sh\necho 1 >> {shlex.quote(str(counter_file))}\nexec {shlex.quote(str(bin_path))} \"$@\"\n",
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        diag_home = td_path / "diag-home"
        diag_cache = td_path / "diag-xdg"
        diag_home.mkdir()
        diag_cache.mkdir()
        diag_env = _clean_env(extra_path_prefix=wrap_dir)
        diag_env["HOME"] = str(diag_home)
        diag_env["XDG_CACHE_HOME"] = str(diag_cache)

        def diag_calls(pid: str, extra: list[str]) -> int:
            if counter_file.exists():
                counter_file.unlink()
            p = subprocess.run(
                [str(projections_bin), "show", "-C", str(proj_repo), "-p", pid, "--trust", "--json"] + extra,
                env=diag_env,
                capture_output=True,
                timeout=180,
            )
            if p.returncode != 0:
                raise RuntimeError(f"cache diagnostic failed on {pid}")
            return len(counter_file.read_text(encoding="utf-8").splitlines()) if counter_file.exists() else 0

        cache_diag: dict[str, dict[str, int]] = {}
        for pid, _, _ in proj_ids:
            cache_diag[pid] = {
                "wt_no_cache_invocations": diag_calls(pid, ["--no-cache"]),
                "wt_first_cache_on_invocations": diag_calls(pid, []),
                "wt_repeat_cache_on_invocations": diag_calls(pid, []),
                "head_no_cache_invocations": diag_calls(pid, ["HEAD", "--definition-revision", "working-tree", "--no-cache"]),
                "head_first_cache_on_invocations": diag_calls(pid, ["HEAD", "--definition-revision", "working-tree"]),
                "head_repeat_cache_on_invocations": diag_calls(pid, ["HEAD", "--definition-revision", "working-tree"]),
            }
        head_cache_hit_verified_all = all(
            v["head_no_cache_invocations"] == 1
            and v["head_first_cache_on_invocations"] == 1
            and v["head_repeat_cache_on_invocations"] == 0
            for v in cache_diag.values()
        )
        wt_cache_hit_observed_any = any(
            v["wt_repeat_cache_on_invocations"] == 0 for v in cache_diag.values()
        )

        def run_show(pid: str, exp_ents: int, exp_rels: int, mode: str) -> tuple[float, int, str, str]:
            cmd = [str(projections_bin), "show", "-C", str(proj_repo), "-p", pid, "--trust", "--json"]
            if mode == "wt_no_cache":
                cmd.append("--no-cache")
            elif mode == "head_no_cache":
                cmd.extend(["HEAD", "--definition-revision", "working-tree", "--no-cache"])
            elif mode == "head_cached":
                cmd.extend(["HEAD", "--definition-revision", "working-tree"])
            else:
                raise ValueError(mode)
            t0 = time.perf_counter_ns()
            p = subprocess.run(cmd, env=env, capture_output=True, timeout=180)
            t1 = time.perf_counter_ns()
            if p.returncode != 0:
                raise RuntimeError(
                    f"projections show {pid} ({mode}) failed rc={p.returncode}: "
                    f"{sanitize_error_text(p.stderr.decode('utf-8', errors='replace'))}"
                )
            doc = json.loads(p.stdout.decode("utf-8"))
            if doc.get("format") != "projections.extraction" or doc.get("version") != 0:
                raise RuntimeError(f"Unexpected projections format/version: {doc.get('format')}/{doc.get('version')}")
            digest = doc.get("digest")
            if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
                raise RuntimeError(f"Missing or malformed 64-hex digest on {pid}/{mode}: {digest!r}")
            ext = doc.get("extraction", {})
            ents = len(ext.get("entities", []))
            rels = len(ext.get("relationships", []))
            if ents != exp_ents or rels != exp_rels:
                raise RuntimeError(f"projections show {pid}/{mode} count mismatch: ({ents}, {rels})")
            ext_hash = sorted_json_sha256(ext)
            return (t1 - t0) / 1e6, len(p.stdout), digest, ext_hash

        # Populate HEAD cache in isolated home before randomized blocks.
        populate_ms: dict[str, float] = {}
        digests_seen: dict[str, set[str]] = {pid: set() for pid, _, _ in proj_ids}
        ext_hashes_seen: dict[str, set[str]] = {pid: set() for pid, _, _ in proj_ids}
        stdout_bytes_ref: dict[str, int] = {}
        for pid, ee, er in proj_ids:
            ms, nb, dg, eh = run_show(pid, ee, er, "head_cached")
            populate_ms[pid] = round(ms, 3)
            digests_seen[pid].add(dg)
            ext_hashes_seen[pid].add(eh)
            stdout_bytes_ref[pid] = nb

        modes = ("wt_no_cache", "head_no_cache", "head_cached")
        items = [(pid, ee, er, m) for pid, ee, er in proj_ids for m in modes]

        # Warmup block (all digests verified!)
        warm_order = list(items)
        rng.shuffle(warm_order)
        for pid, ee, er, m in warm_order:
            _, _, dg, eh = run_show(pid, ee, er, m)
            digests_seen[pid].add(dg)
            ext_hashes_seen[pid].add(eh)
            if len(digests_seen[pid]) != 1 or len(ext_hashes_seen[pid]) != 1:
                raise RuntimeError(f"projections show {pid} digest unstable in warmup ({m})")

        samples: dict[tuple[str, str], list[float]] = {(pid, m): [] for pid, _, _ in proj_ids for m in modes}
        block_orders: list[list[str]] = []
        block_starts_s: list[float] = []
        for _ in range(trials):
            order = list(items)
            rng.shuffle(order)
            block_orders.append([f"{pid}:{m}" for pid, _, _, m in order])
            block_starts_s.append(round((time.perf_counter_ns() - t_suite_start) / 1e9, 3))
            for pid, ee, er, m in order:
                ms, _, dg, eh = run_show(pid, ee, er, m)
                digests_seen[pid].add(dg)
                ext_hashes_seen[pid].add(eh)
                if len(digests_seen[pid]) != 1 or len(ext_hashes_seen[pid]) != 1:
                    raise RuntimeError(f"projections show {pid} digest unstable ({m})")
                samples[(pid, m)].append(ms)

        cases_out: dict[str, Any] = {}
        for pid, ee, er in proj_ids:
            cases_out[pid] = {
                "entities": ee,
                "relationships": er,
                "stdout_bytes": stdout_bytes_ref[pid],
                "observed_digest": next(iter(digests_seen[pid])),
                "observed_extraction_sorted_json_sha256": next(iter(ext_hashes_seen[pid])),
                "digest_unique_count": len(digests_seen[pid]),
                "extraction_hash_unique_count": len(ext_hashes_seen[pid]),
                "digest_stable_all_trials": len(digests_seen[pid]) == 1 and len(ext_hashes_seen[pid]) == 1,
                "head_cache_populate_ms": populate_ms[pid],
                "working_tree_no_cache_wall_ms": summarize_ms(samples[(pid, "wt_no_cache")], include_p99=False),
                "head_no_cache_wall_ms": summarize_ms(samples[(pid, "head_no_cache")], include_p99=False),
                "head_cached_wall_ms": summarize_ms(samples[(pid, "head_cached")], include_p99=False),
            }

        return {
            "repo": "nowinandroid",
            "git_isolation": git_iso,
            "post_install_status_records_count": len(post_install_status),
            "path_resolution_verified_same_binary": True,
            "isolated_cache_home": True,
            "cache_hit_diagnostic_scope": "All 3 projections tested in separate wrapper env/cache; timed runs use unwrapped binary in isolated cache home.",
            "cache_hit_diagnostic_untimed": cache_diag,
            "head_cache_hit_verified_all_in_diagnostic": head_cache_hit_verified_all,
            "working_tree_cache_hit_observed_any_in_diagnostic": wt_cache_hit_observed_any,
            "warmup_blocks_discarded": 1,
            "measured_blocks": trials,
            "block_orders": block_orders,
            "block_starts_rel_s": block_starts_s,
            "cases": cases_out,
        }


def _mcp_send(proc: subprocess.Popen[bytes], payload: dict[str, Any]) -> None:
    if proc.stdin is None:
        raise RuntimeError("MCP stdin closed")
    raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    proc.stdin.write(raw)
    proc.stdin.flush()


def _mcp_recv_with_timeout(proc: subprocess.Popen[bytes], timeout_sec: float) -> tuple[bytes, int]:
    if proc.stdout is None:
        raise RuntimeError("MCP stdout closed")
    fd = proc.stdout.fileno()
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    buf = bytearray()
    deadline = time.monotonic() + timeout_sec
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"MCP response timed out after {timeout_sec}s")
            events = sel.select(timeout=rem)
            if not events:
                raise TimeoutError(f"MCP response timed out after {timeout_sec}s")
            chunk = os.read(fd, 65536)
            if not chunk:
                raise RuntimeError("Unexpected EOF from mcp serve")
            nl = chunk.find(b"\n")
            if nl != -1:
                buf.extend(chunk[: nl + 1])
                raw = bytes(buf)
                return raw, len(raw)
            buf.extend(chunk)
    finally:
        sel.close()


def _spawn_mcp(
    bin_path: Path,
    repo_path: Path,
    db_path: Path,
    stderr_file: Any,
) -> tuple[subprocess.Popen[bytes], float, int, int]:
    env = _clean_env()
    t0 = time.perf_counter_ns()
    proc = subprocess.Popen(
        [str(bin_path), "mcp", "serve", "--repo", str(repo_path), "--db", str(db_path)],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=stderr_file,
    )
    try:
        _mcp_send(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION_MCP,
                    "capabilities": {},
                    "clientInfo": {"name": "android-graph-bench", "version": "3.0"},
                },
            },
        )
        raw, init_bytes = _mcp_recv_with_timeout(proc, MCP_REQUEST_TIMEOUT_SEC)
        resp = json.loads(raw.decode("utf-8"))
        if resp.get("jsonrpc") != "2.0" or resp.get("id") != 1 or "error" in resp:
            raise RuntimeError(f"MCP initialize failed: {resp!r}")
        if resp["result"].get("protocolVersion") != PROTOCOL_VERSION_MCP:
            raise RuntimeError(f"MCP protocolVersion mismatch: {resp['result'].get('protocolVersion')!r}")
        _mcp_send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        handshake_ms = (time.perf_counter_ns() - t0) / 1e6
        return proc, handshake_ms, init_bytes, t0
    except Exception:
        _force_reap_mcp(proc)
        raise


def _force_reap_mcp(proc: subprocess.Popen[bytes]) -> None:
    try:
        if proc.stdin is not None and not proc.stdin.closed:
            proc.stdin.close()
    except OSError:
        pass
    if proc.poll() is None:
        proc.kill()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _close_mcp(proc: subprocess.Popen[bytes]) -> None:
    try:
        if proc.stdin is not None and not proc.stdin.closed:
            proc.stdin.close()
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        _force_reap_mcp(proc)
        raise RuntimeError("mcp serve timed out during graceful shutdown")
    if proc.returncode != 0:
        raise RuntimeError(f"mcp serve exited non-zero: rc={proc.returncode}")


def _knowledge_to_confidence(knowledge: str | None) -> str | None:
    if knowledge in ("declared", "derived"):
        return "exact"
    if knowledge == "heuristic":
        return "heuristic"
    if knowledge == "unresolved":
        return "unresolved"
    return None


def _normalize_di_item(item: dict[str, Any], *, is_mcp: bool) -> dict[str, Any]:
    out = dict(item)
    if is_mcp:
        prov = out.pop("provenance", None)
        if not isinstance(prov, dict) or "file" not in prov:
            raise RuntimeError("MCP DI item missing provenance.file")
        out["path"] = prov["file"]
        out["span"] = {k: prov[k] for k in ("line", "col", "end_line", "end_col") if k in prov}
        conf = out.pop("confidence", None)
        exp_conf = _knowledge_to_confidence(out.get("knowledge"))
        if conf != exp_conf:
            raise RuntimeError(f"MCP DI item confidence mismatch: {conf!r} != {exp_conf!r}")
    return out


def _normalize_trace_hop(hop: dict[str, Any], *, is_mcp: bool) -> dict[str, Any]:
    out = dict(hop)
    if is_mcp:
        conf = out.pop("confidence", None)
        exp_conf = _knowledge_to_confidence(out.get("knowledge"))
        if conf != exp_conf:
            raise RuntimeError(f"MCP trace hop confidence mismatch: {conf!r} != {exp_conf!r}")
    return out


def _require_key(obj: dict[str, Any], key: str, ctx: str) -> Any:
    if key not in obj:
        raise RuntimeError(f"Missing required field {key!r} in {ctx}")
    return obj[key]


def semantic_projection(tool_name: str, sc: dict[str, Any], *, is_mcp: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (stable_domain_answer, freshness_info) preserving all domain fields & snapshot identity."""
    freshness: dict[str, Any] = {}
    if "freshness" in sc:
        fr = sc["freshness"]
        if not isinstance(fr, dict):
            raise RuntimeError(f"{tool_name}: unexpected non-dict freshness field")
        freshness = {
            "state": _require_key(fr, "state", f"{tool_name}.freshness"),
            "check": _require_key(fr, "check", f"{tool_name}.freshness"),
            "reason": _require_key(fr, "reason", f"{tool_name}.freshness"),
        }

    meta = _require_key(sc, "meta", tool_name)
    if not isinstance(meta, dict):
        raise RuntimeError(f"{tool_name}: meta must be dict")
    snap_id = _require_key(meta, "identity", f"{tool_name}.meta")

    if tool_name == "module_blast_radius":
        return {
            "snapshot_identity": snap_id,
            "completeness": _require_key(sc, "completeness", tool_name),
            "summary": _require_key(sc, "summary", tool_name),
            "items": _require_key(sc, "items", tool_name),
            "has_next_cursor": _require_key(sc, "next_cursor", tool_name) is not None,
        }, freshness
    if tool_name == "find_di_binding":
        raw_items = _require_key(sc, "items", tool_name)
        norm_items = [_normalize_di_item(it, is_mcp=is_mcp) for it in raw_items] if isinstance(raw_items, list) else raw_items
        return {
            "snapshot_identity": snap_id,
            "lookup_outcome": _require_key(sc, "lookup_outcome", tool_name),
            "completeness": _require_key(sc, "completeness", tool_name),
            "coverage": _require_key(sc, "coverage", tool_name),
            "distinct_match_count": _require_key(sc, "distinct_match_count", tool_name),
            "possible_match_count": _require_key(sc, "possible_match_count", tool_name),
            "blocker_count": _require_key(sc, "blocker_count", tool_name),
            "excluded_test_count": _require_key(sc, "excluded_test_count", tool_name),
            "items": norm_items,
            "has_next_cursor": _require_key(sc, "next_cursor", tool_name) is not None,
        }, freshness
    if tool_name == "room_schema_diff":
        # Preserve every domain field (including skipped_versions_preview and skipped_versions_total).
        answer = dict(sc)
        answer.pop("freshness", None)
        answer.pop("meta", None)
        answer["snapshot_identity"] = snap_id
        for req in (
            "mode",
            "history_id",
            "database_fqn",
            "export_root",
            "single_version",
            "table_count",
            "report",
            "skipped_versions_preview",
            "skipped_versions_total",
            "absent_version_ranges",
            "issues",
        ):
            _require_key(answer, req, tool_name)
        return answer, freshness
    if tool_name == "manifest_entrypoints":
        return {
            "snapshot_identity": snap_id,
            "completeness": _require_key(sc, "completeness", tool_name),
            "manifest_view": _require_key(sc, "manifest_view", tool_name),
            "items": _require_key(sc, "items", tool_name),
            "has_next_cursor": _require_key(sc, "next_cursor", tool_name) is not None,
        }, freshness
    if tool_name == "trace_dependency_path":
        raw_hops = _require_key(sc, "hops", tool_name)
        norm_hops = [_normalize_trace_hop(h, is_mcp=is_mcp) for h in raw_hops] if isinstance(raw_hops, list) else raw_hops
        if is_mcp and isinstance(norm_hops, list):
            ht = _require_key(sc, "hops_total", tool_name)
            trunc = _require_key(sc, "hops_truncated", tool_name)
            if not trunc and ht != len(norm_hops):
                raise RuntimeError(f"MCP trace hops_total {ht} != len(hops) {len(norm_hops)}")
        return {
            "snapshot_identity": snap_id,
            "completeness": _require_key(sc, "completeness", tool_name),
            "coverage": _require_key(sc, "coverage", tool_name),
            "found": _require_key(sc, "found", tool_name),
            "shortest_length": _require_key(sc, "shortest_length", tool_name),
            "stop_reason": _require_key(sc, "stop_reason", tool_name),
            "truncated": _require_key(sc, "truncated", tool_name),
            "hops": norm_hops,
        }, freshness
    if tool_name == "graph_status":
        if is_mcp:
            counts = _require_key(sc, "counts", tool_name)
            cb = _require_key(sc, "confidence_breakdown", tool_name)
            nodes_by = _require_key(counts, "nodes_by_domain", "graph_status.counts")
            edges_by = _require_key(counts, "edges_by_domain", "graph_status.counts")
            if counts.get("nodes") != sum(nodes_by.values()):
                raise RuntimeError("MCP graph_status counts.nodes != sum(nodes_by_domain)")
            if counts.get("edges") != sum(edges_by.values()):
                raise RuntimeError("MCP graph_status counts.edges != sum(edges_by_domain)")
            by_k = _require_key(cb, "by_knowledge", "graph_status.confidence_breakdown")
            if cb.get("exact") != by_k.get("declared", 0) + by_k.get("derived", 0):
                raise RuntimeError("MCP graph_status confidence_breakdown.exact mismatch")
            if cb.get("heuristic") != by_k.get("heuristic", 0):
                raise RuntimeError("MCP graph_status confidence_breakdown.heuristic mismatch")
            if cb.get("unresolved") != by_k.get("unresolved", 0):
                raise RuntimeError("MCP graph_status confidence_breakdown.unresolved mismatch")
            reasons = _require_key(sc, "top_unresolved_reasons", tool_name)
            if _require_key(sc, "top_unresolved_returned", tool_name) != len(reasons):
                raise RuntimeError("MCP graph_status top_unresolved_returned mismatch")
            _require_key(sc, "top_unresolved_fetched", tool_name)
            _require_key(sc, "top_unresolved_limit_applied", tool_name)
            _require_key(sc, "top_unresolved_wire_truncated", tool_name)
            return {
                "snapshot_identity": snap_id,
                "stored_file_count": _require_key(counts, "files", "graph_status.counts"),
                "node_counts_by_domain": nodes_by,
                "edge_counts_by_domain": edges_by,
                "knowledge_counts": by_k,
                "top_unresolved_reasons": reasons,
            }, freshness
        return {
            "snapshot_identity": snap_id,
            "stored_file_count": _require_key(sc, "stored_file_count", tool_name),
            "node_counts_by_domain": _require_key(sc, "node_counts_by_domain", tool_name),
            "edge_counts_by_domain": _require_key(sc, "edge_counts_by_domain", tool_name),
            "knowledge_counts": _require_key(sc, "knowledge_counts", tool_name),
            "top_unresolved_reasons": _require_key(sc, "top_unresolved_reasons", tool_name),
        }, freshness
    raise ValueError(f"Unknown tool: {tool_name}")


def _assert_expected_domain(case: QueryCase, sc: dict[str, Any], freshness: dict[str, Any]) -> None:
    exp = case.expected
    if case.tool_name == "module_blast_radius":
        s = sc["summary"]
        for k in ("distinct_affected_modules", "compile_abi_impact", "runtime_impact"):
            if s[k] != exp[k]:
                raise RuntimeError(f"{case.case_id}: {k} {s[k]} != {exp[k]}")
        if s.get("truth_boundary") != "static_declarations_only":
            raise RuntimeError(f"{case.case_id}: unexpected truth_boundary")
    elif case.tool_name == "find_di_binding":
        if sc["lookup_outcome"] != exp["lookup_outcome"]:
            raise RuntimeError(f"{case.case_id}: lookup_outcome mismatch")
        if sc["distinct_match_count"] != exp["distinct_match_count"]:
            raise RuntimeError(f"{case.case_id}: distinct_match_count mismatch")
        if len(sc["items"]) != exp["items_len"]:
            raise RuntimeError(f"{case.case_id}: items_len mismatch")
    elif case.tool_name == "room_schema_diff":
        if sc["mode"] != exp["mode"]:
            raise RuntimeError(f"{case.case_id}: mode mismatch")
        if exp["mode"] == "comparison":
            rep = sc["report"]
            if rep["from_version"] != exp["from_version"] or rep["to_version"] != exp["to_version"]:
                raise RuntimeError(f"{case.case_id}: version range mismatch")
            if len(rep["structural_changes"]) != exp["structural_changes_len"]:
                raise RuntimeError(f"{case.case_id}: structural_changes_len mismatch")
    elif case.tool_name == "manifest_entrypoints":
        if len(sc["items"]) != exp["items_len"] or (sc["next_cursor"] is not None) != exp["has_more"]:
            raise RuntimeError(f"{case.case_id}: manifest page mismatch")
    elif case.tool_name == "trace_dependency_path":
        if (
            sc["found"] != exp["found"]
            or sc["shortest_length"] != exp["shortest_length"]
            or sc["stop_reason"] != exp["stop_reason"]
        ):
            raise RuntimeError(f"{case.case_id}: trace mismatch")
    elif case.tool_name == "graph_status":
        if sc.get("status") != exp["status"]:
            raise RuntimeError(f"{case.case_id}: status mismatch")
        if freshness.get("check") != exp["check"]:
            raise RuntimeError(f"{case.case_id}: freshness.check mismatch")
        if "freshness_state" in exp and freshness.get("state") != exp["freshness_state"]:
            raise RuntimeError(f"{case.case_id}: freshness.state mismatch")


def _validate_mcp_envelope(resp: dict[str, Any], rid: int, nbytes: int, label: str) -> dict[str, Any]:
    if resp.get("jsonrpc") != "2.0" or resp.get("id") != rid or "error" in resp:
        raise RuntimeError(f"MCP error on {label}")
    res = resp.get("result")
    if not isinstance(res, dict) or res.get("isError") is not False:
        raise RuntimeError(f"MCP isError!=False on {label}")
    if nbytes > MAX_MCP_WIRE_BYTES:
        raise RuntimeError(f"MCP wire frame exceeds limit on {label}: {nbytes}")
    sc = res.get("structuredContent")
    content = res.get("content", [])
    if not isinstance(sc, dict) or not content or content[0].get("type") != "text":
        raise RuntimeError(f"MCP dual encoding missing on {label}")
    if json.loads(content[0]["text"]) != sc:
        raise RuntimeError(f"MCP dual encoding mismatch on {label}")
    return sc


def _assert_freshness_contract(case: QueryCase, fr: dict[str, Any], *, is_mcp: bool) -> None:
    is_status = case.tool_name == "graph_status"
    if not is_status and is_mcp:
        if fr:
            raise RuntimeError(f"Non-status MCP {case.case_id} unexpectedly returned freshness: {fr}")
        return
    if not fr:
        raise RuntimeError(f"Missing required freshness object on {case.case_id} (is_mcp={is_mcp})")
    exp_check = "full_inventory_digest" if (is_status and case.mcp_args.get("verify")) else "stored_files_bounded"
    if fr.get("check") != exp_check:
        raise RuntimeError(f"{case.case_id}: freshness.check {fr.get('check')!r} != {exp_check!r}")


def _freshness_label(fr: dict[str, Any]) -> str:
    if not fr:
        return "none"
    return f"{fr.get('state')}:{fr.get('reason')}"


def bench_mcp_and_cli_repo(
    bin_path: Path,
    repo: str,
    repo_path: Path,
    *,
    sessions: int,
    mcp_warmups: int,
    mcp_trials_per_session: int,
    cli_warmups: int,
    cli_trials_per_session: int,
    handshake_spawns: int,
    seed: int,
    t_suite_start: int,
) -> dict[str, Any]:
    env = _clean_env()
    cases = query_cases_for_repo(repo)
    rng = random.Random(_derive_seed(seed, f"mcpcli:{repo}"))

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        db_path = td_path / f"{repo}.db"
        t_idx0 = time.perf_counter_ns()
        idx_proc = subprocess.run(
            [str(bin_path), "index", "--repo", str(repo_path), "--db", str(db_path), "--format", "json"],
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        idx_ms = (time.perf_counter_ns() - t_idx0) / 1e6
        if idx_proc.returncode != 0:
            raise RuntimeError(f"index {repo} failed: {sanitize_error_text(idx_proc.stderr)}")
        idx_json = json.loads(idx_proc.stdout)

        # 1. Handshake measurements (spawn -> initialize response + notification flush; NO ps inside timer)
        hs_times: list[float] = []
        hs_bytes: list[int] = []
        idle_rss_kib_vals: list[int] = []
        stderr_total_bytes = 0
        for i in range(handshake_spawns):
            sf = td_path / f"hs_{i}.stderr"
            with sf.open("wb") as sfp:
                p, hs_ms, hb, _ = _spawn_mcp(bin_path, repo_path, db_path, sfp)
                try:
                    idle_kib = read_ps_rss_kib(p.pid)
                finally:
                    _close_mcp(p)
            hs_times.append(hs_ms)
            hs_bytes.append(hb)
            idle_rss_kib_vals.append(idle_kib)
            stderr_total_bytes += sf.stat().st_size

        # Pre-seed reference dicts BEFORE independent fresh-server calls so fresh calls validate full parity too.
        mcp_ref_hash: dict[str, str] = {}
        mcp_fresh_ref_hash: dict[str, str] = {}

        # 2. Independent fresh-server first request PER TOOL (NO ps subprocess inside spawn_to_first_useful_answer_ms!)
        fresh_server_first: dict[str, dict[str, Any]] = {}
        for i, c in enumerate(cases):
            sf = td_path / f"first_{i}_{c.case_id}.stderr"
            req_raw = (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": c.tool_name, "arguments": c.mcp_args},
                    },
                    separators=(",", ":"),
                )
                + "\n"
            ).encode("utf-8")
            with sf.open("wb") as sfp:
                p, hs_ms, _hb, t_spawn = _spawn_mcp(bin_path, repo_path, db_path, sfp)
                try:
                    assert p.stdin is not None
                    t_req0 = time.perf_counter_ns()
                    p.stdin.write(req_raw)
                    p.stdin.flush()
                    raw_resp, nbytes = _mcp_recv_with_timeout(p, MCP_REQUEST_TIMEOUT_SEC)
                    t_bytes = time.perf_counter_ns()
                    resp = json.loads(raw_resp.decode("utf-8"))
                    t_dec = time.perf_counter_ns()
                except Exception:
                    _force_reap_mcp(p)
                    raise
                else:
                    _close_mcp(p)
            sc = _validate_mcp_envelope(resp, 2, nbytes, f"{repo}/fresh/{c.case_id}")
            sem, fr = semantic_projection(c.tool_name, sc, is_mcp=True)
            _assert_expected_domain(c, sc, fr)
            _assert_freshness_contract(c, fr, is_mcp=True)
            mcp_fresh_ref_hash[c.case_id] = sorted_json_sha256(sem)
            stderr_total_bytes += sf.stat().st_size
            fresh_server_first[c.case_id] = {
                "handshake_ms": round(hs_ms, 3),
                "first_request_to_bytes_ms": round((t_bytes - t_req0) / 1e6, 3),
                "first_request_decoded_ms": round((t_dec - t_req0) / 1e6, 3),
                "spawn_to_first_useful_answer_ms": round((t_dec - t_spawn) / 1e6, 3),
                "wire_bytes": nbytes,
                "freshness_outcome": _freshness_label(fr),
                "full_mcp_validation_passed": True,
            }

        mcp_decoded_all: dict[str, list[float]] = {c.case_id: [] for c in cases}
        mcp_bytes_ms_all: dict[str, list[float]] = {c.case_id: [] for c in cases}
        mcp_wire_steady: dict[str, list[int]] = {c.case_id: [] for c in cases}
        mcp_freshness_counts: dict[str, dict[str, int]] = {c.case_id: {} for c in cases}
        mcp_freshness_ms: dict[str, dict[str, list[float]]] = {c.case_id: {} for c in cases}
        mcp_session_medians: dict[str, list[float]] = {c.case_id: [] for c in cases}
        mcp_page2_stats: dict[str, Any] | None = None

        cli_raw_ms_all: dict[str, list[float]] = {c.case_id: [] for c in cases}
        cli_decoded_all: dict[str, list[float]] = {c.case_id: [] for c in cases}
        cli_stdout_bytes: dict[str, list[int]] = {c.case_id: [] for c in cases}
        cli_freshness_counts: dict[str, dict[str, int]] = {c.case_id: {} for c in cases}
        cli_freshness_ms: dict[str, dict[str, list[float]]] = {c.case_id: {} for c in cases}
        cli_ref_hash: dict[str, str] = {}
        cli_session_medians: dict[str, list[float]] = {c.case_id: [] for c in cases}
        observed_mcp_freshness_checks: dict[str, set[str]] = {c.case_id: set() for c in cases}
        observed_cli_freshness_checks: dict[str, set[str]] = {c.case_id: set() for c in cases}

        session_meta: list[dict[str, Any]] = []

        def run_mcp_session(sess_idx: int) -> dict[str, Any]:
            sf = td_path / f"sess_{sess_idx}.stderr"
            sess_samples: dict[str, list[float]] = {c.case_id: [] for c in cases}
            sess_orders: list[list[str]] = []
            with sf.open("wb") as sfp:
                proc, srv_hs_ms, init_bytes, _ = _spawn_mcp(bin_path, repo_path, db_path, sfp)
                try:
                    rss_init_kib = read_ps_rss_kib(proc.pid)
                    req_id = 2

                    def call_one(c: QueryCase, *, record_sample: bool, override_args: dict[str, Any] | None = None) -> tuple[dict[str, Any], float, float, int]:
                        nonlocal req_id
                        rid = req_id
                        req_id += 1
                        args_use = override_args if override_args is not None else c.mcp_args
                        frame = (
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": rid,
                                    "method": "tools/call",
                                    "params": {"name": c.tool_name, "arguments": args_use},
                                },
                                separators=(",", ":"),
                            )
                            + "\n"
                        ).encode("utf-8")
                        assert proc.stdin is not None
                        t0 = time.perf_counter_ns()
                        proc.stdin.write(frame)
                        proc.stdin.flush()
                        raw_line, nbytes = _mcp_recv_with_timeout(proc, MCP_REQUEST_TIMEOUT_SEC)
                        t_bytes = time.perf_counter_ns()
                        resp = json.loads(raw_line.decode("utf-8"))
                        t_dec = time.perf_counter_ns()
                        sc = _validate_mcp_envelope(resp, rid, nbytes, f"{repo}/{c.case_id}")
                        if override_args is None:
                            sem, fr = semantic_projection(c.tool_name, sc, is_mcp=True)
                            _assert_expected_domain(c, sc, fr)
                            _assert_freshness_contract(c, fr, is_mcp=True)
                            sh = sorted_json_sha256(sem)
                            if sh != mcp_fresh_ref_hash[c.case_id]:
                                raise RuntimeError(f"MCP semantic mismatch vs fresh server on {repo}/{c.case_id}")
                            if c.case_id not in mcp_ref_hash:
                                mcp_ref_hash[c.case_id] = sh
                            elif sh != mcp_ref_hash[c.case_id]:
                                raise RuntimeError(f"MCP semantic drift on {repo}/{c.case_id}")
                            if record_sample:
                                b_ms = (t_bytes - t0) / 1e6
                                d_ms = (t_dec - t0) / 1e6
                                mcp_bytes_ms_all[c.case_id].append(b_ms)
                                mcp_decoded_all[c.case_id].append(d_ms)
                                sess_samples[c.case_id].append(d_ms)
                                mcp_wire_steady[c.case_id].append(nbytes)
                                fl = _freshness_label(fr)
                                mcp_freshness_counts[c.case_id][fl] = mcp_freshness_counts[c.case_id].get(fl, 0) + 1
                                mcp_freshness_ms[c.case_id].setdefault(fl, []).append(d_ms)
                                observed_mcp_freshness_checks[c.case_id].add(fr.get("check") or "none")
                        return sc, (t_bytes - t0) / 1e6, (t_dec - t0) / 1e6, nbytes

                    for _ in range(mcp_warmups):
                        order = list(cases)
                        rng.shuffle(order)
                        for c in order:
                            call_one(c, record_sample=False)

                    for _ in range(mcp_trials_per_session):
                        order = list(cases)
                        rng.shuffle(order)
                        sess_orders.append([c.case_id for c in order])
                        for c in order:
                            call_one(c, record_sample=True)

                    # Strict page-2 cursor continuation validation + CLI parity
                    nonlocal mcp_page2_stats
                    if sess_idx == 0:
                        for c in cases:
                            if c.paginate_second_page:
                                p1_sc, _, _, _ = call_one(c, record_sample=False)
                                cur = p1_sc.get("next_cursor")
                                if not cur:
                                    raise RuntimeError(f"Expected cursor on {repo}/{c.case_id}")
                                p1_ids = {it["component_id"] for it in p1_sc["items"]}
                                p2_ms_list: list[float] = []
                                p2_bytes_list: list[int] = []
                                p2_hashes: set[str] = set()
                                p2_ids_ref: set[str] = set()
                                for _ in range(10):
                                    p2_args = dict(c.mcp_args)
                                    p2_args["cursor"] = cur
                                    p2_sc, _, d_ms, nb = call_one(c, record_sample=False, override_args=p2_args)
                                    p2_sem, p2_fr = semantic_projection(c.tool_name, p2_sc, is_mcp=True)
                                    _assert_freshness_contract(c, p2_fr, is_mcp=True)
                                    if len(p2_sc["items"]) != 15:
                                        raise RuntimeError(f"Expected 15 page-2 items, got {len(p2_sc['items'])}")
                                    p2_ids = {it["component_id"] for it in p2_sc["items"]}
                                    if p1_ids & p2_ids:
                                        raise RuntimeError("Page-2 cursor repeated page-1 components!")
                                    p2_ids_ref = p2_ids
                                    p2_hashes.add(sorted_json_sha256(p2_sem))
                                    p2_ms_list.append(d_ms)
                                    p2_bytes_list.append(nb)
                                if len(p2_hashes) != 1:
                                    raise RuntimeError("Page-2 semantic hash unstable across repeats")
                                # Cross-check against CLI --cursor
                                cli_p2_proc = subprocess.run(
                                    [str(bin_path), "query", "--repo", str(repo_path), "--db", str(db_path), "--format", "json"]
                                    + list(c.cli_args)
                                    + ["--cursor", cur],
                                    env=env,
                                    capture_output=True,
                                    timeout=180,
                                    check=True,
                                )
                                cli_p2_sc = json.loads(cli_p2_proc.stdout.decode("utf-8"))
                                cli_p2_sem, cli_p2_fr = semantic_projection(c.tool_name, cli_p2_sc, is_mcp=False)
                                _assert_freshness_contract(c, cli_p2_fr, is_mcp=False)
                                cli_p2_match = sorted_json_sha256(cli_p2_sem) == next(iter(p2_hashes))
                                if not cli_p2_match:
                                    raise RuntimeError("Page-2 MCP vs CLI semantic parity mismatch")
                                mcp_page2_stats = {
                                    "case_id": c.case_id,
                                    "items_len": len(p2_ids_ref),
                                    "disjoint_from_page1_verified": True,
                                    "cli_cursor_parity_verified": cli_p2_match,
                                    "semantic_sha256": next(iter(p2_hashes)),
                                    "wire_bytes_max": max(p2_bytes_list),
                                    "decoded_ms": summarize_ms(p2_ms_list, include_p99=False),
                                }

                    rss_after_kib = read_ps_rss_kib(proc.pid)
                except Exception:
                    _force_reap_mcp(proc)
                    raise
                else:
                    _close_mcp(proc)

            for c in cases:
                mcp_session_medians[c.case_id].append(round(statistics.median(sess_samples[c.case_id]), 3))
            return {
                "session": sess_idx,
                "server_handshake_ms": round(srv_hs_ms, 3),
                "init_bytes": init_bytes,
                "rss_after_initialize_kib": rss_init_kib,
                "rss_after_initialize_mib": round(rss_init_kib * 1024.0 / (1024.0 ** 2), 3),
                "rss_after_workload_kib": rss_after_kib,
                "rss_after_workload_mib": round(rss_after_kib * 1024.0 / (1024.0 ** 2), 3),
                "stderr_bytes": sf.stat().st_size,
                "block_orders": sess_orders,
            }

        def run_cli_session(sess_idx: int) -> list[list[str]]:
            sess_samples: dict[str, list[float]] = {c.case_id: [] for c in cases}
            sess_orders: list[list[str]] = []

            def call_cli(c: QueryCase, *, record_sample: bool) -> None:
                cmd = [
                    str(bin_path),
                    "query",
                    "--repo",
                    str(repo_path),
                    "--db",
                    str(db_path),
                    "--format",
                    "json",
                ] + list(c.cli_args)
                t0 = time.perf_counter_ns()
                p = subprocess.run(cmd, env=env, capture_output=True, timeout=180)
                t_done = time.perf_counter_ns()
                if p.returncode != 0:
                    raise RuntimeError(f"CLI query failed on {repo}/{c.case_id} rc={p.returncode}")
                sc = json.loads(p.stdout.decode("utf-8"))
                t_dec = time.perf_counter_ns()
                sem, fr = semantic_projection(c.tool_name, sc, is_mcp=False)
                _assert_expected_domain(c, sc, fr)
                _assert_freshness_contract(c, fr, is_mcp=False)
                sh = sorted_json_sha256(sem)
                if c.case_id not in cli_ref_hash:
                    cli_ref_hash[c.case_id] = sh
                elif sh != cli_ref_hash[c.case_id]:
                    raise RuntimeError(f"CLI semantic drift on {repo}/{c.case_id}")
                if record_sample:
                    b_ms = (t_done - t0) / 1e6
                    d_ms = (t_dec - t0) / 1e6
                    cli_raw_ms_all[c.case_id].append(b_ms)
                    cli_decoded_all[c.case_id].append(d_ms)
                    sess_samples[c.case_id].append(d_ms)
                    cli_stdout_bytes[c.case_id].append(len(p.stdout))
                    fl = _freshness_label(fr)
                    cli_freshness_counts[c.case_id][fl] = cli_freshness_counts[c.case_id].get(fl, 0) + 1
                    cli_freshness_ms[c.case_id].setdefault(fl, []).append(d_ms)
                    observed_cli_freshness_checks[c.case_id].add(fr.get("check") or "none")

            for _ in range(cli_warmups):
                order = list(cases)
                rng.shuffle(order)
                for c in order:
                    call_cli(c, record_sample=False)

            for _ in range(cli_trials_per_session):
                order = list(cases)
                rng.shuffle(order)
                sess_orders.append([c.case_id for c in order])
                for c in order:
                    call_cli(c, record_sample=True)

            for c in cases:
                cli_session_medians[c.case_id].append(round(statistics.median(sess_samples[c.case_id]), 3))
            return sess_orders

        # Alternating session order: even session runs MCP then CLI; odd session runs CLI then MCP.
        for s_idx in range(sessions):
            t_s = round((time.perf_counter_ns() - t_suite_start) / 1e9, 3)
            load_s = [round(x, 3) for x in os.getloadavg()]
            if s_idx % 2 == 0:
                phase_order = ["mcp", "cli"]
                m_meta = run_mcp_session(s_idx)
                c_orders = run_cli_session(s_idx)
            else:
                phase_order = ["cli", "mcp"]
                c_orders = run_cli_session(s_idx)
                m_meta = run_mcp_session(s_idx)
            stderr_total_bytes += m_meta["stderr_bytes"]
            session_meta.append(
                {
                    "session": s_idx,
                    "phase_order": phase_order,
                    "started_rel_s": t_s,
                    "load_avg_start": load_s,
                    "mcp": m_meta,
                    "cli_block_orders": c_orders,
                }
            )

        tools_out: dict[str, Any] = {}
        for c in cases:
            if mcp_ref_hash[c.case_id] != cli_ref_hash[c.case_id]:
                raise RuntimeError(f"Full domain semantic mismatch MCP vs CLI on {repo}/{c.case_id}")
            mcp_dec_raw = mcp_decoded_all[c.case_id]
            cli_dec_raw = cli_decoded_all[c.case_id]
            mcp_p50_full = statistics.median(mcp_dec_raw)
            cli_p50_full = statistics.median(cli_dec_raw)
            wb = mcp_wire_steady[c.case_id]
            cb = cli_stdout_bytes[c.case_id]
            is_status = c.tool_name == "graph_status"
            freshness_matched = (
                observed_mcp_freshness_checks[c.case_id] == observed_cli_freshness_checks[c.case_id]
            )
            entry: dict[str, Any] = {
                "tool_name": c.tool_name,
                "workload_class": c.workload_class,
                "mcp_args": c.mcp_args,
                "cli_args": list(c.cli_args),
                "full_domain_semantic_sha256": mcp_ref_hash[c.case_id],
                "full_domain_semantic_parity_verified": True,
                "freshness_policy_matched": freshness_matched,
                "observed_cli_freshness_checks": sorted(observed_cli_freshness_checks[c.case_id]),
                "observed_mcp_freshness_checks": sorted(observed_mcp_freshness_checks[c.case_id]),
                "query_engine_open_per_call": {"cli": True, "mcp": True},
                "mcp_fresh_server_first_call": fresh_server_first[c.case_id],
                "mcp_steady_transport_to_bytes_ms": summarize_ms(mcp_bytes_ms_all[c.case_id], include_p99=True),
                "mcp_steady_decoded_ms": summarize_ms(mcp_dec_raw, include_p99=True),
                "mcp_session_medians_ms": mcp_session_medians[c.case_id],
                "mcp_freshness_outcomes": mcp_freshness_counts[c.case_id],
                "mcp_freshness_outcome_median_ms": {
                    k: round(statistics.median(v), 3) for k, v in mcp_freshness_ms[c.case_id].items()
                },
                "mcp_steady_wire_bytes": {
                    "min": min(wb),
                    "max": max(wb),
                    "limit": MAX_MCP_WIRE_BYTES,
                    "all_within_limit": max(wb) <= MAX_MCP_WIRE_BYTES,
                },
                "cli_fresh_process_completion_ms": summarize_ms(cli_raw_ms_all[c.case_id], include_p99=False),
                "cli_fresh_process_decoded_ms": summarize_ms(cli_dec_raw, include_p99=False),
                "cli_session_medians_ms": cli_session_medians[c.case_id],
                "cli_stdout_bytes": {"min": min(cb), "max": max(cb)},
                "cli_freshness_outcomes": cli_freshness_counts[c.case_id],
                "cli_freshness_outcome_median_ms": {
                    k: round(statistics.median(v), 3) for k, v in cli_freshness_ms[c.case_id].items()
                },
                "mcp_vs_cli": {
                    "cli_minus_mcp_p50_ms": round(cli_p50_full - mcp_p50_full, 3),
                    "default_cli_over_persistent_mcp_latency_ratio": round(cli_p50_full / mcp_p50_full, 2)
                    if mcp_p50_full > 0
                    else None,
                    "interpretation": (
                        "Matched freshness workload comparison."
                        if is_status
                        else "Shipping default interface comparison (unmatched freshness: CLI runs 250ms-budget quick check per call; MCP skips it). Both reopen QueryEngine per call."
                    ),
                },
            }
            if c.note:
                entry["note"] = c.note
            tools_out[c.case_id] = entry

        return {
            "pre_index_elapsed_ms": round(idx_ms, 3),
            "pre_index_total_files": idx_json.get("total_files"),
            "handshake": {
                "protocol_version": PROTOCOL_VERSION_MCP,
                "spawns": handshake_spawns,
                "response_bytes_min": min(hs_bytes),
                "response_bytes_max": max(hs_bytes),
                "spawn_to_initialize_response_and_notification_flush_ms": summarize_ms(hs_times, include_p99=False),
                "five_spawn_idle_rss_kib_values": idle_rss_kib_vals,
                "five_spawn_idle_rss_mib_median": round(statistics.median(idle_rss_kib_vals) * 1024.0 / (1024.0 ** 2), 3),
            },
            "server_stderr_total_bytes": stderr_total_bytes,
            "sessions_count": sessions,
            "mcp_warmups_per_session": mcp_warmups,
            "mcp_trials_per_session": mcp_trials_per_session,
            "cli_warmups_per_session": cli_warmups,
            "cli_trials_per_session": cli_trials_per_session,
            "sessions": session_meta,
            "pagination_page2_probe": mcp_page2_stats,
            "tools": tools_out,
        }


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Benchmark android-graph frontends (schema v2).")
    ap.add_argument("--bin", default="./target/release/android-graph")
    ap.add_argument("--corpus-dir", default=os.environ.get("ANDROID_GRAPH_CORPUS_DIR", ""))
    ap.add_argument("--projections-bin", default=os.environ.get("PROJECTIONS_BIN", ""))
    ap.add_argument("--output", default="benchmarks/results/frontends_results.json")
    ap.add_argument("--repos", nargs="+", default=list(DEFAULT_REPOS))
    ap.add_argument("--seed", type=int, default=20261228)
    ap.add_argument("--version-trials", type=int, default=20)
    ap.add_argument("--pe-trials", type=int, default=5)
    ap.add_argument("--pe-rss-trials", type=int, default=3)
    ap.add_argument("--wire-trials", type=int, default=5)
    ap.add_argument("--projections-cli-trials", type=int, default=5)
    ap.add_argument("--sessions", type=int, default=2)
    ap.add_argument("--mcp-warmups", type=int, default=3)
    ap.add_argument("--mcp-trials-per-session", type=int, default=15)
    ap.add_argument("--cli-warmups", type=int, default=2)
    ap.add_argument("--cli-trials-per-session", type=int, default=8)
    ap.add_argument("--handshake-spawns", type=int, default=5)
    ap.add_argument("--allow-unpinned", action="store_true", help="Allow corpus commits differing from pinned baselines.")
    args = ap.parse_args()
    for name in (
        "version_trials",
        "pe_trials",
        "pe_rss_trials",
        "wire_trials",
        "projections_cli_trials",
        "sessions",
        "mcp_trials_per_session",
        "cli_trials_per_session",
        "handshake_spawns",
    ):
        if getattr(args, name) < 1:
            ap.error(f"--{name.replace('_', '-')} must be >= 1")
    for name in ("mcp_warmups", "cli_warmups"):
        if getattr(args, name) < 0:
            ap.error(f"--{name.replace('_', '-')} must be >= 0")
    if len(set(args.repos)) != len(args.repos):
        ap.error("--repos must not contain duplicate names")
    for r in args.repos:
        if r not in DEFAULT_REPOS:
            ap.error(f"Unsupported repo label: {r!r}")
    return args


def main() -> int:
    args = parse_args()
    if not args.corpus_dir:
        raise SystemExit("--corpus-dir or ANDROID_GRAPH_CORPUS_DIR is required")
    bin_path = Path(args.bin).resolve()
    corpus_dir = Path(args.corpus_dir).resolve()
    projections_bin = Path(args.projections_bin).resolve() if args.projections_bin else None
    harness_repo_root = Path(__file__).resolve().parent.parent
    out_path = Path(args.output)
    if not out_path.is_absolute():
        out_path = harness_repo_root / out_path

    if not bin_path.is_file():
        raise SystemExit("Configured binary path does not exist")
    if projections_bin is not None and not projections_bin.is_file():
        raise SystemExit("Configured projections binary path does not exist")
    for repo in args.repos:
        if not (corpus_dir / repo).is_dir():
            raise SystemExit(f"Missing corpus checkout: {repo}")

    t_suite_start = time.perf_counter_ns()
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print("[1/7] Verifying RSS units and collecting environment provenance...", flush=True)
    time_l_check = verify_time_l_units()
    ps_rss_check = verify_ps_rss_units()
    env_meta = collect_environment(bin_path, harness_repo_root, projections_bin)

    print(f"[2/7] Measuring fresh-process `--version` (n={args.version_trials})...", flush=True)
    fresh_version = bench_version_fresh_process(bin_path, args.version_trials, t_suite_start)

    corpus_meta: dict[str, Any] = {}
    pe_results: dict[str, Any] = {}
    mcp_results: dict[str, Any] = {}
    for repo in args.repos:
        repo_path = corpus_dir / repo
        corpus_meta[repo] = repo_git_info(repo_path, repo, require_pinned=not args.allow_unpinned)
        print(f"[3/7] Benchmarking `projections-emit` on {repo}...", flush=True)
        pe_results[repo] = bench_projections_emit_repo(
            bin_path,
            repo,
            repo_path,
            trials=args.pe_trials,
            rss_trials=args.pe_rss_trials,
            seed=args.seed,
            t_suite_start=t_suite_start,
        )

    stdin_vs_standalone = None
    if "nowinandroid" in args.repos:
        print("[4/7] Benchmarking wire-mode (`git ls-files`) vs standalone on nowinandroid...", flush=True)
        stdin_vs_standalone = bench_stdin_vs_standalone_nia(
            bin_path,
            harness_repo_root,
            corpus_dir / "nowinandroid",
            corpus_meta["nowinandroid"]["git_commit"],
            trials=args.wire_trials,
            seed=args.seed,
            t_suite_start=t_suite_start,
        )
    else:
        print("[4/7] Skipping wire-mode comparison (nowinandroid not in --repos).", flush=True)

    proj_cli_e2e = None
    if projections_bin is None:
        print("[5/7] Skipping `projections` CLI end-to-end (--projections-bin not set).", flush=True)
    elif "nowinandroid" not in args.repos:
        print("[5/7] Skipping `projections` CLI end-to-end (nowinandroid not in --repos).", flush=True)
    else:
        print("[5/7] Benchmarking real `projections` CLI (working-tree + HEAD + verified cache)...", flush=True)
        proj_cli_e2e = bench_projections_cli_e2e(
            bin_path,
            projections_bin,
            harness_repo_root,
            corpus_dir / "nowinandroid",
            trials=args.projections_cli_trials,
            seed=args.seed,
            t_suite_start=t_suite_start,
        )

    for repo in args.repos:
        print(f"[6/7] Benchmarking MCP `mcp serve` vs CLI `query` ({args.sessions} alternating sessions) on {repo}...", flush=True)
        mcp_results[repo] = bench_mcp_and_cli_repo(
            bin_path,
            repo,
            corpus_dir / repo,
            sessions=args.sessions,
            mcp_warmups=args.mcp_warmups,
            mcp_trials_per_session=args.mcp_trials_per_session,
            cli_warmups=args.cli_warmups,
            cli_trials_per_session=args.cli_trials_per_session,
            handshake_spawns=args.handshake_spawns,
            seed=args.seed,
            t_suite_start=t_suite_start,
        )

    # 7. End-of-suite reference drift probe on nowinandroid room_schema
    drift_probe = None
    if "nowinandroid" in args.repos:
        print("[7/7] Running end-of-suite reference drift probe on nowinandroid...", flush=True)
        room_case = next(c for c in projections_cases_for_repo("nowinandroid") if c.case_id == "room_schema")
        room_ref_raw = pe_results["nowinandroid"]["cases"]["room_schema"]["output"]["raw_sha256"]
        probe_ms: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter_ns()
            p = subprocess.run(
                [str(bin_path), "projections-emit", "--repo", str(corpus_dir / "nowinandroid")] + room_case.cli_args(),
                env=_clean_env(),
                capture_output=True,
                timeout=180,
            )
            t1 = time.perf_counter_ns()
            meta = _verify_projections_payload(room_case, p.returncode, p.stdout)
            if meta["raw_sha256"] != room_ref_raw:
                raise RuntimeError("Drift probe raw_sha256 mismatch vs early room_schema")
            probe_ms.append((t1 - t0) / 1e6)
        early_p50 = pe_results["nowinandroid"]["cases"]["room_schema"]["wall_ms"]["p50_ms"]
        late_p50 = statistics.median(probe_ms)
        drift_probe = {
            "case": "nowinandroid/room_schema",
            "raw_sha256_matched_early": True,
            "early_p50_ms": early_p50,
            "late_wall_ms": summarize_ms(probe_ms, include_p99=False),
            "late_minus_early_ms": round(late_p50 - early_p50, 3),
            "late_over_early_ratio": round(late_p50 / early_p50, 3) if early_p50 > 0 else None,
            "t_rel_s": round((time.perf_counter_ns() - t_suite_start) / 1e9, 3),
        }

    for repo in args.repos:
        corpus_meta[repo]["clean_after_verified"] = verify_repo_clean_after(
            corpus_dir / repo, repo, corpus_meta[repo]["git_commit"]
        )

    env_meta["load_avg_end"] = [round(x, 3) for x in os.getloadavg()]
    total_mcp_n = args.sessions * args.mcp_trials_per_session
    completed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    report: dict[str, Any] = {
        "schema_version": 3,
        "benchmark": "android-graph frontend latencies (fresh-process, projections-emit, projections CLI, MCP stdio, default CLI query)",
        "started_at_utc": started_at,
        "completed_at_utc": completed_at,
        "total_duration_s": round((time.perf_counter_ns() - t_suite_start) / 1e9, 2),
        "methodology": {
            "os_cache_control": "unpurged",
            "cache_residency": "unknown_unverified",
            "os_cache_note": (
                "Unprivileged macOS cannot flush the unified OS page cache (`sudo purge` required). "
                "First-run and fresh-server latencies are separated from warmed steady-state distributions, "
                "but OS page cache residency remains unverified."
            ),
            "experimental_design": (
                f"Derived per-section/per-repo seeds from base seed={args.seed}. "
                f"`projections-emit`: 1 first-run + 1 warmup block + {args.pe_trials} randomized balanced blocks "
                f"+ {args.pe_rss_trials} validated `/usr/bin/time -l` RSS runs. "
                f"Wire mode: `git ls-files -z` inventory; paired prepared-inventory blocks (n={args.wire_trials}), "
                f"single-use end-to-end wire, and shared-inventory 3-projection batch. "
                f"`projections` CLI: Git-isolated index-refreshed copy, untimed cache-hit diagnostic, "
                f"{args.projections_cli_trials} randomized blocks comparing working-tree --no-cache, HEAD --no-cache, and HEAD cached. "
                f"MCP vs CLI: {args.sessions} alternating sessions (MCP-first then CLI-first) with independent fresh-server "
                f"first call per tool and full semantic domain projection parity on every measured call."
            ),
            "mcp_vs_cli_confound_disclosure": (
                "BOTH default CLI `query` and `mcp serve` reopen `QueryEngine::open(...)` on every call "
                "(`mcp/tools.rs:606`). The large ratio on non-status tools reflects shipping default contracts: "
                f"CLI runs `assess_same_snapshot_freshness` ({CLI_QUICK_TIMEOUT_MS} ms quick deadline) unconditionally "
                "on every non-status query subcommand (`query_cli.rs`), whereas non-status MCP tools skip per-call freshness."
            ),
            "statistical_note": (
                f"Percentiles use linear interpolation (descriptive only). Across {args.sessions} sessions × "
                f"{args.mcp_trials_per_session} blocks (n={total_mcp_n}), under an illustrative IID stationary assumption, "
                f"probability of observing zero true >=99th-percentile draws is "
                f"{round((0.99 ** total_mcp_n) * 100.0, 1)}% (p99 is dominated by sample max)."
            ),
            "time_l_unit_verification": time_l_check,
            "ps_rss_unit_verification": ps_rss_check,
        },
        "environment": env_meta,
        "corpora": corpus_meta,
        "binary_fresh_process": fresh_version,
        "projections_emit": pe_results,
        "projections_stdin_vs_standalone": stdin_vs_standalone,
        "projections_cli_e2e": proj_cli_e2e,
        "mcp_and_cli_query": mcp_results,
        "temporal_drift_probe": drift_probe,
    }

    leaks = scan_for_path_leaks(report)
    if leaks:
        raise RuntimeError(f"Clean-room path leak detected in report ({len(leaks)} hits)")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    try:
        disp = str(out_path.relative_to(harness_repo_root))
    except ValueError:
        disp = out_path.name
    print(f"Wrote clean-room schema v3 report to {disp}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
