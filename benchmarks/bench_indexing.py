#!/usr/bin/env python3
"""Confound-aware indexing and incremental re-index benchmark harness (schema v3).

Measures the compiled `android-graph` binary across real Android OSS corpora
without mutating source repositories.

Design invariants:
- Original source repositories are never mutated; Git queries on original roots
  always pass `--no-optional-locks`, and inherited `GIT_*` overrides are stripped.
- Linked worktrees and symlinked/hardlinked targets are rejected before any
  locked Git or write operation on the disposable repository copy.
- All primary comparative scenarios — including matched fresh (`--db` absent) and
  existing-DB (`--full`) controls on EVERY exact mutated tree — execute in
  randomized balanced blocks (seeded RNG) with a full matching warmup block and
  identical clean-Git preparation before every scenario.
- Untouched no-op logical stability runs immediately after creating the pristine
  baseline DB, BEFORE any mutation or reference build.
- Storage sidecar observations are separated into three distinct states:
  (1) immediately after fresh index exit, (2) after explicit WAL TRUNCATE
  checkpoint, and (3) before/after opening the inspected copy.
- Full normalized logical equivalence compares canonical graph digest, full
  normalized `files` table (excluding only DB-local `file_id`), `domain_state`
  digests, `diagnostics` row counts, `input_manifest_digest`, and `db_instance_id`.
- Semantic DI mutations enforce concrete `di_bindings` / `nodes` / `facts_blob`
  deltas and `parse_status == "ok"`.

Clean-room usage:
    python3 benchmarks/bench_indexing.py \\
        --bin ./target/release/android-graph \\
        --corpus-dir "$ANDROID_GRAPH_CORPUS_DIR" \\
        --output benchmarks/results/indexing_results.json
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
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_REPOS = ("nowinandroid", "thunderbird-android", "Signal-Android")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
MEM_SCENARIOS = (
    "fresh_normal",
    "existing_noop",
    "existing_full_rebuild",
    "single_file_manifest_edit",
    "single_file_gradle_edit",
    "pr_diff_5_files",
)


@dataclass(frozen=True)
class EditOp:
    kind: str  # "append_bytes" | "replace_unique"
    payload: bytes
    target: bytes = b""


@dataclass(frozen=True)
class MutationSpec:
    rel_path: str
    ops: tuple[EditOp, ...]
    description: str


@dataclass(frozen=True)
class DiCheckSpec:
    family: str
    needle: str
    min_new_bindings: int


@dataclass(frozen=True)
class ScenarioSpec:
    name: str
    kind: str  # "fresh_normal" | "fresh_full_flag" | "existing_noop" | "existing_full_rebuild" | "incremental" | "mutated_fresh_control" | "mutated_rebuild_control"
    mutations: tuple[MutationSpec, ...]
    expected_was_noop: bool
    expected_reparsed: int | None  # None means total_files
    expected_domains_published: tuple[str, ...]
    inferred_resolvers_from_source: tuple[str, ...]
    parent_mutation: str | None = None
    note: str = ""
    di_check: DiCheckSpec | None = None


def _b(s: str) -> bytes:
    return s.encode("utf-8")


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _base_mutations(repo: str) -> list[tuple[str, tuple[MutationSpec, ...], tuple[str, ...], tuple[str, ...], str, DiCheckSpec | None]]:
    """Return (name, mutations, expected_domains_pub, inferred_resolvers, note, di_check)."""
    if repo == "nowinandroid":
        kt_file = (
            "core/data/src/main/kotlin/com/google/samples/apps/nowinandroid/"
            "core/data/di/DataModule.kt"
        )
        manifest_file = "app/src/main/AndroidManifest.xml"
        gradle_file = "core/data/build.gradle.kts"
        room_entity = (
            "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/"
            "core/database/model/NewsResourceEntity.kt"
        )
        room_dao = (
            "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/"
            "core/database/dao/NewsResourceDao.kt"
        )
        di_mut = MutationSpec(
            rel_path=kt_file,
            description="Import javax.inject.Named and add uniquely qualified Hilt @Binds binding",
            ops=(
                EditOp(
                    kind="replace_unique",
                    target=_b("import dagger.hilt.components.SingletonComponent\n"),
                    payload=_b(
                        "import dagger.hilt.components.SingletonComponent\n"
                        "import javax.inject.Named\n"
                    ),
                ),
                EditOp(
                    kind="replace_unique",
                    target=_b(
                        "    @Binds\n"
                        "    internal abstract fun binds(impl: TimeZoneBroadcastMonitor): TimeZoneMonitor\n"
                        "}\n"
                    ),
                    payload=_b(
                        "    @Binds\n"
                        "    internal abstract fun binds(impl: TimeZoneBroadcastMonitor): TimeZoneMonitor\n\n"
                        "    @Binds\n"
                        '    @Named("bench_probe")\n'
                        "    internal abstract fun bindsBenchProbe(\n"
                        "        impl: TimeZoneBroadcastMonitor,\n"
                        "    ): TimeZoneMonitor\n"
                        "}\n"
                    ),
                ),
            ),
        )
        manifest_mut = MutationSpec(
            rel_path=manifest_file,
            description="Add uses-permission element to app manifest",
            ops=(
                EditOp(
                    kind="replace_unique",
                    target=_b("</manifest>"),
                    payload=_b(
                        '    <uses-permission android:name="android.permission.BENCH_PROBE" />\n'
                        "</manifest>"
                    ),
                ),
            ),
        )
        gradle_mut = MutationSpec(
            rel_path=gradle_file,
            description="Add synthetic external dependency to core/data/build.gradle.kts",
            ops=(
                EditOp(
                    kind="replace_unique",
                    target=_b("dependencies {\n"),
                    payload=_b(
                        "dependencies {\n"
                        '    implementation("com.example.bench:probe:1.0.0")\n'
                    ),
                ),
            ),
        )
        return [
            (
                "single_file_kt_comment_edit",
                (
                    MutationSpec(
                        rel_path=kt_file,
                        description="Trailing comment appended to DataModule.kt",
                        ops=(EditOp(kind="append_bytes", payload=_b("\n// benchmark comment probe (non-semantic)\n")),),
                    ),
                ),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Trailing comment edit; causal facts_blob diff captured in diagnostic_probes.comment_edit_probes.",
                None,
            ),
            (
                "single_file_kt_di_edit",
                (di_mut,),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Valid uniquely qualified Hilt @Binds addition; republishes all 4 domains via whole-file facts_hash.",
                DiCheckSpec(family="dagger", needle="bindsBenchProbe", min_new_bindings=1),
            ),
            (
                "single_file_manifest_edit",
                (manifest_mut,),
                ("manifest",),
                ("gradle", "manifest"),
                "Manifest permission addition; republishes only ['manifest'] while gradle::resolve still runs in memory.",
                None,
            ),
            (
                "single_file_gradle_edit",
                (gradle_mut,),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Synthetic Gradle dependency edit; invalidates all 4 domains.",
                None,
            ),
            (
                "pr_diff_5_files",
                (
                    gradle_mut,
                    manifest_mut,
                    di_mut,
                    MutationSpec(
                        rel_path=room_entity,
                        description="Append unregistered Room @Entity class",
                        ops=(
                            EditOp(
                                kind="append_bytes",
                                payload=_b(
                                    '\n\n@Entity(tableName = "bench_probe_entity")\n'
                                    "data class BenchProbeEntity(@PrimaryKey val id: String)\n"
                                ),
                            ),
                        ),
                    ),
                    MutationSpec(
                        rel_path=room_dao,
                        description="Append Room @Dao interface",
                        ops=(
                            EditOp(
                                kind="append_bytes",
                                payload=_b(
                                    "\n\n@Dao\n"
                                    "interface BenchProbeDao {\n"
                                    '    @Query("SELECT * FROM bench_probe_entity")\n'
                                    "    fun loadAll(): List<String>\n"
                                    "}\n"
                                ),
                            ),
                        ),
                    ),
                ),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Synthetic 5-file multi-domain edit (distinct from historical PR replay).",
                None,
            ),
        ]

    if repo == "thunderbird-android":
        kt_file = (
            "app-common/src/main/kotlin/net/thunderbird/app/common/core/"
            "AppCommonCoreDiModule.kt"
        )
        kt_file_2 = (
            "app-common/src/main/kotlin/net/thunderbird/app/common/account/"
            "AppCommonAccountDiModule.kt"
        )
        manifest_file = "app-common/src/main/AndroidManifest.xml"
        manifest_file_2 = "app-k9mail/src/main/AndroidManifest.xml"
        gradle_file = "app-common/build.gradle.kts"
        di_mut = MutationSpec(
            rel_path=kt_file,
            description="Import org.koin.core.qualifier.named and add qualified Koin single binding",
            ops=(
                EditOp(
                    kind="replace_unique",
                    target=_b("import org.koin.dsl.module\n"),
                    payload=_b(
                        "import org.koin.core.qualifier.named\n"
                        "import org.koin.dsl.module\n"
                    ),
                ),
                EditOp(
                    kind="replace_unique",
                    target=_b(
                        "    single<AppVersionProvider> { DefaultAppVersionProvider(context = androidContext(), logger = get()) }\n"
                        "}\n"
                    ),
                    payload=_b(
                        "    single<AppVersionProvider> { DefaultAppVersionProvider(context = androidContext(), logger = get()) }\n"
                        '    single<AppVersionProvider>(named("bench")) { DefaultAppVersionProvider(context = androidContext(), logger = get()) }\n'
                        "}\n"
                    ),
                ),
            ),
        )
        manifest_mut = MutationSpec(
            rel_path=manifest_file,
            description="Add uses-permission element to app-common manifest",
            ops=(
                EditOp(
                    kind="replace_unique",
                    target=_b("</manifest>"),
                    payload=_b(
                        '    <uses-permission android:name="android.permission.BENCH_PROBE" />\n'
                        "</manifest>"
                    ),
                ),
            ),
        )
        gradle_mut = MutationSpec(
            rel_path=gradle_file,
            description="Add synthetic external dependency to app-common/build.gradle.kts",
            ops=(
                EditOp(
                    kind="replace_unique",
                    target=_b("dependencies {\n"),
                    payload=_b(
                        "dependencies {\n"
                        '    implementation("com.example.bench:probe:1.0.0")\n'
                    ),
                ),
            ),
        )
        return [
            (
                "single_file_kt_comment_edit",
                (
                    MutationSpec(
                        rel_path=kt_file,
                        description="Trailing comment appended to AppCommonCoreDiModule.kt",
                        ops=(EditOp(kind="append_bytes", payload=_b("\n// benchmark comment probe (non-semantic)\n")),),
                    ),
                ),
                (),
                ("gradle",),
                "Trailing comment edit; facts_hash unchanged so no domain output is republished.",
                None,
            ),
            (
                "single_file_kt_di_edit",
                (di_mut,),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Valid qualified Koin single binding addition with explicit qualifier import.",
                DiCheckSpec(family="koin", needle="named_str%253Abench", min_new_bindings=1),
            ),
            (
                "single_file_manifest_edit",
                (manifest_mut,),
                ("manifest",),
                ("gradle", "manifest"),
                "Manifest permission addition; republishes only ['manifest'] while gradle::resolve still runs in memory.",
                None,
            ),
            (
                "single_file_gradle_edit",
                (gradle_mut,),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Synthetic Gradle dependency edit; invalidates all 4 domains.",
                None,
            ),
            (
                "pr_diff_5_files",
                (
                    gradle_mut,
                    manifest_mut,
                    MutationSpec(
                        rel_path=manifest_file_2,
                        description="Add uses-permission element to app-k9mail manifest",
                        ops=(
                            EditOp(
                                kind="replace_unique",
                                target=_b("</manifest>"),
                                payload=_b(
                                    '    <uses-permission android:name="android.permission.BENCH_PROBE_2" />\n'
                                    "</manifest>"
                                ),
                            ),
                        ),
                    ),
                    di_mut,
                    MutationSpec(
                        rel_path=kt_file_2,
                        description="Append synthetic Koin module to AppCommonAccountDiModule.kt",
                        ops=(
                            EditOp(
                                kind="append_bytes",
                                payload=_b(
                                    "\ninternal val benchProbeDiModule = org.koin.dsl.module {\n"
                                    '    single<String> { "bench" }\n'
                                    "}\n"
                                ),
                            ),
                        ),
                    ),
                ),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Synthetic 5-file edit across Gradle, 2 Manifests, and 2 Koin DI modules (baseline has 0 Room nodes).",
                None,
            ),
        ]

    if repo == "Signal-Android":
        kt_file = "core/util/src/main/java/org/signal/core/models/UriSerializer.kt"
        manifest_file = "core/database/src/main/AndroidManifest.xml"
        manifest_file_2 = "core/util/src/main/AndroidManifest.xml"
        gradle_file = "core/util/build.gradle.kts"
        gradle_file_2 = "core/database/build.gradle.kts"
        di_mut = MutationSpec(
            rel_path=kt_file,
            description="Synthetic @javax.inject.Inject constructor class appended to UriSerializer.kt",
            ops=(
                EditOp(
                    kind="append_bytes",
                    payload=_b("\n\nclass BenchProbeInjected @javax.inject.Inject constructor()\n"),
                ),
            ),
        )
        manifest_mut = MutationSpec(
            rel_path=manifest_file,
            description="Add uses-permission element to core/database manifest",
            ops=(
                EditOp(
                    kind="replace_unique",
                    target=_b("</manifest>"),
                    payload=_b(
                        '    <uses-permission android:name="android.permission.BENCH_PROBE" />\n'
                        "</manifest>"
                    ),
                ),
            ),
        )
        gradle_mut = MutationSpec(
            rel_path=gradle_file,
            description="Add synthetic external dependency to core/util/build.gradle.kts",
            ops=(
                EditOp(
                    kind="replace_unique",
                    target=_b("dependencies {\n"),
                    payload=_b(
                        "dependencies {\n"
                        '  implementation("com.example.bench:probe:1.0.0")\n'
                    ),
                ),
            ),
        )
        return [
            (
                "single_file_kt_comment_edit",
                (
                    MutationSpec(
                        rel_path=kt_file,
                        description="Trailing comment appended to UriSerializer.kt",
                        ops=(EditOp(kind="append_bytes", payload=_b("\n// benchmark comment probe (non-semantic)\n")),),
                    ),
                ),
                (),
                ("gradle",),
                "Trailing comment edit; facts_hash unchanged so no domain output is republished.",
                None,
            ),
            (
                "single_file_kt_di_edit",
                (di_mut,),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                (
                    "SYNTHETIC non-representative edit: Signal-Android baseline has 0 Hilt/Koin/Dagger "
                    "nodes and core/util/build.gradle.kts has no direct javax.inject declaration."
                ),
                DiCheckSpec(family="dagger", needle="BenchProbeInjected", min_new_bindings=1),
            ),
            (
                "single_file_manifest_edit",
                (manifest_mut,),
                ("manifest",),
                ("gradle", "manifest"),
                "Manifest permission addition in empty library manifest; republishes only ['manifest'].",
                None,
            ),
            (
                "single_file_gradle_edit",
                (gradle_mut,),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Synthetic Gradle dependency edit; invalidates all 4 domains.",
                None,
            ),
            (
                "pr_diff_5_files",
                (
                    gradle_mut,
                    MutationSpec(
                        rel_path=gradle_file_2,
                        description="Add synthetic external dependency to core/database/build.gradle.kts",
                        ops=(
                            EditOp(
                                kind="replace_unique",
                                target=_b("dependencies {\n"),
                                payload=_b(
                                    "dependencies {\n"
                                    '  implementation("com.example.bench:probe2:1.0.0")\n'
                                ),
                            ),
                        ),
                    ),
                    manifest_mut,
                    MutationSpec(
                        rel_path=manifest_file_2,
                        description="Add uses-permission element to core/util manifest",
                        ops=(
                            EditOp(
                                kind="replace_unique",
                                target=_b("</manifest>"),
                                payload=_b(
                                    '    <uses-permission android:name="android.permission.BENCH_PROBE_2" />\n'
                                    "</manifest>"
                                ),
                            ),
                        ),
                    ),
                    di_mut,
                ),
                ("gradle", "room", "manifest", "di"),
                ("gradle", "room", "manifest", "di"),
                "Synthetic 5-file edit across 2 Gradle files, 2 empty manifests, and 1 synthetic @Inject class.",
                None,
            ),
        ]

    raise ValueError(f"Unsupported repository label: {repo}")


def repo_scenarios(repo: str) -> list[ScenarioSpec]:
    """Full matched matrix: clean baselines + incremental + same-mutated-tree fresh & rebuild controls."""
    out = [
        ScenarioSpec(
            name="fresh_normal",
            kind="fresh_normal",
            mutations=(),
            expected_was_noop=False,
            expected_reparsed=None,
            expected_domains_published=("gradle", "room", "manifest", "di"),
            inferred_resolvers_from_source=("gradle", "room", "manifest", "di"),
            note="Absent DB, default `index` command on clean disposable copy.",
        ),
        ScenarioSpec(
            name="fresh_full_flag",
            kind="fresh_full_flag",
            mutations=(),
            expected_was_noop=False,
            expected_reparsed=None,
            expected_domains_published=("gradle", "room", "manifest", "di"),
            inferred_resolvers_from_source=("gradle", "room", "manifest", "di"),
            note="Absent DB, `index --full` on clean disposable copy.",
        ),
        ScenarioSpec(
            name="existing_noop",
            kind="existing_noop",
            mutations=(),
            expected_was_noop=True,
            expected_reparsed=0,
            expected_domains_published=(),
            inferred_resolvers_from_source=("gradle",),
            note="Populated baseline DB, unchanged repo.",
        ),
        ScenarioSpec(
            name="existing_full_rebuild",
            kind="existing_full_rebuild",
            mutations=(),
            expected_was_noop=False,
            expected_reparsed=None,
            expected_domains_published=("gradle", "room", "manifest", "di"),
            inferred_resolvers_from_source=("gradle", "room", "manifest", "di"),
            note="Populated baseline DB, `index --full` rebuilds all files and domains.",
        ),
    ]
    for name, muts, doms_pub, resolvers, note, di_check in _base_mutations(repo):
        out.append(
            ScenarioSpec(
                name=name,
                kind="incremental",
                mutations=muts,
                expected_was_noop=False,
                expected_reparsed=len(muts),
                expected_domains_published=doms_pub,
                inferred_resolvers_from_source=resolvers,
                note=note,
                di_check=di_check,
            )
        )
        out.append(
            ScenarioSpec(
                name=f"{name}__fresh",
                kind="mutated_fresh_control",
                mutations=muts,
                expected_was_noop=False,
                expected_reparsed=None,
                expected_domains_published=("gradle", "room", "manifest", "di"),
                inferred_resolvers_from_source=("gradle", "room", "manifest", "di"),
                parent_mutation=name,
                note=f"Matched absent-DB `index` control on the exact mutated tree of `{name}`.",
            )
        )
        out.append(
            ScenarioSpec(
                name=f"{name}__rebuild",
                kind="mutated_rebuild_control",
                mutations=muts,
                expected_was_noop=False,
                expected_reparsed=None,
                expected_domains_published=("gradle", "room", "manifest", "di"),
                inferred_resolvers_from_source=("gradle", "room", "manifest", "di"),
                parent_mutation=name,
                note=f"Matched existing-DB `index --full` control on the exact mutated tree of `{name}`.",
            )
        )
    return out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_checked(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 300,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {cmd[0]} ...\n"
            f"stderr: {proc.stderr[:2000]}\nstdout: {proc.stdout[:2000]}"
        )
    return proc


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def digest_to_hex(val: Any) -> str:
    if isinstance(val, list) and len(val) == 32 and all(is_strict_int(x) and 0 <= x <= 255 for x in val):
        return bytes(val).hex()
    if isinstance(val, str) and HEX64_RE.fullmatch(val):
        return val
    raise RuntimeError(f"Invalid canonical digest representation: {type(val).__name__}")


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


def summarize_ms(values: list[float]) -> dict[str, Any]:
    s = sorted(values)
    n = len(values)
    return {
        "n": n,
        "values_ms": [round(v, 3) for v in values],
        "median_ms": round(statistics.median(s), 3),
        "mean_ms": round(statistics.fmean(s), 3),
        "min_ms": round(s[0], 3),
        "max_ms": round(s[-1], 3),
        "range_ms": round(s[-1] - s[0], 3),
        "stdev_ms": round(statistics.stdev(s), 3) if n >= 2 else 0.0,
        "p95_ms": round(linear_percentile(s, 95.0), 3),
        "p95_method": "linear_interpolation_descriptive_only",
        "iid_p95_tail_miss_probability_pct": round((0.95 ** n) * 100.0, 1),
    }


def parse_macos_time_l(stderr_text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"unit_source": "macos_bsd_time_l_bytes"}
    patterns = {
        "max_rss_bytes": r"^\s*(\d+)\s+maximum resident set size\s*$",
        "peak_memory_footprint_bytes": r"^\s*(\d+)\s+peak memory footprint\s*$",
        "page_reclaims": r"^\s*(\d+)\s+page reclaims\s*$",
        "page_faults": r"^\s*(\d+)\s+page faults\s*$",
        "swaps": r"^\s*(\d+)\s+swaps\s*$",
        "block_input_ops": r"^\s*(\d+)\s+block input operations\s*$",
        "block_output_ops": r"^\s*(\d+)\s+block output operations\s*$",
    }
    for key, pat in patterns.items():
        m = re.search(pat, stderr_text, re.MULTILINE)
        if m:
            out[key] = int(m.group(1))
    m_time = re.search(
        r"^\s*([0-9.]+)\s+real\s+([0-9.]+)\s+user\s+([0-9.]+)\s+sys\s*$",
        stderr_text,
        re.MULTILINE,
    )
    if m_time:
        out["real_sec"] = float(m_time.group(1))
        out["user_sec"] = float(m_time.group(2))
        out["sys_sec"] = float(m_time.group(3))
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
    ctrl_proc = run_checked(["/usr/bin/time", "-l", sys.executable, "-c", "pass"])
    ctrl = parse_macos_time_l(ctrl_proc.stderr)
    probe_code = (
        f"b = bytearray({alloc_bytes}); "
        f"b[0:{alloc_bytes}:4096] = b'\\x01' * ({alloc_bytes // 4096})"
    )
    probe_proc = run_checked(["/usr/bin/time", "-l", sys.executable, "-c", probe_code])
    probe = parse_macos_time_l(probe_proc.stderr)
    rss_delta = probe["max_rss_bytes"] - ctrl["max_rss_bytes"]
    fp_delta = probe["peak_memory_footprint_bytes"] - ctrl["peak_memory_footprint_bytes"]
    lo, hi = int(alloc_bytes * 0.85), int(alloc_bytes * 2.0)
    if not (lo <= rss_delta <= hi):
        raise RuntimeError(f"max_rss_bytes delta out of range [{lo}, {hi}]: {rss_delta}")
    if not (lo <= fp_delta <= hi):
        raise RuntimeError(f"peak_memory_footprint_bytes delta out of range [{lo}, {hi}]: {fp_delta}")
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


def read_bundled_sqlite_target(repo_root: Path) -> str | None:
    cargo_toml = repo_root / "Cargo.toml"
    if not cargo_toml.is_file():
        return None
    text = cargo_toml.read_text(encoding="utf-8")
    m = re.search(r"rusqlite\s*=.*#\s*SQLite\s+([0-9.]+)", text)
    return m.group(1) if m else None


def collect_provenance_and_env(bin_path: Path, harness_repo_root: Path) -> dict[str, Any]:
    git_env = _clean_git_env()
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
        "python_sqlite3_version": sqlite3.sqlite_version,
        "bundled_sqlite_target_from_cargo_toml": read_bundled_sqlite_target(harness_repo_root),
        "load_avg_start": [round(x, 3) for x in os.getloadavg()],
    }
    if sys.platform == "darwin":
        for key, sysctl_name in (
            ("cpu_model", "machdep.cpu.brand_string"),
            ("cpu_cores_physical", "hw.physicalcpu"),
            ("ram_bytes", "hw.memsize"),
        ):
            val = run_checked(["sysctl", "-n", sysctl_name]).stdout.strip()
            meta[key] = int(val) if key in ("cpu_cores_physical", "ram_bytes") else val
        meta["ram_gib"] = round(meta["ram_bytes"] / (1024.0 ** 3), 2)
        meta["macos_version"] = run_checked(["sw_vers", "-productVersion"]).stdout.strip()

    meta["rustc_version"] = run_checked(["rustc", "--version"]).stdout.strip()
    meta["rustc_verbose_host"] = next(
        (
            ln.split(":", 1)[1].strip()
            for ln in run_checked(["rustc", "-vV"]).stdout.splitlines()
            if ln.startswith("host:")
        ),
        None,
    )
    meta["binary_version"] = run_checked([str(bin_path), "--version"]).stdout.strip()

    parts = bin_path.parts
    if "target" in parts and "release" in parts:
        profile_label = "release (inferred from target/release path; not independently rebuilt)"
    elif "target" in parts and "dist" in parts:
        profile_label = "dist (inferred from target/dist path; not independently rebuilt)"
    else:
        profile_label = "unknown (custom binary path; not independently rebuilt)"

    bin_bytes = bin_path.stat().st_size
    bin_info: dict[str, Any] = {
        "bytes": bin_bytes,
        "mib": round(bin_bytes / (1024.0 * 1024.0), 3),
        "sha256": sha256_file(bin_path),
        "profile_benchmarked": profile_label,
        "strip_note": (
            "Post-build `strip -o <tmp>` is measured on a temporary copy only; "
            "[profile.dist] uses lto='thin' + strip='symbols', which is NOT identical "
            "to stripping the standard release binary."
        ),
    }
    with tempfile.TemporaryDirectory(prefix="agm_strip_") as td:
        stripped = Path(td) / "binary.stripped"
        r_strip = subprocess.run(
            ["strip", "-o", str(stripped), str(bin_path)],
            text=True,
            capture_output=True,
            check=False,
        )
        if r_strip.returncode == 0 and stripped.exists():
            sbytes = stripped.stat().st_size
            bin_info["post_build_stripped_bytes"] = sbytes
            bin_info["post_build_stripped_mib"] = round(sbytes / (1024.0 * 1024.0), 3)
            bin_info["post_build_strip_savings_bytes"] = bin_bytes - sbytes
            bin_info["post_build_strip_savings_pct"] = round(
                (1.0 - sbytes / bin_bytes) * 100.0, 2
            )
    meta["binary"] = bin_info

    prov: dict[str, Any] = {
        "harness_sha256": sha256_file(Path(__file__).resolve()),
    }
    cargo_lock = harness_repo_root / "Cargo.lock"
    if cargo_lock.is_file():
        prov["cargo_lock_sha256"] = sha256_file(cargo_lock)
    git_head = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(harness_repo_root), "rev-parse", "HEAD"],
        env=git_env,
        text=True,
        capture_output=True,
        check=False,
    )
    if git_head.returncode == 0:
        prov["tool_repo_git_commit"] = git_head.stdout.strip()
    git_st = subprocess.run(
        [
            "git",
            "--no-optional-locks",
            "-C",
            str(harness_repo_root),
            "status",
            "--porcelain",
            "--untracked-files=no",
        ],
        env=git_env,
        text=True,
        capture_output=True,
        check=False,
    )
    if git_st.returncode == 0:
        prov["tool_repo_tracked_clean"] = git_st.stdout.strip() == ""
    meta["provenance"] = prov
    return meta


def verify_standalone_source_repo(src_repo: Path) -> None:
    """Reject linked git worktrees where `.git` is a file pointing elsewhere."""
    dot_git = src_repo / ".git"
    if not dot_git.is_dir() or dot_git.is_symlink():
        raise RuntimeError(
            f"Source corpus must be a standalone clone with a real `.git/` directory: {src_repo.name}"
        )


def verify_disposable_git_isolation(temp_repo: Path, src_repo: Path) -> None:
    """Verify git top-level, git-dir, and writable index all live inside temp_repo."""
    git_env = _clean_git_env()
    temp_root = temp_repo.resolve()
    src_root = src_repo.resolve()
    if temp_root == src_root or temp_root.is_relative_to(src_root) or src_root.is_relative_to(temp_root):
        raise RuntimeError("Disposable copy overlaps source repository!")
    for flag in ("--show-toplevel", "--absolute-git-dir", "--git-path index"):
        args = ["git", "--no-optional-locks", "-C", str(temp_repo), "rev-parse", *flag.split()]
        out = run_checked(args, env=git_env).stdout.strip()
        resolved = Path(out)
        if not resolved.is_absolute():
            resolved = (temp_repo / resolved).resolve()
        else:
            resolved = resolved.resolve()
        if not resolved.is_relative_to(temp_root):
            raise RuntimeError(
                f"Git metadata ({flag}) escapes disposable repository: {out}"
            )


def copy_repo_isolated(src: Path, dst: Path) -> dict[str, Any]:
    verify_standalone_source_repo(src)
    src_dev = src.stat().st_dev
    if sys.platform == "darwin":
        r = subprocess.run(["cp", "-c", "-R", str(src), str(dst)], text=True, capture_output=True, check=False)
        if r.returncode == 0:
            verify_disposable_git_isolation(dst, src)
            dst_dev = dst.stat().st_dev
            return {
                "requested_method": "cp -c -R",
                "cow_clone_independently_verified": False,
                "note": "macOS `cp -c` may fall back to standard copy silently if cloning is unsupported.",
                "same_volume": src_dev == dst_dev,
            }
        if dst.exists():
            shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True)
    verify_disposable_git_isolation(dst, src)
    dst_dev = dst.stat().st_dev
    return {
        "requested_method": "shutil.copytree",
        "cow_clone_independently_verified": False,
        "same_volume": src_dev == dst_dev,
    }


def time_git_status_no_optional_locks(repo_dir: Path) -> dict[str, Any]:
    t0 = time.perf_counter_ns()
    proc = run_checked(
        ["git", "--no-optional-locks", "-C", str(repo_dir), "status", "--porcelain"],
        env=_clean_git_env(),
    )
    wall_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    return {
        "wall_ms": round(wall_ms, 3),
        "is_dirty": proc.stdout.strip() != "",
        "output_lines": len([ln for ln in proc.stdout.splitlines() if ln.strip()]),
    }


def refresh_clean_disposable_git_index(temp_repo: Path, src_repo: Path) -> None:
    verify_disposable_git_isolation(temp_repo, src_repo)
    proc = run_checked(
        ["git", "-C", str(temp_repo), "status", "--porcelain"],
        env=_clean_git_env(),
    )
    if proc.stdout.strip() != "":
        raise RuntimeError(
            f"Disposable repo '{temp_repo.name}' is unexpectedly dirty before scenario:\n"
            f"{proc.stdout[:500]}"
        )


def remove_db_bundle(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm"):
        p = db_path.with_name(db_path.name + suffix)
        if p.exists():
            p.unlink()


def sidecar_snapshot(db_path: Path) -> dict[str, Any]:
    wal = db_path.with_name(db_path.name + "-wal")
    shm = db_path.with_name(db_path.name + "-shm")
    st = db_path.stat()
    wal_exists = wal.exists()
    shm_exists = shm.exists()
    wal_bytes = wal.stat().st_size if wal_exists else 0
    shm_bytes = shm.stat().st_size if shm_exists else 0
    db_alloc = st.st_blocks * 512 if hasattr(st, "st_blocks") else st.st_size
    wal_alloc = (wal.stat().st_blocks * 512) if (wal_exists and hasattr(wal.stat(), "st_blocks")) else 0
    shm_alloc = (shm.stat().st_blocks * 512) if (shm_exists and hasattr(shm.stat(), "st_blocks")) else 0
    return {
        "db_logical_bytes": st.st_size,
        "db_logical_mib": round(st.st_size / (1024.0 * 1024.0), 3),
        "db_reported_allocated_bytes": db_alloc,
        "wal_exists": wal_exists,
        "wal_logical_bytes": wal_bytes,
        "shm_exists": shm_exists,
        "shm_logical_bytes": shm_bytes,
        "total_logical_bytes_existing_files": st.st_size + wal_bytes + shm_bytes,
        "total_reported_allocated_bytes_existing_files": db_alloc + wal_alloc + shm_alloc,
    }


def checkpoint_and_verify_db(db_path: Path) -> dict[str, Any]:
    con = sqlite3.connect(str(db_path))
    try:
        row = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if row is None or tuple(row) != (0, 0, 0):
            raise RuntimeError(f"WAL checkpoint did not fully truncate: {row}")
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
    finally:
        con.close()
    wal = db_path.with_name(db_path.name + "-wal")
    if wal.exists() and wal.stat().st_size != 0:
        raise RuntimeError(f"Non-empty WAL remains after TRUNCATE checkpoint: {wal.stat().st_size} bytes")
    return meta


def copy_main_db_only(src_db: Path, dst_db: Path) -> None:
    remove_db_bundle(dst_db)
    wal = src_db.with_name(src_db.name + "-wal")
    if wal.exists() and wal.stat().st_size != 0:
        raise RuntimeError("Refusing to copy main DB while non-empty WAL exists")
    shutil.copy2(src_db, dst_db)


def make_ro_sqlite_uri(path: Path) -> str:
    return f"file:{urllib.parse.quote(str(path.resolve()))}?mode=ro"


def inspect_db_snapshot_state(db_path: Path) -> dict[str, Any]:
    """Read complete normalized logical snapshot state (excluding DB-local integer IDs)."""
    con = sqlite3.connect(make_ro_sqlite_uri(db_path), uri=True)
    try:
        meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
        domain_digests = {
            dom: dig.hex()
            for dom, dig in con.execute(
                "SELECT domain, input_digest FROM domain_state ORDER BY domain"
            ).fetchall()
        }
        files_rows = [
            (
                path,
                csha.hex(),
                int(byte_len),
                pkind,
                int(ext_ver),
                pstat,
                fhash.hex(),
                sha256_bytes(bytes(fblob)),
            )
            for path, csha, byte_len, pkind, ext_ver, pstat, fhash, fblob in con.execute(
                "SELECT path, content_sha256, byte_len, parser_kind, extractor_version, "
                "parse_status, facts_hash, facts_blob FROM files ORDER BY path"
            ).fetchall()
        ]
        node_counts = dict(
            con.execute("SELECT domain, COUNT(*) FROM nodes GROUP BY domain ORDER BY domain").fetchall()
        )
        edge_counts = dict(
            con.execute("SELECT domain, COUNT(*) FROM edges GROUP BY domain ORDER BY domain").fetchall()
        )
        diag_row_count = int(con.execute("SELECT COUNT(*) FROM diagnostics").fetchone()[0])
        diag_by_severity = dict(
            con.execute("SELECT severity, COUNT(*) FROM diagnostics GROUP BY severity ORDER BY severity").fetchall()
        )
    finally:
        con.close()
    files_digest = sha256_bytes(json.dumps(files_rows, separators=(",", ":")).encode("utf-8"))
    return {
        "meta": meta,
        "domain_digests": domain_digests,
        "files_logical_digest_sha256": files_digest,
        "files_row_count": len(files_rows),
        "node_counts_by_domain": {k: int(v) for k, v in node_counts.items()},
        "edge_counts_by_domain": {k: int(v) for k, v in edge_counts.items()},
        "diagnostics_row_count": diag_row_count,
        "diagnostics_by_severity": {k: int(v) for k, v in diag_by_severity.items()},
    }


def read_file_facts_and_diags(db_path: Path, rel_path: str) -> dict[str, Any]:
    con = sqlite3.connect(make_ro_sqlite_uri(db_path), uri=True)
    try:
        row = con.execute(
            "SELECT file_id, content_sha256, parser_kind, parse_status, facts_hash, facts_blob "
            "FROM files WHERE path = ?",
            (rel_path,),
        ).fetchone()
        if row is None:
            raise RuntimeError(f"File missing from SQLite files table: {rel_path}")
        file_id, csha, pkind, pstat, fhash, fblob = row
        diags = [
            list(r)
            for r in con.execute(
                "SELECT domain, severity, reason_code, message_key, params_json, line, col, end_line, end_col "
                "FROM diagnostics WHERE file_id = ? "
                "ORDER BY domain, severity, reason_code, message_key, line, col, params_json",
                (file_id,),
            ).fetchall()
        ]
    finally:
        con.close()
    return {
        "path": rel_path,
        "content_sha256": csha.hex(),
        "parser_kind": pkind,
        "parse_status": pstat,
        "facts_hash": fhash.hex(),
        "facts": json.loads(fblob),
        "normalized_file_diagnostics": diags,
    }


def read_di_binding_rows(db_path: Path, family: str, needle: str) -> list[str]:
    con = sqlite3.connect(make_ro_sqlite_uri(db_path), uri=True)
    try:
        rows = con.execute(
            "SELECT n.id FROM di_bindings b JOIN nodes n ON n.id = b.node_id "
            "WHERE b.binding_family = ? AND (instr(n.id, ?) > 0 OR instr(n.label, ?) > 0 OR instr(n.semantic_json, ?) > 0) "
            "ORDER BY n.id",
            (family, needle, needle, needle),
        ).fetchall()
    finally:
        con.close()
    return [r[0] for r in rows]


def compare_file_facts_evidence(
    base_db: Path,
    mut_db: Path,
    rel_path: str,
    *,
    di_check: DiCheckSpec | None = None,
) -> dict[str, Any]:
    b = read_file_facts_and_diags(base_db, rel_path)
    m = read_file_facts_and_diags(mut_db, rel_path)
    bf, mf = b["facts"], m["facts"]
    all_cats = sorted(set(bf.keys()) | set(mf.keys()))
    cat_equal = {c: (bf.get(c) == mf.get(c)) for c in all_cats}
    changed_cats = [c for c, eq in cat_equal.items() if not eq]
    file_diags_equal = b["normalized_file_diagnostics"] == m["normalized_file_diagnostics"]

    base_state = inspect_db_snapshot_state(base_db)
    mut_state = inspect_db_snapshot_state(mut_db)
    doms_changed = [
        d
        for d in sorted(set(base_state["domain_digests"]) | set(mut_state["domain_digests"]))
        if base_state["domain_digests"].get(d) != mut_state["domain_digests"].get(d)
    ]

    ev: dict[str, Any] = {
        "path": rel_path,
        "causal_scope_note": (
            "Source-supported invalidation evidence comparing per-file fact categories, "
            "normalized file diagnostics, and stored domain digests (does not prove "
            "exclusivity over unlogged internal inventory-resolution inputs)."
        ),
        "content_sha256_changed": b["content_sha256"] != m["content_sha256"],
        "parser_kind": m["parser_kind"],
        "parse_status_before": b["parse_status"],
        "parse_status_after": m["parse_status"],
        "facts_hash_changed": b["facts_hash"] != m["facts_hash"],
        "fact_category_equal": cat_equal,
        "changed_fact_categories": changed_cats,
        "normalized_file_diagnostics_equal": file_diags_equal,
        "domain_input_digests_changed": doms_changed,
        "diagnostics_row_delta": mut_state["diagnostics_row_count"] - base_state["diagnostics_row_count"],
        "node_count_deltas": {
            d: mut_state["node_counts_by_domain"].get(d, 0) - base_state["node_counts_by_domain"].get(d, 0)
            for d in sorted(set(base_state["node_counts_by_domain"]) | set(mut_state["node_counts_by_domain"]))
        },
        "edge_count_deltas": {
            d: mut_state["edge_counts_by_domain"].get(d, 0) - base_state["edge_counts_by_domain"].get(d, 0)
            for d in sorted(set(base_state["edge_counts_by_domain"]) | set(mut_state["edge_counts_by_domain"]))
        },
    }

    b_di = bf.get("di") or {}
    m_di = mf.get("di") or {}
    b_mods = {mod["symbol"]: mod["span"] for mod in b_di.get("modules", []) if "symbol" in mod}
    m_mods = {mod["symbol"]: mod["span"] for mod in m_di.get("modules", []) if "symbol" in mod}
    mod_span_diffs = {
        sym: {"before": b_mods.get(sym), "after": m_mods.get(sym)}
        for sym in sorted(set(b_mods) | set(m_mods))
        if b_mods.get(sym) != m_mods.get(sym)
    }
    if mod_span_diffs:
        ev["di_module_span_diffs_by_symbol"] = mod_span_diffs

    def ann_key(ann: dict[str, Any]) -> str:
        return json.dumps([ann.get("name"), ann.get("args")], separators=(",", ":"))

    b_anns: dict[str, list[Any]] = {}
    for a in b_di.get("annotations", []):
        b_anns.setdefault(ann_key(a), []).append(a.get("span"))
    m_anns: dict[str, list[Any]] = {}
    for a in m_di.get("annotations", []):
        m_anns.setdefault(ann_key(a), []).append(a.get("span"))
    ann_span_diffs = {
        k: {"before": b_anns.get(k), "after": m_anns.get(k)}
        for k in sorted(set(b_anns) | set(m_anns))
        if b_anns.get(k) != m_anns.get(k)
    }
    if ann_span_diffs:
        ev["di_annotation_span_diffs_by_key"] = ann_span_diffs

    if di_check is not None:
        if m["parse_status"] != "ok":
            raise RuntimeError(f"DI mutation failed parse_status=='ok' on {rel_path}: {m['parse_status']}")
        before_ids = set(read_di_binding_rows(base_db, di_check.family, di_check.needle))
        after_ids = set(read_di_binding_rows(mut_db, di_check.family, di_check.needle))
        new_ids = sorted(after_ids - before_ids)
        if len(new_ids) < di_check.min_new_bindings:
            raise RuntimeError(
                f"DI semantic check failed on {rel_path}: expected >= {di_check.min_new_bindings} "
                f"new '{di_check.family}' di_bindings matching '{di_check.needle}', got {len(new_ids)} "
                f"(before={len(before_ids)}, after={len(after_ids)})"
            )
        ev["di_semantic_check_passed"] = True
        ev["di_binding_family"] = di_check.family
        ev["di_binding_needle"] = di_check.needle
        ev["di_new_binding_count"] = len(new_ids)
        ev["di_new_binding_ids_sample"] = new_ids[:5]
    return ev


def run_index_timed(
    bin_path: Path,
    repo_dir: Path,
    db_path: Path,
    *,
    full: bool = False,
    timeout: int = 300,
) -> tuple[dict[str, Any], float, str]:
    cmd = [
        str(bin_path),
        "index",
        "--repo",
        str(repo_dir),
        "--db",
        str(db_path),
        "--format",
        "json",
    ]
    if full:
        cmd.append("--full")
    t0 = time.perf_counter_ns()
    proc = subprocess.run(cmd, env=_clean_git_env(), text=True, capture_output=True, check=False, timeout=timeout)
    wall_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    if proc.returncode != 0:
        raise RuntimeError(
            f"index failed (rc={proc.returncode}, full={full}):\n"
            f"stderr: {proc.stderr[:2000]}\nstdout: {proc.stdout[:2000]}"
        )
    return json.loads(proc.stdout), wall_ms, proc.stderr.strip()


def run_index_memory_profile(
    bin_path: Path,
    repo_dir: Path,
    db_path: Path,
    *,
    full: bool = False,
    timeout: int = 300,
) -> tuple[dict[str, Any], dict[str, Any]]:
    cmd = [
        "/usr/bin/time",
        "-l",
        str(bin_path),
        "index",
        "--repo",
        str(repo_dir),
        "--db",
        str(db_path),
        "--format",
        "json",
    ]
    if full:
        cmd.append("--full")
    proc = subprocess.run(cmd, env=_clean_git_env(), text=True, capture_output=True, check=False, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(
            f"memory-profile index failed (rc={proc.returncode}):\n"
            f"stderr: {proc.stderr[:2000]}\nstdout: {proc.stdout[:2000]}"
        )
    return json.loads(proc.stdout), parse_macos_time_l(proc.stderr)


def verify_safe_target(temp_repo: Path, src_repo: Path, rel_path: str) -> Path:
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise RuntimeError(f"Unsafe relative mutation path: {rel_path}")
    cur = temp_repo
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise RuntimeError(f"Refusing symlink component in mutation path: {rel_path}")
    resolved = cur.resolve()
    if not resolved.is_relative_to(temp_repo.resolve()):
        raise RuntimeError(f"Mutation target escapes temp repo: {rel_path}")
    if not cur.is_file():
        raise RuntimeError(f"Mutation target is not a regular file: {rel_path}")
    src_target = src_repo / rel
    if src_target.exists() and os.path.samefile(cur, src_target):
        raise RuntimeError(f"Mutation target aliases source repo file (samefile): {rel_path}")
    return cur


def apply_mutations_exact(
    temp_repo: Path,
    src_repo: Path,
    mutations: tuple[MutationSpec, ...],
) -> tuple[set[str], list[dict[str, Any]]]:
    changed_paths: set[str] = set()
    records: list[dict[str, Any]] = []
    for m in mutations:
        p = verify_safe_target(temp_repo, src_repo, m.rel_path)
        original = p.read_bytes()
        updated = original
        for op in m.ops:
            if op.kind == "append_bytes":
                updated = updated + op.payload
            elif op.kind == "replace_unique":
                cnt = updated.count(op.target)
                if cnt != 1:
                    raise RuntimeError(
                        f"Expected unique anchor (count=1) in {m.rel_path}, found {cnt}: {op.target[:80]!r}"
                    )
                updated = updated.replace(op.target, op.payload, 1)
            else:
                raise RuntimeError(f"Unknown edit op kind: {op.kind}")
        if updated == original:
            raise RuntimeError(f"Mutation produced no byte change for {m.rel_path}")
        p.write_bytes(updated)
        changed_paths.add(m.rel_path)
        records.append(
            {
                "path": m.rel_path,
                "description": m.description,
                "bytes_before": len(original),
                "bytes_after": len(updated),
                "sha256_before": sha256_bytes(original),
                "sha256_after": sha256_bytes(updated),
            }
        )
    return changed_paths, records


def restore_dirty_files(
    temp_repo: Path,
    src_repo: Path,
    dirty_paths: set[str],
    backups: dict[str, bytes],
) -> None:
    if not dirty_paths:
        return
    for rp in sorted(dirty_paths):
        p = verify_safe_target(temp_repo, src_repo, rp)
        p.write_bytes(backups[rp])
    dirty_paths.clear()


def verify_contract_strict(
    repo: str,
    scenario: ScenarioSpec,
    summary: dict[str, Any],
    *,
    total_files_expected: int,
    expected_baseline_gen: int | None,
    expected_instance_id: str | None,
) -> dict[str, Any]:
    was_noop = summary.get("was_noop")
    if not isinstance(was_noop, bool):
        raise RuntimeError(f"[{repo}:{scenario.name}] was_noop is not bool: {was_noop!r}")
    reparsed = summary.get("reparsed_files")
    removed = summary.get("removed_files")
    total_files = summary.get("total_files")
    elapsed_ms = summary.get("elapsed_ms")
    unresolved_diag = summary.get("unresolved_diagnostics")
    domains = summary.get("domains_recomputed")
    if not all(is_strict_int(x) for x in (reparsed, removed, total_files, elapsed_ms, unresolved_diag)):
        raise RuntimeError(f"[{repo}:{scenario.name}] invalid integer summary fields")
    if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
        raise RuntimeError(f"[{repo}:{scenario.name}] invalid domains_recomputed list")
    if len(domains) != len(set(domains)):
        raise RuntimeError(f"[{repo}:{scenario.name}] duplicate entries in domains_recomputed: {domains}")

    ident = summary["identity"]
    inst_id = ident["db_instance_id"]
    if not isinstance(inst_id, str) or not HEX32_RE.fullmatch(inst_id):
        raise RuntimeError(f"[{repo}:{scenario.name}] invalid db_instance_id: {inst_id!r}")
    gen = ident["write_generation"]
    if not is_strict_int(gen):
        raise RuntimeError(f"[{repo}:{scenario.name}] invalid write_generation: {gen!r}")
    dig_hex = digest_to_hex(ident["canonical_digest"])

    expected_rep = total_files_expected if scenario.expected_reparsed is None else scenario.expected_reparsed
    failures: list[str] = []
    if total_files != total_files_expected:
        failures.append(f"total_files={total_files} != {total_files_expected}")
    if was_noop != scenario.expected_was_noop:
        failures.append(f"was_noop={was_noop} != {scenario.expected_was_noop}")
    if reparsed != expected_rep:
        failures.append(f"reparsed_files={reparsed} != {expected_rep}")
    if removed != 0:
        failures.append(f"removed_files={removed} != 0")
    if set(domains) != set(scenario.expected_domains_published):
        failures.append(f"domains_recomputed={domains} != {list(scenario.expected_domains_published)}")
    if expected_instance_id is not None and inst_id != expected_instance_id:
        failures.append(f"db_instance_id changed on existing DB: {inst_id} != {expected_instance_id}")
    if expected_baseline_gen is None:
        if gen != 1:
            failures.append(f"fresh DB write_generation={gen} != 1")
    else:
        exp_gen = expected_baseline_gen if scenario.expected_was_noop else expected_baseline_gen + 1
        if gen != exp_gen:
            failures.append(f"write_generation={gen} != {exp_gen}")
    if failures:
        raise RuntimeError(f"[{repo}:{scenario.name}] contract failed: {'; '.join(failures)}")

    return {
        "was_noop": was_noop,
        "total_files": total_files,
        "reparsed_files": reparsed,
        "removed_files": removed,
        "domains_recomputed_published": domains,
        "db_instance_id": inst_id,
        "write_generation": gen,
        "canonical_digest_hex": dig_hex,
        "internal_elapsed_ms": elapsed_ms,
        "unresolved_diagnostics_cli": unresolved_diag,
    }


def measure_sqlite_storage_three_stage(bin_path: Path, temp_repo: Path, work_db_dir: Path) -> dict[str, Any]:
    """Measure storage across three distinct sidecar states."""
    fresh_db = work_db_dir / "storage_fresh.db"
    remove_db_bundle(fresh_db)
    run_index_timed(bin_path, temp_repo, fresh_db, full=False)
    stage1_exit = sidecar_snapshot(fresh_db)

    checkpoint_and_verify_db(fresh_db)
    stage2_ckpt = sidecar_snapshot(fresh_db)

    with tempfile.TemporaryDirectory(prefix="agm_vac_") as td:
        inspect_copy = Path(td) / "inspect.db"
        vac_db = Path(td) / "compacted.db"
        copy_main_db_only(fresh_db, inspect_copy)
        ic_before = sidecar_snapshot(inspect_copy)
        con = sqlite3.connect(make_ro_sqlite_uri(inspect_copy), uri=True)
        try:
            page_size = int(con.execute("PRAGMA page_size").fetchone()[0])
            page_count = int(con.execute("PRAGMA page_count").fetchone()[0])
            freelist_count = int(con.execute("PRAGMA freelist_count").fetchone()[0])
            journal_mode = con.execute("PRAGMA journal_mode").fetchone()[0]
            tables = [
                r[0]
                for r in con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ]
            row_counts: dict[str, int] = {}
            for tbl in tables:
                if re.fullmatch(r"[A-Za-z0-9_]+", tbl):
                    row_counts[tbl] = int(con.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0])
            con.execute("VACUUM INTO ?", (str(vac_db),))
        finally:
            con.close()
        ic_after = sidecar_snapshot(inspect_copy)
        vac_bytes = vac_db.stat().st_size

    remove_db_bundle(fresh_db)
    return {
        "db_logical_bytes": stage2_ckpt["db_logical_bytes"],
        "db_logical_mib": stage2_ckpt["db_logical_mib"],
        "immediately_after_index_exit": stage1_exit,
        "after_wal_truncate_checkpoint": stage2_ckpt,
        "inspect_copy_before_open": ic_before,
        "inspect_copy_after_ro_and_vacuum": ic_after,
        "page_size": page_size,
        "page_count": page_count,
        "freelist_count": freelist_count,
        "journal_mode": journal_mode,
        "table_row_counts": row_counts,
        "vacuum_snapshot_logical_bytes": vac_bytes,
        "vacuum_snapshot_logical_mib": round(vac_bytes / (1024.0 * 1024.0), 3),
        "vacuum_snapshot_savings_bytes": stage2_ckpt["db_logical_bytes"] - vac_bytes,
        "vacuum_snapshot_ratio": (
            round(vac_bytes / stage2_ckpt["db_logical_bytes"], 4)
            if stage2_ckpt["db_logical_bytes"]
            else 1.0
        ),
        "storage_note": (
            "Post-exit snapshot only (not peak transient WAL/temp disk usage). "
            "Reported allocation (`st_blocks * 512`) may not reflect exclusive blocks on CoW filesystems."
        ),
    }


def run_crossover_diagnostic_repeated(
    bin_path: Path,
    src_repo: Path,
    repo: str,
    td: Path,
    *,
    repeats: int,
    rng_seed: int,
) -> dict[str, Any]:
    """Repeated randomized crossover with independently prepared copies per round."""
    rng = random.Random(f"xo:{rng_seed}:{repo}")
    conds = ("original_repo", "copy_stale_git_index", "copy_refreshed_git_index")
    noop_vals: dict[str, list[float]] = {c: [] for c in conds}
    git_vals: dict[str, list[float]] = {c: [] for c in conds}
    round_orders: list[list[str]] = []

    for r_idx in range(repeats):
        order = list(conds)
        rng.shuffle(order)
        round_orders.append(order)
        for cond in order:
            local_copy: Path | None = None
            try:
                if cond == "original_repo":
                    target_dir = src_repo
                else:
                    local_copy = td / f"xo_r{r_idx}_{cond}_{repo}"
                    copy_repo_isolated(src_repo, local_copy)
                    target_dir = local_copy
                    if cond == "copy_refreshed_git_index":
                        refresh_clean_disposable_git_index(target_dir, src_repo)
                db = td / f"xo_r{r_idx}_{cond}.db"
                run_index_timed(bin_path, target_dir, db, full=False)
                summ, wms, _ = run_index_timed(bin_path, target_dir, db, full=False)
                if summ["was_noop"] is not True or summ["reparsed_files"] != 0:
                    raise RuntimeError(f"Crossover {cond} r{r_idx} was not a true no-op")
                noop_vals[cond].append(wms)
                remove_db_bundle(db)
                # Time standalone git status AFTER the noop measurement so stale copies
                # are not pre-warmed by standalone git status before noop!
                git_vals[cond].append(time_git_status_no_optional_locks(target_dir)["wall_ms"])
            finally:
                if local_copy is not None and local_copy.exists():
                    shutil.rmtree(local_copy)

    orig_med = statistics.median(noop_vals["original_repo"])
    stale_med = statistics.median(noop_vals["copy_stale_git_index"])
    ref_med = statistics.median(noop_vals["copy_refreshed_git_index"])
    stale_excess = stale_med - orig_med
    ref_residual = ref_med - orig_med
    removed_pct = (
        round((1.0 - (ref_residual / stale_excess)) * 100.0, 1)
        if stale_excess > 0
        else None
    )
    return {
        "note": (
            "Repeated randomized crossover with independently prepared copies (no standalone "
            "git status before noop). Quantifies BOTH the copied `.git/index` stat-cache "
            "penalty and the remaining residual difference vs the original repository "
            "(which may reflect metadata locality, cache state, path depth, or scheduling)."
        ),
        "repeats": repeats,
        "round_orders": round_orders,
        "untouched_noop_wall_ms": {c: summarize_ms(noop_vals[c]) for c in conds},
        "git_status_no_optional_locks_after_noop_ms": {c: summarize_ms(git_vals[c]) for c in conds},
        "median_summary": {
            "stale_minus_orig_ms": round(stale_excess, 3),
            "refreshed_minus_orig_residual_ms": round(ref_residual, 3),
            "stale_over_orig_ratio": round(stale_med / orig_med, 3),
            "refreshed_over_orig_ratio": round(ref_med / orig_med, 3),
            "excess_removed_by_git_refresh_pct": removed_pct,
        },
    }


def run_comment_probes_nowinandroid(
    bin_path: Path,
    temp_repo: Path,
    src_repo: Path,
    baseline_db: Path,
    work_db_dir: Path,
    dirty_paths: set[str],
    backups: dict[str, bytes],
) -> list[dict[str, Any]]:
    comment_payload = b"\n// benchmark comment probe (non-semantic)\n"
    ws_matched_payload = bytes(b if b in (10, 13) else 32 for b in comment_payload)
    if len(ws_matched_payload) != len(comment_payload):
        raise RuntimeError("Whitespace control byte-length mismatch")
    probes = [
        (
            "data_module_eof_newline",
            "core/data/src/main/kotlin/com/google/samples/apps/nowinandroid/core/data/di/DataModule.kt",
            b"\n",
        ),
        (
            "data_module_eof_spaces_matched_len",
            "core/data/src/main/kotlin/com/google/samples/apps/nowinandroid/core/data/di/DataModule.kt",
            ws_matched_payload,
        ),
        (
            "data_module_trailing_comment",
            "core/data/src/main/kotlin/com/google/samples/apps/nowinandroid/core/data/di/DataModule.kt",
            comment_payload,
        ),
        (
            "user_news_repo_module_trailing_comment",
            "core/data/src/main/kotlin/com/google/samples/apps/nowinandroid/core/data/di/UserNewsResourceRepositoryModule.kt",
            comment_payload,
        ),
    ]
    out: list[dict[str, Any]] = []
    for name, rel_path, payload in probes:
        restore_dirty_files(temp_repo, src_repo, dirty_paths, backups)
        refresh_clean_disposable_git_index(temp_repo, src_repo)
        p = verify_safe_target(temp_repo, src_repo, rel_path)
        orig_bytes = p.read_bytes()
        if rel_path not in backups:
            backups[rel_path] = orig_bytes
        p.write_bytes(orig_bytes + payload)
        dirty_paths.add(rel_path)

        probe_db = work_db_dir / f"probe_{name}.db"
        copy_main_db_only(baseline_db, probe_db)
        summ, wall_ms, _ = run_index_timed(bin_path, temp_repo, probe_db, full=False)
        ev = compare_file_facts_evidence(baseline_db, probe_db, rel_path)
        out.append(
            {
                "probe": name,
                "path": rel_path,
                "payload_len_bytes": len(payload),
                "payload_repr": payload.decode("utf-8"),
                "wall_ms": round(wall_ms, 3),
                "reparsed_files": int(summ["reparsed_files"]),
                "domains_recomputed_published": list(summ["domains_recomputed"]),
                "evidence": ev,
            }
        )
        remove_db_bundle(probe_db)
        restore_dirty_files(temp_repo, src_repo, dirty_paths, backups)
    refresh_clean_disposable_git_index(temp_repo, src_repo)
    return out


def benchmark_repo(
    bin_path: Path,
    corpus_dir: Path,
    repo: str,
    *,
    tool_repo_git_commit: str | None,
    trials: int,
    warmup_blocks: int,
    mem_trials: int,
    xo_repeats: int,
    rng_seed: int,
) -> dict[str, Any]:
    src_repo = corpus_dir / repo
    if not src_repo.is_dir():
        raise FileNotFoundError(f"Corpus repo directory missing: {repo}")
    verify_standalone_source_repo(src_repo)

    scenarios = repo_scenarios(repo)
    scenario_map = {sc.name: sc for sc in scenarios}
    base_mut_names = [sc.name for sc in scenarios if sc.kind == "incremental"]
    tracked_rel_paths = sorted({m.rel_path for sc in scenarios for m in sc.mutations})
    if repo == "nowinandroid":
        extra_probe = (
            "core/data/src/main/kotlin/com/google/samples/apps/nowinandroid/"
            "core/data/di/UserNewsResourceRepositoryModule.kt"
        )
        tracked_rel_paths = sorted(set(tracked_rel_paths) | {extra_probe})

    git_env = _clean_git_env()
    git_sha = run_checked(["git", "--no-optional-locks", "-C", str(src_repo), "rev-parse", "HEAD"], env=git_env).stdout.strip()
    git_date = run_checked(["git", "--no-optional-locks", "-C", str(src_repo), "log", "-1", "--format=%cs"], env=git_env).stdout.strip()
    git_status_before = run_checked(
        ["git", "--no-optional-locks", "-C", str(src_repo), "status", "--porcelain"],
        env=git_env,
    ).stdout.strip()
    if git_status_before != "":
        raise RuntimeError(f"Source corpus '{repo}' is not clean before benchmark!")
    pre_hashes = {rp: sha256_file(src_repo / rp) for rp in tracked_rel_paths}

    result: dict[str, Any] = {
        "repo": repo,
        "git_commit": git_sha,
        "git_commit_date": git_date,
        "source_clean_before": True,
        "scenarios": {},
        "equivalence_checks": [],
        "paired_comparisons": {},
        "diagnostic_probes": {},
    }

    with tempfile.TemporaryDirectory(prefix=f"agm_bench_{repo}_") as td_str:
        td = Path(td_str)
        work_db_dir = td / "dbs"
        work_db_dir.mkdir(parents=True, exist_ok=True)

        temp_repo = td / repo
        copy_info = copy_repo_isolated(src_repo, temp_repo)
        refresh_clean_disposable_git_index(temp_repo, src_repo)
        result["disposable_copy"] = {
            **copy_info,
            "git_index_refreshed_before_baseline": True,
            "git_worktree_isolation_verified": True,
            "db_copy_method": "shutil.copy2 (main DB only; sidecars recreated by SQLite)",
        }
        backups = {rp: verify_safe_target(temp_repo, src_repo, rp).read_bytes() for rp in tracked_rel_paths}
        dirty_paths: set[str] = set()

        # 1. Single descriptive first-run observation on pristine disposable copy.
        first_db = work_db_dir / "first_full.db"
        first_summary, first_wall_ms, _ = run_index_timed(bin_path, temp_repo, first_db, full=False)
        first_meta = checkpoint_and_verify_db(first_db)
        first_state = inspect_db_snapshot_state(first_db)
        total_files = int(first_summary["total_files"])
        baseline_digest = digest_to_hex(first_summary["identity"]["canonical_digest"])
        baseline_instance_id = first_summary["identity"]["db_instance_id"]
        baseline_gen = int(first_summary["identity"]["write_generation"])
        if baseline_gen != 1:
            raise RuntimeError(f"[{repo}] expected baseline write_generation=1, got {baseline_gen}")
        if first_meta.get("canonical_digest") != baseline_digest:
            raise RuntimeError(f"[{repo}] SQLite meta canonical_digest mismatch with CLI JSON")
        if "input_manifest_digest" not in first_meta:
            raise RuntimeError(f"[{repo}] missing input_manifest_digest in baseline meta")

        node_counts = {k: int(v) for k, v in first_summary["node_counts_by_domain"].items()}
        edge_counts = {k: int(v) for k, v in first_summary["edge_counts_by_domain"].items()}
        result["graph_stats"] = {
            "total_files": total_files,
            "total_nodes": sum(node_counts.values()),
            "total_edges": sum(edge_counts.values()),
            "node_counts_by_domain": node_counts,
            "edge_counts_by_domain": edge_counts,
            "unresolved_diagnostics_cli": int(first_summary["unresolved_diagnostics"]),
            "diagnostics_row_count_sqlite": first_state["diagnostics_row_count"],
            "diagnostics_by_severity_sqlite": first_state["diagnostics_by_severity"],
            "baseline_canonical_digest_hex": baseline_digest,
            "baseline_files_logical_digest_sha256": first_state["files_logical_digest_sha256"],
            "baseline_domain_digests": first_state["domain_digests"],
        }
        result["fresh_db_first_run_descriptive"] = {
            "prior_index_runs_on_this_corpus_in_process": 0,
            "wall_ms": round(first_wall_ms, 3),
            "internal_elapsed_ms": int(first_summary["elapsed_ms"]),
            "external_minus_internal_ms": round(first_wall_ms - float(first_summary["elapsed_ms"]), 3),
            "reparsed_files": int(first_summary["reparsed_files"]),
            "domains_recomputed_published": list(first_summary["domains_recomputed"]),
        }

        baseline_db = work_db_dir / "baseline.db"
        copy_main_db_only(first_db, baseline_db)
        remove_db_bundle(first_db)

        # 2. TRUE untouched no-op stability check BEFORE ANY mutation or reference build!
        untouched_db = work_db_dir / "untouched_noop.db"
        copy_main_db_only(baseline_db, untouched_db)
        un_summ, un_wms, _ = run_index_timed(bin_path, temp_repo, untouched_db, full=False)
        un_ver = verify_contract_strict(
            repo,
            scenario_map["existing_noop"],
            un_summ,
            total_files_expected=total_files,
            expected_baseline_gen=baseline_gen,
            expected_instance_id=baseline_instance_id,
        )
        checkpoint_and_verify_db(untouched_db)
        un_state = inspect_db_snapshot_state(untouched_db)
        stability = {
            "untouched_before_any_mutation": True,
            "untouched_wall_ms": round(un_wms, 3),
            "was_noop": un_ver["was_noop"],
            "write_generation_unchanged": un_ver["write_generation"] == baseline_gen,
            "db_instance_id_unchanged": un_ver["db_instance_id"] == baseline_instance_id,
            "canonical_digest_unchanged": un_ver["canonical_digest_hex"] == baseline_digest,
            "input_manifest_digest_unchanged": (
                un_state["meta"].get("input_manifest_digest")
                == first_meta.get("input_manifest_digest")
            ),
            "files_logical_digest_unchanged": (
                un_state["files_logical_digest_sha256"]
                == first_state["files_logical_digest_sha256"]
            ),
            "domain_state_digests_unchanged": un_state["domain_digests"] == first_state["domain_digests"],
        }
        for k, v in stability.items():
            if k.endswith("_unchanged") or k == "was_noop":
                if v is not True:
                    raise RuntimeError(f"[{repo}] untouched no-op stability failed: {k}={v}")
        result["diagnostic_probes"]["noop_logical_stability"] = stability
        remove_db_bundle(untouched_db)

        # 3. Build clean reference DBs and enforce causal/semantic evidence (separate from timing).
        clean_refs: dict[str, dict[str, Any]] = {}
        for mname in base_mut_names:
            sc = scenario_map[mname]
            restore_dirty_files(temp_repo, src_repo, dirty_paths, backups)
            refresh_clean_disposable_git_index(temp_repo, src_repo)
            dirty_paths, _ = apply_mutations_exact(temp_repo, src_repo, sc.mutations)
            ref_db = work_db_dir / f"clean_ref_{mname}.db"
            ref_summ, _, _ = run_index_timed(bin_path, temp_repo, ref_db, full=True)
            checkpoint_and_verify_db(ref_db)
            ref_state = inspect_db_snapshot_state(ref_db)
            if "input_manifest_digest" not in ref_state["meta"]:
                raise RuntimeError(f"[{repo}:{mname}] missing input_manifest_digest in clean reference")
            clean_refs[mname] = {
                "canonical_digest_hex": digest_to_hex(ref_summ["identity"]["canonical_digest"]),
                "node_counts_by_domain": ref_summ["node_counts_by_domain"],
                "edge_counts_by_domain": ref_summ["edge_counts_by_domain"],
                "unresolved_diagnostics_cli": int(ref_summ["unresolved_diagnostics"]),
                "total_files": int(ref_summ["total_files"]),
                "state": ref_state,
            }
            if len(sc.mutations) == 1:
                ev_db = work_db_dir / f"causal_{mname}.db"
                copy_main_db_only(baseline_db, ev_db)
                run_index_timed(bin_path, temp_repo, ev_db, full=False)
                checkpoint_and_verify_db(ev_db)
                ev = compare_file_facts_evidence(
                    baseline_db,
                    ev_db,
                    sc.mutations[0].rel_path,
                    di_check=sc.di_check,
                )
                result["diagnostic_probes"][f"causal_{mname}"] = ev
                remove_db_bundle(ev_db)
            remove_db_bundle(ref_db)
        restore_dirty_files(temp_repo, src_repo, dirty_paths, backups)
        refresh_clean_disposable_git_index(temp_repo, src_repo)

        # 4. Randomized balanced timing blocks with UNIFORM clean-Git preparation
        #    and matched fresh + existing-full controls on EVERY exact mutated tree!
        rng = random.Random(f"{rng_seed}:{repo}")
        sc_names = [sc.name for sc in scenarios]

        per_sc_wall: dict[str, list[float]] = {n: [] for n in sc_names}
        per_sc_internal: dict[str, list[float]] = {n: [] for n in sc_names}
        per_sc_ext_minus_int: dict[str, list[float]] = {n: [] for n in sc_names}
        per_sc_digests: dict[str, list[str]] = {n: [] for n in sc_names}
        per_sc_gens: dict[str, list[int]] = {n: [] for n in sc_names}
        per_sc_eq_ok: dict[str, list[bool]] = {n: [] for n in sc_names}
        per_sc_mut_records: dict[str, list[dict[str, Any]]] = {}
        block_log: list[dict[str, Any]] = []
        stderr_warnings: list[dict[str, str]] = []

        t_bench_start = time.monotonic()
        total_blocks = warmup_blocks + trials
        for b_idx in range(total_blocks):
            is_warmup = b_idx < warmup_blocks
            order = list(sc_names)
            rng.shuffle(order)
            blk_load_start = [round(x, 3) for x in os.getloadavg()]
            blk_t0 = round(time.monotonic() - t_bench_start, 3)

            for sname in order:
                sc = scenario_map[sname]
                # UNIFORM preparation for EVERY scenario:
                restore_dirty_files(temp_repo, src_repo, dirty_paths, backups)
                refresh_clean_disposable_git_index(temp_repo, src_repo)
                if sc.mutations:
                    dirty_paths, m_recs = apply_mutations_exact(temp_repo, src_repo, sc.mutations)
                    if sname not in per_sc_mut_records:
                        per_sc_mut_records[sname] = m_recs

                tdb = work_db_dir / f"blk{b_idx}_{sname}.db"
                if sc.kind in ("fresh_normal", "fresh_full_flag", "mutated_fresh_control"):
                    remove_db_bundle(tdb)
                    full_flag = sc.kind == "fresh_full_flag"
                    exp_gen, exp_inst = None, None
                elif sc.kind in ("existing_full_rebuild", "mutated_rebuild_control"):
                    copy_main_db_only(baseline_db, tdb)
                    full_flag = True
                    exp_gen, exp_inst = baseline_gen, baseline_instance_id
                else:
                    copy_main_db_only(baseline_db, tdb)
                    full_flag = False
                    exp_gen, exp_inst = baseline_gen, baseline_instance_id

                summ, wms, stderr_txt = run_index_timed(bin_path, temp_repo, tdb, full=full_flag)
                if stderr_txt:
                    stderr_warnings.append({"scenario": sname, "stderr": stderr_txt[:300]})
                ver = verify_contract_strict(
                    repo,
                    sc,
                    summ,
                    total_files_expected=total_files,
                    expected_baseline_gen=exp_gen,
                    expected_instance_id=exp_inst,
                )

                if not is_warmup:
                    eq_ok = True
                    if sc.kind == "incremental" or sc.parent_mutation is not None:
                        ref_key = sc.name if sc.kind == "incremental" else sc.parent_mutation
                        assert ref_key is not None
                        ref = clean_refs[ref_key]
                        checkpoint_and_verify_db(tdb)
                        t_state = inspect_db_snapshot_state(tdb)
                        graph_match = (
                            ver["canonical_digest_hex"] == ref["canonical_digest_hex"]
                            and summ["node_counts_by_domain"] == ref["node_counts_by_domain"]
                            and summ["edge_counts_by_domain"] == ref["edge_counts_by_domain"]
                            and ver["unresolved_diagnostics_cli"] == ref["unresolved_diagnostics_cli"]
                            and ver["total_files"] == ref["total_files"]
                        )
                        files_match = (
                            t_state["files_logical_digest_sha256"]
                            == ref["state"]["files_logical_digest_sha256"]
                        )
                        doms_match = t_state["domain_digests"] == ref["state"]["domain_digests"]
                        diag_match = (
                            t_state["diagnostics_row_count"]
                            == ref["state"]["diagnostics_row_count"]
                        )
                        manifest_match = (
                            t_state["meta"].get("input_manifest_digest")
                            == ref["state"]["meta"].get("input_manifest_digest")
                        )
                        eq_ok = graph_match and files_match and doms_match and diag_match and manifest_match
                        if not eq_ok:
                            raise RuntimeError(
                                f"[{repo}:{sname}] block {b_idx} failed equivalence vs clean reference "
                                f"(graph={graph_match}, files={files_match}, doms={doms_match}, "
                                f"diag={diag_match}, manifest={manifest_match})"
                            )
                    else:
                        if ver["canonical_digest_hex"] != baseline_digest:
                            raise RuntimeError(f"[{repo}:{sname}] block {b_idx} digest drifted vs baseline!")
                    per_sc_wall[sname].append(wms)
                    per_sc_internal[sname].append(float(ver["internal_elapsed_ms"]))
                    per_sc_ext_minus_int[sname].append(wms - float(ver["internal_elapsed_ms"]))
                    per_sc_digests[sname].append(ver["canonical_digest_hex"])
                    per_sc_gens[sname].append(ver["write_generation"])
                    per_sc_eq_ok[sname].append(eq_ok)

                remove_db_bundle(tdb)

            block_log.append(
                {
                    "block": b_idx,
                    "is_warmup": is_warmup,
                    "monotonic_start_sec": blk_t0,
                    "monotonic_end_sec": round(time.monotonic() - t_bench_start, 3),
                    "load_avg_start": blk_load_start,
                    "load_avg_end": [round(x, 3) for x in os.getloadavg()],
                    "order": order,
                }
            )

        restore_dirty_files(temp_repo, src_repo, dirty_paths, backups)
        refresh_clean_disposable_git_index(temp_repo, src_repo)

        # Populate scenario summaries and equivalence checks.
        for sc in scenarios:
            sname = sc.name
            digs = sorted(set(per_sc_digests[sname]))
            if len(digs) != 1:
                raise RuntimeError(f"[{repo}:{sname}] non-deterministic digests across blocks: {digs}")
            entry: dict[str, Any] = {
                "kind": sc.kind,
                "note": sc.note,
                "mutated_files": per_sc_mut_records.get(sname, []),
                "resolver_execution_inferred_from_source": list(sc.inferred_resolvers_from_source),
                "resolver_execution_source_commit": tool_repo_git_commit,
                "contract_verified": {
                    "was_noop": sc.expected_was_noop,
                    "reparsed_files": total_files if sc.expected_reparsed is None else sc.expected_reparsed,
                    "removed_files": 0,
                    "domains_recomputed_published": list(sc.expected_domains_published),
                    "write_generations_observed": per_sc_gens[sname],
                    "all_trials_same_digest": True,
                    "canonical_digest_hex": digs[0],
                    "all_trials_matched_reference": all(per_sc_eq_ok[sname]),
                },
                "wall_ms": summarize_ms(per_sc_wall[sname]),
                "internal_elapsed_ms": summarize_ms(per_sc_internal[sname]),
                "external_minus_internal_ms": summarize_ms(per_sc_ext_minus_int[sname]),
            }
            if sc.parent_mutation is not None:
                entry["parent_mutation"] = sc.parent_mutation
            if sc.kind == "incremental":
                ref = clean_refs[sname]
                result["equivalence_checks"].append(
                    {
                        "scenario": sname,
                        "trials_verified": len(per_sc_eq_ok[sname]),
                        "canonical_graph_match": all(per_sc_eq_ok[sname]),
                        "files_logical_digest_match": True,
                        "files_digest_columns": [
                            "path",
                            "content_sha256",
                            "byte_len",
                            "parser_kind",
                            "extractor_version",
                            "parse_status",
                            "facts_hash",
                            "sha256(facts_blob)",
                        ],
                        "domain_state_digests_match": True,
                        "diagnostics_row_count_match": True,
                        "input_manifest_digest_match": True,
                        "db_instance_id_preserved": True,
                        "incremental_canonical_digest_hex": digs[0],
                        "clean_full_canonical_digest_hex": ref["canonical_digest_hex"],
                        "coverage_note": (
                            "canonical_digest covers versions, nodes, edges, evidence, and diagnostics "
                            "(excludes db_instance_id, analysis root, write_generation, git metadata, timestamps)."
                        ),
                    }
                )
            result["scenarios"][sname] = entry

        # Paired within-block diffs & ratios!
        clean_fresh = per_sc_wall["fresh_normal"]
        clean_noop = per_sc_wall["existing_noop"]
        for sc in scenarios:
            sname = sc.name
            vals = per_sc_wall[sname]
            pc: dict[str, Any] = {
                "vs_clean_fresh_normal": {
                    "median_diff_ms": round(statistics.median([vals[i] - clean_fresh[i] for i in range(trials)]), 3),
                    "median_ratio": round(statistics.median([vals[i] / clean_fresh[i] for i in range(trials)]), 3),
                    "min_ratio": round(min([vals[i] / clean_fresh[i] for i in range(trials)]), 3),
                    "max_ratio": round(max([vals[i] / clean_fresh[i] for i in range(trials)]), 3),
                    "faster_blocks": sum(1 for i in range(trials) if vals[i] < clean_fresh[i]),
                    "total_blocks": trials,
                },
                "vs_existing_noop": {
                    "median_diff_ms": round(statistics.median([vals[i] - clean_noop[i] for i in range(trials)]), 3),
                    "median_ratio": round(statistics.median([vals[i] / clean_noop[i] for i in range(trials)]), 3),
                    "min_ratio": round(min([vals[i] / clean_noop[i] for i in range(trials)]), 3),
                    "max_ratio": round(max([vals[i] / clean_noop[i] for i in range(trials)]), 3),
                },
            }
            if sc.kind == "incremental":
                mf = per_sc_wall[f"{sname}__fresh"]
                mr = per_sc_wall[f"{sname}__rebuild"]
                pc["vs_same_tree_fresh_normal"] = {
                    "median_diff_ms": round(statistics.median([vals[i] - mf[i] for i in range(trials)]), 3),
                    "median_ratio": round(statistics.median([vals[i] / mf[i] for i in range(trials)]), 3),
                    "min_ratio": round(min([vals[i] / mf[i] for i in range(trials)]), 3),
                    "max_ratio": round(max([vals[i] / mf[i] for i in range(trials)]), 3),
                    "faster_blocks": sum(1 for i in range(trials) if vals[i] < mf[i]),
                    "total_blocks": trials,
                }
                pc["vs_same_tree_existing_full"] = {
                    "median_diff_ms": round(statistics.median([vals[i] - mr[i] for i in range(trials)]), 3),
                    "median_ratio": round(statistics.median([vals[i] / mr[i] for i in range(trials)]), 3),
                    "min_ratio": round(min([vals[i] / mr[i] for i in range(trials)]), 3),
                    "max_ratio": round(max([vals[i] / mr[i] for i in range(trials)]), 3),
                    "faster_blocks": sum(1 for i in range(trials) if vals[i] < mr[i]),
                    "total_blocks": trials,
                }
            result["paired_comparisons"][sname] = pc

        result["block_schedule"] = {
            "rng_seed": f"{rng_seed}:{repo}",
            "warmup_blocks": warmup_blocks,
            "measured_blocks": trials,
            "scenarios_per_block": len(sc_names),
            "blocks": block_log,
        }
        if stderr_warnings:
            result["stderr_warnings"] = stderr_warnings

        # 5. Comment/whitespace diagnostic probes on nowinandroid.
        if repo == "nowinandroid":
            result["diagnostic_probes"]["comment_edit_probes"] = run_comment_probes_nowinandroid(
                bin_path, temp_repo, src_repo, baseline_db, work_db_dir, dirty_paths, backups
            )

        # 6. Repeated memory profiling on 6 selected scenarios (uniform clean-Git prep).
        mem_out: dict[str, Any] = {}
        for mname in MEM_SCENARIOS:
            sc = scenario_map[mname]
            rss_mib_vals: list[float] = []
            fp_mib_vals: list[float] = []
            rss_bytes_vals: list[int] = []
            fp_bytes_vals: list[int] = []
            last_mem: dict[str, Any] = {}
            for mi in range(mem_trials):
                restore_dirty_files(temp_repo, src_repo, dirty_paths, backups)
                refresh_clean_disposable_git_index(temp_repo, src_repo)
                if sc.mutations:
                    dirty_paths, _ = apply_mutations_exact(temp_repo, src_repo, sc.mutations)
                mdb = work_db_dir / f"mem_{mname}_{mi}.db"
                if sc.kind == "fresh_normal":
                    remove_db_bundle(mdb)
                    full_flag, exp_gen, exp_inst = False, None, None
                elif sc.kind == "existing_full_rebuild":
                    copy_main_db_only(baseline_db, mdb)
                    full_flag, exp_gen, exp_inst = True, baseline_gen, baseline_instance_id
                else:
                    copy_main_db_only(baseline_db, mdb)
                    full_flag, exp_gen, exp_inst = False, baseline_gen, baseline_instance_id
                msumm, mmem = run_index_memory_profile(bin_path, temp_repo, mdb, full=full_flag)
                verify_contract_strict(
                    repo,
                    sc,
                    msumm,
                    total_files_expected=total_files,
                    expected_baseline_gen=exp_gen,
                    expected_instance_id=exp_inst,
                )
                rss_mib_vals.append(mmem["max_rss_mib"])
                fp_mib_vals.append(mmem["peak_memory_footprint_mib"])
                rss_bytes_vals.append(mmem["max_rss_bytes"])
                fp_bytes_vals.append(mmem["peak_memory_footprint_bytes"])
                last_mem = mmem
                remove_db_bundle(mdb)
            mem_out[mname] = {
                "n": mem_trials,
                "max_rss_bytes_values": rss_bytes_vals,
                "max_rss_mib_median": round(statistics.median(rss_mib_vals), 3),
                "max_rss_mib_min": round(min(rss_mib_vals), 3),
                "max_rss_mib_max": round(max(rss_mib_vals), 3),
                "peak_memory_footprint_bytes_values": fp_bytes_vals,
                "peak_memory_footprint_mib_median": round(statistics.median(fp_mib_vals), 3),
                "peak_memory_footprint_mib_min": round(min(fp_mib_vals), 3),
                "peak_memory_footprint_mib_max": round(max(fp_mib_vals), 3),
                "last_trial_counters": {
                    k: last_mem[k]
                    for k in ("page_reclaims", "page_faults", "swaps", "block_input_ops", "block_output_ops")
                    if k in last_mem
                },
                "unit_source": last_mem["unit_source"],
                "note": "Process-wide macOS RSS/footprint; not Rust heap size or exclusive memory.",
            }
        restore_dirty_files(temp_repo, src_repo, dirty_paths, backups)
        refresh_clean_disposable_git_index(temp_repo, src_repo)
        result["memory_footprint"] = mem_out

        # 7. Separate 3-stage storage measurement on a brand-new fresh index DB.
        result["storage_footprint"] = measure_sqlite_storage_three_stage(bin_path, temp_repo, work_db_dir)
        remove_db_bundle(baseline_db)

        # 8. Repeated randomized crossover diagnostic with independently prepared copies.
        result["diagnostic_probes"]["git_stat_cache_crossover"] = run_crossover_diagnostic_repeated(
            bin_path, src_repo, repo, td, repeats=xo_repeats, rng_seed=rng_seed
        )

    git_status_after = run_checked(
        ["git", "--no-optional-locks", "-C", str(src_repo), "status", "--porcelain"],
        env=git_env,
    ).stdout.strip()
    post_hashes = {rp: sha256_file(src_repo / rp) for rp in tracked_rel_paths}
    if git_status_before != git_status_after or pre_hashes != post_hashes:
        raise RuntimeError(f"[{repo}] source corpus modified during benchmark!")
    result["source_unmodified_verified"] = True
    return result


def assert_clean_room_json(serialized: str, extra_forbidden: list[str]) -> None:
    forbidden = ["/Users/", "/home/", "/tmp/android-graph", "/tmp/android-graph-mcp", "/var/folders/"] + [
        s for s in extra_forbidden if s
    ]
    for token in forbidden:
        if token in serialized:
            raise RuntimeError(f"Clean-room hygiene check failed: forbidden fragment {token!r}")
    if re.search(r'"/(?:Users|home|private|var|tmp)/', serialized):
        raise RuntimeError("Clean-room hygiene check failed: absolute path literal detected")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Confound-aware benchmark for android-graph full and incremental indexing."
    )
    p.add_argument("--bin", default="./target/release/android-graph")
    p.add_argument("--corpus-dir", default=os.environ.get("ANDROID_GRAPH_CORPUS_DIR", ""))
    p.add_argument("--output", default="benchmarks/results/indexing_results.json")
    p.add_argument("--trials", type=int, default=5, help="Measured randomized blocks (>=2)")
    p.add_argument("--warmup", type=int, default=1, help="Warmup blocks (>=0)")
    p.add_argument("--mem-trials", type=int, default=3, help="Memory-profile repeats per selected scenario (>=1)")
    p.add_argument("--xo-repeats", type=int, default=3, help="Crossover diagnostic repeats (>=1)")
    p.add_argument("--seed", type=int, default=20261228, help="RNG seed for randomized blocks")
    p.add_argument("--repos", default=",".join(DEFAULT_REPOS))
    return p.parse_args()


def main() -> int:
    args = parse_args()
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        raise SystemExit(f"Binary not found: {args.bin}")
    if not args.corpus_dir:
        raise SystemExit("Provide --corpus-dir or set ANDROID_GRAPH_CORPUS_DIR.")
    corpus_dir = Path(args.corpus_dir).resolve()
    if not corpus_dir.is_dir():
        raise SystemExit(f"Corpus directory not found: {args.corpus_dir}")
    if args.trials < 2:
        raise SystemExit("--trials must be >= 2")
    if args.warmup < 0:
        raise SystemExit("--warmup must be >= 0")
    if args.mem_trials < 1:
        raise SystemExit("--mem-trials must be >= 1")
    if args.xo_repeats < 1:
        raise SystemExit("--xo-repeats must be >= 1")
    repos = [r.strip() for r in args.repos.split(",") if r.strip()]
    if not repos:
        raise SystemExit("--repos must be non-empty")
    if len(repos) != len(set(repos)):
        raise SystemExit("--repos must not contain duplicates")

    harness_repo_root = Path(__file__).resolve().parent.parent
    print("Collecting provenance, hardware metadata, and verifying /usr/bin/time -l units...", flush=True)
    hw = collect_provenance_and_env(bin_path, harness_repo_root)
    unit_check = verify_time_l_units()

    corpora_out: dict[str, Any] = {}
    for repo in repos:
        print(
            f"Benchmarking {repo} (blocks={args.trials}, warmup={args.warmup}, "
            f"mem_trials={args.mem_trials}, xo_repeats={args.xo_repeats})...",
            flush=True,
        )
        repo_res = benchmark_repo(
            bin_path,
            corpus_dir,
            repo,
            tool_repo_git_commit=hw["provenance"].get("tool_repo_git_commit"),
            trials=args.trials,
            warmup_blocks=args.warmup,
            mem_trials=args.mem_trials,
            xo_repeats=args.xo_repeats,
            rng_seed=args.seed,
        )
        corpora_out[repo] = repo_res
        fn = repo_res["scenarios"]["fresh_normal"]["wall_ms"]["median_ms"]
        np = repo_res["scenarios"]["existing_noop"]["wall_ms"]["median_ms"]
        mf = repo_res["scenarios"]["single_file_manifest_edit"]["wall_ms"]["median_ms"]
        pr = repo_res["scenarios"]["pr_diff_5_files"]["wall_ms"]["median_ms"]
        pr_vs_mf = repo_res["paired_comparisons"]["pr_diff_5_files"]["vs_same_tree_fresh_normal"]["median_ratio"]
        pr_vs_mr = repo_res["paired_comparisons"]["pr_diff_5_files"]["vs_same_tree_existing_full"]["median_ratio"]
        xo = repo_res["diagnostic_probes"]["git_stat_cache_crossover"]["median_summary"]
        print(
            f"  {repo}: clean_fresh={fn:.1f}ms noop={np:.1f}ms manifest={mf:.1f}ms "
            f"pr5={pr:.1f}ms (vs_same_fresh={pr_vs_mf:.3f}x, vs_same_rebuild={pr_vs_mr:.3f}x) "
            f"[xo stale/orig={xo['stale_over_orig_ratio']}x refreshed/orig={xo['refreshed_over_orig_ratio']}x]",
            flush=True,
        )

    completed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hw["load_avg_end"] = [round(x, 3) for x in os.getloadavg()]

    results: dict[str, Any] = {
        "schema_version": 3,
        "benchmark": "android-graph indexing and incremental re-index",
        "started_at_utc": started_at,
        "completed_at_utc": completed_at,
        "methodology": {
            "os_cache_control": "unpurged",
            "cache_residency": "unknown_unverified",
            "os_cache_note": (
                "Unprivileged macOS cannot flush the unified OS page cache (`sudo purge` required). "
                "Cache residency is unverified; primary measurements run after a full matching "
                "warmup block on the same disposable copy."
            ),
            "experimental_design": (
                f"Randomized balanced blocks ({args.warmup} warmup block(s) discarded + "
                f"{args.trials} measured blocks, seed={args.seed}). Every block contains clean "
                "baselines (fresh_normal, fresh_full_flag, existing_noop, existing_full_rebuild) "
                "PLUS, for EVERY mutation scenario, incremental, matched absent-DB fresh (`__fresh`), "
                "and matched existing-DB `--full` rebuild (`__rebuild`) on the exact same mutated tree."
            ),
            "uniform_preparation_sequence": (
                "Every scenario executes the identical preparation sequence: "
                "restore dirty files -> locked clean `git status --porcelain` (assert empty) -> "
                "apply scenario mutation (if any) -> prepare DB (absent or main-DB-only copy) -> measure."
            ),
            "git_stat_cache_confound_control": (
                "Copied `.git/index` files have invalidated stat caches causing "
                "`git --no-optional-locks status --porcelain` to re-hash files. Refreshing "
                "the copied Git index substantially reduces the stale-index overhead; "
                "`diagnostic_probes.git_stat_cache_crossover` reports repeated randomized "
                "crossover medians and the remaining latency difference relative to original repos."
            ),
            "domain_resolution_semantics": (
                "`resolver_execution_inferred_from_source` is derived from source inspection "
                "(not runtime-instrumented). `gradle::resolve` runs unconditionally in memory "
                "on every `index` call; `domains_recomputed` in CLI JSON reports only published "
                "domain outputs. Kotlin/Java dispatch attaches `facts.gradle = Some(...)` and "
                "`compute_domain_input_digest` hashes whole-file `facts_hash`."
            ),
            "timing_clock": (
                "External `time.perf_counter_ns` wall clock around bare subprocess (primary) "
                "+ binary internal whole-ms `elapsed_ms`."
            ),
            "memory_measurement": (
                f"Dedicated `/usr/bin/time -l` pass on {len(MEM_SCENARIOS)} selected scenarios "
                f"({list(MEM_SCENARIOS)}), {args.mem_trials} repeats each (excluded from timing). "
                "Both `max_rss_bytes` and `peak_memory_footprint_bytes` verified in bytes via "
                "control + 64 MiB page-touched probe."
            ),
            "time_l_unit_verification": unit_check,
            "statistical_note": (
                f"Pilot sample size (n={args.trials} blocks): median, min, max, range, stdev, "
                "and raw values are primary descriptive statistics. Linear-interpolated p95 is "
                f"descriptive only; under an illustrative IID stationary assumption, probability "
                f"of observing zero true >=95th-percentile samples is {(0.95 ** args.trials) * 100.0:.1f}%."
            ),
        },
        "environment": hw,
        "corpora": corpora_out,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(results, indent=2) + "\n"
    assert_clean_room_json(
        serialized,
        [str(corpus_dir), str(bin_path), str(harness_repo_root), str(Path.home())],
    )
    tmp_path = out_path.with_name(f".{out_path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(serialized, encoding="utf-8")
    os.replace(tmp_path, out_path)
    print(f"Wrote {out_path} ({len(serialized)} bytes)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
