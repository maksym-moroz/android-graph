#!/usr/bin/env python3
"""Independently verify evals/tasks.json structured ground truth against raw corpus sources.

Validation boundary (explicitly separated):
  1. Contract & hygiene: schema_version, default response schema, exact 28 task IDs ->
     (repo, category, is_uncertainty_trap) mapping, non-empty prompts, strict JSON types
     (rejecting bool/int confusion), allowed ground_truth keys, clean-room path hygiene
     across decoded JSON and this script itself.
  2. Independently discovered source facts: 100% git-tracked files only (zero rglob),
     discovery-first canonical structures compared strictly against ground_truth,
     relevant evidence-path presence checks, and zero bare Python `assert` statements.
  3. Editorial rubric prose (`required_facts`, `forbidden_claims`): validated for type
     and non-emptiness; semantic fidelity of prose is human-reviewed outside automated
     source extraction.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from typing import Any

NS_ANDROID = "{http://schemas.android.com/apk/res/android}"
NS_TOOLS = "{http://schemas.android.com/tools}"

# Constructed dynamically so no raw absolute-path prefix literal appears in source.
_DENY_PREFIXES = (
    chr(47) + "Users" + chr(47),
    chr(47) + "home" + chr(47),
    chr(47) + "tmp" + chr(47) + "android-graph-",
    chr(47) + "tmp" + chr(47) + "android-graph-mcp-",
)
_FORBIDDEN_PROMPT_TERMS = (
    "android-graph",
    "android-graph-mcp",
    "mcp tool",
    "mcp server",
    "call the tool",
    "using mcp",
)
EXPECTED_TASK_SPEC: dict[str, tuple[str, str, bool]] = {
    "NIA-01": ("nowinandroid", "gradle_blast_radius", False),
    "NIA-02": ("nowinandroid", "gradle_blast_radius", False),
    "NIA-03": ("nowinandroid", "gradle_trace", False),
    "NIA-04": ("nowinandroid", "di_binding", False),
    "NIA-05": ("nowinandroid", "di_binding", False),
    "NIA-06": ("nowinandroid", "di_binding", False),
    "NIA-07": ("nowinandroid", "room_schema", False),
    "NIA-08": ("nowinandroid", "room_schema", False),
    "NIA-09": ("nowinandroid", "room_schema", False),
    "NIA-10": ("nowinandroid", "room_schema", False),
    "NIA-11": ("nowinandroid", "manifest_entrypoints", False),
    "NIA-12": ("nowinandroid", "manifest_entrypoints", False),
    "NIA-13": ("nowinandroid", "uncertainty_trap", True),
    "NIA-14": ("nowinandroid", "uncertainty_trap", True),
    "SIG-01": ("Signal-Android", "gradle_blast_radius", False),
    "SIG-02": ("Signal-Android", "gradle_blast_radius", False),
    "SIG-03": ("Signal-Android", "gradle_blast_radius", False),
    "SIG-04": ("Signal-Android", "gradle_trace", False),
    "SIG-05": ("Signal-Android", "gradle_blast_radius", False),
    "SIG-06": ("Signal-Android", "manifest_entrypoints", False),
    "SIG-07": ("Signal-Android", "manifest_entrypoints", False),
    "SIG-08": ("Signal-Android", "manifest_entrypoints", False),
    "SIG-09": ("Signal-Android", "manifest_entrypoints", False),
    "SIG-10": ("Signal-Android", "manifest_entrypoints", False),
    "SIG-11": ("Signal-Android", "uncertainty_trap", True),
    "SIG-12": ("Signal-Android", "uncertainty_trap", True),
    "SIG-13": ("Signal-Android", "uncertainty_trap", True),
    "SIG-14": ("Signal-Android", "uncertainty_trap", True),
}
EXPECTED_GT_KEYS: dict[str, set[str]] = {
    "NIA-01": {"expected_certainty", "canonical_sets", "counts", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-02": {"expected_certainty", "conditionality", "canonical_sets", "counts", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-03": {"expected_certainty", "shortest_path", "hop_count", "is_unique_shortest_path", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-04": {"expected_certainty", "conditionality", "bindings", "unbound_implementations", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-05": {"expected_certainty", "production_module", "test_replacement_module", "test_dispatcher_provider", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-06": {"expected_certainty", "is_module_provides_or_binds", "annotation", "constructor_annotation", "injected_parameters", "file", "annotation_line", "declaration_line", "parameter_line", "line_range", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-07": {"expected_certainty", "from_version", "to_version", "added_tables", "removed_tables", "modified_tables", "entity_class", "dao_interface", "database_method", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-08": {"expected_certainty", "from_version", "to_version", "dropped_indices", "added_indices", "modified_indices", "counts", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-09": {"expected_certainty", "from_version", "to_version", "old_affinity", "new_affinity", "changed_columns", "count", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-10": {"expected_certainty", "from_version", "to_version", "removed_tables", "removed_columns", "removed_indices", "removed_foreign_keys", "auto_migration_spec", "spec_deleted_tables", "spec_deleted_columns", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-11": {"expected_certainty", "exported_activities", "count", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-12": {"expected_certainty", "non_activity_intent_filter_components", "tools_node_remove_elements", "counts", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-13": {"expected_certainty", "conditionality", "file_local_alone_is_complete", "explicit_main_project_deps", "explicit_test_project_deps_by_config", "explicit_test_project_deps", "convention_plugin_id", "convention_plugin_alias", "convention_plugin_file", "convention_plugin_injected_project_deps", "required_facts", "forbidden_claims", "evidence_paths"},
    "NIA-14": {"expected_certainty", "conditionality", "has_single_unconditional_binding", "flavor_bindings", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-01": {"expected_certainty", "sccs", "cycle_edges", "is_cross_configuration", "exists_in_main_prod_subgraph", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-02": {"expected_certainty", "original_path", "renamed_path", "rename_file", "rename_line", "target_project_path_modules", "target_project_path_entries", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-03": {"expected_certainty", "groovy_modules", "explicit_project_deps", "convention_plugin_deps", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-04": {"expected_certainty", "allowed_configurations", "shortest_path", "hop_count", "is_unique_shortest_path", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-05": {"expected_certainty", "declared_include_alias", "canonical_sets", "counts", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-06": {"expected_certainty", "activity", "namespace_qualified_name", "exported", "intent_filters", "candidate_uris", "candidate_uri_matches", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-07": {"expected_certainty", "manifest", "owning_source_sets", "is_standalone_source_set_or_flavor", "exported_components", "counts", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-08": {"expected_certainty", "count", "manifest", "target_activity", "namespace_qualified_target", "exported", "aliases", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-09": {"expected_certainty", "removed_components", "count", "job_info_scheduler_is_active_entrypoint", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-10": {"expected_certainty", "custom_permissions", "exported_receivers", "exported_providers", "counts", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-11": {"expected_certainty", "absence_scope", "room_database_count", "room_schema_json_count", "actual_persistence", "example_db_files", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-12": {"expected_certainty", "absence_scope", "hilt_file_count", "koin_file_count", "javax_inject_build_logic_files", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-13": {"expected_certainty", "root_inclusion_absent", "included_in_root_settings", "standalone_settings_file", "standalone_root_name", "standalone_includes", "required_facts", "forbidden_claims", "evidence_paths"},
    "SIG-14": {"expected_certainty", "conditionality", "guaranteed_external_only", "property_name", "path_suffix", "include_build_name", "substitutions", "file", "start_line", "end_line", "required_facts", "forbidden_claims", "evidence_paths"},
}
REQUIRED_RESPONSE_KEYS = {"answer_summary", "items", "certainty", "caveats", "numeric_value", "evidence"}
VALID_CERTAINTY = ["exact", "partial_or_uncertain", "absent"]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _strict_matches(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_strict_matches(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(_strict_matches(x, y) for x, y in zip(a, b))
    return a == b


def strict_eq(actual: Any, expected: Any, label: str) -> None:
    if not _strict_matches(actual, expected):
        raise AssertionError(f"{label}: expected {expected!r} ({type(expected).__name__}), got {actual!r} ({type(actual).__name__})")


def strip_c_comments(text: str) -> str:
    pattern = re.compile(r'("(?:\\.|[^"\\])*")|(\'(?:\\.|[^\'\\])*\')|(/\*.*?\*/)|(//[^\n]*)', re.S)
    return pattern.sub(lambda m: m.group(1) or m.group(2) or "", text)


def git_run(repo_dir: pathlib.Path, *args: str) -> str:
    res = subprocess.run(["git", "-C", str(repo_dir), *args], check=True, capture_output=True, text=True)
    return res.stdout


def normalize_typesafe_accessor(accessor: str) -> str:
    parts = accessor.removeprefix("projects.").split(".")
    kebab = [re.sub(r"([a-z0-9])([A-Z])", lambda m: f"{m.group(1)}-{m.group(2).lower()}", p) for p in parts]
    return ":" + ":".join(kebab)


def _strip_descriptions(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_descriptions(v) for k, v in obj.items() if k != "description"}
    if isinstance(obj, list):
        return [_strip_descriptions(x) for x in obj]
    return obj


def _extract_balanced_brace_block(text: str, open_brace_idx: int) -> tuple[str, int]:
    require(0 <= open_brace_idx < len(text) and text[open_brace_idx] == "{", "Expected '{' at block start")
    depth = 0
    for i in range(open_brace_idx, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx + 1 : i], i
    raise AssertionError("Unbalanced '{' block")


EXPECTED_DEFAULT_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["answer_summary", "items", "certainty", "caveats", "numeric_value", "evidence"],
    "properties": {
        "answer_summary": {"type": "string"},
        "items": {"type": "array", "items": {"type": "string"}},
        "certainty": {"type": "string", "enum": ["exact", "partial_or_uncertain", "absent"]},
        "caveats": {"type": "array", "items": {"type": "string"}},
        "numeric_value": {"type": ["number", "null"]},
        "evidence": {"type": "array", "items": {"type": "string"}},
    },
}


def parse_nia_convention_plugins(root: pathlib.Path, tracked: set[str]) -> dict[str, dict[str, Any]]:
    """Trace version-catalog alias -> plugin ID -> implementation class/file -> injected deps."""
    toml = (root / "gradle/libs.versions.toml").read_text(encoding="utf-8")
    alias_to_id: dict[str, str] = {}
    for m in re.finditer(r'^\s*([A-Za-z0-9_.-]+)\s*=\s*\{\s*id\s*=\s*"([^"]+)"\s*\}', toml, flags=re.M):
        alias_to_id[m.group(1).replace("-", ".")] = m.group(2)

    reg_txt = strip_c_comments((root / "build-logic/convention/build.gradle.kts").read_text(encoding="utf-8"))
    id_to_class: dict[str, str] = {}
    for block in re.finditer(r'register\("[^"]+"\)\s*\{([^}]+)\}', reg_txt):
        body = block.group(1)
        m_alias = re.search(r'id\s*=\s*libs\.plugins\.([A-Za-z0-9_.]+)\.get\(\)\.pluginId', body)
        m_cls = re.search(r'implementationClass\s*=\s*"([^"]+)"', body)
        if m_alias and m_cls and m_alias.group(1) in alias_to_id:
            id_to_class[alias_to_id[m_alias.group(1)]] = m_cls.group(1)

    result: dict[str, dict[str, Any]] = {}
    for alias, pid in alias_to_id.items():
        cls = id_to_class.get(pid)
        if not cls:
            continue
        rel_file = f"build-logic/convention/src/main/kotlin/{cls}.kt"
        if rel_file not in tracked:
            continue
        pfile = root / rel_file
        txt = strip_c_comments(pfile.read_text(encoding="utf-8"))
        deps = [
            (m.group(2), m.group(1))
            for m in re.finditer(r'"(\w+)"\(\s*project\("([^"]+)"\)\s*\)', txt)
        ]
        if deps:
            result[alias] = {
                "alias_toml": alias.replace(".", "-"),
                "alias_dsl": alias,
                "plugin_id": pid,
                "impl_class": cls,
                "file": rel_file,
                "deps": deps,
            }
    return result


def parse_signal_convention_plugins(root: pathlib.Path, tracked: set[str]) -> dict[str, dict[str, Any]]:
    reg_txt = strip_c_comments((root / "build-logic/plugins/build.gradle.kts").read_text(encoding="utf-8"))
    result: dict[str, dict[str, Any]] = {}
    for block in re.finditer(r'register\("[^"]+"\)\s*\{([^}]+)\}', reg_txt):
        body = block.group(1)
        m_id = re.search(r'id\s*=\s*"([^"]+)"', body)
        m_cls = re.search(r'implementationClass\s*=\s*"([^"]+)"', body)
        if not (m_id and m_cls):
            continue
        rel_file = f"build-logic/plugins/src/main/java/{m_cls.group(1)}.kt"
        if rel_file not in tracked:
            continue
        pfile = root / rel_file
        ptxt = strip_c_comments(pfile.read_text(encoding="utf-8"))
        deps = [
            (m.group(2), m.group(1))
            for m in re.finditer(r'add\(\s*"(\w+)"\s*,\s*project\("([^"]+)"\)\s*\)', ptxt)
        ]
        if deps:
            result[m_id.group(1)] = {"plugin_id": m_id.group(1), "impl_class": m_cls.group(1), "file": rel_file, "deps": deps}
    return result


def parse_nia_graph(root: pathlib.Path, tracked: set[str]) -> tuple[set[str], dict[str, dict[str, Any]], list[tuple[str, str, str, str, str, int]]]:
    conv_map = parse_nia_convention_plugins(root, tracked)
    settings = strip_c_comments((root / "settings.gradle.kts").read_text(encoding="utf-8"))
    modules = set(re.findall(r'include\("([^"]+)"\)', settings))
    edges: list[tuple[str, str, str, str, str, int]] = []
    for mod in sorted(modules):
        rel = f"{mod.lstrip(':').replace(':', '/')}/build.gradle.kts"
        require(rel in tracked, f"NIA missing tracked build file for {mod}: {rel}")
        bf = root / rel
        raw = bf.read_text(encoding="utf-8")
        cleaned = strip_c_comments(raw)
        for alias, info in conv_map.items():
            if f"alias(libs.plugins.{alias})" in cleaned:
                for tgt, cfg in info["deps"]:
                    edges.append((mod, tgt, cfg, f"convention:{info['plugin_id']}", rel, 0))
        for lineno, line in enumerate(raw.splitlines(), 1):
            s = strip_c_comments(line).strip()
            if not s:
                continue
            if "projects." in s or "project(" in s:
                m = re.search(r'^(\w+)\s*\(\s*(projects\.[A-Za-z0-9_.]+|project\(["\']([^"\']+)["\']\))\s*\)$', s)
                require(m is not None, f"NIA unparsed project ref at {rel}:{lineno}: {s!r}")
                if m is None:
                    raise AssertionError("unreachable")
                cfg = m.group(1)
                tgt = m.group(3) if m.group(3) else normalize_typesafe_accessor(m.group(2))
                edges.append((mod, tgt, cfg, "direct", rel, lineno))
    return modules, conv_map, edges


def parse_signal_graph(root: pathlib.Path, tracked: set[str]) -> tuple[set[str], dict[str, str], dict[str, dict[str, Any]], list[tuple[str, str, str, str, str, int]]]:
    conv_map = parse_signal_convention_plugins(root, tracked)
    settings = strip_c_comments((root / "settings.gradle.kts").read_text(encoding="utf-8"))
    modules = set(re.findall(r'include\("([^"]+)"\)', settings))
    renames: dict[str, str] = {}
    for m in re.finditer(r'project\("([^"]+)"\)\.name\s*=\s*"([^"]+)"', settings):
        orig = m.group(1)
        parent = ":".join(orig.split(":")[:-1])
        renames[orig] = f"{parent}:{m.group(2)}" if parent else f":{m.group(2)}"

    edges: list[tuple[str, str, str, str, str, int]] = []
    for mod in sorted(modules):
        base = mod.lstrip(":").replace(":", "/")
        kts_rel, groovy_rel = f"{base}/build.gradle.kts", f"{base}/build.gradle"
        if kts_rel in tracked:
            rel = kts_rel
        elif groovy_rel in tracked:
            rel = groovy_rel
        else:
            raise AssertionError(f"Signal missing tracked build file for {mod}")
        bf = root / rel
        raw = bf.read_text(encoding="utf-8")
        cleaned = strip_c_comments(raw)
        for pid, info in conv_map.items():
            if re.search(rf'\bid\s*[\( ]\s*["\']{re.escape(pid)}["\']', cleaned):
                for tgt, cfg in info["deps"]:
                    edges.append((mod, tgt, cfg, f"convention:{pid}", rel, 0))
        in_baseline_profiles = False
        bp_depth = 0
        for lineno, line in enumerate(raw.splitlines(), 1):
            s = strip_c_comments(line).strip()
            if not s:
                continue
            if s.startswith("baselineProfile {") or s.startswith("baselineProfiles {"):
                in_baseline_profiles = True
                bp_depth = s.count("{") - s.count("}")
                continue
            if in_baseline_profiles:
                bp_depth += s.count("{") - s.count("}")
                if bp_depth <= 0:
                    in_baseline_profiles = False
                if re.search(r'\bfrom\s*\(\s*project\(":baseline-profile"\)\s*\)', s):
                    continue
            if "project(" in s or "project '" in s or 'project "' in s:
                m = re.search(
                    r'^["\']?(\w+)["\']?\s*[\( ]?\s*(?:testFixtures\s*\(\s*)?project\s*[\( ]\s*["\']([^"\']+)["\']',
                    s,
                )
                require(m is not None, f"Signal unparsed project ref at {rel}:{lineno}: {s!r}")
                if m is None:
                    raise AssertionError("unreachable")
                edges.append((mod, m.group(2), m.group(1), "direct", rel, lineno))
    return modules, renames, conv_map, edges


def shortest_paths(fwd: dict[str, list[tuple[str, str]]], src: str, dst: str) -> list[list[dict[str, str]]]:
    dist: dict[str, int] = {src: 0}
    parents: dict[str, list[tuple[str, str]]] = defaultdict(list)
    q: deque[str] = deque([src])
    while q:
        u = q.popleft()
        if u == dst:
            continue
        for v, cfg in fwd[u]:
            nd = dist[u] + 1
            if v not in dist or nd < dist[v]:
                dist[v] = nd
                parents[v] = [(u, cfg)]
                q.append(v)
            elif nd == dist[v] and (u, cfg) not in parents[v]:
                parents[v].append((u, cfg))
    if dst not in dist:
        return []
    out: list[list[dict[str, str]]] = []

    def backtrack(node: str, acc: list[dict[str, str]]) -> None:
        if node == src:
            out.append(list(reversed(acc)))
            return
        for u, cfg in parents[node]:
            backtrack(u, acc + [{"from": u, "configuration": cfg, "to": node}])

    backtrack(dst, [])
    return out


def tarjan_sccs(nodes: set[str], adj: dict[str, set[str]]) -> list[list[str]]:
    counter = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    sccs: list[list[str]] = []

    def visit(v: str) -> None:
        nonlocal counter
        indices[v] = lowlink[v] = counter
        counter += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(adj[v]):
            if w not in indices:
                visit(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for n in sorted(nodes):
        if n not in indices:
            visit(n)
    return sorted(sccs)


def _strip_comments_preserve_lines(text: str) -> str:
    pattern = re.compile(r'("(?:\\.|[^"\\])*")|(\'(?:\\.|[^\'\\])*\')|(/\*.*?\*/)|(//[^\n]*)', re.S)
    return pattern.sub(lambda m: m.group(1) or m.group(2) or ("\n" * m.group(0).count("\n")), text)


def discover_nia_type_bindings(root: pathlib.Path, tracked: set[str], target_type: str) -> list[dict[str, Any]]:
    """Discover all @Binds/@Provides functions returning `target_type` across tracked .kt files.

    First finds every candidate `@Binds`/`@Provides` annotation in files mentioning
    `target_type` (allowing arbitrary intervening annotations/modifiers), then either
    parses the binding or fails loudly if an unsupported binding returns `target_type`.
    """
    found: list[dict[str, Any]] = []
    cand_pat = re.compile(
        r'@(Binds|Provides)\b(?:\s+@[A-Za-z0-9_.]+(?:\([^)]*\))?)*\s+(?:(?:abstract|internal|public|override|open)\s+)*(fun)\s+\w+\s*\(([^)]*)\)\s*:\s*([A-Za-z0-9_<>?]+)',
        re.S,
    )
    for rel in sorted(p for p in tracked if p.endswith(".kt")):
        raw = (root / rel).read_text(encoding="utf-8")
        cleaned = _strip_comments_preserve_lines(raw)
        if not re.search(rf'\b{re.escape(target_type)}\b', cleaned):
            continue
        if "@Binds" not in cleaned and "@Provides" not in cleaned:
            continue
        m_comp = re.search(r'@InstallIn\(([^:)]+)::class\)', cleaned)
        component = m_comp.group(1) if m_comp else None
        m_flavor = re.search(r'/src/([^/]+)/kotlin/', rel)
        flavor = m_flavor.group(1) if m_flavor else None
        for m in cand_pat.finditer(cleaned):
            ret_type = m.group(4)
            if ret_type != target_type:
                continue
            ann = f"@{m.group(1)}"
            fun_pos = m.start(2)
            line = cleaned[:fun_pos].count("\n") + 1
            require(re.search(r'@Module\b', cleaned) is not None, f"Binding for {target_type} in {rel}:{line} lacks active @Module")
            require(component is not None, f"Binding for {target_type} in {rel}:{line} lacks active @InstallIn")
            params = m.group(3).strip()
            if ann == "@Binds":
                pm = re.fullmatch(r'\w+\s*:\s*([A-Za-z0-9_]+)', params)
                require(pm is not None, f"Unparsed @Binds parameter for {target_type} in {rel}:{line}: {params!r}")
                if pm is None:
                    raise AssertionError("unreachable")
                impl = pm.group(1)
            else:
                raise AssertionError(f"Unsupported @Provides returning {target_type} in {rel}:{line}; extend extractor")
            found.append(
                {
                    "flavor": flavor,
                    "annotation": ann,
                    "component": component,
                    "implementation": impl,
                    "file": rel,
                    "line": line,
                }
            )
    found.sort(key=lambda x: (x["flavor"] or "", x["file"], x["line"]))
    return found


def discover_nia_type_implementations(root: pathlib.Path, tracked: set[str], iface: str) -> dict[str, str]:
    """Discover all single-line and multiline class implementations of `iface` -> repo-relative file."""
    impls: dict[str, str] = {}
    pattern = re.compile(rf'\bclass\s+([A-Za-z0-9_]+)(?:\s+@Inject\s+constructor\s*\([^)]*\)|\s*\([^)]*\))?\s*:\s*[^{{]*?\b{re.escape(iface)}\b', re.S)
    for rel in sorted(p for p in tracked if p.endswith(".kt")):
        cleaned = strip_c_comments((root / rel).read_text(encoding="utf-8"))
        for m in pattern.finditer(cleaned):
            impls[m.group(1)] = rel
    return impls


def load_room_schema(root: pathlib.Path, version: int) -> dict[str, Any]:
    path = (
        root
        / "core/database/schemas/com.google.samples.apps.nowinandroid.core.database.NiaDatabase"
        / f"{version}.json"
    )
    require(path.exists(), f"Missing Room schema JSON v{version}")
    db = json.loads(path.read_text(encoding="utf-8"))["database"]
    strict_eq(db["version"], version, f"Room schema embedded version v{version}")
    return db


def diff_room_schemas(d1: dict[str, Any], d2: dict[str, Any]) -> dict[str, Any]:
    e1 = {e["tableName"]: e for e in d1["entities"]}
    e2 = {e["tableName"]: e for e in d2["entities"]}
    added_tables = {
        t: {
            "columns": [
                {"name": f["columnName"], "affinity": f["affinity"], "notNull": f["notNull"]}
                for f in e2[t]["fields"]
            ],
            "primary_key": list(e2[t]["primaryKey"]["columnNames"]),
        }
        for t in sorted(set(e2) - set(e1))
    }
    removed_tables = sorted(set(e1) - set(e2))
    modified_tables: list[str] = []
    removed_columns: list[str] = []
    changed_affinities: list[tuple[str, str, str]] = []
    added_indices: list[dict[str, Any]] = []
    dropped_indices: list[dict[str, Any]] = []
    modified_indices: list[dict[str, Any]] = []
    removed_fks: list[dict[str, Any]] = []

    for t in sorted(set(e1) & set(e2)):
        if e1[t] != e2[t]:
            modified_tables.append(t)
        f1 = {f["columnName"]: f for f in e1[t]["fields"]}
        f2 = {f["columnName"]: f for f in e2[t]["fields"]}
        for c in sorted(set(f1) - set(f2)):
            removed_columns.append(f"{t}.{c}")
        for c in sorted(set(f1) & set(f2)):
            if f1[c]["affinity"] != f2[c]["affinity"]:
                changed_affinities.append((f"{t}.{c}", f1[c]["affinity"], f2[c]["affinity"]))
        i1 = {idx["name"]: idx for idx in e1[t].get("indices", [])}
        i2 = {idx["name"]: idx for idx in e2[t].get("indices", [])}
        for name in sorted(set(i1) - set(i2)):
            dropped_indices.append(
                {"table": t, "name": name, "columns": list(i1[name]["columnNames"]), "unique": bool(i1[name]["unique"])}
            )
        for name in sorted(set(i2) - set(i1)):
            added_indices.append(
                {"table": t, "name": name, "columns": list(i2[name]["columnNames"]), "unique": bool(i2[name]["unique"])}
            )
        for name in sorted(set(i1) & set(i2)):
            t1 = (tuple(i1[name]["columnNames"]), bool(i1[name]["unique"]))
            t2 = (tuple(i2[name]["columnNames"]), bool(i2[name]["unique"]))
            if t1 != t2:
                modified_indices.append({"table": t, "name": name, "old": i1[name], "new": i2[name]})
        fk1 = e1[t].get("foreignKeys", [])
        fk2 = e2[t].get("foreignKeys", [])
        for fk in fk1:
            if fk not in fk2:
                removed_fks.append(
                    {
                        "table": t,
                        "referenced_table": fk["table"],
                        "columns": list(fk["columns"]),
                        "referenced_columns": list(fk["referencedColumns"]),
                    }
                )

    return {
        "added_tables": added_tables,
        "removed_tables": removed_tables,
        "modified_tables": sorted(modified_tables),
        "removed_columns": sorted(removed_columns),
        "changed_affinities": sorted(changed_affinities),
        "added_indices": sorted(added_indices, key=lambda x: (x["table"], x["name"])),
        "dropped_indices": sorted(dropped_indices, key=lambda x: (x["table"], x["name"])),
        "modified_indices": sorted(modified_indices, key=lambda x: (x["table"], x["name"])),
        "removed_fks": removed_fks,
    }


def match_uri_against_filter(uri: str, flt: dict[str, Any]) -> bool:
    if "android.intent.action.VIEW" not in flt["actions"]:
        return False
    if not {"android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"}.issubset(set(flt["categories"])):
        return False
    m = re.fullmatch(r'([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([/?#].*)?', uri)
    if not m:
        return False
    scheme, host = m.group(1), m.group(2)
    schemes = {d["scheme"] for d in flt["data"] if "scheme" in d}
    hosts = {d["host"] for d in flt["data"] if "host" in d}
    if schemes and scheme not in schemes:
        return False
    if hosts and host not in hosts:
        return False
    return True


def scan_json_for_forbidden(obj: Any, path: str = "$") -> None:
    if isinstance(obj, str):
        for bad in _DENY_PREFIXES:
            require(bad not in obj, f"Clean-room violation in tasks.json at {path}: contains {bad!r}")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            scan_json_for_forbidden(k, f"{path}.<key:{k}>")
            scan_json_for_forbidden(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            scan_json_for_forbidden(item, f"{path}[{idx}]")


def validate_dataset_contract(data: dict[str, Any], raw_text: str) -> None:
    for bad in _DENY_PREFIXES:
        require(bad not in raw_text, f"Clean-room violation: raw tasks.json contains {bad!r}")
    scan_json_for_forbidden(data)

    strict_eq(data.get("schema_version"), "2.0.0", "schema_version")
    strict_eq(set(data.get("repositories", {}).keys()), {"nowinandroid", "Signal-Android"}, "repositories keys")

    ds = data.get("default_expected_answer_schema")
    require(isinstance(ds, dict), "default_expected_answer_schema must be dict")
    req_list = ds.get("required")
    require(isinstance(req_list, list) and len(req_list) == len(set(req_list)), "default schema required must be duplicate-free list")
    strict_eq(_strip_descriptions(ds), EXPECTED_DEFAULT_RESPONSE_SCHEMA, "default_expected_answer_schema structure")

    tasks = data["tasks"]
    strict_eq(len(tasks), 28, "total task count")
    actual_spec = {t["id"]: (t["repo"], t["category"], t["is_uncertainty_trap"]) for t in tasks}
    strict_eq(actual_spec, EXPECTED_TASK_SPEC, "exact 28-task ID/repo/category/trap spec")

    for t in tasks:
        tid = t["id"]
        require("expected_answer_schema" not in t, f"{tid}: per-task expected_answer_schema risks leakage")
        require(isinstance(t.get("prompt"), str) and len(t["prompt"].strip()) >= 20, f"{tid}: prompt missing or too short")
        prompt_l = t["prompt"].lower()
        for bad in _FORBIDDEN_PROMPT_TERMS:
            require(bad not in prompt_l, f"{tid}: prompt leaks tool term {bad!r}")
        gt = t["ground_truth"]
        strict_eq(set(gt.keys()), EXPECTED_GT_KEYS[tid], f"{tid}: ground_truth keys")
        require(gt["expected_certainty"] in VALID_CERTAINTY, f"{tid}: invalid expected_certainty")
        for prose_key in ("required_facts", "forbidden_claims"):
            vals = gt[prose_key]
            require(isinstance(vals, list) and len(vals) > 0 and all(isinstance(v, str) and v.strip() for v in vals), f"{tid}: {prose_key} must be non-empty list of strings")
        ev = gt["evidence_paths"]
        require(isinstance(ev, list) and len(ev) > 0 and all(isinstance(p, str) and p.strip() for p in ev), f"{tid}: evidence_paths must be non-empty list of strings")


def validate_self_clean_room() -> None:
    txt = pathlib.Path(__file__).read_text(encoding="utf-8")
    for bad in _DENY_PREFIXES:
        require(bad not in txt, f"Clean-room violation in verify_ground_truth.py: contains {bad!r}")


def require_evidence_contains(task_id: str, gt: dict[str, Any], required_paths: list[str]) -> None:
    ev_set = set(gt["evidence_paths"])
    missing = [p for p in required_paths if p not in ev_set]
    require(not missing, f"{task_id}: evidence_paths missing required supporting files: {missing}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify evals/tasks.json ground truth against raw repos.")
    parser.add_argument(
        "--corpus-dir",
        default=os.environ.get("ANDROID_GRAPH_CORPUS_DIR"),
        help="Path containing nowinandroid/ and Signal-Android/ checkouts (or set ANDROID_GRAPH_CORPUS_DIR).",
    )
    parser.add_argument(
        "--tasks-file",
        default=str(pathlib.Path(__file__).resolve().parent / "tasks.json"),
        help="Path to tasks.json.",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Skip clean git working tree enforcement (development only).",
    )
    args = parser.parse_args()

    if not args.corpus_dir:
        parser.error("Provide --corpus-dir or set ANDROID_GRAPH_CORPUS_DIR.")

    validate_self_clean_room()

    corpus = pathlib.Path(args.corpus_dir)
    tasks_path = pathlib.Path(args.tasks_file)
    raw_text = tasks_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    validate_dataset_contract(data, raw_text)

    nia = corpus / "nowinandroid"
    sig = corpus / "Signal-Android"
    for label, rdir in (("nowinandroid", nia), ("Signal-Android", sig)):
        strict_eq(git_run(rdir, "rev-parse", "HEAD").strip(), data["repositories"][label]["pinned_sha"], f"{label} SHA")
        if not args.allow_dirty:
            strict_eq(git_run(rdir, "status", "--porcelain").strip(), "", f"{label} dirty working tree")

    nia_tracked = set(git_run(nia, "ls-files").splitlines())
    sig_tracked = set(git_run(sig, "ls-files").splitlines())

    nia_modules, nia_conv_map, nia_edges = parse_nia_graph(nia, nia_tracked)
    sig_modules, sig_renames, sig_conv_map, sig_edges = parse_signal_graph(sig, sig_tracked)
    strict_eq(len(nia_modules), data["repositories"]["nowinandroid"]["included_module_count"], "NIA module count")
    strict_eq(len(sig_modules), data["repositories"]["Signal-Android"]["included_module_count"], "Signal module count")

    nia_manifests = sorted(nia / p for p in nia_tracked if p.endswith("AndroidManifest.xml"))
    sig_manifests = sorted(sig / p for p in sig_tracked if p.endswith("AndroidManifest.xml"))
    strict_eq(len(nia_manifests), data["repositories"]["nowinandroid"]["manifest_count"], "NIA manifest count")
    strict_eq(len(sig_manifests), data["repositories"]["Signal-Android"]["manifest_count"], "Signal manifest count")

    tasks_by_id = {t["id"]: t for t in data["tasks"]}
    verified: list[str] = []

    def check(task_id: str, fn) -> None:
        t = tasks_by_id[task_id]
        repo_root = nia if t["repo"] == "nowinandroid" else sig
        tracked = nia_tracked if t["repo"] == "nowinandroid" else sig_tracked
        for rel in t["ground_truth"]["evidence_paths"]:
            require(not rel.startswith("/") and ".." not in pathlib.PurePosixPath(rel).parts, f"{task_id}: unsafe path {rel}")
            require(rel in tracked, f"{task_id}: evidence path not tracked in git: {rel}")
            require((repo_root / rel).is_file(), f"{task_id}: missing evidence file {rel}")
        fn(t, t["ground_truth"])
        verified.append(task_id)
        print(f"[PASS] {task_id} ({t['repo']} / {t['category']})")

    # --- Precompute NIA structures ---
    nia_rev_all: dict[str, list[tuple[str, str, str, str]]] = defaultdict(list)
    nia_fwd_prod: dict[str, list[tuple[str, str]]] = defaultdict(list)
    nia_rev_prod_direct: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for s, d, c, o, rel, _ in nia_edges:
        nia_rev_all[d].append((s, c, o, rel))
        if c in ("api", "implementation"):
            nia_fwd_prod[s].append((d, c))
            if o == "direct":
                nia_rev_prod_direct[d].append((s, c))

    # NIA-01
    def v_nia_01(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-01 certainty")
        direct_api = sorted({s for s, c, _, _ in nia_rev_all[":core:model"] if c == "api"})
        direct_impl = sorted({s for s, c, _, _ in nia_rev_all[":core:model"] if c == "implementation"})
        direct_other = sorted({s for s, c, _, _ in nia_rev_all[":core:model"] if c not in ("api", "implementation")})
        all_direct = sorted({s for s, _, _, _ in nia_rev_all[":core:model"]})
        strict_eq(gt["canonical_sets"], {"direct_api_dependents": direct_api, "direct_implementation_dependents": direct_impl, "direct_other_dependents": direct_other, "all_direct_dependents": all_direct}, "NIA-01 canonical_sets")
        strict_eq(gt["counts"], {"direct_api": len(direct_api), "direct_implementation": len(direct_impl), "direct_other": len(direct_other), "direct_total": len(all_direct)}, "NIA-01 counts")
        require_evidence_contains("NIA-01", gt, sorted({rel for _, _, _, rel in nia_rev_all[":core:model"]}))

    check("NIA-01", v_nia_01)

    # NIA-02
    def v_nia_02(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-02 certainty")
        strict_eq(gt["conditionality"], "configuration_union_including_convention_plugins", "NIA-02 conditionality")
        abi = {":core:model"}
        q: deque[str] = deque([":core:model"])
        while q:
            u = q.popleft()
            for s, c, _, _ in nia_rev_all[u]:
                if c == "api" and s not in abi:
                    abi.add(s)
                    q.append(s)
        rt: set[str] = set()
        q = deque([":core:model"])
        while q:
            u = q.popleft()
            for s, c, _, _ in nia_rev_all[u]:
                if c in ("api", "implementation") and s not in rt:
                    rt.add(s)
                    q.append(s)
        rt_no_conv: set[str] = set()
        q = deque([":core:model"])
        while q:
            u = q.popleft()
            for s, _ in nia_rev_prod_direct[u]:
                if s not in rt_no_conv:
                    rt_no_conv.add(s)
                    q.append(s)
        comp = {s for u in abi for s, c, _, _ in nia_rev_all[u] if c in ("api", "implementation")}
        conv_only = sorted(rt - rt_no_conv)
        strict_eq(gt["canonical_sets"], {"abi_exposed_including_self": sorted(abi), "prod_transitive_impacted": sorted(rt), "convention_plugin_only_impacted": conv_only}, "NIA-02 canonical_sets")
        strict_eq(sorted(comp), sorted(rt), "NIA-02 compile==runtime")
        strict_eq(gt["counts"], {"abi_exposed_including_self": len(abi), "prod_compile_impacted": len(comp), "prod_runtime_impacted": len(rt), "convention_plugin_only_impacted": len(conv_only)}, "NIA-02 counts")
        require_evidence_contains("NIA-02", gt, ["gradle/libs.versions.toml", "build-logic/convention/build.gradle.kts", "build-logic/convention/src/main/kotlin/AndroidFeatureImplConventionPlugin.kt", "feature/topic/api/build.gradle.kts"])

    check("NIA-02", v_nia_02)

    # NIA-03
    def v_nia_03(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-03 certainty")
        paths = shortest_paths(nia_fwd_prod, ":app", ":core:database")
        require(len(paths) >= 1, "NIA-03 path exists")
        strict_eq(gt["is_unique_shortest_path"], len(paths) == 1, "NIA-03 uniqueness")
        strict_eq(gt["shortest_path"], paths[0], "NIA-03 shortest_path")
        strict_eq(gt["hop_count"], len(paths[0]), "NIA-03 hop_count")
        require_evidence_contains("NIA-03", gt, ["app/build.gradle.kts", "core/data/build.gradle.kts"])

    check("NIA-03", v_nia_03)

    # NIA-04 (multiline discovery across tracked files!)
    def v_nia_04(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-04 certainty")
        strict_eq(gt["conditionality"], "flavor_split", "NIA-04 conditionality")
        discovered_bindings = discover_nia_type_bindings(nia, nia_tracked, "AnalyticsHelper")
        strict_eq(gt["bindings"], discovered_bindings, "NIA-04 discovered bindings")
        all_impl_map = discover_nia_type_implementations(nia, nia_tracked, "AnalyticsHelper")
        all_impls = set(all_impl_map.keys())
        bound_impls = {b["implementation"] for b in discovered_bindings}
        require(bound_impls.issubset(all_impls), f"NIA-04 discovery missed bound impls: {bound_impls - all_impls}")
        unbound = sorted(all_impls - bound_impls)
        strict_eq(gt["unbound_implementations"], unbound, "NIA-04 unbound_implementations")
        require_evidence_contains("NIA-04", gt, [b["file"] for b in discovered_bindings] + [all_impl_map[u] for u in unbound])

    check("NIA-04", v_nia_04)

    # NIA-05 (complete module + @Module + parameter/return association!)
    def v_nia_05(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-05 certainty")
        qual_rel = "core/common/src/main/kotlin/com/google/samples/apps/nowinandroid/core/common/network/NiaDispatchers.kt"
        qual_txt = strip_c_comments((nia / qual_rel).read_text(encoding="utf-8"))
        require(re.search(r'@Qualifier\s+(?:@Retention\([^)]+\)\s+)?annotation\s+class\s+Dispatcher\s*\(\s*val\s+\w+\s*:\s*NiaDispatchers\s*\)', qual_txt) is not None, "NIA-05 @Qualifier Dispatcher declaration")
        m_enum = re.search(r'enum\s+class\s+NiaDispatchers\s*\{([^}]+)\}', qual_txt)
        require(m_enum is not None, "NIA-05 NiaDispatchers enum missing")
        if m_enum is None:
            raise AssertionError("unreachable")
        enum_vals = sorted(x.strip() for x in m_enum.group(1).split(",") if x.strip())
        strict_eq(enum_vals, ["Default", "IO"], "NIA-05 enum values")

        def extract_dispatcher_module(rel: str, expect_test_param: bool) -> dict[str, Any]:
            txt = strip_c_comments((nia / rel).read_text(encoding="utf-8"))
            require("@Module" in txt, f"NIA-05 @Module missing in {rel}")
            m_cls = re.search(r'object\s+(\w+)', txt)
            m_ann = re.search(r'@(InstallIn|TestInstallIn)\(([^)]+)\)', txt, flags=re.S)
            require(m_cls is not None and m_ann is not None, f"NIA-05 module/annotation missing in {rel}")
            if m_cls is None or m_ann is None:
                raise AssertionError("unreachable")
            norm_ann = "@" + m_ann.group(1) + "(" + re.sub(r'\s+', ' ', m_ann.group(2).strip()).rstrip(",") + ")"
            norm_ann = re.sub(r',\s*\)', ')', norm_ann)
            bindings: dict[str, str] = {}
            for bm in re.finditer(
                r'@Provides\s+@Dispatcher\((IO|Default)\)\s+fun\s+\w+\s*\(([^)]*)\)\s*:\s*CoroutineDispatcher\s*=\s*([^\n}]+?)(?=\n\s*(?:@|\}|$))',
                txt,
                flags=re.S,
            ):
                qual, raw_params = bm.group(1), bm.group(2).strip()
                expr = re.sub(r'\s+', '', bm.group(3).strip())
                key = f"NiaDispatchers.{qual}"
                require(key not in bindings, f"NIA-05 duplicate qualifier {key} in {rel}")
                if expect_test_param:
                    pm = re.fullmatch(r'(\w+)\s*:\s*TestDispatcher', raw_params.rstrip(","))
                    require(pm is not None, f"NIA-05 expected TestDispatcher param in {rel}:{qual}, got {raw_params!r}")
                    if pm is None:
                        raise AssertionError("unreachable")
                    strict_eq(expr, pm.group(1), f"NIA-05 returned param name in {rel}:{qual}")
                else:
                    strict_eq(raw_params, "", f"NIA-05 expected 0 params in {rel}:{qual}")
                bindings[key] = expr
            strict_eq(sorted(bindings.keys()), ["NiaDispatchers.Default", "NiaDispatchers.IO"], f"NIA-05 qualifiers in {rel}")
            return {"class": m_cls.group(1), "annotation": norm_ann, "file": rel, "bindings": bindings}

        prod_rel = "core/common/src/main/kotlin/com/google/samples/apps/nowinandroid/core/common/network/di/DispatchersModule.kt"
        test_rel = "core/testing/src/main/kotlin/com/google/samples/apps/nowinandroid/core/testing/di/TestDispatchersModule.kt"
        prov_rel = "core/testing/src/main/kotlin/com/google/samples/apps/nowinandroid/core/testing/di/TestDispatcherModule.kt"

        strict_eq(gt["production_module"], extract_dispatcher_module(prod_rel, expect_test_param=False), "NIA-05 production_module")
        strict_eq(gt["test_replacement_module"], extract_dispatcher_module(test_rel, expect_test_param=True), "NIA-05 test_replacement_module")

        ptxt = strip_c_comments((nia / prov_rel).read_text(encoding="utf-8"))
        require("@Module" in ptxt, "NIA-05 @Module missing in TestDispatcherModule")
        m_pann = re.search(r'@InstallIn\(([^)]+)\)', ptxt)
        m_pcls = re.search(r'object\s+(\w+)', ptxt)
        m_pfn = re.search(r'@Provides\s+(@Singleton)\s+fun\s+\w+\(\)\s*:\s*TestDispatcher\s*=\s*([^\n]+)', ptxt, flags=re.S)
        require(m_pann is not None and m_pcls is not None and m_pfn is not None, "NIA-05 TestDispatcherModule provider missing")
        if m_pann is None or m_pcls is None or m_pfn is None:
            raise AssertionError("unreachable")
        strict_eq(
            gt["test_dispatcher_provider"],
            {
                "class": m_pcls.group(1),
                "annotation": f"@InstallIn({m_pann.group(1).strip()})",
                "scope": m_pfn.group(1),
                "file": prov_rel,
                "returns": m_pfn.group(2).strip(),
            },
            "NIA-05 test_dispatcher_provider",
        )
        require_evidence_contains("NIA-05", gt, [qual_rel, prod_rel, test_rel, prov_rel])

    check("NIA-05", v_nia_05)

    # NIA-06 (tracked files only)
    def v_nia_06(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-06 certainty")
        module_hits = []
        for rel in sorted(p for p in nia_tracked if p.endswith((".kt", ".java"))):
            txt = strip_c_comments((nia / rel).read_text(encoding="utf-8"))
            if "@Module" in txt and re.search(r'@(Provides|Binds)\b', txt) and "MainActivityViewModel" in txt:
                module_hits.append(rel)
        strict_eq(gt["is_module_provides_or_binds"], len(module_hits) > 0, "NIA-06 is_module_provides_or_binds")

        vm_rel = "app/src/main/kotlin/com/google/samples/apps/nowinandroid/MainActivityViewModel.kt"
        lines = (nia / vm_rel).read_text(encoding="utf-8").splitlines()
        ann_line = next(i + 1 for i, l in enumerate(lines) if l.strip() == "@HiltViewModel")
        decl_line = ann_line + 1
        require("class MainActivityViewModel @Inject constructor(" in lines[decl_line - 1], "NIA-06 decl line")
        params: list[str] = []
        p_line = decl_line + 1
        for i in range(decl_line, len(lines)):
            if ")" in lines[i]:
                break
            pm = re.search(r':\s*([A-Za-z0-9_<>]+)', lines[i])
            if pm:
                params.append(pm.group(1))
        strict_eq(gt["file"], vm_rel, "NIA-06 file")
        strict_eq(gt["annotation"], "@HiltViewModel", "NIA-06 annotation")
        strict_eq(gt["constructor_annotation"], "@Inject constructor", "NIA-06 constructor_annotation")
        strict_eq(gt["injected_parameters"], params, "NIA-06 injected_parameters")
        strict_eq(gt["annotation_line"], ann_line, "NIA-06 annotation_line")
        strict_eq(gt["declaration_line"], decl_line, "NIA-06 declaration_line")
        strict_eq(gt["parameter_line"], p_line, "NIA-06 parameter_line")
        strict_eq(gt["line_range"], [ann_line, p_line], "NIA-06 line_range")
        require_evidence_contains("NIA-06", gt, [vm_rel])

    check("NIA-06", v_nia_06)

    # NIA-07 (tracked files only)
    def v_nia_07(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-07 certainty")
        strict_eq((gt["from_version"], gt["to_version"]), (13, 14), "NIA-07 versions")
        diff = diff_room_schemas(load_room_schema(nia, 13), load_room_schema(nia, 14))
        strict_eq(gt["added_tables"], diff["added_tables"], "NIA-07 added_tables")
        strict_eq(gt["removed_tables"], diff["removed_tables"], "NIA-07 removed_tables")
        strict_eq(gt["modified_tables"], diff["modified_tables"], "NIA-07 modified_tables")

        added_tbl = next(iter(diff["added_tables"].keys()))
        entity_cls = None
        entity_rel = None
        dao_iface = None
        dao_rel = None
        for rel in sorted(p for p in nia_tracked if p.startswith("core/database/src/main/") and p.endswith(".kt")):
            txt = strip_c_comments((nia / rel).read_text(encoding="utf-8"))
            em = re.search(rf'@Entity\s*\([^)]*tableName\s*=\s*"{re.escape(added_tbl)}"[^)]*\)\s*(?:data\s+)?class\s+(\w+)', txt, flags=re.S)
            if em:
                entity_cls, entity_rel = em.group(1), rel
        require(entity_cls is not None and entity_rel is not None, f"NIA-07 @Entity for {added_tbl} missing")
        if entity_cls is None or entity_rel is None:
            raise AssertionError("unreachable")
        for rel in sorted(p for p in nia_tracked if p.startswith("core/database/src/main/") and p.endswith(".kt")):
            txt = strip_c_comments((nia / rel).read_text(encoding="utf-8"))
            dm = re.search(r'@Dao\s+interface\s+(\w+)\s*\{', txt)
            if dm and f"FROM {added_tbl}" in txt and entity_cls in txt:
                dao_iface, dao_rel = dm.group(1), rel
        require(dao_iface is not None and dao_rel is not None, f"NIA-07 @Dao for {added_tbl} missing")
        if dao_iface is None or dao_rel is None:
            raise AssertionError("unreachable")
        db_rel = "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/NiaDatabase.kt"
        db_txt = strip_c_comments((nia / db_rel).read_text(encoding="utf-8"))
        require(f"{entity_cls}::class" in db_txt, "NIA-07 entity registered in NiaDatabase")
        mm = re.search(rf'abstract\s+fun\s+(\w+\(\))\s*:\s*{re.escape(dao_iface)}\b', db_txt)
        require(mm is not None, "NIA-07 DAO method registered in NiaDatabase")
        if mm is None:
            raise AssertionError("unreachable")
        strict_eq(gt["entity_class"], entity_cls, "NIA-07 entity_class")
        strict_eq(gt["dao_interface"], dao_iface, "NIA-07 dao_interface")
        strict_eq(gt["database_method"], mm.group(1), "NIA-07 database_method")
        schema_base = "core/database/schemas/com.google.samples.apps.nowinandroid.core.database.NiaDatabase"
        require_evidence_contains("NIA-07", gt, [f"{schema_base}/13.json", f"{schema_base}/14.json", db_rel, entity_rel, dao_rel])

    check("NIA-07", v_nia_07)

    # NIA-08
    def v_nia_08(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-08 certainty")
        strict_eq((gt["from_version"], gt["to_version"]), (5, 6), "NIA-08 versions")
        diff = diff_room_schemas(load_room_schema(nia, 5), load_room_schema(nia, 6))
        strict_eq(gt["dropped_indices"], diff["dropped_indices"], "NIA-08 dropped_indices")
        strict_eq(gt["added_indices"], diff["added_indices"], "NIA-08 added_indices")
        strict_eq(gt["modified_indices"], diff["modified_indices"], "NIA-08 modified_indices")
        strict_eq(gt["counts"], {"dropped_indices": len(diff["dropped_indices"]), "added_indices": len(diff["added_indices"]), "modified_indices": len(diff["modified_indices"])}, "NIA-08 counts")
        schema_base = "core/database/schemas/com.google.samples.apps.nowinandroid.core.database.NiaDatabase"
        require_evidence_contains("NIA-08", gt, [f"{schema_base}/5.json", f"{schema_base}/6.json"])

    check("NIA-08", v_nia_08)

    # NIA-09
    def v_nia_09(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-09 certainty")
        strict_eq((gt["from_version"], gt["to_version"]), (7, 8), "NIA-09 versions")
        diff = diff_room_schemas(load_room_schema(nia, 7), load_room_schema(nia, 8))
        strict_eq({old for _, old, _ in diff["changed_affinities"]}, {"INTEGER"}, "NIA-09 old affinity set")
        strict_eq({new for _, _, new in diff["changed_affinities"]}, {"TEXT"}, "NIA-09 new affinity set")
        cols = [c for c, _, _ in diff["changed_affinities"]]
        strict_eq(gt["old_affinity"], "INTEGER", "NIA-09 old_affinity")
        strict_eq(gt["new_affinity"], "TEXT", "NIA-09 new_affinity")
        strict_eq(gt["changed_columns"], cols, "NIA-09 changed_columns")
        strict_eq(gt["count"], len(cols), "NIA-09 count")
        schema_base = "core/database/schemas/com.google.samples.apps.nowinandroid.core.database.NiaDatabase"
        require_evidence_contains("NIA-09", gt, [f"{schema_base}/7.json", f"{schema_base}/8.json"])

    check("NIA-09", v_nia_09)

    # NIA-10
    def v_nia_10(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-10 certainty")
        strict_eq((gt["from_version"], gt["to_version"]), (10, 11), "NIA-10 versions")
        diff = diff_room_schemas(load_room_schema(nia, 10), load_room_schema(nia, 11))
        strict_eq(gt["removed_tables"], diff["removed_tables"], "NIA-10 removed_tables")
        strict_eq(gt["removed_columns"], diff["removed_columns"], "NIA-10 removed_columns")
        strict_eq(gt["removed_indices"], [f"{i['table']}.{i['name']}" for i in diff["dropped_indices"]], "NIA-10 removed_indices")
        strict_eq(gt["removed_foreign_keys"], diff["removed_fks"], "NIA-10 removed_foreign_keys")

        db_rel = "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/NiaDatabase.kt"
        mig_rel = "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/DatabaseMigrations.kt"
        db_txt = strip_c_comments((nia / db_rel).read_text(encoding="utf-8"))
        m_spec = re.search(r'AutoMigration\(\s*from\s*=\s*10\s*,\s*to\s*=\s*11\s*,\s*spec\s*=\s*([A-Za-z0-9_.]+)::class\s*\)', db_txt)
        require(m_spec is not None, "NIA-10 AutoMigration(10,11) spec missing")
        if m_spec is None:
            raise AssertionError("unreachable")
        strict_eq(gt["auto_migration_spec"], m_spec.group(1), "NIA-10 auto_migration_spec")

        mig_txt = strip_c_comments((nia / mig_rel).read_text(encoding="utf-8"))
        m_decl = re.search(r'((?:@[A-Za-z0-9_.]+\([^;]*?\)\s*)+)class\s+Schema10to11\s*:\s*AutoMigrationSpec', mig_txt, flags=re.S)
        require(m_decl is not None, "NIA-10 Schema10to11 declaration missing")
        if m_decl is None:
            raise AssertionError("unreachable")
        # Extract contiguous annotation block immediately preceding Schema10to11 (split after any previous class end)
        ann_block = m_decl.group(1).split("AutoMigrationSpec")[-1]
        del_tables = sorted(re.findall(r'DeleteTable\(\s*tableName\s*=\s*"([^"]+)"', ann_block))
        del_cols = [{"table": m.group(1), "column": m.group(2)} for m in re.finditer(r'@DeleteColumn\(\s*tableName\s*=\s*"([^"]+)"\s*,\s*columnName\s*=\s*"([^"]+)"', ann_block)]
        strict_eq(gt["spec_deleted_tables"], del_tables, "NIA-10 spec_deleted_tables")
        strict_eq(gt["spec_deleted_columns"], del_cols, "NIA-10 spec_deleted_columns")
        schema_base = "core/database/schemas/com.google.samples.apps.nowinandroid.core.database.NiaDatabase"
        require_evidence_contains("NIA-10", gt, [f"{schema_base}/10.json", f"{schema_base}/11.json", db_rel, mig_rel])

    check("NIA-10", v_nia_10)

    # NIA-11
    def v_nia_11(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-11 certainty")
        found = []
        for m in nia_manifests:
            rel = str(m.relative_to(nia))
            mod_bf = m.parent.parent.parent / "build.gradle.kts"
            ns_match = re.search(r'namespace\s*=\s*"([^"]+)"', mod_bf.read_text(encoding="utf-8")) if mod_bf.exists() else None
            ns = ns_match.group(1) if ns_match else ""
            root = ET.parse(m).getroot()
            for el in root.iter("activity"):
                if el.attrib.get(f"{NS_ANDROID}exported") != "true":
                    continue
                name = el.attrib.get(f"{NS_ANDROID}name", "")
                fqn = f"{ns}{name}" if name.startswith(".") and ns else name
                filters = []
                is_launcher = False
                has_deep_link = False
                dl_scheme = None
                dl_host = None
                for inf in el.findall("intent-filter"):
                    actions = sorted(a.attrib.get(f"{NS_ANDROID}name", "") for a in inf.findall("action"))
                    cats = sorted(c.attrib.get(f"{NS_ANDROID}name", "") for c in inf.findall("category"))
                    datas = [dict((k.split("}")[-1], v) for k, v in d.attrib.items()) for d in inf.findall("data")]
                    filters.append({"actions": actions, "categories": cats, "data": datas})
                    if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                        is_launcher = True
                    if "android.intent.action.VIEW" in actions and "android.intent.category.DEFAULT" in cats and "android.intent.category.BROWSABLE" in cats and datas:
                        has_deep_link = True
                        for d in datas:
                            if "scheme" in d:
                                dl_scheme = d["scheme"]
                            if "host" in d:
                                dl_host = d["host"]
                entry: dict[str, Any] = {"manifest": rel, "name": name, "namespace_qualified_name": fqn, "is_launcher": is_launcher, "has_deep_link": has_deep_link}
                if has_deep_link:
                    entry["deep_link_scheme"] = dl_scheme
                    entry["deep_link_host"] = dl_host
                entry["intent_filters"] = filters
                found.append(entry)
        found_sorted = sorted(found, key=lambda x: (x["manifest"], x["name"]), reverse=True)
        strict_eq(gt["exported_activities"], found_sorted, "NIA-11 exported_activities")
        strict_eq(gt["count"], len(found_sorted), "NIA-11 count")
        require_evidence_contains("NIA-11", gt, [e["manifest"] for e in found_sorted])

    check("NIA-11", v_nia_11)

    # NIA-12
    def v_nia_12(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-12 certainty")
        non_act = []
        removed = []
        for m in nia_manifests:
            rel = str(m.relative_to(nia))
            root = ET.parse(m).getroot()
            for tag in ("service", "receiver", "provider"):
                for el in root.iter(tag):
                    ifs = el.findall("intent-filter")
                    if ifs:
                        non_act.append({"manifest": rel, "tag": tag, "name": el.attrib.get(f"{NS_ANDROID}name"), "exported": el.attrib.get(f"{NS_ANDROID}exported"), "actions": sorted(a.attrib.get(f"{NS_ANDROID}name", "") for inf in ifs for a in inf.findall("action"))})
            for el in root.iter():
                if el.attrib.get(f"{NS_TOOLS}node") == "remove":
                    removed.append({"manifest": rel, "tag": el.tag, "name": el.attrib.get(f"{NS_ANDROID}name")})
        strict_eq(gt["non_activity_intent_filter_components"], non_act, "NIA-12 non_activity")
        strict_eq(gt["tools_node_remove_elements"], removed, "NIA-12 tools:node=remove")
        strict_eq(gt["counts"], {"non_activity_intent_filter_components": len(non_act), "tools_node_remove_elements": len(removed)}, "NIA-12 counts")
        require_evidence_contains("NIA-12", gt, sorted({x["manifest"] for x in non_act} | {x["manifest"] for x in removed}))

    check("NIA-12", v_nia_12)

    # NIA-13 (exact applied plugin provenance!)
    def v_nia_13(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "NIA-13 certainty")
        strict_eq(gt["conditionality"], "convention_plugin_indirection", "NIA-13 conditionality")
        bf_rel = "feature/foryou/impl/build.gradle.kts"
        bf_txt = strip_c_comments((nia / bf_rel).read_text(encoding="utf-8"))
        applied = [info for alias, info in nia_conv_map.items() if f"alias(libs.plugins.{alias})" in bf_txt]
        strict_eq(len(applied), 1, "NIA-13 applied convention plugin count")
        plugin = applied[0]
        strict_eq(gt["convention_plugin_alias"], plugin["alias_toml"], "NIA-13 convention_plugin_alias")
        strict_eq(gt["convention_plugin_id"], plugin["plugin_id"], "NIA-13 convention_plugin_id")
        strict_eq(gt["convention_plugin_file"], plugin["file"], "NIA-13 convention_plugin_file")
        strict_eq(all(cfg == "implementation" for _, cfg in plugin["deps"]), True, "NIA-13 plugin dep cfg==implementation")

        explicit_main_edges = [(d, c) for s, d, c, o, _, _ in nia_edges if s == ":feature:foryou:impl" and o == "direct" and "test" not in c.lower()]
        strict_eq(sorted({c for _, c in explicit_main_edges}), ["implementation"], "NIA-13 explicit main cfg==implementation")
        explicit_main = sorted({d for d, _ in explicit_main_edges})
        by_test_cfg: dict[str, list[str]] = defaultdict(list)
        for s, d, c, o, _, _ in nia_edges:
            if s == ":feature:foryou:impl" and o == "direct" and "test" in c.lower():
                by_test_cfg[c].append(d)
        by_test_cfg_sorted = {k: sorted(set(v)) for k, v in sorted(by_test_cfg.items())}
        explicit_test = sorted({d for vals in by_test_cfg_sorted.values() for d in vals})
        conv_injected = sorted({tgt for tgt, _ in plugin["deps"]})
        strict_eq(gt["file_local_alone_is_complete"], len(conv_injected) == 0, "NIA-13 file_local_alone_is_complete")
        strict_eq(gt["explicit_main_project_deps"], explicit_main, "NIA-13 explicit_main")
        strict_eq(gt["explicit_test_project_deps_by_config"], by_test_cfg_sorted, "NIA-13 explicit_test_by_config")
        strict_eq(gt["explicit_test_project_deps"], explicit_test, "NIA-13 explicit_test")
        strict_eq(gt["convention_plugin_injected_project_deps"], conv_injected, "NIA-13 conv_injected")
        require_evidence_contains("NIA-13", gt, [bf_rel, "gradle/libs.versions.toml", "build-logic/convention/build.gradle.kts", plugin["file"]])

    check("NIA-13", v_nia_13)

    # NIA-14
    def v_nia_14(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "partial_or_uncertain", "NIA-14 certainty")
        strict_eq(gt["conditionality"], "flavor_split", "NIA-14 conditionality")
        raw_discovered = discover_nia_type_bindings(nia, nia_tracked, "NiaNetworkDataSource")
        strict_eq(all(b["component"] == "SingletonComponent" for b in raw_discovered), True, "NIA-14 component==SingletonComponent")
        discovered = [{k: b[k] for k in ("flavor", "implementation", "file", "line")} for b in raw_discovered]
        strict_eq(gt["flavor_bindings"], discovered, "NIA-14 discovered flavor_bindings")
        strict_eq(gt["has_single_unconditional_binding"], len(discovered) == 1 and discovered[0]["flavor"] == "main", "NIA-14 has_single_unconditional_binding")
        require_evidence_contains("NIA-14", gt, [b["file"] for b in discovered])

    check("NIA-14", v_nia_14)

    # --- Precompute Signal structures ---
    prod_cfgs_all = {"api", "implementation", "spinnerImplementation"}
    prod_cfgs_strict = {"api", "implementation"}
    sig_adj_all: dict[str, set[str]] = defaultdict(set)
    sig_adj_strict: dict[str, set[str]] = defaultdict(set)
    sig_fwd_strict: dict[str, list[tuple[str, str]]] = defaultdict(list)
    sig_rev_all: dict[str, list[tuple[str, str, str, str, int]]] = defaultdict(list)
    for s, d, c, o, rel, lineno in sig_edges:
        sig_adj_all[s].add(d)
        sig_rev_all[d].append((s, c, o, rel, lineno))
        if c in prod_cfgs_strict:
            sig_adj_strict[s].add(d)
            sig_fwd_strict[s].append((d, c))

    # SIG-01
    def v_sig_01(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-01 certainty")
        sccs_all = tarjan_sccs(sig_modules, sig_adj_all)
        sccs_strict = tarjan_sccs(sig_modules, sig_adj_strict)
        strict_eq(gt["sccs"], sccs_all, "SIG-01 sccs")
        scc_sets = [set(comp) for comp in sccs_all]
        cycle_edges = sorted(
            [
                {"from": s, "to": d, "configuration": c, "file": rel, "line": lineno}
                for s, d, c, _, rel, lineno in sig_edges
                if any(s in cs and d in cs for cs in scc_sets)
            ],
            key=lambda x: (x["from"], x["to"], x["configuration"]),
        )
        strict_eq(gt["cycle_edges"], cycle_edges, "SIG-01 cycle_edges")
        strict_eq(gt["exists_in_main_prod_subgraph"], len(sccs_strict) > 0, "SIG-01 exists_in_main_prod_subgraph")
        strict_eq(gt["is_cross_configuration"], len({e["configuration"] for e in cycle_edges}) > 1 and len(sccs_strict) == 0, "SIG-01 is_cross_configuration")
        require_evidence_contains("SIG-01", gt, sorted({e["file"] for e in cycle_edges}))

    check("SIG-01", v_sig_01)

    # SIG-02 (verify rename_file too!)
    def v_sig_02(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-02 certainty")
        strict_eq(sig_renames, {gt["original_path"]: gt["renamed_path"]}, "SIG-02 renames")
        strict_eq(gt["rename_file"], "settings.gradle.kts", "SIG-02 rename_file")
        s_lines = (sig / "settings.gradle.kts").read_text(encoding="utf-8").splitlines()
        rename_line = next(i + 1 for i, l in enumerate(s_lines) if 'project(":app").name = "Signal-Android"' in l)
        strict_eq(gt["rename_line"], rename_line, "SIG-02 rename_line")
        entries = []
        for mod in sorted(sig_modules):
            base = mod.lstrip(":").replace(":", "/")
            rel = f"{base}/build.gradle.kts" if f"{base}/build.gradle.kts" in sig_tracked else f"{base}/build.gradle"
            for lineno, line in enumerate((sig / rel).read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r'targetProjectPath\s*=\s*":Signal-Android"', strip_c_comments(line)):
                    entries.append({"module": mod, "file": rel, "line": lineno})
        strict_eq(gt["target_project_path_entries"], entries, "SIG-02 target_project_path_entries")
        strict_eq(gt["target_project_path_modules"], [e["module"] for e in entries], "SIG-02 target_project_path_modules")
        require_evidence_contains("SIG-02", gt, ["settings.gradle.kts"] + [e["file"] for e in entries])

    check("SIG-02", v_sig_02)

    # SIG-03
    def v_sig_03(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-03 certainty")
        groovy = sorted(m for m in sig_modules if f"{m.lstrip(':').replace(':', '/')}/build.gradle" in sig_tracked)
        strict_eq(gt["groovy_modules"], groovy, "SIG-03 groovy_modules")
        exp_map = {gm: sorted({d for s, d, _, o, _, _ in sig_edges if s == gm and o == "direct"}) for gm in groovy}
        strict_eq(gt["explicit_project_deps"], exp_map, "SIG-03 explicit_project_deps")
        conv_expected: dict[str, dict[str, str]] = {}
        plugin_files = []
        for gm in groovy:
            hits = [(o.removeprefix("convention:"), c, d) for s, d, c, o, _, _ in sig_edges if s == gm and o.startswith("convention:")]
            strict_eq(len(hits), 1, f"SIG-03 convention edge count for {gm}")
            pid, cfg, tgt = hits[0]
            conv_expected[gm] = {"plugin": pid, "configuration": cfg, "target": tgt, "adds": f"{cfg}({tgt})"}
            plugin_files.append(sig_conv_map[pid]["file"])
        strict_eq(gt["convention_plugin_deps"], conv_expected, "SIG-03 convention_plugin_deps")
        groovy_files = [f"{gm.lstrip(':').replace(':', '/')}/build.gradle" for gm in groovy]
        require_evidence_contains("SIG-03", gt, groovy_files + ["build-logic/plugins/build.gradle.kts"] + sorted(set(plugin_files)))

    check("SIG-03", v_sig_03)

    # SIG-04
    def v_sig_04(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-04 certainty")
        strict_eq(gt["allowed_configurations"], ["api", "implementation"], "SIG-04 allowed_configurations")
        paths = shortest_paths(sig_fwd_strict, ":demo:registration", ":lib:blurhash")
        require(len(paths) >= 1, "SIG-04 path exists")
        strict_eq(gt["is_unique_shortest_path"], len(paths) == 1, "SIG-04 uniqueness")
        strict_eq(gt["shortest_path"], paths[0], "SIG-04 shortest_path")
        strict_eq(gt["hop_count"], len(paths[0]), "SIG-04 hop_count")
        hop_files = [f"{h['from'].lstrip(':').replace(':', '/')}/build.gradle.kts" for h in paths[0]]
        require_evidence_contains("SIG-04", gt, hop_files)

    check("SIG-04", v_sig_04)

    # SIG-05
    def v_sig_05(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-05 certainty")
        strict_eq(gt["declared_include_alias"], sig_renames, "SIG-05 declared_include_alias")

        def eff(m: str) -> str:
            return sig_renames.get(m, m)

        direct_prod = sorted({eff(s) for s, c, _, _, _ in sig_rev_all[":core:database"] if c in prod_cfgs_all})
        direct_api = sorted({eff(s) for s, c, _, _, _ in sig_rev_all[":core:database"] if c == "api"})
        abi = {":core:database"}
        q: deque[str] = deque([":core:database"])
        while q:
            u = q.popleft()
            for s, c, _, _, _ in sig_rev_all[u]:
                if c == "api" and s not in abi:
                    abi.add(s)
                    q.append(s)
        comp = sorted({eff(s) for u in abi for s, c, _, _, _ in sig_rev_all[u] if c in prod_cfgs_all})
        rt_raw: set[str] = set()
        q = deque([":core:database"])
        while q:
            u = q.popleft()
            for s, c, _, _, _ in sig_rev_all[u]:
                if c in prod_cfgs_all and s not in rt_raw:
                    rt_raw.add(s)
                    q.append(s)
        rt = sorted(eff(x) for x in rt_raw)
        rt_only = sorted(set(rt) - set(comp))
        strict_eq(gt["canonical_sets"], {"direct_prod_dependents": direct_prod, "direct_api_dependents": direct_api, "prod_compile_impacted": comp, "prod_runtime_only_impacted": rt_only, "prod_runtime_impacted": rt}, "SIG-05 canonical_sets")
        strict_eq(gt["counts"], {"direct_prod": len(direct_prod), "direct_api": len(direct_api), "prod_compile": len(comp), "prod_runtime_only": len(rt_only), "prod_runtime_total": len(rt)}, "SIG-05 counts")
        require_evidence_contains("SIG-05", gt, ["settings.gradle.kts"] + sorted({rel for _, c, _, rel, _ in sig_rev_all[":core:database"] if c in prod_cfgs_all}))

    check("SIG-05", v_sig_05)

    # SIG-06 (NON-CIRCULAR: candidate URIs extracted from prompt itself!)
    def v_sig_06(t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-06 certainty")
        prompt_uris = re.findall(r'`((?:tsdevice|sgnl)://[^`]*)`', t["prompt"])
        require(len(prompt_uris) >= 4, "SIG-06 prompt must enumerate candidate URIs")
        strict_eq(gt["candidate_uris"], prompt_uris, "SIG-06 candidate_uris match prompt")
        root = ET.parse(sig / "app/src/main/AndroidManifest.xml").getroot()
        acts = [el for el in root.iter("activity") if el.attrib.get(f"{NS_ANDROID}name") == ".DeviceProvisioningActivity"]
        strict_eq(len(acts), 1, "SIG-06 activity count")
        act = acts[0]
        strict_eq(gt["activity"], ".DeviceProvisioningActivity", "SIG-06 activity")
        strict_eq(gt["exported"], act.attrib.get(f"{NS_ANDROID}exported"), "SIG-06 exported")
        filters = [{"actions": [a.attrib.get(f"{NS_ANDROID}name", "") for a in inf.findall("action")], "categories": [c.attrib.get(f"{NS_ANDROID}name", "") for c in inf.findall("category")], "data": [dict((k.split("}")[-1], v) for k, v in d.attrib.items()) for d in inf.findall("data")]} for inf in act.findall("intent-filter")]
        strict_eq(gt["intent_filters"], filters, "SIG-06 intent_filters")
        derived_matches = {uri: any(match_uri_against_filter(uri, flt) for flt in filters) for uri in prompt_uris}
        strict_eq(gt["candidate_uri_matches"], derived_matches, "SIG-06 candidate_uri_matches")
        ns = re.search(r'namespace\s*=\s*"([^"]+)"', (sig / "app/build.gradle.kts").read_text(encoding="utf-8"))
        require(ns is not None, "SIG-06 namespace missing")
        if ns is None:
            raise AssertionError("unreachable")
        strict_eq(gt["namespace_qualified_name"], f"{ns.group(1)}.DeviceProvisioningActivity", "SIG-06 fqn")
        require_evidence_contains("SIG-06", gt, ["app/src/main/AndroidManifest.xml"])

    check("SIG-06", v_sig_06)

    # SIG-07
    def v_sig_07(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-07 certainty")
        app_bf = strip_c_comments((sig / "app/build.gradle.kts").read_text(encoding="utf-8"))
        owners = re.findall(r'getByName\("([^"]+)"\)\s*\{[^}]*manifest\.srcFile\("[^"]*benchmarkShared/AndroidManifest\.xml"\)', app_bf, flags=re.S)
        strict_eq(gt["owning_source_sets"], owners, "SIG-07 owning_source_sets")
        standalone = bool(re.search(r'(?:create|register|getByName)\("benchmarkShared"\)', app_bf))
        strict_eq(gt["is_standalone_source_set_or_flavor"], standalone, "SIG-07 is_standalone_source_set_or_flavor")
        root = ET.parse(sig / "app/src/benchmarkShared/AndroidManifest.xml").getroot()
        comps = []
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for el in root.iter(tag):
                if el.attrib.get(f"{NS_ANDROID}exported") == "true":
                    actions = sorted(a.attrib.get(f"{NS_ANDROID}name", "") for inf in el.findall("intent-filter") for a in inf.findall("action"))
                    comps.append({"tag": tag, "name": el.attrib.get(f"{NS_ANDROID}name"), "actions": actions})
        strict_eq(gt["exported_components"], comps, "SIG-07 exported_components")
        strict_eq(gt["counts"], {"owning_source_sets": len(owners), "exported_components": len(comps)}, "SIG-07 counts")
        require_evidence_contains("SIG-07", gt, ["app/build.gradle.kts", "app/src/benchmarkShared/AndroidManifest.xml"])

    check("SIG-07", v_sig_07)

    # SIG-08
    def v_sig_08(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-08 certainty")
        aliases = []
        manifests = set()
        targets = set()
        exported_vals = set()
        for m in sig_manifests:
            rel = str(m.relative_to(sig))
            root = ET.parse(m).getroot()
            for el in root.iter("activity-alias"):
                manifests.add(rel)
                targets.add(el.attrib.get(f"{NS_ANDROID}targetActivity"))
                exported_vals.add(el.attrib.get(f"{NS_ANDROID}exported"))
                aliases.append(el.attrib.get(f"{NS_ANDROID}name"))
        strict_eq(manifests, {"app/src/main/AndroidManifest.xml"}, "SIG-08 manifest set")
        strict_eq(targets, {".MainActivity"}, "SIG-08 target set")
        strict_eq(exported_vals, {"true"}, "SIG-08 exported set")
        strict_eq(gt["manifest"], "app/src/main/AndroidManifest.xml", "SIG-08 manifest")
        strict_eq(gt["target_activity"], ".MainActivity", "SIG-08 target_activity")
        strict_eq(gt["exported"], "true", "SIG-08 exported")
        strict_eq(gt["aliases"], sorted(aliases), "SIG-08 aliases")
        strict_eq(gt["count"], len(aliases), "SIG-08 count")
        ns = re.search(r'namespace\s*=\s*"([^"]+)"', (sig / "app/build.gradle.kts").read_text(encoding="utf-8"))
        require(ns is not None, "SIG-08 namespace missing")
        if ns is None:
            raise AssertionError("unreachable")
        strict_eq(gt["namespace_qualified_target"], f"{ns.group(1)}.MainActivity", "SIG-08 fqn target")
        require_evidence_contains("SIG-08", gt, ["app/src/main/AndroidManifest.xml"])

    check("SIG-08", v_sig_08)

    # SIG-09
    def v_sig_09(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-09 certainty")
        removed = []
        active_job_info = False
        for m in sig_manifests:
            rel = str(m.relative_to(sig))
            root = ET.parse(m).getroot()
            for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                for el in root.iter(tag):
                    name = el.attrib.get(f"{NS_ANDROID}name", "")
                    if el.attrib.get(f"{NS_TOOLS}node") == "remove":
                        removed.append({"manifest": rel, "tag": tag, "name": name, "tools_node": "remove"})
                    elif "JobInfoSchedulerService" in name and el.attrib.get(f"{NS_ANDROID}exported") == "true":
                        active_job_info = True
        strict_eq(gt["removed_components"], removed, "SIG-09 removed_components")
        strict_eq(gt["count"], len(removed), "SIG-09 count")
        strict_eq(gt["job_info_scheduler_is_active_entrypoint"], active_job_info, "SIG-09 active entrypoint")
        require_evidence_contains("SIG-09", gt, sorted({r["manifest"] for r in removed}))

    check("SIG-09", v_sig_09)

    # SIG-10
    def v_sig_10(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-10 certainty")
        perms = []
        receivers = []
        providers = []
        for m in sig_manifests:
            rel = str(m.relative_to(sig))
            root = ET.parse(m).getroot()
            for el in root.iter("permission"):
                perms.append({"manifest": rel, "name": el.attrib.get(f"{NS_ANDROID}name"), "protection_level": el.attrib.get(f"{NS_ANDROID}protectionLevel")})
            for el in root.iter("receiver"):
                if el.attrib.get(f"{NS_ANDROID}exported") == "true" and el.attrib.get(f"{NS_TOOLS}node") != "remove":
                    receivers.append({"manifest": rel, "name": el.attrib.get(f"{NS_ANDROID}name")})
            for el in root.iter("provider"):
                if el.attrib.get(f"{NS_ANDROID}exported") == "true" and el.attrib.get(f"{NS_TOOLS}node") != "remove":
                    providers.append({"manifest": rel, "name": el.attrib.get(f"{NS_ANDROID}name")})
        receivers.sort(key=lambda x: (x["manifest"], x["name"]))
        strict_eq(gt["custom_permissions"], perms, "SIG-10 custom_permissions")
        strict_eq(gt["exported_receivers"], receivers, "SIG-10 exported_receivers")
        strict_eq(gt["exported_providers"], providers, "SIG-10 exported_providers")
        strict_eq(gt["counts"], {"custom_permissions": len(perms), "exported_receivers": len(receivers), "exported_providers": len(providers)}, "SIG-10 counts")
        require_evidence_contains("SIG-10", gt, sorted({p["manifest"] for p in perms} | {r["manifest"] for r in receivers}))

    check("SIG-10", v_sig_10)

    # SIG-11
    def v_sig_11(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "absent", "SIG-11 certainty")
        strict_eq(gt["absence_scope"], "Room @Database classes and exported Room schema JSON files", "SIG-11 absence_scope")
        room_schemas = []
        for p in sig_tracked:
            if p.endswith(".json") and "/schemas/" in f"/{p}":
                try:
                    parsed = json.loads((sig / p).read_text(encoding="utf-8"))
                    if isinstance(parsed, dict) and isinstance(parsed.get("database"), dict) and "entities" in parsed["database"]:
                        room_schemas.append(p)
                except json.JSONDecodeError:
                    pass
        room_db_files = []
        sqlcipher_dbs = []
        for p in sorted(sig_tracked):
            if not p.endswith((".kt", ".java")):
                continue
            txt = strip_c_comments((sig / p).read_text(encoding="utf-8"))
            if re.search(r'@Database\b', txt) and ("androidx.room" in txt or "RoomDatabase" in txt):
                room_db_files.append(p)
            if p.startswith("app/src/main/java/") and "import net.zetetic.database.sqlcipher.SQLiteOpenHelper" in txt and re.search(r':\s*SQLiteOpenHelper\s*\(|extends\s+SQLiteOpenHelper\b', txt):
                sqlcipher_dbs.append(p)
        strict_eq(gt["room_schema_json_count"], len(room_schemas), "SIG-11 room_schema_json_count")
        strict_eq(gt["room_database_count"], len(room_db_files), "SIG-11 room_database_count")
        strict_eq(gt["actual_persistence"], "net.zetetic.database.sqlcipher.SQLiteOpenHelper", "SIG-11 actual_persistence")
        strict_eq(gt["example_db_files"], sorted(sqlcipher_dbs), "SIG-11 example_db_files")
        require(any(p in sqlcipher_dbs for p in gt["evidence_paths"]), "SIG-11 evidence must cite SQLCipher DB class")

    check("SIG-11", v_sig_11)

    # SIG-12 (require actual @Inject annotation usage, not just import!)
    def v_sig_12(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "absent", "SIG-12 certainty")
        strict_eq(gt["absence_scope"], "Hilt (dagger.hilt) and Koin (org.koin) DI modules and bindings", "SIG-12 absence_scope")
        hilt_files = []
        koin_files = []
        javax_files = []
        for p in sorted(sig_tracked):
            if not p.endswith((".kt", ".java")):
                continue
            txt = strip_c_comments((sig / p).read_text(encoding="utf-8"))
            if re.search(r'\bdagger\.hilt\b', txt):
                hilt_files.append(p)
            if re.search(r'\borg\.koin\b', txt):
                koin_files.append(p)
            if re.search(r'\bimport\s+javax\.inject\.Inject\b', txt) and re.search(r'@Inject\b', txt):
                javax_files.append(p)
        strict_eq(gt["hilt_file_count"], len(hilt_files), "SIG-12 hilt_file_count")
        strict_eq(gt["koin_file_count"], len(koin_files), "SIG-12 koin_file_count")
        strict_eq(gt["javax_inject_build_logic_files"], sorted(javax_files), "SIG-12 javax_inject_build_logic_files")
        require_evidence_contains("SIG-12", gt, sorted(javax_files))

    check("SIG-12", v_sig_12)

    # SIG-13
    def v_sig_13(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "exact", "SIG-13 certainty")
        root_settings = strip_c_comments((sig / "settings.gradle.kts").read_text(encoding="utf-8"))
        included = bool(re.search(r'include(?:Build)?\([^)]*wire-handler', root_settings))
        strict_eq(gt["included_in_root_settings"], included, "SIG-13 included_in_root_settings")
        strict_eq(gt["root_inclusion_absent"], not included, "SIG-13 root_inclusion_absent")
        wh_files = sorted(p for p in sig_tracked if p.endswith("wire-handler/settings.gradle.kts"))
        strict_eq(wh_files, [gt["standalone_settings_file"]], "SIG-13 standalone_settings_file")
        wh_txt = strip_c_comments((sig / wh_files[0]).read_text(encoding="utf-8"))
        m_name = re.search(r'rootProject\.name\s*=\s*"([^"]+)"', wh_txt)
        require(m_name is not None, "SIG-13 wire-handler rootProject.name missing")
        if m_name is None:
            raise AssertionError("unreachable")
        strict_eq(gt["standalone_root_name"], m_name.group(1), "SIG-13 standalone_root_name")
        incs = sorted(re.findall(r'include\("([^"]+)"\)', wh_txt))
        strict_eq(gt["standalone_includes"], incs, "SIG-13 standalone_includes")
        require_evidence_contains("SIG-13", gt, ["settings.gradle.kts", wh_files[0]])

    check("SIG-13", v_sig_13)

    # SIG-14 (strict fallback == null + independently brace-balanced nested blocks!)
    def v_sig_14(_t: dict[str, Any], gt: dict[str, Any]) -> None:
        strict_eq(gt["expected_certainty"], "partial_or_uncertain", "SIG-14 certainty")
        strict_eq(gt["conditionality"], "conditional_include_build", "SIG-14 conditionality")
        raw_text = (sig / "settings.gradle.kts").read_text(encoding="utf-8")
        cleaned = _strip_comments_preserve_lines(raw_text)
        m_val = re.search(
            r'val\s+libsignalClientPath\s*=\s*if\s*\(\s*extra\.has\("libsignalClientPath"\)\s*\)\s*extra\.get\("libsignalClientPath"\)\s*else\s+null(?=\s+if\s*\(\s*libsignalClientPath\s+is\s+String\s*\)\s*\{)',
            cleaned,
        )
        require(m_val is not None, "SIG-14 property init must evaluate to null when absent")
        if m_val is None:
            raise AssertionError("unreachable")
        m_if = re.search(r'if\s*\(\s*libsignalClientPath\s+is\s+String\s*\)\s*\{', cleaned[m_val.end() :])
        require(m_if is not None, "SIG-14 `if (libsignalClientPath is String)` guard missing")
        if m_if is None:
            raise AssertionError("unreachable")
        if_brace_idx = m_val.end() + m_if.end() - 1
        if_body, if_end_idx = _extract_balanced_brace_block(cleaned, if_brace_idx)

        m_ib = re.search(r'includeBuild\(\s*rootDir\.resolve\(libsignalClientPath\s*\+\s*"([^"]+)"\)\s*\)\s*\{', if_body)
        require(m_ib is not None, "SIG-14 includeBuild(rootDir.resolve(...)) block missing")
        if m_ib is None:
            raise AssertionError("unreachable")
        suffix = m_ib.group(1)
        ib_body, _ = _extract_balanced_brace_block(if_body, m_ib.end() - 1)
        m_name = re.search(r'name\s*=\s*"([^"]+)"', ib_body)
        m_ds = re.search(r'dependencySubstitution\s*\{', ib_body)
        require(m_name is not None and m_ds is not None, "SIG-14 includeBuild name or dependencySubstitution missing")
        if m_name is None or m_ds is None:
            raise AssertionError("unreachable")
        ds_body, _ = _extract_balanced_brace_block(ib_body, m_ds.end() - 1)
        subs = sorted(
            [{"module": m.group(1), "project": m.group(2)} for m in re.finditer(r'substitute\(module\("([^"]+)"\)\)\.using\(project\("([^"]+)"\)\)', ds_body)],
            key=lambda x: x["module"],
        )
        start_line = cleaned[: m_val.start()].count("\n") + 1
        end_line = cleaned[: if_end_idx + 1].count("\n") + 1
        strict_eq(gt["file"], "settings.gradle.kts", "SIG-14 file")
        strict_eq(gt["start_line"], start_line, "SIG-14 start_line")
        strict_eq(gt["end_line"], end_line, "SIG-14 end_line")
        strict_eq(gt["property_name"], "libsignalClientPath", "SIG-14 property_name")
        strict_eq(gt["path_suffix"], suffix, "SIG-14 path_suffix")
        strict_eq(gt["include_build_name"], m_name.group(1), "SIG-14 include_build_name")
        strict_eq(gt["substitutions"], subs, "SIG-14 substitutions")
        strict_eq(gt["guaranteed_external_only"], len(subs) == 0, "SIG-14 guaranteed_external_only")
        require_evidence_contains("SIG-14", gt, ["settings.gradle.kts"])

    check("SIG-14", v_sig_14)

    strict_eq(len(verified), 28, "verified task count")
    tree_state = "DIRTY (--allow-dirty override)" if args.allow_dirty else "pinned clean"
    print(f"\nVERIFIED {len(verified)}/28 tasks' structured ground truth from {tree_state} git-tracked raw sources (0 errors).")
    print("Note: prose fields (required_facts, forbidden_claims) are type/non-emptiness checked; semantic fidelity is human-reviewed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
