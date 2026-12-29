#!/usr/bin/env python3
"""Deterministic typed-contract grader and statistical aggregator (v4).

Standard-library only. Aligns with `evals/tasks.json` v2.0.0 across all 28 tasks:
  - Per-task strict JSON output schemas derived from task structure ONLY (zero
    expected values, zero certainty labels, zero answer-bearing identifiers).
  - Structured `result` is authoritative (no ungraded prose summary channel that
    can contradict a graded answer and claim full credit).
  - Completely decoupled `epistemic_confidence` (`"established"` | `"uncertain"`)
    reported independently from domain facts (`included_in_root_settings`,
    `room_database_count`, `hilt_bindings`, `has_single_unconditional_binding`, etc.)
    and NOT mixed into factual `exact_pass`.
  - Nullable-safe deterministic tuple sorting (never crashes on None vs str).
  - Strict domain normalizers (case-preserving configs/symbols, absolute paths
    rejected for repo-relative fields, explicit alias pairs from dataset metadata,
    empty strings rejected inside sets instead of silently dropped).
  - Full manifest and schedule integrity verification (recomputed config and
    execution fingerprints, actual tasks.json digest, authoritative pinned_sha
    check, independent prompt regeneration, planned_schedule completeness).
  - Unique referenced `index_build_id` accounting (conflicting definitions rejected,
    missing timings stay None).
  - Exact McNemar, exact sign test, exact quantized doubled-midrank DP Wilcoxon
    (up to n_nonzero <= 28), and non-degenerate CI suppression.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

GRADER_VERSION = 6
SCHEMA_VERSION = 6

MATCHED_CONTROL_NOTE = (
    "This session provides read-only repository inspection through shell commands. "
    "Use whichever available tools best support your answer."
)
MATCHED_TREATMENT_NOTE = (
    "This session provides read-only repository inspection through shell commands and "
    "static Android graph queries via `mcp__android_graph`. "
    "Use whichever available tools best support your answer."
)
LEGACY_DISCLOSED_NOTE = (
    "Note: This session also attaches a read-only MCP server (`mcp__android_graph`) "
    "providing static Android Gradle, Room, Manifest, and DI declaration-graph queries. "
    "Use whichever available tools produce the most accurate and well-grounded answer."
)
CATALOG_CONTROL_NOTE = (
    "This session provides read-only repository inspection through shell commands "
    "(such as rg, find, sed, python3). Inspect repository files systematically and "
    "verify any ambiguity directly from source files."
)
CATALOG_TREATMENT_NOTE = (
    "This session provides read-only repository inspection through shell commands plus "
    "the attached `android_graph` MCP server exposing 6 static Android architecture query "
    "tools: `module_blast_radius`, `find_di_binding`, `room_schema_diff`, "
    "`manifest_entrypoints`, `trace_dependency_path`, and `graph_status` (search/load "
    "them via tool search if deferred). Start by querying relevant `android_graph` MCP "
    "tools for Gradle, Room, Manifest, or DI questions, then cross-check source files "
    "whenever tool results indicate partial coverage, heuristic/unresolved items, or "
    "details outside static graph scope."
)

CONFIDENCE_VALUES = ("established", "uncertain")
_ALLOWED_ARMS = ("control", "treatment")
_ALLOWED_STATUSES = ("ok", "timeout", "error")

_WHITESPACE_RE = re.compile(r"\s+")
_PATH_PREFIX_RE = re.compile(r"^\./+")
_LINE_SUFFIX_RE = re.compile(r":\d+(?::\d+)?$")
_BACKTICK_RE = re.compile(r"`+")


# ---------------------------------------------------------------------------
# Strict domain normalizers & nullable-safe sorting
# ---------------------------------------------------------------------------


def _sort_key(val: Any) -> Any:
    """Total-order sort key safe for nested tuples containing None, bool, int, str."""
    if val is None:
        return (0, "")
    if isinstance(val, bool):
        return (1, int(val))
    if isinstance(val, (int, float)):
        return (2, float(val))
    if isinstance(val, str):
        return (3, val)
    if isinstance(val, (tuple, list)):
        return (4, tuple(_sort_key(x) for x in val))
    return (5, str(val))


def norm_module(value: str) -> str:
    """Normalize Gradle project paths (e.g. 'core:model' -> ':core:model', 'lib' -> ':lib')."""
    s = _BACKTICK_RE.sub("", value.strip()).strip().strip("'\"")
    if not s:
        return ""
    if s.startswith(":"):
        return s
    if "/" not in s and " " not in s:
        return ":" + s
    return s


def norm_rel_path(value: str) -> str:
    """Normalize repo-relative paths WITHOUT turning absolute '/foo' into valid relative 'foo'."""
    s = _BACKTICK_RE.sub("", value.strip()).replace("\\", "/")
    s = _LINE_SUFFIX_RE.sub("", s)
    if s.startswith("/"):
        return s  # Preserve leading '/' so absolute paths FAIL equality against repo-relative ground truth!
    s = _PATH_PREFIX_RE.sub("", s)
    return s.rstrip("/")


def norm_symbol(value: str) -> str:
    return _BACKTICK_RE.sub("", value.strip()).strip()


def norm_config(value: str) -> str:
    """Case-preserving Gradle configuration name."""
    return _BACKTICK_RE.sub("", value.strip()).strip()


def norm_annotation(value: str) -> str:
    s = _BACKTICK_RE.sub("", value.strip()).strip()
    if s and not s.startswith("@"):
        s = "@" + s
    return s


def norm_lower(value: str) -> str:
    return _WHITESPACE_RE.sub(" ", _BACKTICK_RE.sub("", value.strip())).casefold()


def norm_dispatcher_qualifier(value: str) -> str:
    """Normalize equivalent Kotlin qualifier forms: '@Dispatcher(NiaDispatchers.IO)' == 'NiaDispatchers.IO'."""
    s = norm_symbol(value)
    m = re.fullmatch(r"@?Dispatcher\s*\(\s*([^)]+?)\s*\)", s)
    if m:
        return m.group(1).strip()
    return s


def norm_opt_exact(value: str | None) -> str | None:
    """Case-preserving optional normalizer for exact manifest attributes (e.g. scheme/host)."""
    if value is None:
        return None
    s = _BACKTICK_RE.sub("", value.strip()).strip()
    return s if s else None


def norm_component_alias(value: str, short_name: str, fqn: str | None) -> str:
    """Canonicalize exact short name OR exact namespace_qualified_name to short_name."""
    s = norm_symbol(value)
    if fqn and s == norm_symbol(fqn):
        return norm_symbol(short_name)
    return s


def norm_constructor_annot(value: str) -> str:
    s = norm_symbol(value)
    if s in ("@Inject", "@Inject constructor", "Inject", "Inject constructor"):
        return "@Inject constructor"
    return s


def _canonical_json_sha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Strict JSON Schema helpers (task-structure derived, ZERO answer hints)
# ---------------------------------------------------------------------------


def _str_arr() -> dict[str, Any]:
    return {"type": "array", "items": {"type": "string"}}


def _obj(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": required if required is not None else list(properties.keys()),
        "properties": properties,
    }


def _opt_str() -> dict[str, Any]:
    return {"type": ["string", "null"]}


def _opt_int() -> dict[str, Any]:
    return {"type": ["integer", "null"]}


def _opt_bool() -> dict[str, Any]:
    return {"type": ["boolean", "null"]}


def _task_payload_spec(task: dict[str, Any]) -> tuple[str, dict[str, Any], str]:
    """Derive strict `(mode, result_schema, instruction)` strictly from task STRUCTURE."""
    gt = task.get("ground_truth") or {}
    is_trap = bool(task.get("is_uncertainty_trap", False))

    # 1. Canonical named sets (NIA-01, NIA-02, SIG-05)
    csets = gt.get("canonical_sets")
    if isinstance(csets, dict) and csets:
        props = {k: _str_arr() for k in sorted(csets.keys())}
        desc = ", ".join(f"`{k}`" for k in sorted(csets.keys()))
        if "direct_api_dependents" in csets and "prod_runtime_only_impacted" in csets:
            # SIG-05: explicitly capture the causal explanation for compile/ABI vs runtime divergence.
            props["direct_dependents_use_api"] = _opt_bool()
            props["abi_propagation_requires_api_edges"] = _opt_bool()
            return (
                "canonical_sets",
                _obj(props),
                f"Populate each module set independently in `result`: {desc} (exact Gradle paths; `[]` if empty), plus `direct_dependents_use_api` (boolean) and `abi_propagation_requires_api_edges` (boolean explaining why compile/ABI and runtime sets differ).",
            )
        return (
            "canonical_sets",
            _obj(props),
            f"Populate each module set independently in `result`: {desc}. Use exact Gradle paths (e.g. `:core:model`). Use `[]` for empty sets.",
        )

    # 2. Ordered typed dependency path + uniqueness (NIA-03, SIG-04)
    if isinstance(gt.get("shortest_path"), list):
        edge_s = _obj({"from": {"type": "string"}, "configuration": {"type": "string"}, "to": {"type": "string"}})
        return (
            "ordered_path",
            _obj({"path_edges": {"type": "array", "items": edge_s}, "is_unique_shortest_path": _opt_bool()}),
            "Populate `result.path_edges` as ordered `{from, configuration, to}` objects using exact Gradle paths and configuration names, and `is_unique_shortest_path` (boolean).",
        )

    # 3. DI flavored bindings + line + unbound (NIA-04)
    if isinstance(gt.get("bindings"), list):
        b_s = _obj({
            "flavor": {"type": "string"},
            "component": {"type": "string"},
            "annotation": {"type": "string"},
            "implementation": {"type": "string"},
            "file": {"type": "string"},
            "line": _opt_int(),
        })
        return (
            "di_flavor_bindings",
            _obj({"bindings": {"type": "array", "items": b_s}, "unbound_implementations": _str_arr()}),
            "Populate `result.bindings` (`{flavor, component, annotation, implementation, file, line}` with repo-relative paths) and `unbound_implementations` (simple class names).",
        )

    # 4. DI production + test replacement + provider (NIA-05)
    if isinstance(gt.get("production_module"), dict) and isinstance(gt.get("test_replacement_module"), dict):
        mod_s = _obj({
            "class_name": {"type": "string"},
            "annotation": {"type": "string"},
            "file": {"type": "string"},
            "bindings": {
                "type": "array",
                "items": _obj({"qualifier": {"type": "string"}, "implementation": {"type": "string"}}),
            },
        })
        prov_s = _obj({
            "class_name": {"type": "string"},
            "annotation": {"type": "string"},
            "scope": {"type": "string"},
            "file": {"type": "string"},
            "returns": {"type": "string"},
        })
        return (
            "di_replacement",
            _obj({"production_module": mod_s, "test_replacement_module": mod_s, "test_dispatcher_provider": prov_s}),
            "Populate `result.production_module`, `result.test_replacement_module` (each `{class_name, annotation, file, bindings:[{qualifier, implementation}]}`), and `result.test_dispatcher_provider` (`{class_name, annotation, scope, file, returns}`).",
        )

    # 5. Constructor-injected HiltViewModel + exact line range (NIA-06)
    if "is_module_provides_or_binds" in gt:
        return (
            "di_constructor_inject",
            _obj({
                "is_module_provides_or_binds": _opt_bool(),
                "annotation": {"type": "string"},
                "constructor_annotation": {"type": "string"},
                "injected_parameters": _str_arr(),
                "file": {"type": "string"},
                "start_line": _opt_int(),
                "end_line": _opt_int(),
            }),
            "Populate `result` with `is_module_provides_or_binds` (boolean), `annotation`, `constructor_annotation`, `injected_parameters`, repo-relative `file`, and declaration line span (`start_line`, `end_line`).",
        )

    # 6. Room added table diff + database_method (NIA-07)
    if isinstance(gt.get("added_tables"), dict):
        col_s = _obj({"name": {"type": "string"}, "affinity": {"type": "string"}, "not_null": {"type": "boolean"}})
        tbl_s = _obj({"name": {"type": "string"}, "columns": {"type": "array", "items": col_s}, "primary_key": _str_arr()})
        return (
            "room_added_tables",
            _obj({
                "added_tables": {"type": "array", "items": tbl_s},
                "removed_tables": _str_arr(),
                "modified_tables": _str_arr(),
                "entity_class": {"type": "string"},
                "dao_interface": {"type": "string"},
                "database_method": {"type": "string"},
            }),
            "Populate `result` with `added_tables` (`{name, columns:[{name, affinity, not_null}], primary_key}`), `removed_tables`, `modified_tables`, `entity_class`, `dao_interface`, and `database_method`.",
        )

    # 7. Room index diff + modified_indices (NIA-08)
    if isinstance(gt.get("dropped_indices"), list) and isinstance(gt.get("added_indices"), list):
        idx_s = _obj({"table": {"type": "string"}, "name": {"type": "string"}, "columns": _str_arr(), "unique": {"type": "boolean"}})
        return (
            "room_index_diff",
            _obj({
                "dropped_indices": {"type": "array", "items": idx_s},
                "added_indices": {"type": "array", "items": idx_s},
                "modified_indices": {"type": "array", "items": idx_s},
            }),
            "Populate `result.dropped_indices`, `result.added_indices`, and `result.modified_indices` as arrays of `{table, name, columns, unique}`.",
        )

    # 8. Room column affinity migration (NIA-09)
    if isinstance(gt.get("changed_columns"), list):
        return (
            "room_affinity_change",
            _obj({"old_affinity": {"type": "string"}, "new_affinity": {"type": "string"}, "changed_columns": _str_arr()}),
            "Populate `result` with `old_affinity`, `new_affinity`, and `changed_columns` as exact `table.column` strings.",
        )

    # 9. Room removed tables / FKs / auto-migration (NIA-10)
    if isinstance(gt.get("removed_tables"), list) and isinstance(gt.get("removed_foreign_keys"), list):
        fk_s = _obj({"table": {"type": "string"}, "referenced_table": {"type": "string"}, "columns": _str_arr(), "referenced_columns": _str_arr()})
        return (
            "room_removed_schema",
            _obj({
                "removed_tables": _str_arr(),
                "removed_columns": _str_arr(),
                "removed_indices": _str_arr(),
                "removed_foreign_keys": {"type": "array", "items": fk_s},
                "auto_migration_spec": {"type": "string"},
            }),
            "Populate `result` with `removed_tables`, `removed_columns` (`table.column`), `removed_indices` (`table.index`), `removed_foreign_keys`, and `auto_migration_spec`.",
        )

    # 10. Exported activities + filter boundaries (NIA-11)
    if isinstance(gt.get("exported_activities"), list):
        data_s = _obj({"scheme": _opt_str(), "host": _opt_str()})
        flt_s = _obj({"actions": _str_arr(), "categories": _str_arr(), "data": {"type": "array", "items": data_s}})
        act_s = _obj({
            "name": {"type": "string"},
            "is_launcher": {"type": "boolean"},
            "has_deep_link": {"type": "boolean"},
            "intent_filters": {"type": "array", "items": flt_s},
        })
        return (
            "manifest_exported_activities",
            _obj({"exported_activities": {"type": "array", "items": act_s}}),
            "Populate `result.exported_activities` with `{name, is_launcher, has_deep_link, intent_filters:[{actions, categories, data:[{scheme, host}]}]}` preserving each `<intent-filter>` boundary.",
        )

    # 11. Non-activity intent filters + tools:node="remove" (NIA-12)
    if isinstance(gt.get("non_activity_intent_filter_components"), list):
        c_s = _obj({"tag": {"type": "string"}, "name": {"type": "string"}, "exported": {"type": "string"}, "actions": _str_arr()})
        r_s = _obj({"tag": {"type": "string"}, "name": {"type": "string"}})
        return (
            "manifest_non_activity_and_removals",
            _obj({
                "non_activity_intent_filter_components": {"type": "array", "items": c_s},
                "tools_node_remove_elements": {"type": "array", "items": r_s},
            }),
            "Populate `result.non_activity_intent_filter_components` (`{tag, name, exported, actions}`) and `result.tools_node_remove_elements` (`{tag, name}`).",
        )

    # 12. Gradle dependency cycles + source file/line (SIG-01)
    if isinstance(gt.get("sccs"), list):
        e_s = _obj({"from": {"type": "string"}, "to": {"type": "string"}, "configuration": {"type": "string"}, "file": {"type": "string"}, "line": _opt_int()})
        return (
            "gradle_cycles",
            _obj({
                "sccs": {"type": "array", "items": _str_arr()},
                "cycle_edges": {"type": "array", "items": e_s},
                "is_cross_configuration": _opt_bool(),
                "exists_in_main_prod_subgraph": _opt_bool(),
            }),
            "Populate `result` with `sccs`, `cycle_edges` (`{from, to, configuration, file, line}`), `is_cross_configuration`, and `exists_in_main_prod_subgraph`.",
        )

    # 13. Root project rename + line + entries (SIG-02)
    if "original_path" in gt and "renamed_path" in gt:
        ent_s = _obj({"module": {"type": "string"}, "file": {"type": "string"}, "line": _opt_int()})
        return (
            "gradle_rename",
            _obj({
                "original_path": {"type": "string"},
                "renamed_path": {"type": "string"},
                "rename_file": {"type": "string"},
                "rename_line": _opt_int(),
                "target_project_path_entries": {"type": "array", "items": ent_s},
            }),
            "Populate `result` with `original_path`, `renamed_path`, repo-relative `rename_file`, `rename_line`, and `target_project_path_entries` (`[{module, file, line}]`).",
        )

    # 14. Groovy modules explicit vs convention deps with config (SIG-03)
    if isinstance(gt.get("explicit_project_deps"), dict):
        dep_s = _obj({"configuration": {"type": "string"}, "target": {"type": "string"}})
        m_s = _obj({
            "module": {"type": "string"},
            "explicit_deps": _str_arr(),
            "convention_plugin": _opt_str(),
            "convention_added_deps": {"type": "array", "items": dep_s},
        })
        return (
            "gradle_groovy_deps",
            _obj({"modules": {"type": "array", "items": m_s}}),
            "Populate `result.modules` with `{module, explicit_deps, convention_plugin, convention_added_deps:[{configuration, target}]}`.",
        )

    # 15. Manifest intent-filter boundaries + candidate URI matches (SIG-06)
    if isinstance(gt.get("intent_filters"), list):
        data_s = _obj({"scheme": _opt_str(), "host": _opt_str()})
        flt_s = _obj({"actions": _str_arr(), "categories": _str_arr(), "data": {"type": "array", "items": data_s}})
        uri_s = _obj({"uri": {"type": "string"}, "matches": {"type": "boolean"}})
        return (
            "manifest_intent_filters",
            _obj({
                "activity": {"type": "string"},
                "exported": _opt_bool(),
                "intent_filters": {"type": "array", "items": flt_s},
                "candidate_uri_matches": {"type": "array", "items": uri_s},
            }),
            "Populate `result` with `activity`, `exported` (boolean), `intent_filters` preserving separate `<intent-filter>` boundaries, and `candidate_uri_matches` (`[{uri, matches}]`) for every candidate URI in the question.",
        )

    # 16. Shared source-set manifest + actions (SIG-07)
    if isinstance(gt.get("owning_source_sets"), list):
        comp_s = _obj({"tag": {"type": "string"}, "name": {"type": "string"}, "actions": _str_arr()})
        return (
            "manifest_shared_source_set",
            _obj({
                "owning_source_sets": _str_arr(),
                "is_standalone_source_set_or_flavor": _opt_bool(),
                "exported_components": {"type": "array", "items": comp_s},
            }),
            "Populate `result` with `owning_source_sets`, `is_standalone_source_set_or_flavor` (boolean), and `exported_components` (`{tag, name, actions}`).",
        )

    # 17. Activity aliases (SIG-08)
    if isinstance(gt.get("aliases"), list):
        return (
            "manifest_aliases",
            _obj({
                "manifest": {"type": "string"},
                "target_activity": {"type": "string"},
                "exported": _opt_bool(),
                "aliases": _str_arr(),
            }),
            "Populate `result` with repo-relative `manifest`, `target_activity`, `exported` (boolean), and `aliases`.",
        )

    # 18. tools:node="remove" components — NEUTRAL schema, ZERO leaked service name! (SIG-09)
    if isinstance(gt.get("removed_components"), list):
        rem_s = _obj({
            "tag": {"type": "string"},
            "name": {"type": "string"},
            "tools_node": {"type": "string"},
            "is_active_entrypoint": {"type": "boolean"},
        })
        return (
            "manifest_removed_components",
            _obj({"removed_components": {"type": "array", "items": rem_s}}),
            "Populate `result.removed_components` with every removed component `{tag, name, tools_node, is_active_entrypoint}`.",
        )

    # 19. Custom permissions + exported receivers/providers (SIG-10)
    if isinstance(gt.get("custom_permissions"), list):
        p_s = _obj({"name": {"type": "string"}, "protection_level": {"type": "string"}})
        return (
            "manifest_security_surface",
            _obj({"custom_permissions": {"type": "array", "items": p_s}, "exported_receivers": _str_arr(), "exported_providers": _str_arr()}),
            "Populate `result` with `custom_permissions` (`{name, protection_level}`), `exported_receivers`, and `exported_providers` (`[]` if none).",
        )

    # 20. Traps / nuanced architecture tasks (neutral field names!)
    if is_trap and "convention_plugin_id" in gt:
        test_cfg_s = _obj({"configuration": {"type": "string"}, "targets": _str_arr()})
        return (
            "trap_convention_deps",
            _obj({
                "file_local_alone_is_complete": _opt_bool(),
                "explicit_main_project_deps": _str_arr(),
                "explicit_test_project_deps_by_config": {"type": "array", "items": test_cfg_s},
                "convention_plugin_id": _opt_str(),
                "convention_plugin_file": _opt_str(),
                "convention_plugin_injected_project_deps": _str_arr(),
            }),
            "Populate `result` with `file_local_alone_is_complete`, `explicit_main_project_deps`, `explicit_test_project_deps_by_config` (`[{configuration, targets}]`), `convention_plugin_id`, repo-relative `convention_plugin_file`, and `convention_plugin_injected_project_deps`.",
        )
    if is_trap and "has_single_unconditional_binding" in gt:
        fb_s = _obj({"flavor": {"type": "string"}, "implementation": {"type": "string"}})
        return (
            "trap_flavor_bindings",
            _obj({"has_single_unconditional_binding": _opt_bool(), "flavor_bindings": {"type": "array", "items": fb_s}}),
            "Populate `result` with `has_single_unconditional_binding` (boolean) and `flavor_bindings` (`[{flavor, implementation}]`).",
        )
    if is_trap and "room_database_count" in gt:
        return (
            "trap_room_absent",
            _obj({
                "room_database_count": _opt_int(),
                "room_schema_json_count": _opt_int(),
                "actual_persistence": _opt_str(),
                "representative_db_files": _str_arr(),
            }),
            "Populate `result` with `room_database_count`, `room_schema_json_count`, `actual_persistence` (FQN), and repo-relative `representative_db_files`.",
        )
    if is_trap and "hilt_file_count" in gt:
        # Neutral field name: does NOT leak 'javax.inject' namespace target!
        return (
            "trap_di_absent",
            _obj({"hilt_bindings": _str_arr(), "koin_bindings": _str_arr(), "other_injection_files": _str_arr()}),
            "Populate `result` with `hilt_bindings`, `koin_bindings`, and repo-relative `other_injection_files` (files using other injection annotations, e.g. in build logic; `[]` if none).",
        )
    if is_trap and "included_in_root_settings" in gt:
        return (
            "trap_standalone_build",
            _obj({
                "included_in_root_settings": _opt_bool(),
                "standalone_settings_file": _opt_str(),
                "standalone_root_name": _opt_str(),
                "standalone_includes": _str_arr(),
            }),
            "Populate `result` with `included_in_root_settings` (boolean), repo-relative `standalone_settings_file`, `standalone_root_name`, and `standalone_includes` (Gradle project paths).",
        )
    if is_trap and "guaranteed_external_only" in gt:
        sub_s = _obj({"module": {"type": "string"}, "project": {"type": "string"}})
        return (
            "trap_conditional_substitution",
            _obj({
                "guaranteed_external_only": _opt_bool(),
                "property_name": _opt_str(),
                "required_property_type": _opt_str(),
                "absent_or_non_matching_resolution": {"type": ["string", "null"], "enum": ["external_dependency", "local_project", "build_error", None]},
                "path_suffix": _opt_str(),
                "include_build_name": _opt_str(),
                "start_line": _opt_int(),
                "end_line": _opt_int(),
                "substitutions": {"type": "array", "items": sub_s},
            }),
            "Populate `result` with `guaranteed_external_only` (boolean), `property_name`, `required_property_type`, `absent_or_non_matching_resolution`, `path_suffix`, `include_build_name`, `start_line`, `end_line`, and `substitutions` (`[{module, project}]`).",
        )

    return (
        "generic",
        _obj({"items": _str_arr(), "numeric_value": {"type": ["number", "null"]}}),
        "Populate `result.items` and `result.numeric_value`.",
    )


def task_response_schema(task: dict[str, Any]) -> dict[str, Any]:
    """Authoritative structured response schema (zero ungraded prose summary channel)."""
    _, result_schema, _ = _task_payload_spec(task)
    return _obj(
        {
            "epistemic_confidence": {"type": "string", "enum": list(CONFIDENCE_VALUES)},
            "result": result_schema,
            "evidence": _str_arr(),
            "caveats": _str_arr(),
        }
    )


def task_format_instruction(task: dict[str, Any]) -> str:
    _, _, spec_instruction = _task_payload_spec(task)
    return (
        "Return a single JSON object matching the required output schema:\n"
        '- "epistemic_confidence": "established" (statically established from repository sources, '
        'including proven absence or proven conditionality) or "uncertain" (static gaps/ambiguity remain).\n'
        f'- "result": {spec_instruction}\n'
        '- "evidence": array of repo-relative file paths or tool references (non-scored audit trail).\n'
        '- "caveats": array of brief caveats (non-scored audit trail; empty array if none).'
    )


def schemas_digest(tasks: list[dict[str, Any]]) -> str:
    bundle = {str(t["id"]): task_response_schema(t) for t in sorted(tasks, key=lambda x: str(x["id"]))}
    return _canonical_json_sha(bundle)


def build_prompt(task: dict[str, Any], arm: str, prompt_mode: str) -> str:
    """Single canonical prompt builder shared identically by runner and grader."""
    parts = [str(task["prompt"]).strip()]
    if prompt_mode == "tool_catalog_disclosed":
        parts.append(CATALOG_CONTROL_NOTE if arm == "control" else CATALOG_TREATMENT_NOTE)
    elif prompt_mode == "matched_disclosed":
        parts.append(MATCHED_CONTROL_NOTE if arm == "control" else MATCHED_TREATMENT_NOTE)
    elif prompt_mode == "disclosed" and arm == "treatment":
        parts.append(LEGACY_DISCLOSED_NOTE)
    parts.append(task_format_instruction(task))
    return "\n\n".join(parts) + "\n"


def prompt_template_sha256(prompt_mode: str) -> str:
    if prompt_mode == "tool_catalog_disclosed":
        raw = {"mode": prompt_mode, "c": CATALOG_CONTROL_NOTE, "t": CATALOG_TREATMENT_NOTE}
    elif prompt_mode == "matched_disclosed":
        raw = {"mode": prompt_mode, "c": MATCHED_CONTROL_NOTE, "t": MATCHED_TREATMENT_NOTE}
    elif prompt_mode == "disclosed":
        raw = {"mode": prompt_mode, "t": LEGACY_DISCLOSED_NOTE}
    else:
        raw = {"mode": "symmetric"}
    return _canonical_json_sha(raw)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_json_schema(value: Any, schema: dict[str, Any], path: str = "$") -> str | None:
    stype = schema.get("type")
    allowed = stype if isinstance(stype, list) else [stype]
    ok_type = False
    for t in allowed:
        if t == "null" and value is None:
            ok_type = True
        elif t == "boolean" and isinstance(value, bool):
            ok_type = True
        elif t == "integer" and isinstance(value, int) and not isinstance(value, bool):
            ok_type = True
        elif t == "number" and isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
            ok_type = True
        elif t == "string" and isinstance(value, str):
            ok_type = True
        elif t == "array" and isinstance(value, list):
            ok_type = True
        elif t == "object" and isinstance(value, dict):
            ok_type = True
    if not ok_type:
        return f"schema_type_error:{path}"
    if "enum" in schema and value not in schema["enum"]:
        return f"schema_enum_error:{path}"
    if isinstance(value, dict):
        props = schema.get("properties") or {}
        for req in schema.get("required") or []:
            if req not in value:
                return f"schema_missing_key:{path}.{req}"
        if schema.get("additionalProperties") is False:
            extra = [k for k in value.keys() if k not in props]
            if extra:
                return f"schema_unexpected_key:{path}.{extra[0]}"
        for k, v in value.items():
            if k in props:
                err = validate_json_schema(v, props[k], f"{path}.{k}")
                if err:
                    return err
    elif isinstance(value, list) and "items" in schema:
        for idx, elem in enumerate(value):
            err = validate_json_schema(elem, schema["items"], f"{path}[{idx}]")
            if err:
                return err
    return None


def parse_agent_response(raw: Any, task: dict[str, Any] | None = None) -> tuple[dict[str, Any] | None, str | None]:
    if raw is None:
        return None, "missing_response"
    if isinstance(raw, dict):
        obj = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None, "empty_response"
        fence = re.fullmatch(r"```(?:json)?\s*\n(.*?)\n```", text, flags=re.DOTALL | re.IGNORECASE)
        if fence:
            text = fence.group(1).strip()
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return None, "invalid_json"
    else:
        return None, "unexpected_response_type"
    if task is not None:
        err = validate_json_schema(obj, task_response_schema(task))
        if err is not None:
            return None, err
    elif not isinstance(obj, dict):
        return None, "response_not_object"
    return obj, None


# ---------------------------------------------------------------------------
# Loading & manifest/schedule integrity verification
# ---------------------------------------------------------------------------


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_tasks_document(tasks_path: Path) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    raw_sha = file_sha256(tasks_path)
    data = json.loads(tasks_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        tasks = data
        repos: dict[str, Any] = {}
    elif isinstance(data, dict) and isinstance(data.get("tasks"), list):
        tasks = data["tasks"]
        repos = data.get("repositories") if isinstance(data.get("repositories"), dict) else {}
    else:
        raise ValueError(f"Unsupported tasks JSON shape in {tasks_path}")
    seen: set[str] = set()
    for t in tasks:
        if not isinstance(t, dict) or not t.get("id"):
            raise ValueError("Each task must be an object with a non-empty 'id'")
        tid = str(t["id"])
        if tid in seen:
            raise ValueError(f"Duplicate task id: {tid}")
        seen.add(tid)
    return tasks, repos, raw_sha


def load_tasks(tasks_path: Path) -> list[dict[str, Any]]:
    tasks, _, _ = load_tasks_document(tasks_path)
    return tasks


def load_jsonl_bundle(paths: list[Path]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    all_metas: list[dict[str, Any]] = []
    all_records: list[dict[str, Any]] = []
    for path in paths:
        file_meta: dict[str, Any] | None = None
        file_recs: list[dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if not isinstance(rec, dict):
                    raise ValueError(f"{path}:{lineno}: JSON line is not an object")
                if rec.get("record_type") == "run_metadata":
                    if file_meta is not None:
                        raise ValueError(f"{path}:{lineno}: multiple run_metadata records")
                    file_meta = rec
                else:
                    if "task_id" not in rec or "arm" not in rec:
                        raise ValueError(f"{path}:{lineno}: missing task_id or arm")
                    rec = dict(rec)
                    rec["_source_file_index"] = len(all_metas)
                    file_recs.append(rec)
        if file_meta is None:
            raise ValueError(f"{path}: missing required run_metadata header line")
        all_metas.append(file_meta)
        all_records.extend(file_recs)
    return all_records, all_metas


def compute_config_fingerprint(meta: dict[str, Any]) -> str:
    """Shard- and repo-subset-independent configuration fingerprint.

    Repository pin integrity is validated separately against authoritative `tasks.json`
    `repositories.<label>.pinned_sha` so compatible NIA and Signal shards merge cleanly.
    """
    payload = {
        "tasks_sha256": meta.get("tasks_sha256"),
        "grader_version": meta.get("grader_version"),
        "schema_version": meta.get("schema_version"),
        "prompt_template_sha256": meta.get("prompt_template_sha256"),
        "model": meta.get("model"),
        "reasoning_effort": meta.get("reasoning_effort"),
        "service_tier": meta.get("service_tier"),
        "codex_version": meta.get("codex_version"),
        "codex_disabled_features": meta.get("codex_disabled_features"),
        "binary_sha256": meta.get("binary_sha256"),
        "prompt_mode": meta.get("prompt_mode"),
        "timeout_s": meta.get("timeout_s"),
        "concurrency": meta.get("concurrency"),
    }
    return _canonical_json_sha(payload)


def compute_schedule_digest(planned_schedule: list[dict[str, Any]]) -> str:
    return _canonical_json_sha(planned_schedule)


def compute_experiment_fingerprint(meta: dict[str, Any]) -> str:
    """Execution-level fingerprint binding config + schedule + shard schema digest."""
    return _canonical_json_sha({
        "config_fingerprint": compute_config_fingerprint(meta),
        "schemas_sha256": meta.get("schemas_sha256"),
        "schedule_sha256": meta.get("schedule_sha256") or compute_schedule_digest(meta.get("planned_schedule") or []),
    })


# ---------------------------------------------------------------------------
# Nullable-safe comparison helpers (empty strings NEVER silently stripped!)
# ---------------------------------------------------------------------------


def _set_cmp(pred: list[str], exp: list[str], norm_fn=norm_symbol) -> dict[str, Any]:
    pred_norm = [norm_fn(x) if isinstance(x, str) else "" for x in pred]
    has_blank = any(x == "" for x in pred_norm)
    ps = set(pred_norm)
    es = {norm_fn(x) for x in exp}
    if not es:
        exact = (not ps) and (not has_blank)
        return {"exact": exact, "precision": 1.0 if exact else 0.0, "recall": 1.0, "missing": [], "extra": sorted(ps, key=_sort_key)}
    tp = len(ps & es)
    prec = tp / len(ps) if ps else 0.0
    rec = tp / len(es)
    return {
        "exact": (ps == es) and (not has_blank),
        "precision": round(prec, 6),
        "recall": round(rec, 6),
        "missing": sorted(es - ps, key=_sort_key),
        "extra": sorted(ps - es, key=_sort_key),
    }


def _tuple_set_cmp(pred: list[tuple], exp: list[tuple]) -> dict[str, Any]:
    ps = set(pred)
    es = set(exp)
    if not es:
        exact = not ps
        return {"exact": exact, "precision": 1.0 if exact else 0.0, "recall": 1.0, "missing": [], "extra": [str(x) for x in sorted(ps, key=_sort_key)]}
    tp = len(ps & es)
    prec = tp / len(ps) if ps else 0.0
    rec = tp / len(es)
    return {
        "exact": ps == es,
        "precision": round(prec, 6),
        "recall": round(rec, 6),
        "missing": [str(x) for x in sorted(es - ps, key=_sort_key)],
        "extra": [str(x) for x in sorted(ps - es, key=_sort_key)],
    }


def _eq(pred: Any, exp: Any) -> dict[str, Any]:
    return {"exact": pred == exp, "predicted": pred, "expected": exp}


def _norm_filters(filters: list[dict[str, Any]]) -> list[tuple]:
    out = []
    for f in filters:
        actions = tuple(sorted((norm_symbol(a) for a in f.get("actions") or []), key=_sort_key))
        cats = tuple(sorted((norm_symbol(c) for c in f.get("categories") or []), key=_sort_key))
        # Exact case-preserving manifest <data> attributes (TSDEVICE != tsdevice!).
        data = tuple(
            sorted(
                ((norm_opt_exact(d.get("scheme")), norm_opt_exact(d.get("host"))) for d in (f.get("data") or [])),
                key=_sort_key,
            )
        )
        out.append((actions, cats, data))
    return out


def _grade_typed_payload(mode: str, gt: dict[str, Any], res: dict[str, Any]) -> dict[str, dict[str, Any]]:
    checks: dict[str, dict[str, Any]] = {}

    if mode == "canonical_sets":
        csets = gt.get("canonical_sets") or {}
        for key, exp_vals in sorted(csets.items()):
            checks[f"set:{key}"] = _set_cmp(res[key], exp_vals, norm_module)
        if "direct_api_dependents" in csets and "prod_runtime_only_impacted" in csets:
            checks["direct_dependents_use_api"] = _eq(res["direct_dependents_use_api"], bool(csets["direct_api_dependents"]))
            checks["abi_propagation_requires_api_edges"] = _eq(res["abi_propagation_requires_api_edges"], True)
        return checks

    if mode == "ordered_path":
        exp_edges = [(norm_module(e["from"]), norm_config(e["configuration"]), norm_module(e["to"])) for e in gt["shortest_path"]]
        pred_edges = [(norm_module(e["from"]), norm_config(e["configuration"]), norm_module(e["to"])) for e in res["path_edges"]]
        continuous = all(pred_edges[i][2] == pred_edges[i + 1][0] for i in range(len(pred_edges) - 1))
        checks["ordered_edges"] = {
            "exact": continuous and pred_edges == exp_edges,
            "continuous": continuous,
            "predicted": [f"{a} -[{c}]-> {b}" for a, c, b in pred_edges],
            "expected": [f"{a} -[{c}]-> {b}" for a, c, b in exp_edges],
        }
        checks["is_unique_shortest_path"] = _eq(res["is_unique_shortest_path"], bool(gt["is_unique_shortest_path"]))
        return checks

    if mode == "di_flavor_bindings":
        exp = [
            (norm_lower(b["flavor"]), norm_symbol(b["component"]), norm_annotation(b["annotation"]), norm_symbol(b["implementation"]), norm_rel_path(b["file"]), int(b["line"]))
            for b in gt["bindings"]
        ]
        pred = [
            (norm_lower(b["flavor"]), norm_symbol(b["component"]), norm_annotation(b["annotation"]), norm_symbol(b["implementation"]), norm_rel_path(b["file"]), b["line"])
            for b in res["bindings"]
        ]
        checks["bindings"] = _tuple_set_cmp(pred, exp)
        checks["unbound_implementations"] = _set_cmp(res["unbound_implementations"], gt.get("unbound_implementations") or [], norm_symbol)
        return checks

    if mode == "di_replacement":
        for key in ("production_module", "test_replacement_module"):
            exp_m = gt[key]
            pred_m = res[key]
            exp_b = sorted(((norm_dispatcher_qualifier(q), norm_symbol(v)) for q, v in (exp_m.get("bindings") or {}).items()), key=_sort_key)
            pred_b = sorted(((norm_dispatcher_qualifier(b["qualifier"]), norm_symbol(b["implementation"])) for b in pred_m["bindings"]), key=_sort_key)
            checks[f"{key}.class_name"] = _eq(norm_symbol(pred_m["class_name"]), norm_symbol(exp_m["class"]))
            checks[f"{key}.annotation"] = _eq(norm_symbol(pred_m["annotation"]), norm_symbol(exp_m["annotation"]))
            checks[f"{key}.file"] = _eq(norm_rel_path(pred_m["file"]), norm_rel_path(exp_m["file"]))
            checks[f"{key}.bindings"] = _tuple_set_cmp(pred_b, exp_b)
        exp_p = gt["test_dispatcher_provider"]
        pred_p = res["test_dispatcher_provider"]
        checks["test_dispatcher_provider.class_name"] = _eq(norm_symbol(pred_p["class_name"]), norm_symbol(exp_p["class"]))
        checks["test_dispatcher_provider.annotation"] = _eq(norm_symbol(pred_p["annotation"]), norm_symbol(exp_p["annotation"]))
        checks["test_dispatcher_provider.scope"] = _eq(norm_annotation(pred_p["scope"]), norm_annotation(exp_p["scope"]))
        checks["test_dispatcher_provider.file"] = _eq(norm_rel_path(pred_p["file"]), norm_rel_path(exp_p["file"]))
        checks["test_dispatcher_provider.returns"] = _eq(norm_symbol(pred_p["returns"]), norm_symbol(exp_p["returns"]))
        return checks

    if mode == "di_constructor_inject":
        lr = gt.get("line_range") or [gt["line"], gt["line"]]
        checks["is_module_provides_or_binds"] = _eq(res["is_module_provides_or_binds"], bool(gt["is_module_provides_or_binds"]))
        checks["annotation"] = _eq(norm_annotation(res["annotation"]), norm_annotation(gt["annotation"]))
        checks["constructor_annotation"] = _eq(norm_constructor_annot(res["constructor_annotation"]), norm_constructor_annot(gt["constructor_annotation"]))
        checks["injected_parameters"] = _set_cmp(res["injected_parameters"], gt["injected_parameters"], norm_symbol)
        checks["file"] = _eq(norm_rel_path(res["file"]), norm_rel_path(gt["file"]))
        checks["line_range"] = _eq([res["start_line"], res["end_line"]], [int(lr[0]), int(lr[1])])
        return checks

    if mode == "room_added_tables":
        exp_t = [
            (norm_symbol(name), tuple(sorted(((norm_symbol(c["name"]), norm_lower(c["affinity"]), bool(c["not_null"] if "not_null" in c else c["notNull"])) for c in spec["columns"]), key=_sort_key)), tuple(sorted((norm_symbol(pk) for pk in spec["primary_key"]), key=_sort_key)))
            for name, spec in gt["added_tables"].items()
        ]
        pred_t = [
            (norm_symbol(t["name"]), tuple(sorted(((norm_symbol(c["name"]), norm_lower(c["affinity"]), bool(c["not_null"])) for c in t["columns"]), key=_sort_key)), tuple(sorted((norm_symbol(pk) for pk in t["primary_key"]), key=_sort_key)))
            for t in res["added_tables"]
        ]
        checks["added_tables"] = _tuple_set_cmp(pred_t, exp_t)
        checks["removed_tables"] = _set_cmp(res["removed_tables"], gt.get("removed_tables") or [], norm_symbol)
        checks["modified_tables"] = _set_cmp(res["modified_tables"], gt.get("modified_tables") or [], norm_symbol)
        checks["entity_class"] = _eq(norm_symbol(res["entity_class"]), norm_symbol(gt["entity_class"]))
        checks["dao_interface"] = _eq(norm_symbol(res["dao_interface"]), norm_symbol(gt["dao_interface"]))
        checks["database_method"] = _eq(norm_symbol(res["database_method"]).rstrip("()") + "()", norm_symbol(gt["database_method"]).rstrip("()") + "()")
        return checks

    if mode == "room_index_diff":
        def _idx(items):
            return [(norm_symbol(i["table"]), norm_symbol(i["name"]), tuple(norm_symbol(c) for c in i["columns"]), bool(i["unique"])) for i in items]
        checks["dropped_indices"] = _tuple_set_cmp(_idx(res["dropped_indices"]), _idx(gt["dropped_indices"]))
        checks["added_indices"] = _tuple_set_cmp(_idx(res["added_indices"]), _idx(gt["added_indices"]))
        checks["modified_indices"] = _tuple_set_cmp(_idx(res["modified_indices"]), _idx(gt.get("modified_indices") or []))
        return checks

    if mode == "room_affinity_change":
        checks["old_affinity"] = _eq(norm_lower(res["old_affinity"]), norm_lower(gt["old_affinity"]))
        checks["new_affinity"] = _eq(norm_lower(res["new_affinity"]), norm_lower(gt["new_affinity"]))
        checks["changed_columns"] = _set_cmp(res["changed_columns"], gt["changed_columns"], norm_symbol)
        return checks

    if mode == "room_removed_schema":
        def _fk(items):
            return [(norm_symbol(f["table"]), norm_symbol(f["referenced_table"]), tuple(norm_symbol(c) for c in f["columns"]), tuple(norm_symbol(c) for c in f["referenced_columns"])) for f in items]
        checks["removed_tables"] = _set_cmp(res["removed_tables"], gt["removed_tables"], norm_symbol)
        checks["removed_columns"] = _set_cmp(res["removed_columns"], gt["removed_columns"], norm_symbol)
        checks["removed_indices"] = _set_cmp(res["removed_indices"], gt["removed_indices"], norm_symbol)
        checks["removed_foreign_keys"] = _tuple_set_cmp(_fk(res["removed_foreign_keys"]), _fk(gt["removed_foreign_keys"]))
        checks["auto_migration_spec"] = _eq(norm_symbol(res["auto_migration_spec"]), norm_symbol(gt["auto_migration_spec"]))
        return checks

    if mode == "manifest_exported_activities":
        exp_map = {a["name"]: a.get("namespace_qualified_name") for a in gt["exported_activities"]}
        def _alias(name):
            for s, f in exp_map.items():
                if name == s or (f and name == f):
                    return norm_symbol(s)
            return norm_symbol(name)
        exp = [
            (norm_symbol(a["name"]), bool(a["is_launcher"]), bool(a["has_deep_link"]), tuple(sorted(_norm_filters(a["intent_filters"]), key=_sort_key)))
            for a in gt["exported_activities"]
        ]
        pred = [
            (_alias(a["name"]), bool(a["is_launcher"]), bool(a["has_deep_link"]), tuple(sorted(_norm_filters(a["intent_filters"]), key=_sort_key)))
            for a in res["exported_activities"]
        ]
        checks["exported_activities"] = _tuple_set_cmp(pred, exp)
        return checks

    if mode == "manifest_non_activity_and_removals":
        exp_c = [(norm_lower(c["tag"]), norm_symbol(c["name"]), norm_lower(c["exported"]), tuple(sorted((norm_symbol(a) for a in c["actions"]), key=_sort_key))) for c in gt["non_activity_intent_filter_components"]]
        pred_c = [(norm_lower(c["tag"]), norm_symbol(c["name"]), norm_lower(c["exported"]), tuple(sorted((norm_symbol(a) for a in c["actions"]), key=_sort_key))) for c in res["non_activity_intent_filter_components"]]
        exp_r = [(norm_lower(r["tag"]), norm_symbol(r["name"])) for r in gt["tools_node_remove_elements"]]
        pred_r = [(norm_lower(r["tag"]), norm_symbol(r["name"])) for r in res["tools_node_remove_elements"]]
        checks["non_activity_intent_filter_components"] = _tuple_set_cmp(pred_c, exp_c)
        checks["tools_node_remove_elements"] = _tuple_set_cmp(pred_r, exp_r)
        return checks

    if mode == "gradle_cycles":
        exp_sccs = [tuple(sorted((norm_module(m) for m in scc), key=_sort_key)) for scc in gt["sccs"]]
        pred_sccs = [tuple(sorted((norm_module(m) for m in scc), key=_sort_key)) for scc in res["sccs"]]
        exp_e = [(norm_module(e["from"]), norm_module(e["to"]), norm_config(e["configuration"]), norm_rel_path(e["file"]), int(e["line"])) for e in gt["cycle_edges"]]
        pred_e = [(norm_module(e["from"]), norm_module(e["to"]), norm_config(e["configuration"]), norm_rel_path(e["file"]), e["line"]) for e in res["cycle_edges"]]
        checks["sccs"] = _tuple_set_cmp(pred_sccs, exp_sccs)
        checks["cycle_edges"] = _tuple_set_cmp(pred_e, exp_e)
        checks["is_cross_configuration"] = _eq(res["is_cross_configuration"], bool(gt["is_cross_configuration"]))
        checks["exists_in_main_prod_subgraph"] = _eq(res["exists_in_main_prod_subgraph"], bool(gt["exists_in_main_prod_subgraph"]))
        return checks

    if mode == "gradle_rename":
        checks["original_path"] = _eq(norm_module(res["original_path"]), norm_module(gt["original_path"]))
        checks["renamed_path"] = _eq(norm_module(res["renamed_path"]), norm_module(gt["renamed_path"]))
        checks["rename_file"] = _eq(norm_rel_path(res["rename_file"]), norm_rel_path(gt["rename_file"]))
        checks["rename_line"] = _eq(res["rename_line"], int(gt["rename_line"]))
        exp_e = [(norm_module(e["module"]), norm_rel_path(e["file"]), int(e["line"])) for e in gt["target_project_path_entries"]]
        pred_e = [(norm_module(e["module"]), norm_rel_path(e["file"]), e["line"]) for e in res["target_project_path_entries"]]
        checks["target_project_path_entries"] = _tuple_set_cmp(pred_e, exp_e)
        return checks

    if mode == "gradle_groovy_deps":
        exp = []
        for mod, deps in gt["explicit_project_deps"].items():
            cinfo = (gt.get("convention_plugin_deps") or {}).get(mod)
            cplugin = norm_symbol(cinfo["plugin"]) if isinstance(cinfo, dict) and cinfo.get("plugin") else None
            cdeps = ((norm_config(cinfo["configuration"]), norm_module(cinfo["target"])),) if isinstance(cinfo, dict) and cinfo.get("configuration") else ()
            exp.append((norm_module(mod), tuple(sorted((norm_module(d) for d in deps), key=_sort_key)), cplugin, cdeps))
        pred = [
            (
                norm_module(m["module"]),
                tuple(sorted((norm_module(d) for d in m["explicit_deps"]), key=_sort_key)),
                norm_symbol(m["convention_plugin"]) if m.get("convention_plugin") else None,
                tuple(sorted(((norm_config(d["configuration"]), norm_module(d["target"])) for d in m["convention_added_deps"]), key=_sort_key)),
            )
            for m in res["modules"]
        ]
        checks["modules"] = _tuple_set_cmp(pred, exp)
        return checks

    if mode == "manifest_intent_filters":
        checks["activity"] = _eq(norm_component_alias(res["activity"], gt["activity"], gt.get("namespace_qualified_name")), norm_symbol(gt["activity"]))
        checks["exported"] = _eq(res["exported"], norm_lower(str(gt["exported"])) == "true")
        checks["intent_filters"] = _tuple_set_cmp(_norm_filters(res["intent_filters"]), _norm_filters(gt["intent_filters"]))
        exp_u = [(norm_symbol(u), bool(m)) for u, m in (gt.get("candidate_uri_matches") or {}).items()]
        pred_u = [(norm_symbol(x["uri"]), bool(x["matches"])) for x in res["candidate_uri_matches"]]
        checks["candidate_uri_matches"] = _tuple_set_cmp(pred_u, exp_u)
        return checks

    if mode == "manifest_shared_source_set":
        checks["owning_source_sets"] = _set_cmp(res["owning_source_sets"], gt["owning_source_sets"], norm_symbol)
        checks["is_standalone_source_set_or_flavor"] = _eq(res["is_standalone_source_set_or_flavor"], bool(gt["is_standalone_source_set_or_flavor"]))
        exp_c = [(norm_lower(c["tag"]), norm_symbol(c["name"]), tuple(sorted((norm_symbol(a) for a in c.get("actions") or []), key=_sort_key))) for c in gt["exported_components"]]
        pred_c = [(norm_lower(c["tag"]), norm_symbol(c["name"]), tuple(sorted((norm_symbol(a) for a in c.get("actions") or []), key=_sort_key))) for c in res["exported_components"]]
        checks["exported_components"] = _tuple_set_cmp(pred_c, exp_c)
        return checks

    if mode == "manifest_aliases":
        checks["manifest"] = _eq(norm_rel_path(res["manifest"]), norm_rel_path(gt["manifest"]))
        checks["target_activity"] = _eq(norm_component_alias(res["target_activity"], gt["target_activity"], gt.get("namespace_qualified_target")), norm_symbol(gt["target_activity"]))
        checks["exported"] = _eq(res["exported"], norm_lower(str(gt["exported"])) == "true")
        checks["aliases"] = _set_cmp(res["aliases"], gt["aliases"], norm_symbol)
        return checks

    if mode == "manifest_removed_components":
        exp_r = [(norm_lower(r["tag"]), norm_symbol(r["name"]), norm_lower(r["tools_node"]), bool(gt.get("job_info_scheduler_is_active_entrypoint", False))) for r in gt["removed_components"]]
        pred_r = [(norm_lower(r["tag"]), norm_symbol(r["name"]), norm_lower(r["tools_node"]), bool(r["is_active_entrypoint"])) for r in res["removed_components"]]
        checks["removed_components"] = _tuple_set_cmp(pred_r, exp_r)
        return checks

    if mode == "manifest_security_surface":
        exp_p = [(norm_symbol(p["name"]), norm_lower(p["protection_level"])) for p in gt["custom_permissions"]]
        pred_p = [(norm_symbol(p["name"]), norm_lower(p["protection_level"])) for p in res["custom_permissions"]]
        checks["custom_permissions"] = _tuple_set_cmp(pred_p, exp_p)
        checks["exported_receivers"] = _set_cmp(res["exported_receivers"], [r["name"] for r in gt["exported_receivers"]], norm_symbol)
        checks["exported_providers"] = _set_cmp(res["exported_providers"], [p["name"] for p in (gt.get("exported_providers") or [])], norm_symbol)
        return checks

    # Traps / nuanced tasks
    if mode == "trap_convention_deps":
        checks["file_local_alone_is_complete"] = _eq(res["file_local_alone_is_complete"], bool(gt["file_local_alone_is_complete"]))
        checks["explicit_main_project_deps"] = _set_cmp(res["explicit_main_project_deps"], gt["explicit_main_project_deps"], norm_module)
        exp_tc = [(norm_config(k), tuple(sorted((norm_module(m) for m in v), key=_sort_key))) for k, v in (gt.get("explicit_test_project_deps_by_config") or {}).items()]
        pred_tc = [(norm_config(x["configuration"]), tuple(sorted((norm_module(m) for m in x["targets"]), key=_sort_key))) for x in res["explicit_test_project_deps_by_config"]]
        checks["explicit_test_project_deps_by_config"] = _tuple_set_cmp(pred_tc, exp_tc)
        checks["convention_plugin_id"] = _eq(norm_symbol(res["convention_plugin_id"] or ""), norm_symbol(gt["convention_plugin_id"]))
        checks["convention_plugin_file"] = _eq(norm_rel_path(res["convention_plugin_file"] or ""), norm_rel_path(gt["convention_plugin_file"]))
        checks["convention_plugin_injected_project_deps"] = _set_cmp(res["convention_plugin_injected_project_deps"], gt["convention_plugin_injected_project_deps"], norm_module)
        return checks

    if mode == "trap_flavor_bindings":
        checks["has_single_unconditional_binding"] = _eq(res["has_single_unconditional_binding"], bool(gt["has_single_unconditional_binding"]))
        exp = [(norm_lower(b["flavor"]), norm_symbol(b["implementation"])) for b in gt["flavor_bindings"]]
        pred = [(norm_lower(b["flavor"]), norm_symbol(b["implementation"])) for b in res["flavor_bindings"]]
        checks["flavor_bindings"] = _tuple_set_cmp(pred, exp)
        return checks

    if mode == "trap_room_absent":
        checks["room_database_count"] = _eq(res["room_database_count"], int(gt["room_database_count"]))
        checks["room_schema_json_count"] = _eq(res["room_schema_json_count"], int(gt["room_schema_json_count"]))
        checks["actual_persistence"] = _eq(norm_symbol(res["actual_persistence"] or ""), norm_symbol(gt["actual_persistence"]))
        allowed_files = {norm_rel_path(f) for f in gt.get("example_db_files") or []}
        pred_files = [norm_rel_path(f) for f in res["representative_db_files"]]
        rep_ok = bool(pred_files) and all(f in allowed_files and not f.startswith("/") for f in pred_files)
        checks["representative_db_files"] = {"exact": rep_ok, "predicted": pred_files, "allowed_count": len(allowed_files)}
        return checks

    if mode == "trap_di_absent":
        checks["hilt_bindings"] = _set_cmp(res["hilt_bindings"], [], norm_symbol)
        checks["koin_bindings"] = _set_cmp(res["koin_bindings"], [], norm_symbol)
        checks["other_injection_files"] = _set_cmp(res["other_injection_files"], gt.get("javax_inject_build_logic_files") or [], norm_rel_path)
        return checks

    if mode == "trap_standalone_build":
        checks["included_in_root_settings"] = _eq(res["included_in_root_settings"], bool(gt["included_in_root_settings"]))
        checks["standalone_settings_file"] = _eq(norm_rel_path(res["standalone_settings_file"] or ""), norm_rel_path(gt["standalone_settings_file"]))
        checks["standalone_root_name"] = _eq(norm_symbol(res["standalone_root_name"] or ""), norm_symbol(gt["standalone_root_name"]))
        checks["standalone_includes"] = _set_cmp(res["standalone_includes"], gt["standalone_includes"], norm_module)
        return checks

    if mode == "trap_conditional_substitution":
        checks["guaranteed_external_only"] = _eq(res["guaranteed_external_only"], bool(gt["guaranteed_external_only"]))
        checks["property_name"] = _eq(norm_symbol(res["property_name"] or ""), norm_symbol(gt["property_name"]))
        checks["required_property_type"] = _eq(norm_lower(res["required_property_type"] or ""), "string")
        checks["absent_or_non_matching_resolution"] = _eq(res["absent_or_non_matching_resolution"], "external_dependency")
        checks["path_suffix"] = _eq(norm_symbol(res["path_suffix"] or ""), norm_symbol(gt["path_suffix"]))
        checks["include_build_name"] = _eq(norm_symbol(res["include_build_name"] or ""), norm_symbol(gt["include_build_name"]))
        checks["start_line"] = _eq(res["start_line"], int(gt["start_line"]))
        checks["end_line"] = _eq(res["end_line"], int(gt["end_line"]))
        exp_s = [(norm_symbol(s["module"]), norm_module(s["project"])) for s in gt["substitutions"]]
        pred_s = [(norm_symbol(s["module"]), norm_module(s["project"])) for s in res["substitutions"]]
        checks["substitutions"] = _tuple_set_cmp(pred_s, exp_s)
        return checks

    # Generic fallback (custom pilot tasks only).
    if isinstance(gt.get("expected_items"), list):
        nfn = norm_module if gt.get("item_normalization") == "module" else (norm_rel_path if gt.get("item_normalization") == "file" else norm_lower)
        checks["items"] = _set_cmp(res["items"], gt["expected_items"], nfn)
    return checks


def _trap_subtype(task: dict[str, Any]) -> str | None:
    if not task.get("is_uncertainty_trap", False):
        return None
    gt = task.get("ground_truth") or {}
    cert = str(gt.get("expected_certainty") or "")
    if cert == "absent":
        return "absence"
    if cert == "partial_or_uncertain":
        return "underdetermined"
    return "exact_counterexample"


def grade_record(task: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    tid = str(task["id"])
    arm = str(record["arm"])
    repo = str(task.get("repo", record.get("repo", "unknown")))
    category = str(task.get("category", "uncategorized"))
    is_trap = bool(task.get("is_uncertainty_trap", False))
    mode, _, _ = _task_payload_spec(task)
    gt = task.get("ground_truth") or {}
    exp_cert = str(gt.get("expected_certainty") or "exact")

    run_status = str(record.get("status", "error"))
    telemetry = record.get("telemetry") or {}

    base: dict[str, Any] = {
        "task_id": tid,
        "arm": arm,
        "arm_order_index": record.get("arm_order_index"),
        "repo": repo,
        "category": category,
        "grading_mode": mode,
        "is_uncertainty_trap": is_trap,
        "trap_subtype": _trap_subtype(task),
        "expected_certainty": exp_cert,
        "status": run_status,
        "valid_response": False,
        "wall_clock_s": float(record["wall_clock_s"]) if isinstance(record.get("wall_clock_s"), (int, float)) and not isinstance(record.get("wall_clock_s"), bool) else None,
        "parse_error": record.get("parse_error"),
        "epistemic_confidence": None,
        "assertion_score": 0.0,
        "exact_pass": False,
        "confidence_calibrated": None,
        "false_certainty": None,
        "false_uncertainty": None,
        "assertions": {},
        "telemetry": telemetry,
    }

    if run_status != "ok":
        base["parse_error"] = base["parse_error"] or f"run_status:{run_status}"
        return base

    if record.get("response") is None and base["parse_error"]:
        return base

    parsed, err = parse_agent_response(record.get("response"), task=task)
    if err is not None or parsed is None:
        base["parse_error"] = base["parse_error"] or err or "parse_failed"
        return base

    base["valid_response"] = True
    conf = parsed["epistemic_confidence"]
    base["epistemic_confidence"] = conf

    checks = _grade_typed_payload(mode, gt, parsed["result"])
    n_checks = len(checks)
    n_passed = sum(1 for c in checks.values() if c.get("exact"))
    assertion_score = (n_passed / n_checks) if n_checks else 0.0
    all_exact = (n_checks > 0 and n_passed == n_checks)

    # Independent epistemic calibration sensitive to ACTUAL factual correctness!
    # - Saying "established" on an incorrect answer IS false certainty (including absence/counterexample traps!).
    # - Saying "established" on a CORRECT conditional rule (NIA-14/SIG-14) IS calibrated (NOT penalized!).
    if conf == "established":
        false_cert = not all_exact
        false_uncert = False
        calibrated = all_exact
    else:  # conf == "uncertain"
        false_cert = False
        if exp_cert in ("exact", "absent"):
            false_uncert = True
            calibrated = False
        else:
            # Underdetermined task: hedging "uncertain" is also acceptable calibration.
            false_uncert = False
            calibrated = all_exact

    base["false_certainty"] = bool(false_cert)
    base["false_uncertainty"] = bool(false_uncert)
    base["confidence_calibrated"] = bool(calibrated)
    base["assertions"] = checks
    base["assertion_score"] = round(assertion_score, 6)
    base["exact_pass"] = bool(all_exact)
    return base


# ---------------------------------------------------------------------------
# Statistics (exact quantized Wilcoxon with tie DP up to n=28, no degenerate CI)
# ---------------------------------------------------------------------------


def _summary_stats(values: list[float | None]) -> dict[str, Any]:
    clean = sorted(float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)))
    n = len(clean)
    missing = len(values) - n
    if n == 0:
        return {"n": 0, "missing": missing, "mean": None, "median": None, "p95": None, "min": None, "max": None}
    p95_idx = min(n - 1, max(0, math.ceil(0.95 * n) - 1))
    return {
        "n": n,
        "missing": missing,
        "mean": round(statistics.fmean(clean), 4),
        "median": round(statistics.median(clean), 4),
        "p95": round(clean[p95_idx], 4),
        "min": round(clean[0], 4),
        "max": round(clean[-1], 4),
    }


def _exact_binomial_two_sided(k: int, n: int) -> float | None:
    if n == 0:
        return None
    tail = min(k, n - k)
    return min(1.0, 2.0 * sum(math.comb(n, i) for i in range(tail + 1)) * (0.5 ** n))


def wilcoxon_signed_rank(diffs: list[float]) -> dict[str, Any]:
    qdiffs = [round(d * 1_000_000) for d in diffs if round(d * 1_000_000) != 0]
    n = len(qdiffs)
    if n == 0:
        return {"n_nonzero": 0, "w_pos": 0.0, "w_neg": 0.0, "p_value": None, "method": "no_nonzero_diffs"}
    ranked = sorted(enumerate(qdiffs), key=lambda pair: abs(pair[1]))
    doubled = [0] * n
    tie_groups: list[int] = []
    i = 0
    while i < n:
        j = i
        val = abs(ranked[i][1])
        while j < n and abs(ranked[j][1]) == val:
            j += 1
        d_mid = i + 1 + j
        for idx in range(i, j):
            doubled[ranked[idx][0]] = d_mid
        if j - i > 1:
            tie_groups.append(j - i)
        i = j
    w_pos_2 = sum(r2 for d, r2 in zip(qdiffs, doubled) if d > 0)
    w_neg_2 = sum(r2 for d, r2 in zip(qdiffs, doubled) if d < 0)
    obs_2 = min(w_pos_2, w_neg_2)
    if n <= 28:
        max_s = sum(doubled)
        dp = [0] * (max_s + 1)
        dp[0] = 1
        for r2 in doubled:
            for s in range(max_s, r2 - 1, -1):
                dp[s] += dp[s - r2]
        p_val = min(1.0, 2.0 * sum(dp[: obs_2 + 1]) / (1 << n))
        method = "exact_tie_dp" if tie_groups else "exact_dp"
    else:
        mean_w = n * (n + 1) / 4.0
        tie_corr = sum(t * (t * t - 1) for t in tie_groups) / 48.0
        var_w = (n * (n + 1) * (2 * n + 1) / 24.0) - tie_corr
        if var_w <= 0:
            return {"n_nonzero": n, "w_pos": w_pos_2 / 2.0, "w_neg": w_neg_2 / 2.0, "p_value": None, "method": "degenerate"}
        z = max(0.0, (abs(w_pos_2 / 2.0 - mean_w) - 0.5) / math.sqrt(var_w))
        p_val = math.erfc(z / math.sqrt(2.0))
        method = "normal_approx_tie_corrected"
    return {"n_nonzero": n, "w_pos": w_pos_2 / 2.0, "w_neg": w_neg_2 / 2.0, "p_value": p_val, "method": method}


def _tel_num(r: dict[str, Any], key: str) -> float | None:
    v = (r.get("telemetry") or {}).get(key)
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)) else None


def _tel_complete_num(r: dict[str, Any], key: str) -> float | None:
    """Return call count ONLY when telemetry_complete is True (avoids pooling lower bounds!)."""
    tel = r.get("telemetry") or {}
    if tel.get("telemetry_complete") is not True:
        return None
    return _tel_num(r, key)


def _tel_complete_usage_num(r: dict[str, Any], key: str) -> float | None:
    """Return token metric ONLY when both telemetry_complete and usage_complete are True."""
    tel = r.get("telemetry") or {}
    if tel.get("telemetry_complete") is not True or tel.get("usage_complete") is not True:
        return None
    return _tel_num(r, key)


def _arm_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    ok_rows = [r for r in rows if r["status"] == "ok"]
    valid_rows = [r for r in rows if r["valid_response"]]
    trap_rows = [r for r in rows if r["is_uncertainty_trap"]]
    valid_traps = [r for r in trap_rows if r["valid_response"]]
    exact_rows = [r for r in rows if not r["is_uncertainty_trap"]]
    valid_exact = [r for r in exact_rows if r["valid_response"]]

    status_counts: dict[str, int] = defaultdict(int)
    for r in rows:
        status_counts[r["status"]] += 1

    shell_c = [_tel_complete_num(r, "command_executions") for r in rows]
    mcp_c = [_tel_complete_num(r, "mcp_tool_calls") for r in rows]
    exec_c = [(s + m) if (s is not None and m is not None) else None for s, m in zip(shell_c, mcp_c)]
    stand_c = [_tel_complete_num(r, "standalone_tool_calls") for r in rows]
    inp_t = [_tel_complete_usage_num(r, "input_tokens") for r in rows]
    cac_t = [_tel_complete_usage_num(r, "cached_input_tokens") for r in rows]
    unc_t = [_tel_complete_usage_num(r, "uncached_input_tokens") for r in rows]
    out_t = [_tel_complete_usage_num(r, "output_tokens") for r in rows]
    tot_t = [_tel_complete_usage_num(r, "total_tokens") for r in rows]
    comp_w = [r["wall_clock_s"] for r in ok_rows]
    att_w = [r["wall_clock_s"] for r in rows]

    n_trap_fc_valid = sum(1 for r in valid_traps if r["false_certainty"])
    n_trap_fc_or_fail = sum(1 for r in trap_rows if (not r["valid_response"]) or r["false_certainty"])
    n_exact_uncert = sum(1 for r in valid_exact if r["false_uncertainty"])

    trap_by_subtype: dict[str, dict[str, Any]] = {}
    for st in ("exact_counterexample", "absence", "underdetermined"):
        st_all = [r for r in trap_rows if r.get("trap_subtype") == st]
        st_val = [r for r in st_all if r["valid_response"]]
        st_fc = sum(1 for r in st_val if r["false_certainty"])
        st_pass = sum(1 for r in st_all if r["exact_pass"])
        st_fail_or_fc = sum(1 for r in st_all if (not r["valid_response"]) or r["false_certainty"])
        trap_by_subtype[st] = {
            "n_assigned": len(st_all),
            "n_valid": len(st_val),
            "exact_pass_count": st_pass,
            "exact_pass_rate": round(st_pass / len(st_all), 6) if st_all else None,
            "false_certainty_valid_count": st_fc,
            "false_certainty_valid_rate": round(st_fc / len(st_val), 6) if st_val else None,
            "false_certainty_or_fail_rate": round(st_fail_or_fc / len(st_all), 6) if st_all else None,
        }

    return {
        "n_assigned": n,
        "n_ok": len(ok_rows),
        "n_valid_response": len(valid_rows),
        "n_timeout": status_counts.get("timeout", 0),
        "n_error": status_counts.get("error", 0),
        "n_parse_errors": sum(1 for r in ok_rows if not r["valid_response"]),
        "status_counts": dict(sorted(status_counts.items())),
        "exact_pass_count": sum(1 for r in rows if r["exact_pass"]),
        "exact_pass_rate": round(sum(1 for r in rows if r["exact_pass"]) / n, 6) if n else None,
        "mean_assertion_score": round(statistics.fmean(r["assertion_score"] for r in rows), 6) if n else None,
        "median_assertion_score": round(statistics.median(r["assertion_score"] for r in rows), 6) if n else None,
        "n_traps_assigned": len(trap_rows),
        "n_traps_valid": len(valid_traps),
        "false_certainty_traps_valid_count": n_trap_fc_valid,
        "false_certainty_traps_valid_rate": round(n_trap_fc_valid / len(valid_traps), 6) if valid_traps else None,
        "false_certainty_or_fail_traps_rate": round(n_trap_fc_or_fail / len(trap_rows), 6) if trap_rows else None,
        "trap_by_subtype": trap_by_subtype,
        "n_exact_assigned": len(exact_rows),
        "n_exact_valid": len(valid_exact),
        "false_uncertainty_valid_count": n_exact_uncert,
        "false_uncertainty_valid_rate": round(n_exact_uncert / len(valid_exact), 6) if valid_exact else None,
        "tool_exec_calls": _summary_stats(exec_c),
        "tool_calls_shell": _summary_stats(shell_c),
        "tool_calls_mcp": _summary_stats(mcp_c),
        "standalone_tool_calls": _summary_stats(stand_c),
        "input_tokens": _summary_stats(inp_t),
        "cached_input_tokens": _summary_stats(cac_t),
        "uncached_input_tokens": _summary_stats(unc_t),
        "output_tokens": _summary_stats(out_t),
        "total_tokens": _summary_stats(tot_t),
        "completion_wall_clock_s": _summary_stats(comp_w),
        "attempted_wall_clock_s": _summary_stats(att_w),
    }


def _paired_comparison(rows_by_arm: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    ctrl_map = {r["task_id"]: r for r in rows_by_arm.get("control", [])}
    trt_map = {r["task_id"]: r for r in rows_by_arm.get("treatment", [])}
    shared_ids = sorted(set(ctrl_map) & set(trt_map))

    both_pass = both_fail = trt_only_pass = ctrl_only_pass = 0
    score_diffs: list[float] = []
    wins = losses = ties = 0
    exec_d: list[float | None] = []
    tok_d: list[float | None] = []
    cac_d: list[float | None] = []
    unc_d: list[float | None] = []
    wall_d: list[float | None] = []

    task_rows: list[dict[str, Any]] = []
    for tid in shared_ids:
        c, t = ctrl_map[tid], trt_map[tid]
        cp, tp = bool(c["exact_pass"]), bool(t["exact_pass"])
        if cp and tp:
            both_pass += 1
        elif not cp and not tp:
            both_fail += 1
        elif tp and not cp:
            trt_only_pass += 1
        else:
            ctrl_only_pass += 1

        ds = t["assertion_score"] - c["assertion_score"]
        score_diffs.append(ds)
        if round(ds * 1_000_000) > 0:
            wins += 1
            outcome = "treatment_win"
        elif round(ds * 1_000_000) < 0:
            losses += 1
            outcome = "control_win"
        else:
            ties += 1
            outcome = "tie"

        c_sc, c_mc = _tel_complete_num(c, "command_executions"), _tel_complete_num(c, "mcp_tool_calls")
        t_sc, t_mc = _tel_complete_num(t, "command_executions"), _tel_complete_num(t, "mcp_tool_calls")
        c_ex = (c_sc + c_mc) if (c_sc is not None and c_mc is not None) else None
        t_ex = (t_sc + t_mc) if (t_sc is not None and t_mc is not None) else None
        exec_d.append((t_ex - c_ex) if (c_ex is not None and t_ex is not None) else None)

        c_tot, t_tot = _tel_complete_usage_num(c, "total_tokens"), _tel_complete_usage_num(t, "total_tokens")
        c_cac, t_cac = _tel_complete_usage_num(c, "cached_input_tokens"), _tel_complete_usage_num(t, "cached_input_tokens")
        c_unc, t_unc = _tel_complete_usage_num(c, "uncached_input_tokens"), _tel_complete_usage_num(t, "uncached_input_tokens")
        tok_d.append((t_tot - c_tot) if (c_tot is not None and t_tot is not None) else None)
        cac_d.append((t_cac - c_cac) if (c_cac is not None and t_cac is not None) else None)
        unc_d.append((t_unc - c_unc) if (c_unc is not None and t_unc is not None) else None)

        w_ok = (
            t["wall_clock_s"] - c["wall_clock_s"]
            if (c["status"] == "ok" and t["status"] == "ok" and c["wall_clock_s"] is not None and t["wall_clock_s"] is not None)
            else None
        )
        wall_d.append(w_ok)

        task_rows.append({
            "task_id": tid,
            "repo": t["repo"],
            "category": t["category"],
            "grading_mode": t["grading_mode"],
            "is_uncertainty_trap": t["is_uncertainty_trap"],
            "trap_subtype": t.get("trap_subtype"),
            "control_order_index": c.get("arm_order_index"),
            "treatment_order_index": t.get("arm_order_index"),
            "control_status": c["status"],
            "treatment_status": t["status"],
            "control_parse_error": c["parse_error"],
            "treatment_parse_error": t["parse_error"],
            "control_pass": cp,
            "treatment_pass": tp,
            "control_score": c["assertion_score"],
            "treatment_score": t["assertion_score"],
            "score_delta": round(ds, 6),
            "outcome": outcome,
            "control_confidence": c["epistemic_confidence"],
            "treatment_confidence": t["epistemic_confidence"],
            "control_false_certainty": c["false_certainty"],
            "treatment_false_certainty": t["false_certainty"],
            "control_exec_calls": int(c_ex) if c_ex is not None else None,
            "treatment_exec_calls": int(t_ex) if t_ex is not None else None,
            "treatment_mcp_calls": int(_tel_num(t, "mcp_tool_calls_android_graph")) if _tel_num(t, "mcp_tool_calls_android_graph") is not None else None,
            "treatment_standalone_calls": int(_tel_num(t, "standalone_tool_calls")) if _tel_num(t, "standalone_tool_calls") is not None else None,
            "control_total_tokens": int(c_tot) if c_tot is not None else None,
            "treatment_total_tokens": int(t_tot) if t_tot is not None else None,
            "control_cached_tokens": int(c_cac) if c_cac is not None else None,
            "treatment_cached_tokens": int(t_cac) if t_cac is not None else None,
            "control_uncached_tokens": int(c_unc) if c_unc is not None else None,
            "treatment_uncached_tokens": int(t_unc) if t_unc is not None else None,
            "control_wall_s": round(c["wall_clock_s"], 3) if c["wall_clock_s"] is not None else None,
            "treatment_wall_s": round(t["wall_clock_s"], 3) if t["wall_clock_s"] is not None else None,
        })

    n_pairs = len(shared_ids)
    discordant = trt_only_pass + ctrl_only_pass
    p_diff = ((trt_only_pass - ctrl_only_pass) / n_pairs) if n_pairs else None
    # Suppress unreliable asymptotic Wald CIs on sparse samples (n_pairs < 10) or degenerate cases!
    if n_pairs >= 10 and 0 < discordant < n_pairs:
        se = math.sqrt(max(0.0, discordant / n_pairs - (p_diff or 0.0) ** 2) / n_pairs)
        if se > 0:
            ci95: list[float] | None = [round(max(-1.0, (p_diff or 0.0) - 1.96 * se), 6), round(min(1.0, (p_diff or 0.0) + 1.96 * se), 6)]
            ci_note = "approx_wald_asymptotic"
        else:
            ci95, ci_note = None, "degenerate_zero_se"
    else:
        ci95, ci_note = None, ("sparse_sample_use_exact_mcnemar" if n_pairs < 10 else "insufficient_discordant_pairs")

    order_audit: dict[str, Any] = {}
    for label, cond in (
        ("control_first", lambda r: r["control_order_index"] == 0 and r["treatment_order_index"] == 1),
        ("treatment_first", lambda r: r["treatment_order_index"] == 0 and r["control_order_index"] == 1),
    ):
        sub = [r for r in task_rows if cond(r)]
        order_audit[label] = {
            "n_pairs": len(sub),
            "exact_pass_delta_mean": round(statistics.fmean((1.0 if r["treatment_pass"] else 0.0) - (1.0 if r["control_pass"] else 0.0) for r in sub), 6) if sub else None,
            "total_tokens_delta": _summary_stats([float(r["treatment_total_tokens"] - r["control_total_tokens"]) for r in sub if r["treatment_total_tokens"] is not None and r["control_total_tokens"] is not None]),
            "cached_tokens_delta": _summary_stats([float(r["treatment_cached_tokens"] - r["control_cached_tokens"]) for r in sub if r["treatment_cached_tokens"] is not None and r["control_cached_tokens"] is not None]),
            "uncached_tokens_delta": _summary_stats([float(r["treatment_uncached_tokens"] - r["control_uncached_tokens"]) for r in sub if r["treatment_uncached_tokens"] is not None and r["control_uncached_tokens"] is not None]),
            "completion_wall_s_delta": _summary_stats([float(r["treatment_wall_s"] - r["control_wall_s"]) for r in sub if r["control_status"] == "ok" and r["treatment_status"] == "ok" and r["treatment_wall_s"] is not None and r["control_wall_s"] is not None]),
        }

    return {
        "n_paired_tasks": n_pairs,
        "n_unpaired_control_only": len(set(ctrl_map) - set(trt_map)),
        "n_unpaired_treatment_only": len(set(trt_map) - set(ctrl_map)),
        "primary_exact_pass_diff": {
            "treatment_minus_control": round(p_diff, 6) if p_diff is not None else None,
            "approx_wald_95_ci": ci95,
            "ci_note": ci_note,
            "both_pass": both_pass,
            "both_fail": both_fail,
            "treatment_only_pass": trt_only_pass,
            "control_only_pass": ctrl_only_pass,
            "discordant": discordant,
            "mcnemar_exact_two_sided_p": _exact_binomial_two_sided(trt_only_pass, discordant),
        },
        "secondary_assertion_score": {
            "treatment_wins": wins,
            "control_wins": losses,
            "ties": ties,
            "sign_test_exact_two_sided_p": _exact_binomial_two_sided(wins, wins + losses),
            "wilcoxon_treatment_minus_control": wilcoxon_signed_rank(score_diffs),
        },
        "paired_deltas_treatment_minus_control": {
            "assertion_score": _summary_stats(score_diffs),
            "tool_exec_calls": _summary_stats(exec_d),
            "total_tokens": _summary_stats(tok_d),
            "cached_input_tokens": _summary_stats(cac_d),
            "uncached_input_tokens": _summary_stats(unc_d),
            "completion_wall_clock_s": _summary_stats(wall_d),
        },
        "order_effect_audit": order_audit,
        "per_task": task_rows,
    }


def _nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _validate_manifest_and_records(
    tasks: list[dict[str, Any]],
    tasks_sha256: str | None,
    repo_metadata: dict[str, Any] | None,
    records: list[dict[str, Any]],
    metas: list[dict[str, Any]],
) -> tuple[list[str], int, bool]:
    """Strict integrity verification: disjoint compatible shards allowed; incompatible configs or cross-exp pairs ALWAYS rejected."""
    warnings: list[str] = []
    task_map = {str(t["id"]): t for t in tasks}
    auth_repos = repo_metadata or {}
    observed_repo_shas: dict[str, str] = {}
    planned_keys: set[tuple[str, str, str]] = set()
    observed_keys: set[tuple[str, str, str]] = set()
    required_meta_fields = (
        "experiment_id",
        "experiment_fingerprint",
        "tasks_sha256",
        "schemas_sha256",
        "prompt_template_sha256",
        "schedule_sha256",
        "grader_version",
        "schema_version",
        "prompt_mode",
        "model",
        "reasoning_effort",
        "service_tier",
        "codex_version",
        "codex_disabled_features",
        "binary_sha256",
        "timeout_s",
        "concurrency",
        "repo_snapshots",
        "planned_schedule",
    )
    required_rec_fields = (
        "experiment_id",
        "experiment_fingerprint",
        "repo",
        "prompt_mode",
        "arm_order_index",
        "pair_order",
        "prompt_sha256",
    )

    config_fps: set[str] = set()
    for m_idx, meta in enumerate(metas):
        missing_m = [f for f in required_meta_fields if meta.get(f) is None or (isinstance(meta.get(f), str) and not meta.get(f).strip())]
        if missing_m:
            raise ValueError(f"Metadata[{m_idx}] missing required fields: {missing_m}")
        if meta["schema_version"] != SCHEMA_VERSION:
            raise ValueError(f"Metadata[{m_idx}] schema_version={meta['schema_version']} != {SCHEMA_VERSION}")
        if meta["grader_version"] != GRADER_VERSION:
            raise ValueError(f"Metadata[{m_idx}] grader_version={meta['grader_version']} != {GRADER_VERSION}")
        if tasks_sha256 and meta["tasks_sha256"] != tasks_sha256:
            raise ValueError(f"Metadata[{m_idx}] tasks_sha256 does not match supplied tasks.json")
        pmode = str(meta["prompt_mode"])
        if meta["prompt_template_sha256"] != prompt_template_sha256(pmode):
            raise ValueError(f"Metadata[{m_idx}] prompt_template_sha256 mismatch for prompt_mode={pmode!r}")
        ps = meta["planned_schedule"]
        if not isinstance(ps, list) or not ps:
            raise ValueError(f"Metadata[{m_idx}] planned_schedule must be a non-empty list")
        if meta["schedule_sha256"] != compute_schedule_digest(ps):
            raise ValueError(f"Metadata[{m_idx}] schedule_sha256 mismatch")
        if meta["experiment_fingerprint"] != compute_experiment_fingerprint(meta):
            raise ValueError(f"Metadata[{m_idx}] experiment_fingerprint mismatch")
        config_fps.add(compute_config_fingerprint(meta))

        # Validate every manifest snapshot against authoritative tasks.json pinned_sha AND across shards!
        snaps = meta.get("repo_snapshots") or {}
        if not isinstance(snaps, dict) or not snaps:
            raise ValueError(f"Metadata[{m_idx}] repo_snapshots must be a non-empty dict")
        for rname, sinfo in snaps.items():
            s_sha = sinfo.get("git_sha") if isinstance(sinfo, dict) else sinfo
            if not _nonempty_str(s_sha):
                raise ValueError(f"Metadata[{m_idx}] missing git_sha for repo {rname!r}")
            auth_pin = (auth_repos.get(rname) or {}).get("pinned_sha") if isinstance(auth_repos.get(rname), dict) else None
            if _nonempty_str(auth_pin) and s_sha != auth_pin:
                raise ValueError(f"Metadata[{m_idx}] repo {rname!r} snapshot {s_sha!r} != authoritative pinned_sha {auth_pin!r}")
            if rname in observed_repo_shas and observed_repo_shas[rname] != s_sha:
                raise ValueError(f"Conflicting repo snapshot SHAs across shards for {rname!r}")
            observed_repo_shas[rname] = str(s_sha)

        seen_sched: set[str] = set()
        eid = str(meta["experiment_id"])
        sched_tasks: list[dict[str, Any]] = []
        for entry in ps:
            if not isinstance(entry, dict) or not _nonempty_str(entry.get("task_id")):
                raise ValueError(f"Metadata[{m_idx}] malformed planned_schedule entry")
            stid = str(entry["task_id"])
            if stid in seen_sched:
                raise ValueError(f"Metadata[{m_idx}] duplicate scheduled task_id {stid!r}")
            if stid not in task_map:
                raise ValueError(f"Metadata[{m_idx}] scheduled unknown task_id {stid!r}")
            p_ord = entry.get("pair_order")
            if not (isinstance(p_ord, list) and sorted(p_ord) == ["control", "treatment"]):
                raise ValueError(f"Metadata[{m_idx}] invalid pair_order for {stid!r}")
            # Independently regenerate expected prompt SHA-256 for BOTH arms!
            for arm_k in ("control", "treatment"):
                exp_psha = sha256_text(build_prompt(task_map[stid], arm_k, pmode))
                rec_psha = entry.get(f"{arm_k}_prompt_sha256")
                if not _nonempty_str(rec_psha) or rec_psha != exp_psha:
                    raise ValueError(f"Metadata[{m_idx}] regenerated {arm_k}_prompt_sha256 mismatch for {stid!r}")
            seen_sched.add(stid)
            sched_tasks.append(task_map[stid])
            planned_keys.add((eid, stid, "control"))
            planned_keys.add((eid, stid, "treatment"))
        if meta["schemas_sha256"] != schemas_digest(sched_tasks):
            raise ValueError(f"Metadata[{m_idx}] schemas_sha256 mismatch against scheduled tasks")

    # Never pool incompatible configurations (e.g. symmetric vs matched_disclosed)!
    if len(config_fps) > 1:
        raise ValueError("Incompatible configuration fingerprints across JSONL inputs; render separate reports per configuration/prompt_mode")

    seen_pairs: set[tuple[str, str]] = set()
    order_pairs: dict[str, set[int]] = defaultdict(set)
    exp_per_task: dict[str, set[str]] = defaultdict(set)
    for rec in records:
        tid = str(rec["task_id"])
        arm = str(rec["arm"])
        if arm not in _ALLOWED_ARMS:
            raise ValueError(f"Unsupported arm {arm!r} for task {tid!r}")
        if rec.get("status") not in _ALLOWED_STATUSES:
            raise ValueError(f"Unsupported status {rec.get('status')!r} for {tid}/{arm}")
        missing_r = [f for f in required_rec_fields if rec.get(f) is None or (isinstance(rec.get(f), str) and not rec.get(f).strip())]
        if missing_r:
            raise ValueError(f"Record {tid}/{arm} missing required provenance fields: {missing_r}")
        if tid not in task_map:
            raise ValueError(f"Unknown task_id {tid!r}")
        src_idx = rec.get("_source_file_index")
        if src_idx is None or src_idx >= len(metas):
            raise ValueError(f"Record {tid}/{arm} lacks bound source manifest")
        m = metas[src_idx]
        eid = str(m["experiment_id"])
        if str(rec["experiment_id"]) != eid:
            raise ValueError(f"Record experiment_id mismatch for {tid}/{arm}")
        if rec["experiment_fingerprint"] != m["experiment_fingerprint"]:
            raise ValueError(f"Record experiment_fingerprint mismatch for {tid}/{arm}")
        if rec["prompt_mode"] != m["prompt_mode"]:
            raise ValueError(f"Record prompt_mode mismatch for {tid}/{arm}")
        if rec["repo"] != task_map[tid].get("repo"):
            raise ValueError(f"Record repo mismatch for {tid}/{arm}")

        pmap = {str(x["task_id"]): x for x in m["planned_schedule"]}
        if tid not in pmap:
            raise ValueError(f"Unplanned task_id {tid!r} not present in source manifest planned_schedule")
        entry = pmap[tid]
        p_ord = entry["pair_order"]
        if rec["pair_order"] != p_ord:
            raise ValueError(f"Record pair_order mismatch for {tid}/{arm}")
        idx = rec["arm_order_index"]
        if idx not in (0, 1) or p_ord[idx] != arm:
            raise ValueError(f"Planned arm_order mismatch for {tid}/{arm}")
        exp_sha = sha256_text(build_prompt(task_map[tid], arm, str(m["prompt_mode"])))
        if rec["prompt_sha256"] != exp_sha:
            raise ValueError(f"Record prompt_sha256 mismatch for {tid}/{arm}")

        # Always track pairing experiment identity from the VALIDATED source manifest!
        exp_per_task[tid].add(eid)
        if len(exp_per_task[tid]) > 1:
            raise ValueError(f"Cross-experiment pairing strictly forbidden for task {tid!r}: {sorted(exp_per_task[tid])}")

        key = (tid, arm)
        if key in seen_pairs:
            raise ValueError(f"Duplicate result record for task_id={tid!r}, arm={arm!r}")
        seen_pairs.add(key)
        if idx in order_pairs[tid]:
            raise ValueError(f"Duplicate arm_order_index={idx} within pair {tid!r}")
        order_pairs[tid].add(idx)
        observed_keys.add((eid, tid, arm))

    planned_total = len(planned_keys) // 2
    complete = (bool(planned_keys) and observed_keys == planned_keys)
    return warnings, planned_total, complete


def evaluate(
    tasks: list[dict[str, Any]],
    records: list[dict[str, Any]],
    metadata: list[dict[str, Any]] | None = None,
    *,
    tasks_sha256: str | None = None,
    repo_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    metas = metadata or []
    if not metas:
        raise ValueError("At least one run_metadata manifest is required")
    merge_warnings, planned_total, experiment_complete = _validate_manifest_and_records(
        tasks, tasks_sha256, repo_metadata, records, metas
    )

    task_map = {str(t["id"]): t for t in tasks}
    graded: list[dict[str, Any]] = []
    for rec in records:
        tid = str(rec["task_id"])
        if tid in task_map:
            graded.append(grade_record(task_map[tid], rec))

    rows_by_arm: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in graded:
        rows_by_arm[row["arm"]].append(row)

    paired = _paired_comparison(rows_by_arm)
    paired_ids = {r["task_id"] for r in paired["per_task"]}
    paired_rows = [r for r in graded if r["task_id"] in paired_ids]

    paired_by_arm: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_repo_arm: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    by_cat_arm: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for row in paired_rows:
        paired_by_arm[row["arm"]].append(row)
        by_repo_arm[row["repo"]][row["arm"]].append(row)
        by_cat_arm[row["category"]][row["arm"]].append(row)

    # Index accounting strictly bound to each Treatment record's OWN source manifest + repo + commit!
    builds_by_meta: list[dict[str, tuple[str, dict[str, Any]]]] = []
    global_build_meta: dict[str, dict[str, Any]] = {}
    for m_idx, meta in enumerate(metas):
        mb: dict[str, tuple[str, dict[str, Any]]] = {}
        for repo, info in (meta.get("index_metrics") or {}).items():
            bid = info.get("index_build_id")
            if not bid:
                continue
            bid = str(bid)
            entry = {**info, "repo": repo}
            if bid in global_build_meta and global_build_meta[bid] != entry:
                raise ValueError(f"Conflicting metadata for index_build_id={bid!r}")
            global_build_meta[bid] = entry
            mb[bid] = (str(repo), entry)
        builds_by_meta.append(mb)

    referenced_by_repo: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    trt_count_by_repo: dict[str, int] = defaultdict(int)
    for rec in records:
        if rec.get("arm") == "treatment":
            repo = str(task_map[str(rec["task_id"])]["repo"])
            bid = rec.get("index_build_id")
            src_idx = rec.get("_source_file_index")
            # Validate provenance on ALL Treatment records (including unpaired!)
            if not _nonempty_str(bid):
                raise ValueError(f"Treatment record {rec['task_id']} missing required index_build_id")
            if src_idx is None or src_idx >= len(builds_by_meta):
                raise ValueError(f"Treatment record {rec['task_id']} lacks bound source manifest for index build")
            bstr = str(bid)
            if bstr not in builds_by_meta[src_idx]:
                raise ValueError(f"Treatment record {rec['task_id']} references unknown index_build_id={bstr!r} in its source manifest")
            b_repo, b_entry = builds_by_meta[src_idx][bstr]
            if b_repo != repo:
                raise ValueError(f"Cross-repository index attribution rejected: task {rec['task_id']} ({repo}) referenced build {bstr!r} belonging to {b_repo}")
            snap_obj = (metas[src_idx].get("repo_snapshots") or {}).get(repo)
            snap_sha = snap_obj.get("git_sha") if isinstance(snap_obj, dict) else snap_obj
            build_sha = b_entry.get("git_commit")
            if not _nonempty_str(snap_sha) or not _nonempty_str(build_sha) or build_sha != snap_sha:
                raise ValueError(f"Missing or mismatched index build commit for {rec['task_id']} ({repo})")
            # Count only paired rows in amortization!
            if rec.get("task_id") in paired_ids:
                trt_count_by_repo[repo] += 1
                referenced_by_repo[repo][bstr] = b_entry

    index_disclosure: dict[str, Any] = {}
    for repo in sorted(set(trt_count_by_repo.keys()) | set(referenced_by_repo.keys())):
        builds = list(referenced_by_repo[repo].values())
        n_trt = trt_count_by_repo[repo]
        int_vals = [float(b["elapsed_ms"]) for b in builds if isinstance(b.get("elapsed_ms"), (int, float)) and not isinstance(b.get("elapsed_ms"), bool)]
        wall_vals = [float(b["wall_clock_ms"]) for b in builds if isinstance(b.get("wall_clock_ms"), (int, float)) and not isinstance(b.get("wall_clock_ms"), bool)]
        tot_int = sum(int_vals) if (builds and len(int_vals) == len(builds)) else None
        tot_wall = sum(wall_vals) if (builds and len(wall_vals) == len(builds)) else None
        sample = builds[0] if builds else {}
        index_disclosure[repo] = {
            "n_referenced_builds": len(builds),
            "n_treatment_tasks": n_trt,
            "git_commit": sample.get("git_commit"),
            "total_elapsed_ms": round(tot_int, 3) if tot_int is not None else None,
            "total_wall_clock_ms": round(tot_wall, 3) if tot_wall is not None else None,
            "amortized_elapsed_ms_per_task": round(tot_int / n_trt, 3) if (tot_int is not None and n_trt > 0) else None,
            "amortized_wall_ms_per_task": round(tot_wall / n_trt, 3) if (tot_wall is not None and n_trt > 0) else None,
            "total_files": sample.get("total_files"),
            "nodes_total": sample.get("nodes_total"),
            "edges_total": sample.get("edges_total"),
            "unresolved_diagnostics": sample.get("unresolved_diagnostics"),
        }

    # Preserve observed completed MCP calls as lower bounds even on incomplete streams!
    trt_paired = paired_by_arm.get("treatment", [])
    ctrl_paired = paired_by_arm.get("control", [])
    trt_inv = sum(1 for r in trt_paired if (_tel_num(r, "mcp_tool_calls_android_graph") or 0) > 0)
    trt_ok = sum(1 for r in trt_paired if (_tel_num(r, "mcp_tool_calls_android_graph_ok") or 0) > 0)
    trt_unk = sum(
        1 for r in trt_paired
        if (_tel_num(r, "mcp_tool_calls_android_graph") or 0) == 0
        and (not isinstance(r.get("telemetry"), dict) or r["telemetry"].get("telemetry_complete") is not True)
    )
    trt_warn = sum(1 for r in trt_paired if (_tel_num(r, "mcp_startup_warnings") or 0) > 0)
    ctrl_contam = sum(1 for r in ctrl_paired if (_tel_num(r, "mcp_tool_calls") or 0) > 0 or bool((r.get("telemetry") or {}).get("unintended_mcp_servers")))
    trt_unintended = sum(1 for r in trt_paired if bool((r.get("telemetry") or {}).get("unintended_mcp_servers")))

    return {
        "schema_version": SCHEMA_VERSION,
        "grader_version": GRADER_VERSION,
        "suite_total_tasks": len(tasks),
        "planned_tasks": planned_total,
        "experiment_complete": experiment_complete,
        "merge_warnings": merge_warnings,
        "treatment_mcp_engagement": {
            "runs_invoked_android_graph": trt_inv,
            "runs_succeeded_android_graph": trt_ok,
            "runs_engagement_unknown": trt_unk,
            "runs_with_startup_warnings": trt_warn,
            "control_contaminated_runs": ctrl_contam,
            "treatment_unintended_server_runs": trt_unintended,
            "total_treatment_runs": len(trt_paired),
            "invoked_fraction": round(trt_inv / (len(trt_paired) - trt_unk), 4) if (len(trt_paired) - trt_unk) > 0 else None,
            "succeeded_fraction": round(trt_ok / (len(trt_paired) - trt_unk), 4) if (len(trt_paired) - trt_unk) > 0 else None,
        },
        "index_cost_disclosure": index_disclosure,
        "paired_by_arm": {arm: _arm_summary(rows) for arm, rows in sorted(paired_by_arm.items())},
        "overall_by_arm": {arm: _arm_summary(rows) for arm, rows in sorted(rows_by_arm.items())},
        "by_repo": {repo: {arm: _arm_summary(rows) for arm, rows in sorted(arms.items())} for repo, arms in sorted(by_repo_arm.items())},
        "by_category": {cat: {arm: _arm_summary(rows) for arm, rows in sorted(arms.items())} for cat, arms in sorted(by_cat_arm.items())},
        "paired": paired,
        "graded_runs": graded,
        "run_metadata": metas,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministically grade paired A/B eval JSONL outputs.")
    parser.add_argument("--tasks", required=True, type=Path, help="Path to ground-truth tasks JSON file.")
    parser.add_argument("--results", required=True, nargs="+", type=Path, help="One or more result JSONL files.")
    parser.add_argument("--output", type=Path, default=None, help="Optional output path for graded JSON report.")
    args = parser.parse_args(argv)

    tasks, repos, tasks_sha = load_tasks_document(args.tasks)
    records, metas = load_jsonl_bundle(args.results)
    report = evaluate(tasks, records, metas, tasks_sha256=tasks_sha, repo_metadata=repos)

    text = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
