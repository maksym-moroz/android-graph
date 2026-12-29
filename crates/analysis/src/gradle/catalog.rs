//! Gradle version catalog (`*.versions.toml`) parser using the `toml` crate.
//!
//! Supports `[versions]`, `[libraries]` (including versionless coords!), `[plugins]`, and `[bundles]`.
//! TOML alias normalization (`-`, `_`, `.` -> `.`) is strictly separate from project accessor normalization.
//! Normalized alias collisions emit diagnostics and drop the ambiguous entry rather than overwriting.

use std::collections::{BTreeMap, BTreeSet};

use crate::contracts::{ExtractionOutput, ParseStatus};
use crate::gradle::ast_util::{
    is_valid_catalog_alias_key, is_valid_external_version, is_valid_gradle_plugin_id,
    is_valid_maven_module_coord, parse_validated_external_coord,
};
use crate::id::DiagnosticId;
use crate::model::gradle::{GradleCatalogEntry, GradleCatalogFacts};
use crate::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, LineIndex, ReasonCode,
    Span,
};
use crate::source::RepoPath;

/// Normalizes a Gradle version catalog alias key (`-`, `_`, `.` -> `.`).
pub fn normalize_catalog_alias(raw: &str) -> String {
    raw.split(['-', '_', '.'])
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(".")
}

/// Parses a `*.versions.toml` file into [`GradleCatalogFacts`].
pub fn extract_catalog(path: &RepoPath, source: &str) -> ExtractionOutput<GradleCatalogFacts> {
    let line_index = LineIndex::new(source);
    let mut facts = GradleCatalogFacts {
        versions: BTreeMap::new(),
        libraries: BTreeMap::new(),
        plugins: BTreeMap::new(),
        bundles: BTreeMap::new(),
        parse_error: None,
    };
    let mut diagnostics = Vec::new();
    let mut diag_ord = 0usize;
    let mut parse_status = ParseStatus::Ok;

    let doc: toml::Table = match toml::from_str(source) {
        Ok(t) => t,
        Err(err) => {
            let line = err
                .span()
                .and_then(|s| line_index.position(s.start))
                .map(|(l, _)| l)
                .unwrap_or(1);
            facts.parse_error = Some(format!("toml_parse_error:line_{line}"));
            let span = err
                .span()
                .and_then(|s| line_index.span(s.start, s.end))
                .unwrap_or_else(|| Span::point(1, 1).expect("1:1 is valid"));
            diagnostics.push(make_diag(
                path,
                span,
                DiagnosticSeverity::Error,
                ReasonCode::MalformedInput,
                "catalog_toml_parse_error",
                diag_ord,
            ));
            return ExtractionOutput {
                facts,
                parse_status: ParseStatus::Error,
                diagnostics,
            };
        }
    };

    let section_spans = scan_key_spans(source, &line_index);
    let mut emit = |span: Span, reason: ReasonCode, key: &str, status: &mut ParseStatus| {
        if *status == ParseStatus::Ok {
            *status = ParseStatus::Partial;
        }
        diagnostics.push(make_diag(
            path,
            span,
            DiagnosticSeverity::Warning,
            reason,
            key,
            diag_ord,
        ));
        diag_ord += 1;
    };

    match doc.get("versions") {
        None => {}
        Some(toml::Value::Table(versions)) => {
            let mut collided = BTreeSet::new();
            for (k, v) in versions {
                let sp = span_for(&section_spans, "versions", k);
                if !is_valid_catalog_alias_key(k) {
                    emit(sp, ReasonCode::MalformedInput, "catalog_version_key_invalid", &mut parse_status);
                    continue;
                }
                let norm = normalize_catalog_alias(k);
                let val_opt = match extract_version_fields(Some(v)) {
                    Some((Some(s), None)) => Some(s),
                    _ => None,
                };
                if let Some(val) = val_opt {
                    if collided.contains(&norm) {
                        continue;
                    }
                    if let std::collections::btree_map::Entry::Occupied(e) = facts.versions.entry(norm.clone()) {
                        e.remove();
                        collided.insert(norm);
                        emit(sp, ReasonCode::AmbiguousBinding, "catalog_version_alias_collision", &mut parse_status);
                    } else {
                        facts.versions.insert(norm, val);
                    }
                } else {
                    emit(sp, ReasonCode::UnsupportedExpression, "catalog_version_entry_unsupported", &mut parse_status);
                }
            }
        }
        Some(_) => {
            emit(Span::point(1, 1).expect("1:1 is valid"), ReasonCode::MalformedInput, "catalog_section_invalid", &mut parse_status);
        }
    }

    match doc.get("libraries") {
        None => {}
        Some(toml::Value::Table(libraries)) => {
            let mut collided = BTreeSet::new();
            for (k, v) in libraries {
                let span = span_for(&section_spans, "libraries", k);
                if !is_valid_catalog_alias_key(k) {
                    emit(span, ReasonCode::MalformedInput, "catalog_library_key_invalid", &mut parse_status);
                    continue;
                }
                let norm = normalize_catalog_alias(k);
                if collided.contains(&norm) {
                    continue;
                }
                if let Some(entry) = parse_library_entry(v, span) {
                    if let std::collections::btree_map::Entry::Occupied(e) = facts.libraries.entry(norm.clone()) {
                        e.remove();
                        collided.insert(norm);
                        emit(span, ReasonCode::AmbiguousBinding, "catalog_library_alias_collision", &mut parse_status);
                    } else {
                        facts.libraries.insert(norm, entry);
                    }
                } else {
                    emit(span, ReasonCode::MalformedInput, "catalog_library_entry_unsupported", &mut parse_status);
                }
            }
        }
        Some(_) => {
            emit(Span::point(1, 1).expect("1:1 is valid"), ReasonCode::MalformedInput, "catalog_section_invalid", &mut parse_status);
        }
    }

    match doc.get("plugins") {
        None => {}
        Some(toml::Value::Table(plugins)) => {
            let mut collided = BTreeSet::new();
            for (k, v) in plugins {
                let span = span_for(&section_spans, "plugins", k);
                if !is_valid_catalog_alias_key(k) {
                    emit(span, ReasonCode::MalformedInput, "catalog_plugin_key_invalid", &mut parse_status);
                    continue;
                }
                let norm = normalize_catalog_alias(k);
                if collided.contains(&norm) {
                    continue;
                }
                if let Some(entry) = parse_plugin_entry(v, span) {
                    if let std::collections::btree_map::Entry::Occupied(e) = facts.plugins.entry(norm.clone()) {
                        e.remove();
                        collided.insert(norm);
                        emit(span, ReasonCode::AmbiguousBinding, "catalog_plugin_alias_collision", &mut parse_status);
                    } else {
                        facts.plugins.insert(norm, entry);
                    }
                } else {
                    emit(span, ReasonCode::MalformedInput, "catalog_plugin_entry_unsupported", &mut parse_status);
                }
            }
        }
        Some(_) => {
            emit(Span::point(1, 1).expect("1:1 is valid"), ReasonCode::MalformedInput, "catalog_section_invalid", &mut parse_status);
        }
    }

    match doc.get("bundles") {
        None => {}
        Some(toml::Value::Table(bundles)) => {
            let mut collided = BTreeSet::new();
            for (k, v) in bundles {
                let span = span_for(&section_spans, "bundles", k);
                if !is_valid_catalog_alias_key(k) {
                    emit(span, ReasonCode::MalformedInput, "catalog_bundle_key_invalid", &mut parse_status);
                    continue;
                }
                let norm = normalize_catalog_alias(k);
                if collided.contains(&norm) {
                    continue;
                }
                if let Some(arr) = v.as_array() {
                    let mut members = Vec::with_capacity(arr.len());
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            if is_valid_catalog_alias_key(s) {
                                members.push(normalize_catalog_alias(s));
                            } else {
                                emit(span, ReasonCode::MalformedInput, "catalog_bundle_member_invalid", &mut parse_status);
                            }
                        } else {
                            emit(span, ReasonCode::MalformedInput, "catalog_bundle_member_non_string", &mut parse_status);
                        }
                    }
                    if let std::collections::btree_map::Entry::Occupied(e) = facts.bundles.entry(norm.clone()) {
                        e.remove();
                        collided.insert(norm);
                        emit(span, ReasonCode::AmbiguousBinding, "catalog_bundle_alias_collision", &mut parse_status);
                    } else {
                        facts.bundles.insert(norm, members);
                    }
                } else {
                    emit(span, ReasonCode::MalformedInput, "catalog_bundle_entry_unsupported", &mut parse_status);
                }
            }
        }
        Some(_) => {
            emit(Span::point(1, 1).expect("1:1 is valid"), ReasonCode::MalformedInput, "catalog_section_invalid", &mut parse_status);
        }
    }

    for entry in facts.libraries.values().chain(facts.plugins.values()) {
        if let Some(ref vref) = entry.version_ref {
            let norm_ref = normalize_catalog_alias(vref);
            if !facts.versions.contains_key(&norm_ref) {
                emit(entry.span, ReasonCode::MissingCatalogEntry, "catalog_missing_version_ref", &mut parse_status);
            }
        }
    }

    ExtractionOutput {
        facts,
        parse_status,
        diagnostics,
    }
}

fn span_for(map: &BTreeMap<(String, String), Span>, section: &str, key: &str) -> Span {
    map.get(&(section.to_string(), key.to_string()))
        .copied()
        .unwrap_or_else(|| Span::point(1, 1).expect("1:1 is valid"))
}

fn make_diag(
    path: &RepoPath,
    span: Span,
    severity: DiagnosticSeverity,
    reason: ReasonCode,
    key: &str,
    ord: usize,
) -> Diagnostic {
    Diagnostic {
        id: DiagnosticId::new("file", reason.as_str(), path.as_str(), ord),
        domain: DiagnosticScope::File,
        severity,
        reason_code: reason,
        message_key: key.to_string(),
        params: BTreeMap::new(),
        location: DiagnosticLocation::Source {
            path: path.clone(),
            span,
        },
        related_node_id: None,
    }
}

fn parse_library_entry(val: &toml::Value, span: Span) -> Option<GradleCatalogEntry> {
    match val {
        toml::Value::String(coord) => {
            let (group, artifact, version) = parse_validated_external_coord(coord)?;
            Some(GradleCatalogEntry {
                group: Some(group),
                artifact: Some(artifact),
                version,
                version_ref: None,
                plugin_id: None,
                span,
            })
        }
        toml::Value::Table(tbl) => {
            let (group, artifact) = match tbl.get("module") {
                Some(toml::Value::String(module)) => {
                    if tbl.contains_key("group") || tbl.contains_key("name") {
                        return None;
                    }
                    let (g, a) = module.split_once(':')?;
                    (g.trim().to_string(), a.trim().to_string())
                }
                // Explicitly present but non-string `module` must NEVER fall back to `group`/`name`!
                Some(_) => return None,
                None => {
                    let g = tbl.get("group").and_then(toml::Value::as_str)?.trim().to_string();
                    let a = tbl.get("name").and_then(toml::Value::as_str)?.trim().to_string();
                    (g, a)
                }
            };
            if !is_valid_maven_module_coord(&format!("{group}:{artifact}")) {
                return None;
            }
            let (version, version_ref) = extract_version_fields(tbl.get("version"))?;
            Some(GradleCatalogEntry {
                group: Some(group),
                artifact: Some(artifact),
                version,
                version_ref,
                plugin_id: None,
                span,
            })
        }
        _ => None,
    }
}

fn parse_plugin_entry(val: &toml::Value, span: Span) -> Option<GradleCatalogEntry> {
    match val {
        toml::Value::String(spec) => {
            let (id, version) = match spec.split_once(':') {
                Some((i, v)) => {
                    let vt = v.trim();
                    // Reject explicitly supplied empty version component (e.g. `"com.example.demo:"`)!
                    if is_valid_external_version(vt) {
                        (i.trim(), Some(vt.to_string()))
                    } else {
                        return None;
                    }
                }
                None => (spec.trim(), None),
            };
            if !is_valid_gradle_plugin_id(id) {
                return None;
            }
            Some(GradleCatalogEntry {
                group: None,
                artifact: None,
                version,
                version_ref: None,
                plugin_id: Some(id.to_string()),
                span,
            })
        }
        toml::Value::Table(tbl) => {
            let id = tbl.get("id").and_then(toml::Value::as_str)?.trim().to_string();
            if !is_valid_gradle_plugin_id(&id) {
                return None;
            }
            let (version, version_ref) = extract_version_fields(tbl.get("version"))?;
            Some(GradleCatalogEntry {
                group: None,
                artifact: None,
                version,
                version_ref,
                plugin_id: Some(id),
                span,
            })
        }
        _ => None,
    }
}

/// Returns `Some((version, version_ref))` for omitted or valid versions, and `None` for invalid/unsupported fields.
fn extract_version_fields(val: Option<&toml::Value>) -> Option<(Option<String>, Option<String>)> {
    match val {
        None => Some((None, None)),
        Some(toml::Value::String(s)) if is_valid_external_version(s) => {
            Some((Some(s.clone()), None))
        }
        Some(toml::Value::Table(tbl)) => {
            if let Some(vref_val) = tbl.get("ref") {
                if tbl.len() != 1 {
                    return None;
                }
                let vref = vref_val.as_str()?;
                return is_valid_catalog_alias_key(vref)
                    .then(|| (None, Some(normalize_catalog_alias(vref))));
            }
            let mut parts = Vec::new();
            for key in ["strictly", "require", "prefer"] {
                if let Some(v) = tbl.get(key) {
                    let s = v.as_str()?;
                    if !is_valid_external_version(s) {
                        return None;
                    }
                    parts.push(format!("{key} {s}"));
                }
            }
            if parts.is_empty()
                || tbl
                    .keys()
                    .any(|k| !matches!(k.as_str(), "strictly" | "require" | "prefer"))
            {
                return None;
            }
            Some((Some(parts.join(", ")), None))
        }
        _ => None,
    }
}

fn scan_key_spans(source: &str, line_index: &LineIndex) -> BTreeMap<(String, String), Span> {
    let mut map = BTreeMap::new();
    let mut current_section: Option<String> = None;
    let mut byte_offset = 0usize;

    let rest = if let Some(stripped) = source.strip_prefix('\u{FEFF}') {
        byte_offset = 3;
        stripped
    } else {
        source
    };

    for raw_line in rest.split_inclusive(['\n', '\r']) {
        let trimmed = raw_line.trim();
        let line_len = raw_line.len();
        if let Some(after_open) = trimmed.strip_prefix('[')
            && !after_open.starts_with('[')
            && let Some(end) = after_open.find(']')
        {
            let sec = after_open[..end].trim();
            if matches!(sec, "libraries" | "plugins" | "versions" | "bundles") {
                current_section = Some(sec.to_string());
            } else {
                current_section = None;
            }
        } else if let Some(ref sec) = current_section
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && let Some(eq_pos) = trimmed.find('=')
        {
            let raw_key = trimmed[..eq_pos].trim().trim_matches('"').trim_matches('\'');
            if !raw_key.is_empty() {
                let lead_ws = raw_line.find(trimmed).unwrap_or(0);
                let start = byte_offset + lead_ws;
                let end = start + trimmed.trim_end().len();
                if let Some(span) = line_index.span(start, end) {
                    map.entry((sec.clone(), raw_key.to_string()))
                        .or_insert(span);
                }
            }
        }
        byte_offset += line_len;
    }

    map
}
