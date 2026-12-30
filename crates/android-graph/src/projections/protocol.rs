//! Strict `githubnext/projections` `protocolVersion: 0` wire adapter, scoped reader,
//! project-local inventory mapping, exact-number escaping, warning/failure reporting,
//! and atomic publication.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use analysis::contracts::{
    DomainOutput, IntrinsicFile, PROJECTIONS_CONTRACT_VERSION, ParseStatus,
    ResolutionOptions, collect_declared_refs, verify_files_match_inventory,
};
use analysis::dispatch::extract_intrinsic;
use analysis::model::gradle::GradleContextFacts;
use analysis::provenance::{Diagnostic, DiagnosticLocation, DiagnosticSeverity, Knowledge};
use analysis::source::{DeclaredPathRef, DiscoveredFile, RepoInventory, RepoPath, SourceFile};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::source::{IndexDiscoveryOptions, ProjectionInputs, SafeFsReader, SourceIoError};
use crate::types::{AppError, ExtractorKind, ExtractorView, ProjectionsEmitOptions};

pub const PROTOCOL_VERSION: u32 = 0;
pub const MAX_WARNINGS: usize = 20;
pub const MAX_MISSING_INPUTS: usize = 256;
pub const MAX_FAILURE_REPORT_BYTES: usize = 256 * 1024;
pub const MAX_OUTPUT_BYTES_LIMIT: usize = 134_217_728; // 128 MiB per extractor-request/v0.json
pub const MAX_REQUEST_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_FILE_LIST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FAILURE_SUMMARY_CHARS: usize = 500;
const MAX_SAFE_INT: i128 = 9_007_199_254_740_991; // 2^53 - 1
const MIN_SAFE_INT: i128 = -9_007_199_254_740_991;

/// Exact shared SDK `resultTooLarge` wording from `packages/schemas/fixtures/sdk/contract.json`.
pub fn format_result_too_large(bytes: usize, max_bytes: usize) -> String {
    format!(
        "The extraction is {bytes} bytes, more than the {max_bytes} the runner reads; raise execution.maxOutputBytes or extract less"
    )
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Completeness {
    Strict,
    Exploration,
}

impl Completeness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Exploration => "exploration",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, WireFailure> {
        match raw {
            "strict" => Ok(Self::Strict),
            "exploration" => Ok(Self::Exploration),
            other => Err(WireFailure::summary_only(format!(
                "invalid inputs.completeness value '{}'; expected 'strict' or 'exploration'",
                truncate_chars(&sanitize_message(other), 64)
            ))),
        }
    }
}

/// Top-level stdin request (`extractor-request/v0.json`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "fields deserialized to enforce deny_unknown_fields on extractor-request/v0.json"
)]
pub struct ExtractorRequest {
    pub protocol_version: Value,
    pub projection: RequestProjection,
    pub repository: RequestRepository,
    pub capabilities: RequestCapabilities,
    #[serde(default)]
    pub generations: Option<RequestFileRef>,
    #[serde(default)]
    pub cache: Option<RequestCacheRef>,
    #[serde(default)]
    pub result: Option<RequestResultTarget>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "fields deserialized to enforce deny_unknown_fields on extractor-request/v0.json"
)]
pub struct RequestProjection {
    pub id: String,
    pub definition: Value,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "fields deserialized to enforce deny_unknown_fields on extractor-request/v0.json"
)]
pub struct RequestRepository {
    pub mode: String,
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub git: Option<RequestGitRef>,
    pub revision: Value,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub checkout: Option<String>,
    #[serde(default)]
    pub scope: Option<Vec<String>>,
    #[serde(default)]
    pub declared_scope: Option<Vec<String>>,
    #[serde(default)]
    pub build_outputs: Option<Vec<String>>,
    #[serde(default)]
    pub files: Option<RequestFileRef>,
    #[serde(default)]
    pub link_free: Option<RequestLinkFreeRef>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "fields deserialized to enforce deny_unknown_fields on extractor-request/v0.json"
)]
pub struct RequestGitRef {
    pub directory: String,
    pub tree: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestFileRef {
    pub file: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestLinkFreeRef {
    pub root: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "fields deserialized to enforce deny_unknown_fields on extractor-request/v0.json"
)]
pub struct RequestCacheRef {
    pub directory: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "fields deserialized to enforce deny_unknown_fields on extractor-request/v0.json"
)]
pub struct RequestCapabilities {
    pub trusted: bool,
    pub network: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestResultTarget {
    pub file: String,
    pub max_bytes: u64,
}

impl RequestResultTarget {
    pub fn validate(&self) -> Result<(), WireFailure> {
        if self.file.trim().is_empty() || !Path::new(&self.file).is_absolute() {
            return Err(WireFailure::summary_only(
                "request result.file must be a non-empty absolute path",
            ));
        }
        if self.max_bytes == 0 || self.max_bytes > MAX_OUTPUT_BYTES_LIMIT as u64 {
            return Err(WireFailure::summary_only(format!(
                "request result.maxBytes must be in 1..={MAX_OUTPUT_BYTES_LIMIT}"
            )));
        }
        Ok(())
    }

    pub fn max_bytes_usize(&self) -> usize {
        self.max_bytes as usize
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireDiagnostic {
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl WireDiagnostic {
    pub fn message(msg: impl Into<String>) -> Self {
        Self {
            message: sanitize_message(&msg.into()),
            path: None,
            line: None,
            column: None,
            code: None,
        }
    }

    pub fn from_analysis_diag(diag: &Diagnostic, ctx: &ProjectionsContext) -> Self {
        let (path, line, column) = match &diag.location {
            DiagnosticLocation::Source { path, span } => (
                Some(ctx.analysis_to_project_rel(path)),
                Some(span.line()),
                Some(span.col()),
            ),
            DiagnosticLocation::Global { .. } => (None, None, None),
        };
        Self {
            message: sanitize_message(&diag.message_key),
            path,
            line,
            column,
            code: Some(diag.reason_code.as_str().to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WireFailure {
    pub summary: String,
    pub first: Option<Box<WireDiagnostic>>,
    pub warnings: Vec<WireDiagnostic>,
}

impl WireFailure {
    pub fn summary_only(summary: impl Into<String>) -> Self {
        Self {
            summary: truncate_chars(&sanitize_message(&summary.into()), MAX_FAILURE_SUMMARY_CHARS),
            first: None,
            warnings: Vec::new(),
        }
    }

    pub fn with_first(summary: impl Into<String>, first: WireDiagnostic) -> Self {
        Self {
            summary: truncate_chars(&sanitize_message(&summary.into()), MAX_FAILURE_SUMMARY_CHARS),
            first: Some(Box::new(first)),
            warnings: Vec::new(),
        }
    }

    pub fn with_warnings(mut self, warnings: Vec<WireDiagnostic>) -> Self {
        self.warnings = cap_warnings(warnings);
        self
    }

    pub fn from_unresolved_or_summary(summary: impl Into<String>, unresolved: &[Value]) -> Self {
        let diags: Vec<WireDiagnostic> = unresolved
            .iter()
            .filter_map(wire_diagnostic_from_unresolved)
            .collect();
        if let Some(first) = diags.first().cloned() {
            Self::with_first(summary, first).with_warnings(diags)
        } else {
            Self::summary_only(summary)
        }
    }

    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut obj = Map::new();
        obj.insert("protocolVersion".to_string(), Value::from(PROTOCOL_VERSION));
        let mut fail_obj = Map::new();
        fail_obj.insert("summary".to_string(), Value::String(self.summary.clone()));
        if let Some(ref first) = self.first {
            fail_obj.insert(
                "first".to_string(),
                serde_json::to_value(first.as_ref()).expect("WireDiagnostic serializes"),
            );
        }
        obj.insert("failure".to_string(), Value::Object(fail_obj));
        if !self.warnings.is_empty() {
            obj.insert(
                "warnings".to_string(),
                serde_json::to_value(cap_warnings(self.warnings.clone()))
                    .expect("warnings serialize"),
            );
        }
        let mut bytes = serde_json::to_vec(&Value::Object(obj)).expect("failure report serializes");
        if bytes.len() > MAX_FAILURE_REPORT_BYTES {
            let mut minimal = Map::new();
            minimal.insert("protocolVersion".to_string(), Value::from(PROTOCOL_VERSION));
            let mut f = Map::new();
            f.insert(
                "summary".to_string(),
                Value::String(truncate_chars(&self.summary, MAX_FAILURE_SUMMARY_CHARS)),
            );
            minimal.insert("failure".to_string(), Value::Object(f));
            bytes = serde_json::to_vec(&Value::Object(minimal)).expect("minimal failure serializes");
        }
        bytes
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WireLocation {
    pub line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireEvidence {
    pub kind: &'static str,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<WireLocation>,
}

impl WireEvidence {
    pub fn from_analysis(ev: &analysis::provenance::Evidence, ctx: &ProjectionsContext) -> Self {
        Self {
            kind: "file",
            source: ctx.analysis_to_project_rel(&ev.path),
            location: Some(WireLocation {
                line: ev.span.line(),
                column: Some(ev.span.col()),
            }),
        }
    }

    pub fn file_only(analysis_path: &RepoPath, ctx: &ProjectionsContext) -> Self {
        Self {
            kind: "file",
            source: ctx.analysis_to_project_rel(analysis_path),
            location: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireEntity {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label_format: Option<&'static str>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub data: Map<String, Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<WireEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireRelationship {
    pub id: String,
    pub kind: String,
    pub from: String,
    pub to: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label_format: Option<&'static str>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub data: Map<String, Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<WireEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<&'static str>,
}

impl WireRelationship {
    pub fn simple(
        id: String,
        kind: &str,
        from: String,
        to: String,
        evidence: Vec<WireEvidence>,
        confidence: &'static str,
    ) -> Self {
        Self {
            id,
            kind: kind.to_string(),
            from,
            to,
            label: None,
            label_format: None,
            data: Map::new(),
            evidence,
            confidence: Some(confidence),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    Present,
    Absent,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WireExtraction {
    pub protocol_version: u32,
    pub schema: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vocabularies: Vec<&'static str>,
    pub entities: Vec<WireEntity>,
    pub relationships: Vec<WireRelationship>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_inputs: Vec<String>,
    pub presence: Presence,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub metadata: Map<String, Value>,
}

impl WireExtraction {
    pub fn absent_with_metadata(
        schema: &'static str,
        vocabularies: Vec<&'static str>,
        mut missing_inputs: Vec<String>,
        metadata: Map<String, Value>,
    ) -> Result<Self, WireFailure> {
        missing_inputs.sort();
        missing_inputs.dedup();
        if missing_inputs.is_empty() {
            return Err(WireFailure::summary_only(
                "internal error: absent extraction requires non-empty missingInputs",
            ));
        }
        if missing_inputs.len() > MAX_MISSING_INPUTS {
            missing_inputs.truncate(MAX_MISSING_INPUTS);
        }
        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            schema,
            vocabularies,
            entities: Vec::new(),
            relationships: Vec::new(),
            missing_inputs,
            presence: Presence::Absent,
            metadata,
        })
    }

    pub fn empty_present(
        schema: &'static str,
        vocabularies: Vec<&'static str>,
        metadata: Map<String, Value>,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            schema,
            vocabularies,
            entities: Vec::new(),
            relationships: Vec::new(),
            missing_inputs: Vec::new(),
            presence: Presence::Present,
            metadata,
        }
    }

    pub fn validate_envelope(&self) -> Result<(), WireFailure> {
        let mut ids = BTreeSet::new();
        let mut entity_ids = BTreeSet::new();
        for e in &self.entities {
            if e.id.trim().is_empty() || e.kind.trim().is_empty() {
                return Err(WireFailure::summary_only(
                    "internal error: emitted entity missing non-empty id or kind",
                ));
            }
            if !ids.insert(e.id.as_str()) {
                return Err(WireFailure::summary_only(format!(
                    "internal error: duplicate extraction id '{}'",
                    e.id
                )));
            }
            entity_ids.insert(e.id.as_str());
        }
        for r in &self.relationships {
            if r.id.trim().is_empty() || r.kind.trim().is_empty() {
                return Err(WireFailure::summary_only(
                    "internal error: emitted relationship missing non-empty id or kind",
                ));
            }
            if !ids.insert(r.id.as_str()) {
                return Err(WireFailure::summary_only(format!(
                    "internal error: duplicate extraction id '{}'",
                    r.id
                )));
            }
            if !entity_ids.contains(r.from.as_str()) || !entity_ids.contains(r.to.as_str()) {
                return Err(WireFailure::summary_only(format!(
                    "internal error: relationship '{}' references missing endpoint",
                    r.id
                )));
            }
        }
        if self.presence == Presence::Absent
            && (!self.entities.is_empty()
                || !self.relationships.is_empty()
                || self.missing_inputs.is_empty()
                || self.missing_inputs.len() > MAX_MISSING_INPUTS)
        {
            return Err(WireFailure::summary_only(
                "internal error: absent extraction must have no items and 1..=256 missingInputs",
            ));
        }
        Ok(())
    }

    pub fn to_escaped_json_bytes(&self) -> Result<Vec<u8>, WireFailure> {
        self.validate_envelope()?;
        let mut value = serde_json::to_value(self)
            .map_err(|e| WireFailure::summary_only(format!("serialization failed: {e}")))?;
        if let Value::Object(ref mut root) = value {
            if let Some(Value::Object(meta)) = root.get_mut("metadata") {
                escape_exact_number_map(meta);
            }
            if let Some(Value::Array(entities)) = root.get_mut("entities") {
                for ent in entities {
                    if let Some(Value::Object(data)) = ent.get_mut("data") {
                        escape_exact_number_map(data);
                    }
                }
            }
            if let Some(Value::Array(rels)) = root.get_mut("relationships") {
                for rel in rels {
                    if let Some(Value::Object(data)) = rel.get_mut("data") {
                        escape_exact_number_map(data);
                    }
                }
            }
        }
        serde_json::to_vec(&value)
            .map_err(|e| WireFailure::summary_only(format!("serialization failed: {e}")))
    }
}

/// Escapes reserved single-key `^~*exactNumber$` objects and wraps numbers outside `±(2^53 - 1)`.
fn escape_exact_number_value(v: &mut Value) {
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let wide = i as i128;
                if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&wide) {
                    let mut m = Map::new();
                    m.insert("exactNumber".to_string(), Value::String(wide.to_string()));
                    *v = Value::Object(m);
                }
            } else if let Some(u) = n.as_u64() {
                let wide = u as i128;
                if wide > MAX_SAFE_INT {
                    let mut m = Map::new();
                    m.insert("exactNumber".to_string(), Value::String(u.to_string()));
                    *v = Value::Object(m);
                }
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    *v = Value::Null;
                } else if f.abs() > MAX_SAFE_INT as f64 {
                    let mut m = Map::new();
                    m.insert("exactNumber".to_string(), Value::String(format_js_exp(f)));
                    *v = Value::Object(m);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                escape_exact_number_value(item);
            }
        }
        Value::Object(map) => {
            if map.len() == 1
                && let Some(key) = map.keys().next().cloned()
                && key.ends_with("exactNumber")
                && key.chars().take_while(|&c| c == '~').count() + "exactNumber".len() == key.len()
            {
                let mut val = map.remove(&key).unwrap();
                escape_exact_number_value(&mut val);
                map.insert(format!("~{key}"), val);
            } else {
                escape_exact_number_map(map);
            }
        }
        _ => {}
    }
}

fn escape_exact_number_map(map: &mut Map<String, Value>) {
    for val in map.values_mut() {
        escape_exact_number_value(val);
    }
}

fn format_js_exp(f: f64) -> String {
    let raw = format!("{f:e}");
    if let Some((mantissa, exp)) = raw.split_once('e') {
        let sign = if exp.starts_with('-') { "-" } else { "+" };
        let digits = exp.trim_start_matches(['+', '-']);
        format!("{mantissa}e{sign}{digits}")
    } else {
        raw
    }
}

/// Resolved execution context for a single `projections-emit` run.
pub struct ProjectionsContext {
    pub reader: SafeFsReader,
    pub project: RepoPath,
    pub inputs: Map<String, Value>,
    pub completeness: Completeness,
    pub resolution_opts: ResolutionOptions,
    resolved_scope: Option<Vec<String>>,
    declared_scope: Option<GlobSet>,
    declared_scope_raw: Option<Vec<String>>,
}

impl fmt::Debug for ProjectionsContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectionsContext")
            .field("project", &self.project)
            .field("completeness", &self.completeness)
            .finish_non_exhaustive()
    }
}

/// Captured immutable repository extraction result scoped to `project`.
///
/// Paths inside `inventory` and `intrinsics` are **project-local** when `repository.project`
/// is non-root so `analysis::gradle::resolve` (which anchors at `RepoPath::root()`) always
/// analyzes the intended nested project. `analysis_to_repo` maps every project-local path back
/// to its repository-relative path.
pub struct ExtractedRepo {
    pub inventory: RepoInventory,
    pub intrinsics: Vec<IntrinsicFile>,
}

/// Decodes `stdin` once, returning any valid `result.file` target alongside either the parsed
/// request or a structured failure (so failures ALWAYS publish to `result.file` when supplied!).
pub fn decode_stdin_request() -> (Result<ExtractorRequest, WireFailure>, Option<RequestResultTarget>) {
    let mut buf = Vec::new();
    if let Err(e) = std::io::stdin()
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut buf)
    {
        return (
            Err(WireFailure::summary_only(format!(
                "failed to read stdin request: {e}"
            ))),
            None,
        );
    }
    if buf.len() as u64 > MAX_REQUEST_BYTES {
        return (
            Err(WireFailure::summary_only(
                "extractor request exceeds maximum allowed size",
            )),
            None,
        );
    }

    // Best-effort extraction of `result` target before strict deserialization so any subsequent
    // validation failure still publishes to `result.file` per protocolVersion 0 contract.
    let target = extract_result_target_best_effort(&buf);
    if let Some(ref t) = target
        && let Err(fail) = t.validate()
    {
        // Invalid `result` target itself cannot safely be written to.
        return (Err(fail), None);
    }

    let req: ExtractorRequest = match serde_json::from_slice(&buf) {
        Ok(r) => r,
        Err(_) => {
            // Do NOT echo raw serde error strings — they can quote unexpected input values.
            return (
                Err(WireFailure::summary_only(
                    "The extractor request on stdin is not valid extractor-request/v0 JSON",
                )),
                target,
            );
        }
    };

    (Ok(req), target)
}

fn extract_result_target_best_effort(buf: &[u8]) -> Option<RequestResultTarget> {
    let v: Value = serde_json::from_slice(buf).ok()?;
    let res = v.get("result")?;
    serde_json::from_value(res.clone()).ok()
}

impl ProjectionsContext {
    pub fn from_request(
        req: ExtractorRequest,
        opts: &ProjectionsEmitOptions,
    ) -> Result<Self, WireFailure> {
        let version_ok = match &req.protocol_version {
            Value::Number(n) => n.as_u64() == Some(PROTOCOL_VERSION as u64),
            _ => false,
        };
        if !version_ok {
            return Err(WireFailure::summary_only(format!(
                "The extractor request has invalid protocolVersion; this extractor speaks {PROTOCOL_VERSION}"
            )));
        }

        if let Some(ref target) = req.result {
            target.validate()?;
        }

        if opts.contract != PROJECTIONS_CONTRACT_VERSION {
            return Err(WireFailure::summary_only(format!(
                "unsupported --contract {}; supported contract is {PROJECTIONS_CONTRACT_VERSION}",
                opts.contract
            )));
        }

        match req.repository.mode.as_str() {
            "in-place" | "workspace" | "materialized" => {}
            "git-objects" => {
                return Err(WireFailure::summary_only(
                    "git-objects mode is not supported by android-graph; configure extractor.access = \"files\"",
                ));
            }
            _ => {
                return Err(WireFailure::summary_only(
                    "unsupported repository.mode; expected in-place, workspace, or materialized",
                ));
            }
        }

        let root_str = req.repository.root.as_deref().ok_or_else(|| {
            WireFailure::summary_only(
                "This request has no repository.root, so the extractor can't read the examined revision",
            )
        })?;
        require_abs_path(root_str, "repository.root")?;
        let examined_root = PathBuf::from(root_str);

        let link_free_root = match req.repository.link_free {
            Some(lf) => {
                require_abs_path(&lf.root, "repository.linkFree.root")?;
                Some(PathBuf::from(lf.root))
            }
            None => None,
        };

        let project_raw = req.repository.project.unwrap_or_default();
        let project = parse_project_path(&project_raw)?;

        let files_ref = req.repository.files.ok_or_else(|| {
            WireFailure::summary_only(
                "repository.files is required for disk-mode extraction",
            )
        })?;
        require_abs_path(&files_ref.file, "repository.files.file")?;
        let files_list_raw = read_file_list(Path::new(&files_ref.file))?;

        let mut build_outputs_raw = Vec::new();
        if let Some(bos) = req.repository.build_outputs {
            for raw in bos {
                let rp = RepoPath::new_non_empty(&raw).map_err(|_| {
                    WireFailure::summary_only("invalid repository.buildOutputs path")
                })?;
                build_outputs_raw.push(rp);
            }
        }

        let resolved_scope = req.repository.scope;
        // Keep resolved literal scope strictly separate from declared globs — NEVER recompile
        // resolved scope entries as glob expressions!
        let declared_scope_raw = req.repository.declared_scope;
        let declared_scope = match declared_scope_raw.as_deref() {
            Some(pats) => Some(compile_declared_scope(pats)?),
            None => None,
        };

        // Enforce `repository.scope` strictly against literal resolved entries (NOT re-interpreted
        // as globs!) and restrict to `repository.project` so nested projects never analyze sibling
        // or root builds.
        let files_list = filter_to_project_and_scope(files_list_raw, &project, resolved_scope.as_deref());
        let build_outputs =
            filter_to_project_and_scope(build_outputs_raw, &project, resolved_scope.as_deref());

        let mut reader = SafeFsReader::open_projections(ProjectionInputs {
            examined_root: examined_root.clone(),
            link_free_root: link_free_root.clone(),
            project_dir: project.clone(),
            files_list: files_list.clone(),
            build_outputs: build_outputs.clone(),
            // Scope already enforced literally above before passing to SafeFsReader so characters
            // like `[` or `{` in resolved directory names are never misread as globs.
            scope: None,
        })
        .map_err(source_io_to_failure)?;

        // Load optional `<project>/.android-graph.toml` strictly through the symlink-safe
        // scoped `SafeFsReader` (nested projects are intentionally isolated from repo root).
        let mut resolution_opts = ResolutionOptions::v1_default();
        let cfg_rel = if project.is_root() {
            RepoPath::new_non_empty(crate::config::CONFIG_FILE_NAME).expect("static config path")
        } else {
            RepoPath::new_non_empty(format!(
                "{}/{}",
                project.as_str(),
                crate::config::CONFIG_FILE_NAME
            ))
            .expect("valid project config path")
        };
        if files_list.iter().any(|p| p == &cfg_rel) {
            let (raw_bytes, _) = reader.read_checked(&cfg_rel).map_err(source_io_to_failure)?;
            let raw_str = std::str::from_utf8(&raw_bytes).map_err(|_| {
                WireFailure::summary_only("invalid .android-graph.toml: file is not valid UTF-8")
            })?;
            let repo_cfg = crate::config::parse_repo_config(raw_str)
                .map_err(|e| WireFailure::summary_only(e.to_string()))?;
            if !repo_cfg.discovery.exclude_paths.is_empty() {
                let exclude_pats: Vec<String> =
                    repo_cfg.discovery.exclude_paths.iter().cloned().collect();
                let excludes = crate::source::ExcludeMatcher::build(false, &exclude_pats)
                    .map_err(source_io_to_failure)?;
                let keep = |p: &RepoPath| {
                    let local = strip_project_prefix(p, &project).unwrap_or_else(|| p.clone());
                    !excludes.is_excluded_rel(&local)
                };
                let filtered_files: Vec<RepoPath> = files_list.into_iter().filter(keep).collect();
                let filtered_bos: Vec<RepoPath> = build_outputs.into_iter().filter(keep).collect();
                reader = SafeFsReader::open_projections(ProjectionInputs {
                    examined_root,
                    link_free_root,
                    project_dir: project.clone(),
                    files_list: filtered_files,
                    build_outputs: filtered_bos,
                    scope: None,
                })
                .map_err(source_io_to_failure)?;
            }
            resolution_opts.apply_repo_config(&repo_cfg);
        }

        let inputs = match req.projection.definition.get("inputs") {
            None => Map::new(),
            Some(Value::Object(obj)) => obj.clone(),
            Some(_) => {
                return Err(WireFailure::summary_only(
                    "invalid projection definition: inputs must be a JSON object",
                ));
            }
        };

        let completeness = resolve_completeness(opts, &inputs)?;
        if let Some(vals) = parse_optional_string_list_input(&inputs, "settingsIncludeCalls")? {
            resolution_opts.gradle_settings.include_calls.extend(vals);
        }
        if let Some(vals) = parse_optional_string_list_input(&inputs, "settingsTreeCalls")? {
            resolution_opts
                .gradle_settings
                .include_tree_calls
                .extend(vals);
        }
        if let Some(vals) = parse_optional_string_list_input(&inputs, "settingsIgnoreDirs")? {
            resolution_opts.gradle_settings.ignore_dirs.extend(vals);
        }
        resolution_opts.gradle_settings.merge(&opts.gradle_settings);

        Ok(Self {
            reader,
            project,
            inputs,
            completeness,
            resolution_opts,
            resolved_scope,
            declared_scope,
            declared_scope_raw,
        })
    }

    pub fn from_standalone_repo(opts: &ProjectionsEmitOptions) -> Result<Self, WireFailure> {
        if opts.contract != PROJECTIONS_CONTRACT_VERSION {
            return Err(WireFailure::summary_only(format!(
                "unsupported --contract {}; supported contract is {PROJECTIONS_CONTRACT_VERSION}",
                opts.contract
            )));
        }
        let repo_root = opts
            .repo_root
            .as_ref()
            .ok_or_else(|| WireFailure::summary_only("standalone mode requires --repo <path>"))?;
        let repo_cfg = crate::config::load_repo_config(repo_root)
            .map_err(|e| WireFailure::summary_only(e.to_string()))?;
        let reader = SafeFsReader::open_index(
            repo_root,
            IndexDiscoveryOptions::with_repo_config(&repo_cfg),
        )
        .map_err(source_io_to_failure)?;
        let completeness = match opts.completeness.as_deref() {
            Some(raw) => Completeness::parse(raw)?,
            None => default_completeness(opts.extractor, opts.view),
        };
        let mut resolution_opts = ResolutionOptions::v1_default();
        resolution_opts.apply_repo_config(&repo_cfg);
        resolution_opts.gradle_settings.merge(&opts.gradle_settings);
        Ok(Self {
            reader,
            project: RepoPath::root(),
            inputs: Map::new(),
            completeness,
            resolution_opts,
            resolved_scope: None,
            declared_scope: None,
            declared_scope_raw: None,
        })
    }

    /// Runs two-pass scoped discovery + pure Phase A `extract_intrinsic`, then rebases the
    /// project-scoped inventory to `RepoPath::root()` when `repository.project` is nested so
    /// every downstream `analysis::*` resolver analyzes the intended project consistently.
    pub fn extract_repository(&self) -> Result<ExtractedRepo, WireFailure> {
        let initial = self.reader.discover_initial().map_err(source_io_to_failure)?;
        let mut by_path: BTreeMap<RepoPath, IntrinsicFile> = BTreeMap::new();
        // Retain exact captured bytes per path so nested-project rebasing never re-reads disk
        // (eliminating TOCTOU drift between pass 1 and project-local extraction).
        let mut captured_bytes: BTreeMap<RepoPath, Vec<u8>> = BTreeMap::new();
        for f in &initial.files {
            let (bytes, intr) = self.read_and_extract(f)?;
            if !self.project.is_root() {
                captured_bytes.insert(f.path.clone(), bytes);
            }
            by_path.insert(f.path.clone(), intr);
        }

        let mut all_refs: BTreeSet<DeclaredPathRef> =
            collect_declared_refs(by_path.values()).into_iter().collect();
        let cfg_anchor = if self.project.is_root() {
            RepoPath::new_non_empty(crate::config::CONFIG_FILE_NAME).expect("static config path")
        } else {
            RepoPath::new_non_empty(format!(
                "{}/{}",
                self.project.as_str(),
                crate::config::CONFIG_FILE_NAME
            ))
            .expect("valid project config anchor")
        };
        for dir in &self.resolution_opts.room.schema_dirs {
            all_refs.insert(DeclaredPathRef::from_raw_literal(
                cfg_anchor.clone(),
                dir,
                analysis::source::DeclaredPathKind::RoomSchemaDir,
            ));
        }

        let (finalized_inv, final_refs) = loop {
            let refs_vec: Vec<DeclaredPathRef> = all_refs.iter().cloned().collect();
            let finalized = self
                .reader
                .finalize_inventory(&initial, &refs_vec)
                .map_err(source_io_to_failure)?;

            let mut discovered_new = false;
            for nf in finalized.newly_discovered {
                if by_path.contains_key(&nf.path) {
                    continue;
                }
                discovered_new = true;
                let (bytes, intr) = self.read_and_extract(&nf)?;
                if !self.project.is_root() {
                    captured_bytes.insert(nf.path.clone(), bytes);
                }
                all_refs.extend(collect_declared_refs(std::iter::once(&intr)));
                by_path.insert(nf.path, intr);
            }
            if !discovered_new {
                break (finalized.inventory, refs_vec);
            }
        };

        // Enforce BOTH invariants:
        // 1. Extracted facts (`by_path`) match `finalized_inv` (catches expansion files mutated
        //    between finalization passes).
        // 2. An independent filesystem replay matches `finalized_inv` (catches ordinary initial
        //    files mutated or deleted after extraction).
        verify_files_match_inventory(&by_path, &finalized_inv)
            .map_err(|msg| source_io_to_failure(SourceIoError::ConcurrentMutation(msg)))?;
        self.reader
            .verify_unchanged(&finalized_inv, &final_refs)
            .map_err(source_io_to_failure)?;

        if self.project.is_root() {
            return Ok(ExtractedRepo {
                inventory: finalized_inv,
                intrinsics: by_path.into_values().collect(),
            });
        }

        // Rebase every file inside `self.project` to project-local `RepoPath` from the exact
        // captured bytes (single read, zero TOCTOU drift).
        let mut local_intrinsics = Vec::new();
        for (repo_path, intr) in by_path {
            let Some(local_path) = strip_project_prefix(&repo_path, &self.project) else {
                continue;
            };
            let bytes = captured_bytes.get(&repo_path).ok_or_else(|| {
                WireFailure::summary_only("internal error: missing captured source bytes")
            })?;
            let rebased = extract_intrinsic(
                SourceFile {
                    path: &local_path,
                    bytes,
                },
                intr.parser_kind,
            )
            .map_err(|e| WireFailure::summary_only(format!("extraction error: {e}")))?;
            local_intrinsics.push(rebased);
        }

        let local_files = finalized_inv
            .files
            .into_iter()
            .filter_map(|mut f| {
                f.path = strip_project_prefix(&f.path, &self.project)?;
                Some(f)
            })
            .collect();
        let local_resolutions = finalized_inv
            .resolutions
            .into_iter()
            .filter_map(|mut r| {
                r.logical_path = strip_project_prefix(&r.logical_path, &self.project)?;
                r.resolved_path = r
                    .resolved_path
                    .and_then(|p| strip_project_prefix(&p, &self.project));
                Some(r)
            })
            .collect();
        let local_declared = finalized_inv
            .declared_resolutions
            .into_iter()
            .filter_map(|mut d| {
                d.base = strip_project_prefix(&d.base, &self.project)?;
                d.resolved_path = d
                    .resolved_path
                    .and_then(|p| strip_project_prefix(&p, &self.project));
                Some(d)
            })
            .collect();
        let local_room_roots = finalized_inv
            .room_schema_roots
            .into_iter()
            .filter_map(|p| strip_project_prefix(&p, &self.project))
            .collect();
        let local_missing = finalized_inv
            .referenced_missing_paths
            .into_iter()
            .filter_map(|p| strip_project_prefix(&p, &self.project))
            .collect();

        Ok(ExtractedRepo {
            inventory: RepoInventory {
                files: local_files,
                resolutions: local_resolutions,
                declared_resolutions: local_declared,
                room_schema_roots: local_room_roots,
                referenced_missing_paths: local_missing,
            },
            intrinsics: local_intrinsics,
        })
    }

    fn read_and_extract(
        &self,
        df: &DiscoveredFile,
    ) -> Result<(Vec<u8>, IntrinsicFile), WireFailure> {
        let (bytes, sha) = self
            .reader
            .read_checked(&df.path)
            .map_err(source_io_to_failure)?;
        if sha != df.content_sha256 || bytes.len() as u64 != df.byte_len {
            return Err(source_io_to_failure(SourceIoError::ConcurrentMutation(
                format!(
                    "file changed between discovery and extraction: {}",
                    df.path
                ),
            )));
        }
        let intr = extract_intrinsic(
            SourceFile {
                path: &df.path,
                bytes: &bytes,
            },
            df.parser_kind,
        )
        .map_err(|e| WireFailure::summary_only(format!("extraction error: {e}")))?;
        Ok((bytes, intr))
    }

    /// Attaches active Tier-B `.android-graph.toml` assumptions to `metadata.config_assumptions`
    /// whenever at least one Tier-B assumption is configured.
    pub fn attach_config_assumptions(&self, metadata: &mut Map<String, Value>) {
        let assumptions = self.resolution_opts.tier_b_assumptions();
        if !assumptions.is_empty()
            && let Ok(val) = serde_json::to_value(assumptions)
        {
            metadata.insert("config_assumptions".to_string(), val);
        }
    }

    /// Resolves Gradle context in memory (reused by `gradle`, `room`, `manifest`, and `di`).
    pub fn resolve_gradle(&self, repo: &ExtractedRepo) -> (DomainOutput, GradleContextFacts) {
        let pairs: Vec<(&IntrinsicFile, &analysis::model::gradle::GradleFileFacts)> = repo
            .intrinsics
            .iter()
            .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
            .collect();
        analysis::gradle::resolve(
            [0u8; 32],
            &pairs,
            &repo.inventory,
            &self.resolution_opts,
        )
    }

}

fn parse_optional_string_list_input(
    inputs: &Map<String, Value>,
    key: &str,
) -> Result<Option<Vec<String>>, WireFailure> {
    let Some(val) = inputs.get(key) else {
        return Ok(None);
    };
    let arr = val.as_array().ok_or_else(|| {
        WireFailure::summary_only(format!(
            "invalid projection definition: inputs.{key} must be an array of non-empty strings"
        ))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            WireFailure::summary_only(format!(
                "invalid projection definition: inputs.{key} must contain only non-empty strings"
            ))
        })?;
        out.push(s.to_string());
    }
    Ok(Some(out))
}

impl ProjectionsContext {

    /// Collects intrinsic `ParseStatus::Error` (and optionally `ParseStatus::Partial` tree-sitter
    /// `syntax_error_node` / `syntax_missing_node` warnings) matching a predicate.
    pub fn collect_intrinsic_issues(
        &self,
        repo: &ExtractedRepo,
        include_partial: bool,
        predicate: impl Fn(&IntrinsicFile) -> bool,
    ) -> Vec<WireDiagnostic> {
        self.collect_intrinsic_issues_inner(repo, include_partial, false, predicate)
    }

    /// Collects ALL intrinsic `Error` and `Warning` diagnostics (plus `ParseStatus::Error` /
    /// `ParseStatus::Partial` fallback markers) matching a predicate.
    pub fn collect_intrinsic_warnings_and_errors(
        &self,
        repo: &ExtractedRepo,
        predicate: impl Fn(&IntrinsicFile) -> bool,
    ) -> Vec<WireDiagnostic> {
        self.collect_intrinsic_issues_inner(repo, true, true, predicate)
    }

    fn collect_intrinsic_issues_inner(
        &self,
        repo: &ExtractedRepo,
        include_partial: bool,
        include_all_warnings: bool,
        predicate: impl Fn(&IntrinsicFile) -> bool,
    ) -> Vec<WireDiagnostic> {
        let mut out = Vec::new();
        for intr in &repo.intrinsics {
            if !predicate(intr) {
                continue;
            }
            let matching_diags: Vec<_> = intr
                .file_diagnostics
                .iter()
                .filter(|d| {
                    d.severity == DiagnosticSeverity::Error
                        || (include_all_warnings && d.severity == DiagnosticSeverity::Warning)
                        || (include_partial
                            && matches!(
                                d.message_key.as_str(),
                                "syntax_error_node" | "syntax_missing_node"
                            ))
                })
                .collect();
            if !matching_diags.is_empty() {
                for d in matching_diags {
                    out.push(WireDiagnostic::from_analysis_diag(d, self));
                }
            } else if intr.parse_status == ParseStatus::Error {
                let mut wd = WireDiagnostic::message("source file failed to parse");
                wd.path = Some(self.analysis_to_project_rel(&intr.path));
                wd.code = Some("MALFORMED_INPUT".to_string());
                out.push(wd);
            } else if include_partial && intr.parse_status == ParseStatus::Partial {
                let mut wd = WireDiagnostic::message("source file parsed partially with syntax errors");
                wd.path = Some(self.analysis_to_project_rel(&intr.path));
                wd.code = Some("MALFORMED_INPUT".to_string());
                out.push(wd);
            }
        }
        out
    }

    /// Resolves a project-relative anchor path into a validated repo-relative path.
    pub fn resolve_project_anchor(&self, anchor: &str) -> Result<RepoPath, WireFailure> {
        let trimmed = anchor.trim().trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            return Ok(self.project.clone());
        }
        let combined = if self.project.is_root() {
            trimmed.to_string()
        } else {
            format!("{}/{}", self.project.as_str(), trimmed)
        };
        RepoPath::new_non_empty(&combined)
            .map_err(|_| WireFailure::summary_only("subject anchor path is outside repository"))
    }

    /// Checks whether a repo-relative anchor is permitted by the **resolved scope OR declared scope**
    /// (matching upstream SDK `subjectExists` / `subjectMatches` semantics).
    pub fn is_within_scope_or_declared(&self, repo_path: &RepoPath) -> bool {
        if self.resolved_scope.is_none() && self.declared_scope.is_none() {
            return true;
        }
        if let Some(ref resolved) = self.resolved_scope
            && matches_literal_scope(resolved, repo_path.as_str())
        {
            return true;
        }
        if let Some(ref declared) = self.declared_scope
            && matches_glob_scope(declared, self.declared_scope_raw.as_deref(), repo_path.as_str())
        {
            return true;
        }
        false
    }

    /// Formats an analysis-local path (already relative to `self.project`) for wire output.
    pub fn analysis_to_project_rel(&self, analysis_path: &RepoPath) -> String {
        if analysis_path.is_root() {
            ".".to_string()
        } else {
            analysis_path.as_str().to_string()
        }
    }

    pub fn confidence_for(k: Knowledge) -> &'static str {
        k.projections_confidence()
    }
}

fn require_abs_path(raw: &str, field: &str) -> Result<(), WireFailure> {
    if raw.trim().is_empty() || !Path::new(raw).is_absolute() {
        return Err(WireFailure::summary_only(format!(
            "{field} must be a non-empty absolute path"
        )));
    }
    Ok(())
}

fn default_completeness(extractor: ExtractorKind, view: Option<ExtractorView>) -> Completeness {
    match (extractor, view) {
        (ExtractorKind::Modules, _) => Completeness::Strict,
        (ExtractorKind::Di, Some(ExtractorView::Graph)) => Completeness::Exploration,
        (ExtractorKind::Di, _) => Completeness::Strict,
        (ExtractorKind::RoomSchema, _) | (ExtractorKind::Manifest, _) => Completeness::Exploration,
    }
}

fn resolve_completeness(
    opts: &ProjectionsEmitOptions,
    inputs: &Map<String, Value>,
) -> Result<Completeness, WireFailure> {
    if let Some(raw) = opts.completeness.as_deref() {
        return Completeness::parse(raw);
    }
    if let Some(val) = inputs.get("completeness") {
        let raw = val.as_str().ok_or_else(|| {
            WireFailure::summary_only(
                "invalid inputs.completeness: expected string 'strict' or 'exploration'",
            )
        })?;
        return Completeness::parse(raw);
    }
    Ok(default_completeness(opts.extractor, opts.view))
}

fn parse_project_path(raw: &str) -> Result<RepoPath, WireFailure> {
    if raw.is_empty() {
        return Ok(RepoPath::root());
    }
    RepoPath::new_non_empty(raw)
        .map_err(|_| WireFailure::summary_only("invalid repository.project path"))
}

fn read_file_list(path: &Path) -> Result<Vec<RepoPath>, WireFailure> {
    let file = std::fs::File::open(path).map_err(|_| {
        WireFailure::summary_only("unable to open runner-supplied repository.files.file")
    })?;
    let mut buf = Vec::new();
    file.take(MAX_FILE_LIST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| WireFailure::summary_only("failed reading repository.files.file"))?;
    if buf.len() as u64 > MAX_FILE_LIST_BYTES {
        return Err(WireFailure::summary_only(
            "repository.files.file exceeds maximum allowed size",
        ));
    }
    let arr: Vec<String> = serde_json::from_slice(&buf).map_err(|_| {
        WireFailure::summary_only("The revision's file list is not a JSON array of paths")
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for raw in arr {
        let rp = RepoPath::new_non_empty(&raw)
            .map_err(|_| WireFailure::summary_only("invalid path entry in repository.files.file"))?;
        out.push(rp);
    }
    Ok(out)
}

fn strip_project_prefix(repo_path: &RepoPath, project: &RepoPath) -> Option<RepoPath> {
    if project.is_root() {
        return Some(repo_path.clone());
    }
    let pfx = format!("{}/", project.as_str());
    let rest = repo_path.as_str().strip_prefix(&pfx)?;
    RepoPath::new_non_empty(rest).ok()
}

fn filter_to_project_and_scope(
    paths: Vec<RepoPath>,
    project: &RepoPath,
    resolved_scope: Option<&[String]>,
) -> Vec<RepoPath> {
    paths
        .into_iter()
        .filter(|rp| {
            let in_project = project.is_root()
                || rp.as_str().starts_with(&format!("{}/", project.as_str()));
            let in_scope =
                resolved_scope.is_none_or(|s| matches_literal_scope(s, rp.as_str()));
            in_project && in_scope
        })
        .collect()
}

/// Literal directory/file scope matching matching upstream `runtime/scope.rs`.
/// Preserves exact bytes (including whitespace) and NEVER interprets resolved entries as globs.
fn matches_literal_scope(entries: &[String], repo_path: &str) -> bool {
    for raw in entries {
        let entry = raw.strip_suffix('/').unwrap_or(raw.as_str());
        if entry.is_empty() || entry == "." {
            return true;
        }
        if repo_path == entry {
            return true;
        }
        if let Some(rest) = repo_path.strip_prefix(entry)
            && rest.starts_with('/')
        {
            return true;
        }
    }
    false
}

/// Compiles declared scope globs with `literal_separator(true)` matching upstream `runtime/scope.rs`.
fn compile_declared_scope(patterns: &[String]) -> Result<GlobSet, WireFailure> {
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let trimmed = raw.strip_suffix('/').unwrap_or(raw.as_str());
        if trimmed.is_empty() || trimmed == "." {
            let g = GlobBuilder::new("**")
                .literal_separator(true)
                .build()
                .map_err(|_| WireFailure::summary_only("invalid declaredScope pattern"))?;
            builder.add(g);
            continue;
        }
        let g = GlobBuilder::new(trimmed)
            .literal_separator(true)
            .build()
            .map_err(|_| WireFailure::summary_only("invalid declaredScope pattern"))?;
        builder.add(g);
        let nested = format!("{trimmed}/**");
        if let Ok(ng) = GlobBuilder::new(&nested).literal_separator(true).build() {
            builder.add(ng);
        }
    }
    builder
        .build()
        .map_err(|_| WireFailure::summary_only("failed to compile declaredScope"))
}

fn matches_glob_scope(gs: &GlobSet, raw_patterns: Option<&[String]>, repo_path: &str) -> bool {
    if gs.is_match(repo_path) {
        return true;
    }
    // Check covering directory globs matching upstream `runtime/scope.rs`:
    // handles `/**/*`, `/**`, and `/*` with glob-compiled prefixes (e.g. `*/schemas/**` covers `app/schemas`).
    if let Some(pats) = raw_patterns {
        for raw in pats {
            let pat = raw.strip_suffix('/').unwrap_or(raw.as_str());
            for suffix in ["/**/*", "/**", "/*"] {
                if let Some(prefix) = pat.strip_suffix(suffix) {
                    if prefix.is_empty() || prefix == "." {
                        return true;
                    }
                    if let Ok(pg) = GlobBuilder::new(prefix).literal_separator(true).build() {
                        let matcher = pg.compile_matcher();
                        if matcher.is_match(repo_path) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

pub fn cap_warnings(mut warnings: Vec<WireDiagnostic>) -> Vec<WireDiagnostic> {
    warnings.truncate(MAX_WARNINGS);
    warnings
}

/// Strips control characters and caps length so warnings/failures never leak multi-line excerpts.
pub fn sanitize_message(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unspecified diagnostic".to_string()
    } else {
        truncate_chars(trimmed, 400)
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

fn source_io_to_failure(err: SourceIoError) -> WireFailure {
    WireFailure::summary_only(err.to_string())
}

/// Publishes bytes atomically to `target_path` via exclusive sibling `<file>.tmp` with `0o644`.
///
/// Upstream `githubnext/projections` v0.13.0 only allows `<file>` and `<file>.tmp` inside the
/// result directory. Refuses symlinks at the target path and NEVER deletes a pre-existing temp file.
pub fn write_atomic_0644(target_path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target_path
        .file_name()
        .ok_or_else(|| AppError::InvalidArgument("result path has no file name".into()))?
        .to_string_lossy();

    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && meta.file_type().is_symlink()
    {
        return Err(AppError::Io(
            "refusing to write to symlink result target".into(),
        ));
    }

    let tmp_path = parent.join(format!("{file_name}.tmp"));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| AppError::Io(format!("failed to create temp result file: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                AppError::Io(format!(
                    "failed to set 0644 permissions on result file: {e}"
                ))
            })?;
    }

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AppError::Io(format!("failed writing temp result file: {e}")));
    }
    drop(file);

    std::fs::rename(&tmp_path, target_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        AppError::Io(format!("failed renaming temp result file: {e}"))
    })?;

    Ok(())
}

/// Publishes a successful extraction document, enforcing `result.maxBytes` separately from
/// the 256 KiB failure report cap.
pub fn publish_extraction(
    extraction: &WireExtraction,
    result_target: Option<&RequestResultTarget>,
    out_path: Option<&Path>,
) -> Result<i32, AppError> {
    let bytes = match extraction.to_escaped_json_bytes() {
        Ok(b) => b,
        Err(fail) => return publish_failure(&fail, result_target, out_path),
    };

    if let Some(target) = result_target {
        let limit = target.max_bytes_usize();
        if bytes.len() > limit {
            let fail = WireFailure::summary_only(format_result_too_large(bytes.len(), limit));
            return publish_failure(&fail, Some(target), None);
        }
        write_atomic_0644(Path::new(&target.file), &bytes)?;
        return Ok(0);
    }

    if let Some(path) = out_path {
        write_atomic_0644(path, &bytes)?;
        return Ok(0);
    }

    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&bytes)
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
        .map_err(|e| AppError::Io(format!("failed writing extraction to stdout: {e}")))?;
    Ok(0)
}

/// Publishes a bounded (`<= 256 KiB`) failure report and returns exit code `1`.
pub fn publish_failure(
    failure: &WireFailure,
    result_target: Option<&RequestResultTarget>,
    out_path: Option<&Path>,
) -> Result<i32, AppError> {
    let bytes = failure.to_json_bytes();
    if let Some(target) = result_target {
        write_atomic_0644(Path::new(&target.file), &bytes)?;
        return Ok(1);
    }
    if let Some(path) = out_path {
        write_atomic_0644(path, &bytes)?;
        return Ok(1);
    }
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&bytes)
        .and_then(|()| stdout.write_all(b"\n"))
        .and_then(|()| stdout.flush())
        .map_err(|e| AppError::Io(format!("failed writing failure report to stdout: {e}")))?;
    eprintln!("android-graph: {}", failure.summary);
    Ok(1)
}

/// Converts an `unresolved` entry produced by [`diag_to_unresolved_entry`] into a [`WireDiagnostic`].
pub fn wire_diagnostic_from_unresolved(entry: &Value) -> Option<WireDiagnostic> {
    let obj = entry.as_object()?;
    let msg = obj
        .get("reason")
        .or_else(|| obj.get("message"))
        .and_then(Value::as_str)?;
    let path = obj
        .get("source")
        .or_else(|| obj.get("path"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let line = obj
        .get("line")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let column = obj
        .get("column")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let code = obj
        .get("code")
        .and_then(Value::as_str)
        .map(str::to_string);
    Some(WireDiagnostic {
        message: sanitize_message(msg),
        path,
        line,
        column,
        code,
    })
}

/// Formats `DomainOutput` unresolved summary safely for `metadata.unresolved`.
pub fn diag_to_unresolved_entry(diag: &Diagnostic, ctx: &ProjectionsContext) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "code".to_string(),
        Value::String(diag.reason_code.as_str().to_string()),
    );
    obj.insert("reason".to_string(), Value::String(diag.message_key.clone()));
    match &diag.location {
        DiagnosticLocation::Source { path, span } => {
            obj.insert(
                "source".to_string(),
                Value::String(ctx.analysis_to_project_rel(path)),
            );
            obj.insert("line".to_string(), Value::from(span.line()));
            obj.insert("column".to_string(), Value::from(span.col()));
        }
        DiagnosticLocation::Global { global_kind } => {
            obj.insert(
                "source".to_string(),
                Value::String(global_kind.as_str().to_string()),
            );
        }
    }
    Value::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_repo(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-proj-proto-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn extract_repository_discovers_manifest_gradle_src_files() {
        let dir = temp_repo("manifest-srcfile");
        std::fs::create_dir_all(dir.join("app/config")).unwrap();
        std::fs::write(dir.join("settings.gradle.kts"), "include(\":app\")\n").unwrap();
        std::fs::write(
            dir.join("app/build.gradle.kts"),
            r#"android {
    sourceSets.getByName("debug").manifest.srcFile("config/debug.xml")
}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("app/config/debug.xml"),
            "<manifest package=\"com.example.dbg\"/>\n",
        )
        .unwrap();

        let opts = ProjectionsEmitOptions {
            extractor: ExtractorKind::Manifest,
            view: None,
            contract: PROJECTIONS_CONTRACT_VERSION,
            projections_stdin: false,
            repo_root: Some(dir.clone()),
            out_path: None,
            completeness: None,
            gradle_settings: Default::default(),
        };
        let ctx = ProjectionsContext::from_standalone_repo(&opts).unwrap();
        let extracted = ctx.extract_repository().unwrap();
        assert!(
            extracted
                .intrinsics
                .iter()
                .any(|f| f.path.as_str() == "app/config/debug.xml"),
            "projections must discover manifest.srcFile target; got {:?}",
            extracted
                .intrinsics
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_and_extract_rejects_sha_and_length_mismatch() {
        let dir = temp_repo("toctou");
        std::fs::write(dir.join("settings.gradle.kts"), "rootProject.name = \"demo\"\n").unwrap();

        let opts = ProjectionsEmitOptions {
            extractor: ExtractorKind::Modules,
            view: None,
            contract: PROJECTIONS_CONTRACT_VERSION,
            projections_stdin: false,
            repo_root: Some(dir.clone()),
            out_path: None,
            completeness: None,
            gradle_settings: Default::default(),
        };
        let ctx = ProjectionsContext::from_standalone_repo(&opts).unwrap();
        let initial = ctx.reader.discover_initial().unwrap();
        let mut df = initial.files[0].clone();
        df.content_sha256[0] ^= 0xFF;
        assert!(
            ctx.read_and_extract(&df).is_err(),
            "SHA-256 mismatch between discovery and read must fail"
        );

        let mut df_len = initial.files[0].clone();
        df_len.byte_len += 1;
        assert!(
            ctx.read_and_extract(&df_len).is_err(),
            "byte_len mismatch between discovery and read must fail"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_files_match_inventory_rejects_mutated_expansion_file() {
        let dir = temp_repo("expansion-toctou");
        std::fs::create_dir_all(dir.join("app/config")).unwrap();
        std::fs::write(dir.join("settings.gradle.kts"), "include(\":app\")\n").unwrap();
        std::fs::write(
            dir.join("app/build.gradle.kts"),
            "android { sourceSets.getByName(\"debug\").manifest.srcFile(\"config/debug.xml\") }\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("app/config/debug.xml"),
            "<manifest package=\"com.example.a\"/>\n",
        )
        .unwrap();

        let opts = ProjectionsEmitOptions {
            extractor: ExtractorKind::Manifest,
            view: None,
            contract: PROJECTIONS_CONTRACT_VERSION,
            projections_stdin: false,
            repo_root: Some(dir.clone()),
            out_path: None,
            completeness: None,
            gradle_settings: Default::default(),
        };
        let ctx = ProjectionsContext::from_standalone_repo(&opts).unwrap();
        let initial = ctx.reader.discover_initial().unwrap();
        let mut by_path = BTreeMap::new();
        for f in &initial.files {
            let (_, intr) = ctx.read_and_extract(f).unwrap();
            by_path.insert(f.path.clone(), intr);
        }
        let refs = collect_declared_refs(by_path.values());
        let exp1 = ctx.reader.finalize_inventory(&initial, &refs).unwrap();
        for nf in &exp1.newly_discovered {
            let (_, intr) = ctx.read_and_extract(nf).unwrap();
            by_path.insert(nf.path.clone(), intr);
        }

        // Mutate the expansion-discovered file from A -> B before second finalization pass.
        std::fs::write(
            dir.join("app/config/debug.xml"),
            "<manifest package=\"com.example.mutated\"/>\n",
        )
        .unwrap();
        let exp2 = ctx.reader.finalize_inventory(&initial, &refs).unwrap();
        assert!(
            ctx.reader.verify_unchanged(&exp2.inventory, &refs).is_ok(),
            "filesystem replay alone matches B == B"
        );
        assert!(
            verify_files_match_inventory(&by_path, &exp2.inventory).is_err(),
            "extracted facts (A) must be rejected against newer finalized inventory (B)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
