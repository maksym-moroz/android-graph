//! Definitions, strict input schemas, validation, and handlers for all 6 read-only MCP tools.

use std::collections::BTreeMap;
use std::path::Path;

use analysis::id::{ManifestComponentId, RoomHistoryId};
use analysis::model::di::BindingFamily;
use analysis::model::manifest::ManifestComponentKind;
use analysis::source::RepoPath;
use rmcp::ErrorData as McpError;
use rmcp::handler::server::tool::schema_for_input;
use rmcp::model::{CallToolResult, JsonObject, ProtocolVersion, RequestId, Tool, ToolAnnotations};
use schemars::JsonSchema;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use store::query::{
    BlastRadiusRequest, DiBindingItem, FindDiBindingRequest, GraphStatusRequest,
    ManifestEntrypointsRequest, QueryEngine, RoomDiffQueryRequest, TracePathRequest,
    blast_budget_key,
};

use crate::freshness::assess_freshness;
use crate::room_query::execute_room_schema_diff;
use crate::types::{FreshnessOptions, FreshnessState};

use super::wire::{
    MAX_MCP_RESPONSE_BYTES, bounded_dual_error, build_dual_success, cumulative_json_bytes,
    fit_or_item_too_large, item_too_large_error, knowledge_to_confidence, map_app_error,
    map_query_error, paginate_to_wire, serialized_wire_size,
};

const DEFAULT_LIMIT: usize = 15;
const MAX_LIMIT: usize = 50;
const DEFAULT_MAX_HOPS: u32 = 12;
const MAX_TRACE_HOPS: u32 = 30;
const DEFAULT_UNRESOLVED_LIMIT: usize = 10;

const VALID_BLAST_SECTIONS: &[&str] = &[
    "summary",
    "compile_abi_impact",
    "runtime_impact",
    "compile_classpath",
    "runtime_classpath",
    "unit_test",
    "android_test",
    "test_fixtures",
    "screenshot_test",
    "processor",
    "lint",
    "baseline_profile",
    "test_codegen_impact",
    "unresolved",
];

fn default_auto() -> String {
    "auto".to_string()
}

fn default_summary() -> String {
    "summary".to_string()
}

fn default_components() -> String {
    "components".to_string()
}

fn default_true() -> bool {
    true
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

fn default_max_hops() -> u32 {
    DEFAULT_MAX_HOPS
}

fn default_unresolved_limit() -> usize {
    DEFAULT_UNRESOLVED_LIMIT
}

// --- Tool input schemas (strict `deny_unknown_fields`) ---

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleBlastRadiusArgs {
    /// Module ID, Gradle module label (e.g. ":core:ui"), or repo-relative file path.
    pub target: String,
    /// Target interpretation: "auto" (default), "module", or "file".
    #[serde(default = "default_auto")]
    pub target_kind: String,
    /// Optional propagation depth limit (null for unbounded fixed point).
    #[serde(default)]
    pub max_depth: Option<u32>,
    /// Output section: "summary" (default) or an impact/unresolved bucket.
    #[serde(default = "default_summary")]
    pub section: String,
    /// Include test components during traversal (default: true).
    #[serde(default = "default_true")]
    pub include_tests: bool,
    /// Include unresolved rows when querying section="unresolved" (default: true).
    #[serde(default = "default_true")]
    pub include_unresolved: bool,
    /// Max items per page (1..=50, default: 15).
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Opaque continuation cursor from a previous page.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// Wire-schema mirror for `analysis::model::di::BindingFamily` (keeps `analysis` free of `schemars`).
#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BindingFamilyArg {
    Dagger,
    Koin,
    Metro,
}

impl From<BindingFamilyArg> for BindingFamily {
    fn from(value: BindingFamilyArg) -> Self {
        match value {
            BindingFamilyArg::Dagger => Self::Dagger,
            BindingFamilyArg::Koin => Self::Koin,
            BindingFamilyArg::Metro => Self::Metro,
        }
    }
}

/// Wire-schema mirror for `analysis::model::manifest::ManifestComponentKind`.
#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ManifestComponentKindArg {
    Activity,
    ActivityAlias,
    Service,
    Receiver,
    Provider,
}

impl From<ManifestComponentKindArg> for ManifestComponentKind {
    fn from(value: ManifestComponentKindArg) -> Self {
        match value {
            ManifestComponentKindArg::Activity => Self::Activity,
            ManifestComponentKindArg::ActivityAlias => Self::ActivityAlias,
            ManifestComponentKindArg::Service => Self::Service,
            ManifestComponentKindArg::Receiver => Self::Receiver,
            ManifestComponentKindArg::Provider => Self::Provider,
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindDiBindingArgs {
    /// Nominal type name (FQN or simple name). Generic expressions (e.g. Foo<Bar>) are rejected.
    #[serde(rename = "type")]
    pub type_query: String,
    /// Match mode: "auto" (default), "exact_fqn", or "simple_name".
    #[serde(default = "default_auto")]
    pub match_mode: String,
    /// Optional exact qualifier filter.
    #[serde(default)]
    pub qualifier: Option<String>,
    /// Optional Gradle build ID filter.
    #[serde(default)]
    pub build_id: Option<String>,
    /// Optional Gradle module/project filter.
    #[serde(default)]
    pub gradle_project: Option<String>,
    /// Optional source set filter (e.g. "main").
    #[serde(default)]
    pub source_set: Option<String>,
    /// Optional DI family filter: "dagger", "koin", or "metro".
    #[serde(default)]
    pub family: Option<BindingFamilyArg>,
    /// Include test and @TestInstallIn bindings (default: false).
    #[serde(default)]
    pub include_tests: bool,
    /// Include multibinding contributions (default: true).
    #[serde(default = "default_true")]
    pub include_multibindings: bool,
    /// Include unresolved binding entries (default: true).
    #[serde(default = "default_true")]
    pub include_unresolved: bool,
    /// Max items per page (1..=50, default: 15).
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Opaque continuation cursor from a previous page.
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoomSchemaDiffArgs {
    /// Optional exact RoomHistoryId selector.
    #[serde(default)]
    pub history_id: Option<String>,
    /// Optional repo-relative Room schema export root directory.
    #[serde(default)]
    pub export_root: Option<String>,
    /// Optional Room database class FQN filter.
    #[serde(default)]
    pub database_fqn: Option<String>,
    /// Starting schema version (must be paired with `to_version`).
    #[serde(default)]
    pub from_version: Option<i32>,
    /// Target schema version (must be paired with `from_version`).
    #[serde(default)]
    pub to_version: Option<i32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntrypointsArgs {
    /// View mode: "components" (default) or "intent_filters".
    #[serde(default = "default_components")]
    pub view: String,
    /// Optional exact ManifestComponentId filter.
    #[serde(default)]
    pub component_id: Option<String>,
    /// Optional Gradle module filter (paired with `source_set` when both are provided).
    #[serde(default)]
    pub module: Option<String>,
    /// Optional source set filter (paired with `module` when both are provided).
    #[serde(default)]
    pub source_set: Option<String>,
    /// Optional component kind filter.
    #[serde(default)]
    pub component_kind: Option<ManifestComponentKindArg>,
    /// Return only definitively exported components (default: false).
    #[serde(default)]
    pub exported_only: bool,
    /// Filter by intent-filter `<action android:name>`.
    #[serde(default)]
    pub action: Option<String>,
    /// Filter by `<data android:scheme>` within the same intent filter.
    #[serde(default)]
    pub scheme: Option<String>,
    /// Filter by `<data android:host>` (paired with `port`) within the same intent filter.
    #[serde(default)]
    pub host: Option<String>,
    /// Filter by `<data android:port>` (paired with `host`) within the same intent filter.
    #[serde(default)]
    pub port: Option<String>,
    /// Filter by `<data android:mimeType>` within the same intent filter.
    #[serde(default)]
    pub mime_type: Option<String>,
    /// Filter by `<data android:pathPrefix>` within the same intent filter.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Filter by required `android:permission`.
    #[serde(default)]
    pub permission: Option<String>,
    /// Include components with unresolved exported state (default: true).
    #[serde(default = "default_true")]
    pub include_unresolved: bool,
    /// Max items per page (1..=50, default: 15).
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Opaque continuation cursor from a previous page.
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceDependencyPathArgs {
    /// Source module ID or module label.
    pub from: String,
    /// Target module ID, module label, or external coordinate.
    pub to: String,
    /// Target kind: "auto" (default), "module", or "external".
    #[serde(default = "default_auto")]
    pub to_kind: String,
    /// Maximum path hops (0..=30, default: 12).
    #[serde(default = "default_max_hops")]
    pub max_hops: u32,
    /// Include test components in traversal (default: false).
    #[serde(default)]
    pub include_tests: bool,
    /// Allow unresolved edges during Pass 2 fallback (default: true).
    #[serde(default = "default_true")]
    pub include_unresolved: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GraphStatusArgs {
    /// Run full re-discovery and SHA-256 verification outside the SQLite read tx (default: false).
    #[serde(default)]
    pub verify: bool,
    /// Include top unresolved reason code counts (default: true).
    #[serde(default = "default_true")]
    pub include_top_unresolved: bool,
    /// Maximum unresolved reason entries to include (1..=50, default: 10).
    #[serde(default = "default_unresolved_limit")]
    pub unresolved_limit: usize,
}

// --- Tool catalog registration ---

fn read_only_annotations(title: &str) -> ToolAnnotations {
    ToolAnnotations::with_title(title)
        .read_only(true)
        .destructive(false)
        .idempotent(true)
        .open_world(false)
}

fn make_tool<T: JsonSchema + 'static>(
    name: &'static str,
    title: &'static str,
    description: &'static str,
) -> Tool {
    let schema = schema_for_input::<T>()
        .unwrap_or_else(|e| panic!("invalid JSON schema for tool '{name}': {e}"));
    Tool::new(name, description, schema)
        .with_title(title)
        .with_annotations(read_only_annotations(title))
}

/// Returns the complete static catalog of all 6 read-only MCP tools.
pub fn build_tool_catalog() -> Vec<Tool> {
    vec![
        make_tool::<ModuleBlastRadiusArgs>(
            "module_blast_radius",
            "Module Blast Radius",
            "Static declaration-graph blast radius with 4-channel propagation, compile/runtime/test-codegen impact buckets, and 3-category unresolved cone.",
        ),
        make_tool::<FindDiBindingArgs>(
            "find_di_binding",
            "Find DI Binding",
            "Lookup Hilt/Dagger/JSR-330, Metro, and Koin DI declarations by literal unescaped nominal type (no generic or backtick syntax). Reports cardinality, coverage gaps, confidence, and provenance.",
        ),
        make_tool::<RoomSchemaDiffArgs>(
            "room_schema_diff",
            "Room Schema Diff",
            "Intra-snapshot structural diff of exported Room schema JSON histories with selection ambiguity reporting and export diagnostics.",
        ),
        make_tool::<ManifestEntrypointsArgs>(
            "manifest_entrypoints",
            "Manifest Entrypoints",
            "Query pre-merger source AndroidManifest components and intent filters with paired (module, source_set) and same-filter <data> matching.",
        ),
        make_tool::<TraceDependencyPathArgs>(
            "trace_dependency_path",
            "Trace Dependency Path",
            "Two-pass cycle-safe dependency path trace over the fixed relationship allowlist (dep, depends_on, gradle_dep, project_dependency, external_dependency). Per-hop confidence reflects declaration knowledge only; check completeness for guarded or unverified paths.",
        ),
        make_tool::<GraphStatusArgs>(
            "graph_status",
            "Graph Status",
            "Privacy-safe index status, domain counts, confidence breakdown, bounded top unresolved reasons, and observational freshness (omits local paths).",
        ),
    ]
}

// --- Validated dispatch enum ---

pub enum ValidatedToolCall {
    ModuleBlastRadius(BlastRadiusRequest),
    FindDiBinding(FindDiBindingRequest),
    RoomSchemaDiff(RoomDiffQueryRequest),
    ManifestEntrypoints(ManifestEntrypointsRequest),
    TraceDependencyPath(TracePathRequest),
    GraphStatus(GraphStatusRequest),
}

/// Note: `rmcp` deserializes the raw JSON-RPC frame into `JsonObject` before invoking
/// `ServerHandler::call_tool`, so duplicate JSON keys and malformed outer `arguments` shapes are
/// handled at the transport/SDK layer prior to this parser.
fn parse_strict_args<T: DeserializeOwned>(raw: Option<JsonObject>) -> Result<T, McpError> {
    let map = raw.unwrap_or_default();
    serde_json::from_value(Value::Object(map))
        .map_err(|_| McpError::invalid_params("invalid tool arguments", None))
}

fn validate_limit(limit: usize) -> Result<usize, McpError> {
    if limit == 0 || limit > MAX_LIMIT {
        return Err(McpError::invalid_params(
            "limit must be between 1 and 50",
            None,
        ));
    }
    Ok(limit)
}

/// Accepts only literal unescaped nominal identifier segments matching `store::query`'s literal
/// string lookup (rejects Kotlin backtick syntax so equivalent spellings never yield false `missing`).
fn validate_di_type_query(query: &str, match_mode: &str) -> Result<(), McpError> {
    store::query::validate_di_type_query(query, match_mode)
        .map(|_| ())
        .map_err(|msg| McpError::invalid_params(msg, None))
}

/// Parses and validates tool name and arguments strictly, returning exact JSON-RPC `-32602`
/// with a bounded static message on any invalid parameter or unknown tool.
pub fn parse_and_validate_call(
    tool_name: &str,
    arguments: Option<JsonObject>,
) -> Result<ValidatedToolCall, McpError> {
    match tool_name {
        "module_blast_radius" => {
            let args: ModuleBlastRadiusArgs = parse_strict_args(arguments)?;
            if args.target.trim().is_empty() {
                return Err(McpError::invalid_params("target must be non-empty", None));
            }
            if !matches!(args.target_kind.as_str(), "auto" | "module" | "file") {
                return Err(McpError::invalid_params("unsupported target_kind", None));
            }
            if !VALID_BLAST_SECTIONS.contains(&args.section.as_str()) {
                return Err(McpError::invalid_params("unsupported section", None));
            }
            let limit = validate_limit(args.limit)?;
            Ok(ValidatedToolCall::ModuleBlastRadius(BlastRadiusRequest {
                target: args.target,
                target_kind: args.target_kind,
                max_depth: args.max_depth,
                section: args.section,
                include_tests: args.include_tests,
                include_unresolved: args.include_unresolved,
                limit,
                cursor: args.cursor,
            }))
        }
        "find_di_binding" => {
            let args: FindDiBindingArgs = parse_strict_args(arguments)?;
            validate_di_type_query(&args.type_query, &args.match_mode)?;
            let limit = validate_limit(args.limit)?;
            Ok(ValidatedToolCall::FindDiBinding(FindDiBindingRequest {
                type_query: args.type_query,
                match_mode: args.match_mode,
                qualifier_filter: args.qualifier,
                build_id: args.build_id,
                gradle_project: args.gradle_project,
                source_set: args.source_set,
                family: args.family.map(Into::into),
                include_tests: args.include_tests,
                include_multibindings: args.include_multibindings,
                include_unresolved: args.include_unresolved,
                limit,
                cursor: args.cursor,
            }))
        }
        "room_schema_diff" => {
            let args: RoomSchemaDiffArgs = parse_strict_args(arguments)?;
            if args.from_version.is_some() != args.to_version.is_some() {
                return Err(McpError::invalid_params(
                    "specify both from_version and to_version, or neither",
                    None,
                ));
            }
            if args.from_version.is_some_and(|v| v < 1) || args.to_version.is_some_and(|v| v < 1) {
                return Err(McpError::invalid_params(
                    "schema versions must be >= 1",
                    None,
                ));
            }
            let history_id = args
                .history_id
                .map(RoomHistoryId::from_raw)
                .transpose()
                .map_err(|_| McpError::invalid_params("invalid history_id", None))?;
            let export_root = args
                .export_root
                .map(RepoPath::new)
                .transpose()
                .map_err(|_| McpError::invalid_params("invalid export_root", None))?;
            Ok(ValidatedToolCall::RoomSchemaDiff(RoomDiffQueryRequest {
                history_id,
                export_root,
                database_fqn: args.database_fqn,
                from_version: args.from_version,
                to_version: args.to_version,
            }))
        }
        "manifest_entrypoints" => {
            let args: ManifestEntrypointsArgs = parse_strict_args(arguments)?;
            if !matches!(args.view.as_str(), "components" | "intent_filters") {
                return Err(McpError::invalid_params(
                    "unsupported view; expected components or intent_filters",
                    None,
                ));
            }
            let component_id = args
                .component_id
                .map(ManifestComponentId::from_raw)
                .transpose()
                .map_err(|_| McpError::invalid_params("invalid component_id", None))?;
            let limit = validate_limit(args.limit)?;
            Ok(ValidatedToolCall::ManifestEntrypoints(
                ManifestEntrypointsRequest {
                    view: args.view,
                    component_id,
                    module: args.module,
                    source_set: args.source_set,
                    component_kind: args.component_kind.map(Into::into),
                    exported_only: args.exported_only,
                    action: args.action,
                    scheme: args.scheme,
                    host: args.host,
                    port: args.port,
                    mime_type: args.mime_type,
                    path_prefix: args.path_prefix,
                    permission: args.permission,
                    include_unresolved: args.include_unresolved,
                    limit,
                    cursor: args.cursor,
                },
            ))
        }
        "trace_dependency_path" => {
            let args: TraceDependencyPathArgs = parse_strict_args(arguments)?;
            if args.from.trim().is_empty() || args.to.trim().is_empty() {
                return Err(McpError::invalid_params(
                    "from and to must be non-empty",
                    None,
                ));
            }
            if !matches!(args.to_kind.as_str(), "auto" | "module" | "external") {
                return Err(McpError::invalid_params("unsupported to_kind", None));
            }
            if args.max_hops > MAX_TRACE_HOPS {
                return Err(McpError::invalid_params(
                    "max_hops must be between 0 and 30",
                    None,
                ));
            }
            Ok(ValidatedToolCall::TraceDependencyPath(TracePathRequest {
                from: args.from,
                to: args.to,
                to_kind: args.to_kind,
                max_hops: args.max_hops,
                include_tests: args.include_tests,
                include_unresolved: args.include_unresolved,
            }))
        }
        "graph_status" => {
            let args: GraphStatusArgs = parse_strict_args(arguments)?;
            let unresolved_limit = validate_limit(args.unresolved_limit)?;
            Ok(ValidatedToolCall::GraphStatus(GraphStatusRequest {
                verify: args.verify,
                include_top_unresolved: args.include_top_unresolved,
                unresolved_limit,
            }))
        }
        _ => Err(McpError::invalid_params("unknown tool", None)),
    }
}

// --- Execution inside `spawn_blocking` (fresh short-lived read-only QueryEngine per call) ---

pub fn execute_tool_call(
    call: ValidatedToolCall,
    db_path: &Path,
    canonical_root_path: &Path,
    canonical_root: &str,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
    is_cancelled: &dyn Fn() -> bool,
) -> CallToolResult {
    if is_cancelled() {
        return bounded_dual_error(id, protocol_version, "CANCELLED", "request cancelled", None, None);
    }
    let engine = match QueryEngine::open(db_path, canonical_root, false) {
        Ok(engine) => engine,
        Err(err) => return map_query_error(&err, id, protocol_version),
    };
    if is_cancelled() {
        drop(engine);
        return bounded_dual_error(id, protocol_version, "CANCELLED", "request cancelled", None, None);
    }

    match call {
        ValidatedToolCall::ModuleBlastRadius(req) => {
            exec_module_blast_radius(&engine, &req, id, protocol_version)
        }
        ValidatedToolCall::FindDiBinding(req) => {
            exec_find_di_binding(&engine, &req, id, protocol_version)
        }
        ValidatedToolCall::RoomSchemaDiff(req) => {
            exec_room_schema_diff(&engine, &req, id, protocol_version)
        }
        ValidatedToolCall::ManifestEntrypoints(req) => {
            exec_manifest_entrypoints(&engine, &req, id, protocol_version)
        }
        ValidatedToolCall::TraceDependencyPath(req) => {
            exec_trace_dependency_path(&engine, &req, id, protocol_version)
        }
        ValidatedToolCall::GraphStatus(req) => {
            exec_graph_status(engine, &req, canonical_root_path, id, protocol_version, is_cancelled)
        }
    }
}

fn exec_module_blast_radius(
    engine: &QueryEngine,
    req: &BlastRadiusRequest,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
) -> CallToolResult {
    let resp = match engine.module_blast_radius(req) {
        Ok(r) => r,
        Err(e) => return map_query_error(&e, id, protocol_version),
    };
    let params_hash = match req.cursor_params_hash() {
        Ok(h) => h,
        Err(e) => return map_query_error(&e, id, protocol_version),
    };
    let budget_key = blast_budget_key();
    let projected: Vec<Value> = resp
        .page
        .items
        .iter()
        .map(|k| {
            let item = &k.item;
            json!({
                "module_id": item.module_id,
                "module_path": item.module_path,
                "component_kind": item.component_kind,
                "variant_scope": item.variant_scope,
                "bucket": item.bucket,
                "depth": item.depth,
                "confidence": knowledge_to_confidence(item.knowledge),
                "knowledge": item.knowledge,
                "truth_boundary": item.truth_boundary,
            })
        })
        .collect();

    paginate_to_wire(
        id,
        protocol_version,
        &resp.page.meta.identity,
        "module_blast_radius",
        params_hash,
        Some(&budget_key),
        &resp.page.items,
        &projected,
        resp.page.has_more_in_store,
        &resp.page.completeness,
        |slice, next_cursor, completeness| {
            json!({
                "meta": resp.page.meta,
                "completeness": completeness,
                "summary": resp.summary,
                "items": slice,
                "next_cursor": next_cursor,
            })
        },
    )
}

fn di_item_to_json(item: &DiBindingItem) -> Value {
    let mut provenance = serde_json::Map::new();
    provenance.insert("file".to_string(), json!(item.path));
    provenance.insert("line".to_string(), json!(item.span.line()));
    provenance.insert("col".to_string(), json!(item.span.col()));
    if let Some(end_line) = item.span.end_line() {
        provenance.insert("end_line".to_string(), json!(end_line));
    }
    if let Some(end_col) = item.span.end_col() {
        provenance.insert("end_col".to_string(), json!(end_col));
    }
    json!({
        "reg_id": item.reg_id,
        "family": item.family,
        "binding_kind": item.binding_kind,
        "declared_type": item.declared_type,
        "qualifier_key": item.qualifier_key,
        "purpose": item.purpose,
        "source_set": item.source_set,
        "confidence": knowledge_to_confidence(item.knowledge),
        "knowledge": item.knowledge,
        "provenance": provenance,
    })
}

fn exec_find_di_binding(
    engine: &QueryEngine,
    req: &FindDiBindingRequest,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
) -> CallToolResult {
    let resp = match engine.find_di_binding(req) {
        Ok(r) => r,
        Err(e) => return map_query_error(&e, id, protocol_version),
    };
    let params_hash = match req.cursor_params_hash() {
        Ok(h) => h,
        Err(e) => return map_query_error(&e, id, protocol_version),
    };
    let projected: Vec<Value> = resp
        .page
        .items
        .iter()
        .map(|k| di_item_to_json(&k.item))
        .collect();

    paginate_to_wire(
        id,
        protocol_version,
        &resp.page.meta.identity,
        "find_di_binding",
        params_hash,
        None,
        &resp.page.items,
        &projected,
        resp.page.has_more_in_store,
        &resp.page.completeness,
        |slice, next_cursor, completeness| {
            json!({
                "meta": resp.page.meta,
                "completeness": completeness,
                "lookup_outcome": resp.lookup_outcome,
                "distinct_match_count": resp.distinct_match_count,
                "possible_match_count": resp.possible_match_count,
                "blocker_count": resp.blocker_count,
                "excluded_test_count": resp.excluded_test_count,
                "coverage": resp.coverage,
                "items": slice,
                "next_cursor": next_cursor,
            })
        },
    )
}

fn exec_room_schema_diff(
    engine: &QueryEngine,
    req: &RoomDiffQueryRequest,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
) -> CallToolResult {
    let resp = match execute_room_schema_diff(engine, req) {
        Ok(r) => r,
        Err(e) => return map_app_error(&e, id, protocol_version),
    };
    let payload = match serde_json::to_value(&resp) {
        Ok(v) => v,
        Err(_) => {
            return bounded_dual_error(
                id,
                protocol_version,
                "SERIALIZATION_ERROR",
                "failed to serialize query response",
                None,
                None,
            );
        }
    };
    fit_or_item_too_large(id, protocol_version, &payload)
}

fn exec_manifest_entrypoints(
    engine: &QueryEngine,
    req: &ManifestEntrypointsRequest,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
) -> CallToolResult {
    let page = match engine.manifest_entrypoints(req) {
        Ok(p) => p,
        Err(e) => return map_query_error(&e, id, protocol_version),
    };
    let params_hash = match req.cursor_params_hash() {
        Ok(h) => h,
        Err(e) => return map_query_error(&e, id, protocol_version),
    };
    let mut projected = Vec::with_capacity(page.items.len());
    for k in &page.items {
        match serde_json::to_value(&k.item) {
            Ok(v) => projected.push(v),
            Err(_) => {
                return bounded_dual_error(
                    id,
                    protocol_version,
                    "SERIALIZATION_ERROR",
                    "failed to serialize query response",
                    None,
                    None,
                );
            }
        }
    }

    paginate_to_wire(
        id,
        protocol_version,
        &page.meta.identity,
        "manifest_entrypoints",
        params_hash,
        None,
        &page.items,
        &projected,
        page.has_more_in_store,
        &page.completeness,
        |slice, next_cursor, completeness| {
            json!({
                "meta": page.meta,
                "manifest_view": "source",
                "completeness": completeness,
                "items": slice,
                "next_cursor": next_cursor,
            })
        },
    )
}

fn exec_trace_dependency_path(
    engine: &QueryEngine,
    req: &TracePathRequest,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
) -> CallToolResult {
    let resp = match engine.trace_dependency_path(req) {
        Ok(r) => r,
        Err(e) => return map_query_error(&e, id, protocol_version),
    };
    let hops_total = resp.hops.len();
    let full_hops: Vec<Value> = resp
        .hops
        .iter()
        .map(|h| {
            json!({
                "edge_id": h.edge_id,
                "from_id": h.from_id,
                "to_id": h.to_id,
                "kind": h.kind,
                "confidence": knowledge_to_confidence(h.knowledge),
                "knowledge": h.knowledge,
            })
        })
        .collect();
    let prefix_bytes = cumulative_json_bytes(&full_hops);

    if 2usize.saturating_mul(prefix_bytes[hops_total]) <= MAX_MCP_RESPONSE_BYTES {
        let full_payload = json!({
            "meta": resp.meta,
            "completeness": resp.completeness,
            "hop_confidence_scope": "declaration_knowledge_only",
            "found": resp.found,
            "shortest_length": resp.shortest_length,
            "stop_reason": resp.stop_reason,
            "hops": full_hops,
            "hops_total": hops_total,
            "hops_truncated": false,
            "coverage": resp.coverage,
            "truncated": resp.truncated,
        });
        let full_res = build_dual_success(&full_payload);
        if serialized_wire_size(id, &full_res, protocol_version) <= MAX_MCP_RESPONSE_BYTES {
            return full_res;
        }
    }

    // Overflow fallback: trim hops tail-first into an explicit preview with honest truncation metadata.
    for k in (0..hops_total).rev() {
        if 2usize.saturating_mul(prefix_bytes[k]) > MAX_MCP_RESPONSE_BYTES {
            continue;
        }
        let mut comp = resp.completeness.clone();
        comp.delivery = "preview".to_string();
        let preview = json!({
            "meta": resp.meta,
            "completeness": comp,
            "hop_confidence_scope": "declaration_knowledge_only",
            "found": resp.found,
            "shortest_length": resp.shortest_length,
            "stop_reason": resp.stop_reason,
            "hops": &full_hops[..k],
            "hops_total": hops_total,
            "hops_truncated": true,
            "coverage": resp.coverage,
            "truncated": true,
        });
        let candidate = build_dual_success(&preview);
        if serialized_wire_size(id, &candidate, protocol_version) <= MAX_MCP_RESPONSE_BYTES {
            return candidate;
        }
    }

    item_too_large_error(id, protocol_version)
}

fn exec_graph_status(
    engine: QueryEngine,
    req: &GraphStatusRequest,
    canonical_root_path: &Path,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
    is_cancelled: &dyn Fn() -> bool,
) -> CallToolResult {
    let store_data = match engine.graph_status(req) {
        Ok(data) => data,
        Err(e) => return map_query_error(&e, id, protocol_version),
    };
    // Explicitly close SQLite read handle & tx BEFORE running any filesystem freshness walk!
    drop(engine);

    if is_cancelled() {
        return bounded_dual_error(id, protocol_version, "CANCELLED", "request cancelled", None, None);
    }

    if let Err(err) = crate::config::load_repo_config(canonical_root_path) {
        let msg = match err {
            crate::types::AppError::InvalidConfig(m) => m,
            _ => "failed to load .android-graph.toml".to_string(),
        };
        return bounded_dual_error(
            id,
            protocol_version,
            "INVALID_CONFIG",
            &msg,
            Some("fix or remove .android-graph.toml and retry"),
            None,
        );
    }

    let freshness_opts = FreshnessOptions::for_verify(req.verify);
    let freshness = assess_freshness(
        canonical_root_path,
        &store_data.meta,
        &store_data.stored_files,
        &freshness_opts,
    );
    let public_meta = store_data.meta.to_public();
    let status = match freshness.state {
        FreshnessState::Stale => "stale",
        FreshnessState::Fresh | FreshnessState::Unknown => "ok",
    };

    let mut nodes_by_domain = BTreeMap::new();
    let mut total_nodes: u64 = 0;
    for (dom, count) in &store_data.node_counts_by_domain {
        nodes_by_domain.insert(dom.as_str(), *count);
        total_nodes = total_nodes.saturating_add(*count);
    }
    let mut edges_by_domain = BTreeMap::new();
    let mut total_edges: u64 = 0;
    for (dom, count) in &store_data.edge_counts_by_domain {
        edges_by_domain.insert(dom.as_str(), *count);
        total_edges = total_edges.saturating_add(*count);
    }

    let mut exact: u64 = 0;
    let mut heuristic: u64 = 0;
    let mut unresolved: u64 = 0;
    for (kn_str, count) in &store_data.knowledge_counts {
        match kn_str.as_str() {
            "declared" | "derived" => exact = exact.saturating_add(*count),
            "heuristic" => heuristic = heuristic.saturating_add(*count),
            "unresolved" => unresolved = unresolved.saturating_add(*count),
            _ => {
                return bounded_dual_error(
                    id,
                    protocol_version,
                    "CORRUPT_INDEX",
                    "index database contains unexpected knowledge classification",
                    Some("rebuild the index with android-graph index"),
                    None,
                );
            }
        }
    }

    let projected_reasons: Vec<Value> = store_data
        .top_unresolved_reasons
        .iter()
        .map(|r| json!(r))
        .collect();
    let prefix_bytes = cumulative_json_bytes(&projected_reasons);
    let fetched_reasons = projected_reasons.len();
    let limit_applied = req.include_top_unresolved.then_some(req.unresolved_limit);

    let projected_assumptions: Vec<Value> = store_data
        .meta
        .config_assumptions
        .iter()
        .map(|a| json!(a))
        .collect();
    let assumptions_prefix_bytes = cumulative_json_bytes(&projected_assumptions);
    let total_assumptions = projected_assumptions.len();

    // First trim top_unresolved_reasons while keeping all assumptions if possible;
    // if assumptions alone exceed the 32 KiB wire budget, trim assumptions too so
    // graph_status remains usable instead of failing with ITEM_TOO_LARGE.
    let mut reason_budget_attempts = Vec::with_capacity(fetched_reasons + 1);
    for k in (0..=fetched_reasons).rev() {
        reason_budget_attempts.push((total_assumptions, k));
    }
    for a in (0..total_assumptions).rev() {
        reason_budget_attempts.push((a, 0));
    }

    for (a_len, k) in reason_budget_attempts {
        if 2usize
            .saturating_mul(prefix_bytes[k].saturating_add(assumptions_prefix_bytes[a_len]))
            > MAX_MCP_RESPONSE_BYTES
        {
            continue;
        }
        let wire_truncated = k < fetched_reasons;
        let assumptions_wire_truncated = a_len < total_assumptions;
        let payload = json!({
            "meta": public_meta,
            "status": status,
            "freshness": freshness,
            "config_assumptions": &projected_assumptions[..a_len],
            "config_assumptions_total": total_assumptions,
            "config_assumptions_wire_truncated": assumptions_wire_truncated,
            "counts": {
                "files": store_data.stored_files.len(),
                "nodes": total_nodes,
                "edges": total_edges,
                "nodes_by_domain": nodes_by_domain,
                "edges_by_domain": edges_by_domain,
            },
            "confidence_breakdown": {
                "exact": exact,
                "heuristic": heuristic,
                "unresolved": unresolved,
                "by_knowledge": store_data.knowledge_counts,
            },
            "top_unresolved_reasons": &projected_reasons[..k],
            "top_unresolved_returned": k,
            "top_unresolved_fetched": fetched_reasons,
            "top_unresolved_limit_applied": limit_applied,
            "top_unresolved_wire_truncated": wire_truncated,
        });
        let candidate = build_dual_success(&payload);
        if serialized_wire_size(id, &candidate, protocol_version) <= MAX_MCP_RESPONSE_BYTES {
            return candidate;
        }
    }

    item_too_large_error(id, protocol_version)
}
