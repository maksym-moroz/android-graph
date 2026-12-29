//! Read-only `QueryEngine`, full domain query DTOs, pagination, and cursor validation.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::marker::PhantomData;
use std::path::Path;

use analysis::contracts::{
    DomainKind, EXTRACTOR_VERSION, QUERY_SEMANTICS_VERSION, RESOLVER_VERSION,
    canonical_json_bytes, parse_json_no_dup_keys,
};
use analysis::id::{
    ManifestComponentId, ManifestIntentFilterId, RoomDatabaseId, RoomHistoryId, pct_enc,
};
use analysis::model::di::{BindingFamily, Purpose};
use analysis::model::manifest::{
    BooleanDeclaration, DataElement, ExportedState, IntentFilter, ManifestComponentKind,
    MergerDirectives, MergerNodeAction, ParentRemovalDirective, SourceSetRegistration,
    StringAttribute, UriRelativeFilterGroup, interpret_exported, is_launcher_only,
};
use analysis::model::room::{
    AutoMigrationEvidence, DeferrableState, OrdersState, RoomColumn, RoomDiffReport,
    RoomExportIssue, RoomForeignKey, RoomIndex, RoomSchemaSnapshot, RoomSelection, RoomTable,
    RoomView, UnknownFieldSummary, VersionRange,
};
use analysis::provenance::{Knowledge, Span};
use analysis::source::{DiscoveredFile, RepoPath};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::schema::{
    DbState, blob_to_array32, inspect_db_state, is_valid_db_instance_id, map_sqlite_error,
};
use crate::{PublicSnapshotMeta, SnapshotIdentity, SnapshotMeta, StoreError};

const DEFAULT_READER_BUSY_MS: u64 = 5_000;
const MAX_SELECTION_CANDIDATES: usize = 10;
const MAX_LIMIT: usize = 50;
const MAX_BLAST_RELAXATIONS: usize = 200_000;
const MAX_TRACE_NODES: usize = 10_000;
const MAX_TRACE_EDGES: usize = 50_000;
const MAX_TRACE_HOPS: u32 = 30;
const MAX_SKIPPED_PREVIEW: usize = 20;

/// Errors returned by read-only query and cursor operations.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum QueryError {
    #[error("index database is missing or unpublished")]
    IndexMissing,
    #[error("index database is busy")]
    IndexBusy,
    #[error("index database is inaccessible")]
    IndexInaccessible,
    #[error("index schema is incompatible")]
    IncompatibleSchema,
    #[error("index analysis version is incompatible")]
    IncompatibleAnalysisVersion,
    #[error("index root does not match requested repository")]
    RootMismatch,
    #[error("invalid query input: {0}")]
    InvalidInput(String),
    #[error("invalid cursor")]
    InvalidCursor,
    #[error("cursor no longer matches current snapshot or query semantics")]
    StaleCursor,
    #[error("multiple Room schema histories match; specify history_id or export_root")]
    SelectionRequired {
        candidates: Vec<RoomHistoryId>,
        total_candidates: usize,
    },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("corrupt index: {0}")]
    CorruptIndex(String),
}

impl From<StoreError> for QueryError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::IndexMissing => Self::IndexMissing,
            StoreError::IndexBusy => Self::IndexBusy,
            StoreError::IndexInaccessible => Self::IndexInaccessible,
            StoreError::IncompatibleSchema(_) => Self::IncompatibleSchema,
            StoreError::IncompatibleAnalysisVersion(_) => Self::IncompatibleAnalysisVersion,
            StoreError::RootMismatch => Self::RootMismatch,
            StoreError::CorruptIndex(m) | StoreError::ForeignKeyViolation(m) => {
                Self::CorruptIndex(m)
            }
            StoreError::GenerationConflict
            | StoreError::ConcurrentMutation
            | StoreError::Io(_)
            | StoreError::Sqlite(_) => Self::CorruptIndex(err.to_string()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LimitationCount {
    pub code: String,
    pub count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Completeness {
    pub analysis: String,
    pub search: String,
    pub delivery: String,
    pub limitations: Vec<LimitationCount>,
}

/// SQLite-storage-class-preserving keyset cursor tuple value.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "t", content = "v", rename_all = "snake_case", deny_unknown_fields)]
pub enum CursorValue {
    Null,
    Int(i64),
    Text(String),
}

/// Expected SQLite storage class at a cursor tuple slot (enforces exact keyset binding).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CursorKind {
    /// Non-null keyset marker slot emitting only `Int(0)`.
    NonNullMarker,
    /// SQLite boolean `(k IS NULL)` slot accepting only `Int(0)` or `Int(1)`.
    NullFlag,
    Int,
    Text,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KeyedItem<T> {
    pub item: T,
    pub cursor_key: Vec<CursorValue>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndexedPage<T> {
    pub meta: PublicSnapshotMeta,
    pub completeness: Completeness,
    pub items: Vec<KeyedItem<T>>,
    pub has_more_in_store: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodedCursor {
    pub v: u32,
    pub snapshot: SnapshotIdentity,
    pub query_semantics_version: u32,
    pub tool: String,
    pub effective_params_hash: [u8; 32],
    pub budget_key: Option<String>,
    pub sort_tuple: Vec<CursorValue>,
}

pub fn encode_cursor(
    snapshot: &SnapshotIdentity,
    tool: &str,
    effective_params_hash: [u8; 32],
    budget_key: Option<&str>,
    sort_tuple: &[CursorValue],
) -> String {
    let payload = DecodedCursor {
        v: 1,
        snapshot: snapshot.clone(),
        query_semantics_version: QUERY_SEMANTICS_VERSION,
        tool: tool.to_string(),
        effective_params_hash,
        budget_key: budget_key.map(str::to_string),
        sort_tuple: sort_tuple.to_vec(),
    };
    let bytes = serde_json::to_vec(&payload).expect("cursor payload is always JSON-serializable");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Structurally decodes a cursor token; callers must also call [`validate_cursor_binding`]
/// inside the read transaction against the active snapshot, query parameters, and SQLite storage classes.
pub fn decode_cursor(raw: &str) -> Result<DecodedCursor, QueryError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| QueryError::InvalidCursor)?;
    let decoded: DecodedCursor =
        serde_json::from_slice(&bytes).map_err(|_| QueryError::InvalidCursor)?;
    if decoded.v != 1
        || !is_valid_db_instance_id(&decoded.snapshot.db_instance_id)
        || decoded.snapshot.write_generation == 0
        || decoded.tool.is_empty()
        || decoded.sort_tuple.is_empty()
    {
        return Err(QueryError::InvalidCursor);
    }
    Ok(decoded)
}

/// Validates snapshot identity, semantics version, tool, effective params hash, budget key,
/// and exact per-slot SQLite storage classes inside the active read transaction.
pub fn validate_cursor_binding(
    decoded: &DecodedCursor,
    expected_snapshot: &SnapshotIdentity,
    expected_tool: &str,
    expected_params_hash: [u8; 32],
    expected_budget_key: Option<&str>,
    expected_kinds: &[CursorKind],
) -> Result<(), QueryError> {
    if decoded.query_semantics_version != QUERY_SEMANTICS_VERSION
        || &decoded.snapshot != expected_snapshot
    {
        return Err(QueryError::StaleCursor);
    }
    if decoded.tool != expected_tool
        || decoded.effective_params_hash != expected_params_hash
        || decoded.budget_key.as_deref() != expected_budget_key
        || decoded.sort_tuple.len() != expected_kinds.len()
    {
        return Err(QueryError::InvalidCursor);
    }
    for (val, kind) in decoded.sort_tuple.iter().zip(expected_kinds.iter()) {
        let ok = matches!(
            (val, kind),
            (CursorValue::Int(0), CursorKind::NonNullMarker)
                | (CursorValue::Int(0 | 1), CursorKind::NullFlag)
                | (CursorValue::Int(_), CursorKind::Int)
                | (CursorValue::Text(_), CursorKind::Text)
        );
        if !ok {
            return Err(QueryError::InvalidCursor);
        }
    }
    Ok(())
}

// --- 1. module_blast_radius DTOs ---

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusRequest {
    pub target: String,
    pub target_kind: String,
    pub max_depth: Option<u32>,
    pub section: String,
    pub include_tests: bool,
    pub include_unresolved: bool,
    pub limit: usize,
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChannelImpact {
    pub owner_compile: u64,
    pub owner_runtime: u64,
    pub export_compile: u64,
    pub export_runtime: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnresolvedConeSummary {
    pub on_blast_cone: u64,
    pub candidate_incoming: u64,
    pub unattributed_global: u64,
    pub reasons: Vec<LimitationCount>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusSummary {
    pub truth_boundary: String,
    pub distinct_affected_modules: u64,
    pub channels: ChannelImpact,
    pub compile_abi_impact: u64,
    pub runtime_impact: u64,
    pub test_codegen_impact: BTreeMap<String, u64>,
    pub unresolved_cone: UnresolvedConeSummary,
    pub count_is_lower_bound: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusItem {
    pub module_id: String,
    pub component_kind: String,
    pub variant_scope: String,
    pub bucket: String,
    pub depth: u32,
    pub knowledge: Knowledge,
    pub truth_boundary: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlastRadiusResponse {
    pub summary: BlastRadiusSummary,
    pub page: IndexedPage<BlastRadiusItem>,
}

// --- 2. find_di_binding DTOs ---

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupOutcome {
    Unique,
    Multiple,
    Missing,
    Indeterminate,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiCoverage {
    pub kotlin_bindings: String,
    pub java_bindings: String,
    pub java_consumers: String,
    pub koin_delegated_injection: String,
    pub koin_compose_injection: String,
    pub koin_service_locators: String,
    pub single_of_deps: String,
    pub variant_selection: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FindDiBindingRequest {
    pub type_query: String,
    pub match_mode: String,
    pub qualifier_filter: Option<String>,
    pub build_id: Option<String>,
    pub gradle_project: Option<String>,
    pub source_set: Option<String>,
    pub family: Option<BindingFamily>,
    pub include_tests: bool,
    pub include_multibindings: bool,
    pub include_unresolved: bool,
    pub limit: usize,
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiBindingItem {
    pub reg_id: String,
    pub family: BindingFamily,
    pub binding_kind: String,
    pub declared_type: String,
    pub qualifier_key: String,
    pub purpose: Purpose,
    pub source_set: String,
    pub knowledge: Knowledge,
    pub path: RepoPath,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FindDiBindingResponse {
    pub lookup_outcome: LookupOutcome,
    pub distinct_match_count: usize,
    pub possible_match_count: usize,
    pub blocker_count: usize,
    pub excluded_test_count: usize,
    pub coverage: DiCoverage,
    pub page: IndexedPage<DiBindingItem>,
}

// --- 3. room_schema_diff DTOs ---

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomDiffQueryRequest {
    pub history_id: Option<RoomHistoryId>,
    pub export_root: Option<RepoPath>,
    pub database_fqn: Option<String>,
    pub from_version: Option<i32>,
    pub to_version: Option<i32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoomDiffInputs {
    pub meta: PublicSnapshotMeta,
    pub selection: RoomSelection,
    pub precomputed_report: Option<RoomDiffReport>,
}

// --- 4. manifest_entrypoints DTOs ---

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestEntrypointsRequest {
    pub view: String,
    pub component_id: Option<ManifestComponentId>,
    pub module: Option<String>,
    pub source_set: Option<String>,
    pub component_kind: Option<ManifestComponentKind>,
    pub exported_only: bool,
    pub action: Option<String>,
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub mime_type: Option<String>,
    pub path_prefix: Option<String>,
    pub permission: Option<String>,
    pub include_unresolved: bool,
    pub limit: usize,
    pub cursor: Option<String>,
}

/// Tagged row distinguishing `view: "components"` from `view: "intent_filters"`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "row_kind", rename_all = "snake_case")]
pub enum ManifestEntrypointItem {
    Component {
        component_id: ManifestComponentId,
        manifest_path: RepoPath,
        component_kind: ManifestComponentKind,
        declared_name: String,
        resolved_fqcn: Option<String>,
        exported_state: ExportedState,
        launcher_only: bool,
        intent_filter_count: usize,
        span: Span,
    },
    IntentFilter {
        filter_id: ManifestIntentFilterId,
        component_id: ManifestComponentId,
        ordinal: u32,
        manifest_path: RepoPath,
        filter: Box<IntentFilter>,
        span: Span,
    },
}

// --- 5. trace_dependency_path DTOs ---

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TracePathRequest {
    pub from: String,
    pub to: String,
    pub to_kind: String,
    pub max_hops: u32,
    pub include_tests: bool,
    pub include_unresolved: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TracePathHop {
    pub edge_id: String,
    pub from_id: String,
    pub to_id: String,
    pub kind: String,
    pub knowledge: Knowledge,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TracePathResponse {
    pub meta: PublicSnapshotMeta,
    pub completeness: Completeness,
    pub found: bool,
    pub shortest_length: Option<u32>,
    pub stop_reason: String,
    pub hops: Vec<TracePathHop>,
    pub coverage: String,
    pub truncated: bool,
}

// --- 6. graph_status DTOs ---

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GraphStatusRequest {
    pub verify: bool,
    pub include_top_unresolved: bool,
    pub unresolved_limit: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphStatusStoreData {
    pub meta: SnapshotMeta,
    pub stored_files: Vec<DiscoveredFile>,
    pub node_counts_by_domain: BTreeMap<DomainKind, u64>,
    pub edge_counts_by_domain: BTreeMap<DomainKind, u64>,
    pub knowledge_counts: BTreeMap<String, u64>,
    pub top_unresolved_reasons: Vec<LimitationCount>,
}

/// Per-call read-only SQLite query engine.
///
/// Intentionally `!Sync`: open fresh inside each CLI invocation or `spawn_blocking` MCP call.
pub struct QueryEngine {
    conn: Connection,
    expected_root: String,
    allow_relocated: bool,
    _not_sync: PhantomData<Cell<()>>,
}

impl QueryEngine {
    /// Opens an existing published snapshot in strict read-only mode (never `immutable=1`).
    pub fn open(
        db_path: &Path,
        expected_root: &str,
        allow_relocated: bool,
    ) -> Result<Self, QueryError> {
        match db_path.try_exists() {
            Ok(false) => return Err(QueryError::IndexMissing),
            Ok(true) => {}
            Err(_) => return Err(QueryError::IndexInaccessible),
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(db_path, flags)
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        conn.busy_timeout(std::time::Duration::from_millis(DEFAULT_READER_BUSY_MS))
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| QueryError::from(map_sqlite_error(e)))?;

        let engine = Self {
            conn,
            expected_root: expected_root.to_string(),
            allow_relocated,
            _not_sync: PhantomData,
        };
        // Validate lifecycle state, versions, and root match inside a short read tx.
        engine.with_read_tx(|_, _| Ok(()))?;
        Ok(engine)
    }

    fn with_read_tx<T>(
        &self,
        f: impl FnOnce(&Connection, &SnapshotMeta) -> Result<T, QueryError>,
    ) -> Result<T, QueryError> {
        self.conn
            .execute_batch("BEGIN;")
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let result = (|| {
            let meta = match inspect_db_state(&self.conn)? {
                DbState::Uninitialized | DbState::InitializedUnpublished { .. } => {
                    return Err(QueryError::IndexMissing);
                }
                DbState::IncompatibleVersion(_) => return Err(QueryError::IncompatibleSchema),
                DbState::Inconsistent(msg) => return Err(QueryError::CorruptIndex(msg)),
                DbState::Published(m) => *m,
            };
            if meta.extractor_version != EXTRACTOR_VERSION
                || meta.resolver_version != RESOLVER_VERSION
            {
                return Err(QueryError::IncompatibleAnalysisVersion);
            }
            if !self.allow_relocated && meta.canonical_analysis_root != self.expected_root {
                return Err(QueryError::RootMismatch);
            }
            f(&self.conn, &meta)
        })();
        let _ = self.conn.execute_batch("END;");
        result
    }

    /// 1. `module_blast_radius` — 4-channel lattice, cycle-safe depth-layered propagation,
    ///    3 top-level buckets, 3-category unresolved cone, and cursor pagination.
    pub fn module_blast_radius(
        &self,
        req: &BlastRadiusRequest,
    ) -> Result<BlastRadiusResponse, QueryError> {
        let limit = validate_limit(req.limit)?;
        if !matches!(req.target_kind.as_str(), "auto" | "module" | "file") {
            return Err(QueryError::InvalidInput(format!(
                "unsupported target_kind '{}'",
                req.target_kind
            )));
        }
        let valid_sections = [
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
        if !valid_sections.contains(&req.section.as_str()) {
            return Err(QueryError::InvalidInput(format!(
                "unsupported section '{}'",
                req.section
            )));
        }

        let params_hash = hash_params(&serde_json::json!({
            "target": req.target,
            "target_kind": req.target_kind,
            "max_depth": req.max_depth,
            "section": req.section,
            "include_tests": req.include_tests,
            "include_unresolved": req.include_unresolved,
        }))?;
        let budget_key = format!("relax:{MAX_BLAST_RELAXATIONS}");

        self.with_read_tx(|conn, meta| {
            let incoming_cursor = if let Some(ref raw) = req.cursor {
                let decoded = decode_cursor(raw)?;
                validate_cursor_binding(
                    &decoded,
                    &meta.identity,
                    "module_blast_radius",
                    params_hash,
                    Some(&budget_key),
                    &[
                        CursorKind::NonNullMarker,
                        CursorKind::Text,
                        CursorKind::Text,
                        CursorKind::Text,
                        CursorKind::Text,
                        CursorKind::Text,
                    ],
                )?;
                Some(decoded.sort_tuple)
            } else {
                None
            };

            let target_id = resolve_module_target(conn, &req.target, &req.target_kind)?;

            // Load Gradle dependency edges into reverse adjacency list (target -> dependents).
            let mut rev_adj: BTreeMap<String, Vec<BlastEdge>> = BTreeMap::new();
            let mut unresolved_edges: Vec<UnresolvedEdgeInfo> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT e.id, e.from_id, e.to_id, e.knowledge, e.reason_code,
                                gd.component_kind, gd.dep_role, gd.applicability_kind,
                                gd.applicability_json, gd.guards_json, gd.variant_hint
                         FROM edges e
                         LEFT JOIN gradle_deps gd ON gd.edge_id = e.id
                         WHERE e.domain = 'gradle'
                         ORDER BY e.id COLLATE BINARY ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let edge_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let from_id: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let to_id: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let kn_str: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let reason_code: Option<String> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let comp_kind: Option<String> = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let dep_role: Option<String> = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let app_kind: Option<String> = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let app_json: Option<String> = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let guards_json: Option<String> = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let variant_hint: Option<String> = r.get(10).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    let knowledge = parse_knowledge(&kn_str)?;
                    let comp_kind_opt = comp_kind.clone();
                    if !req.include_tests
                        && comp_kind_opt.as_deref().is_some_and(is_test_component_kind)
                    {
                        continue;
                    }
                    if knowledge == Knowledge::Unresolved {
                        unresolved_edges.push(UnresolvedEdgeInfo {
                            edge_id: edge_id.clone(),
                            from_id: from_id.clone(),
                            to_id: to_id.clone(),
                            reason_code: reason_code.unwrap_or_else(|| "UNRESOLVED_SYMBOL".to_string()),
                        });
                    }
                    let Some(dep_role) = dep_role else {
                        continue;
                    };
                    let comp_kind = comp_kind.unwrap_or_else(|| "unknown".to_string());
                    let applicability = interpret_gradle_edge_applicability(
                        app_kind.as_deref(),
                        app_json.as_deref(),
                        guards_json.as_deref(),
                        variant_hint.as_deref(),
                    )?;
                    rev_adj.entry(to_id.clone()).or_default().push(BlastEdge {
                        consumer_module: from_id,
                        component_kind: comp_kind,
                        dep_role,
                        applicability,
                        knowledge,
                    });
                }
            }

            // 4-channel lattice propagation: absent(0) < heuristic(1) < exact(2).
            // State key: (module_id, component_kind, variant_dims).
            let seed_state = BlastState {
                module_id: target_id.clone(),
                component_kind: "main".to_string(),
                variant_dims: BTreeMap::new(),
            };
            let mut states: BTreeMap<BlastState, ChannelRank> = BTreeMap::new();
            let mut min_depth_by_mod: BTreeMap<String, u32> = BTreeMap::new();
            let mut seed_rank = ChannelRank {
                owner_compile: 2,
                owner_runtime: 2,
                export_compile: 2,
                export_runtime: 2,
            };
            seed_rank.clamp(2);
            states.insert(seed_state.clone(), seed_rank);
            min_depth_by_mod.insert(target_id.clone(), 0);

            let mut relaxations: usize = 0;
            let mut budget_limited = false;
            let mut depth_limited = false;
            let mut has_variant_unverified = false;
            let mut has_unknown_dep_role = false;
            let mut has_unknown_applicability = false;

            // Independent monotonic effect sets mapping module_id -> (best_rank, min_depth, state).
            let mut compile_abi_mods: BTreeMap<String, (u8, u32, BlastState)> = BTreeMap::new();
            let mut runtime_mods: BTreeMap<String, (u8, u32, BlastState)> = BTreeMap::new();
            let mut test_codegen_buckets: BTreeMap<String, BTreeMap<String, (u8, u32, BlastState)>> =
                BTreeMap::new();

            // Depth-layered frontier propagation (freezing layer d while deriving d + 1).
            let mut frontier: BTreeMap<BlastState, ChannelRank> = BTreeMap::new();
            frontier.insert(seed_state, seed_rank);
            let mut depth: u32 = 0;

            while !frontier.is_empty() {
                if let Some(max_d) = req.max_depth
                    && depth >= max_d
                {
                    // Check whether any further outgoing reverse edges exist.
                    let can_expand = frontier
                        .keys()
                        .any(|st| rev_adj.get(&st.module_id).is_some_and(|e| !e.is_empty()));
                    if can_expand {
                        depth_limited = true;
                    }
                    break;
                }

                let mut next_frontier: BTreeMap<BlastState, ChannelRank> = BTreeMap::new();
                for (cur_state, cur_rank) in &frontier {
                    let Some(edges) = rev_adj.get(&cur_state.module_id) else {
                        continue;
                    };
                    for edge in edges {
                        relaxations += 1;
                        if relaxations > MAX_BLAST_RELAXATIONS {
                            budget_limited = true;
                            break;
                        }
                        if !req.include_unresolved && edge.knowledge == Knowledge::Unresolved {
                            continue;
                        }
                        // Enforce accumulated variant compatibility BEFORE mutating applicability
                        // or configuration limitations so proven-incompatible branches never turn
                        // an otherwise complete blast-radius result partial.
                        let (combined_dims, entered_unverified) =
                            match combine_variant_dims_detailed(
                                &cur_state.variant_dims,
                                &edge.applicability.variant_dims,
                            ) {
                                VariantMerge::Compatible(merged) => (merged, false),
                                VariantMerge::Unverified(merged) => {
                                    has_variant_unverified = true;
                                    (merged, true)
                                }
                                VariantMerge::Incompatible => continue,
                            };
                        // Shared applicability interpretation: unknown or guarded declarations
                        // CANNOT yield unconditional exact impact in blast radius either!
                        let mut edge_strength = knowledge_rank(edge.knowledge);
                        if edge.applicability.has_guards || edge.applicability.unknown_applicability {
                            edge_strength = edge_strength.min(1);
                            has_unknown_applicability = true;
                        }
                        if entered_unverified {
                            edge_strength = edge_strength.min(1);
                        }
                        let matrix = dep_transfer_matrix(&edge.component_kind, &edge.dep_role);
                        if edge.dep_role == "unknown" {
                            has_unknown_dep_role = true;
                        }
                        let next_state = BlastState {
                            module_id: edge.consumer_module.clone(),
                            component_kind: edge.component_kind.clone(),
                            variant_dims: combined_dims,
                        };
                        let next_depth = depth.saturating_add(1);

                        // Derive channel strengths via lattice meet (min) along path.
                        let dc = if matrix.owner_compile {
                            cur_rank.export_compile.min(edge_strength)
                        } else {
                            0
                        };
                        let dr = if matrix.owner_runtime {
                            cur_rank.export_runtime.min(edge_strength)
                        } else {
                            0
                        };
                        let ec = if matrix.export_compile {
                            cur_rank.export_compile.min(edge_strength)
                        } else {
                            0
                        };
                        let er = if matrix.export_runtime {
                            cur_rank.export_runtime.min(edge_strength)
                        } else {
                            0
                        };

                        // Record independent monotonic effect buckets.
                        if next_state.module_id != target_id {
                            if let Some(tc_bucket) =
                                test_codegen_bucket(&edge.component_kind, &edge.dep_role)
                            {
                                // Never upgrade heuristic upstream via exact final edge; require
                                // non-zero applicable incoming export channel.
                                let incoming = match edge.dep_role.as_str() {
                                    "compile_only" | "compile_only_api" | "processor"
                                    | "lint_checks" | "lint_publish" | "ktlint_ruleset"
                                    | "detekt_plugins" => cur_rank.export_compile,
                                    "runtime_only" | "android_test_util" => cur_rank.export_runtime,
                                    _ => cur_rank.export_compile.max(cur_rank.export_runtime),
                                };
                                let r = incoming.min(edge_strength);
                                if r > 0 {
                                    min_depth_by_mod
                                        .entry(next_state.module_id.clone())
                                        .and_modify(|d| *d = (*d).min(next_depth))
                                        .or_insert(next_depth);
                                    record_best(
                                        test_codegen_buckets
                                            .entry(tc_bucket.to_string())
                                            .or_default(),
                                        &next_state.module_id,
                                        r,
                                        next_depth,
                                        &next_state,
                                    );
                                }
                            } else {
                                if dc > 0 {
                                    record_best(
                                        &mut compile_abi_mods,
                                        &next_state.module_id,
                                        dc,
                                        next_depth,
                                        &next_state,
                                    );
                                }
                                if dr > 0 {
                                    record_best(
                                        &mut runtime_mods,
                                        &next_state.module_id,
                                        dr,
                                        next_depth,
                                        &next_state,
                                    );
                                }
                            }
                        }

                        // Propagate downstream ONLY on production export channels (non-main
                        // component kinds have export_compile = export_runtime = false).
                        let derived = ChannelRank {
                            owner_compile: dc,
                            owner_runtime: dr,
                            export_compile: ec,
                            export_runtime: er,
                        };
                        let entry = states.entry(next_state.clone()).or_default();
                        let improved = entry.join_from(&derived);
                        if derived.max_rank() > 0 {
                            min_depth_by_mod
                                .entry(next_state.module_id.clone())
                                .and_modify(|d| *d = (*d).min(next_depth))
                                .or_insert(next_depth);
                        }
                        if improved && (derived.export_compile > 0 || derived.export_runtime > 0) {
                            let nf = next_frontier.entry(next_state).or_default();
                            nf.join_from(&derived);
                        }
                    }
                    if budget_limited {
                        break;
                    }
                }
                if budget_limited {
                    break;
                }
                frontier = next_frontier;
                depth = depth.saturating_add(1);
            }

            // Compute distinct affected modules (excluding target itself).
            let mut distinct_mods: BTreeSet<String> = BTreeSet::new();
            let mut ch_oc = BTreeSet::new();
            let mut ch_or = BTreeSet::new();
            let mut ch_ec = BTreeSet::new();
            let mut ch_er = BTreeSet::new();
            for (st, rk) in &states {
                if st.module_id == target_id {
                    continue;
                }
                if rk.max_rank() > 0 {
                    distinct_mods.insert(st.module_id.clone());
                }
                if rk.owner_compile > 0 {
                    ch_oc.insert(st.module_id.clone());
                }
                if rk.owner_runtime > 0 {
                    ch_or.insert(st.module_id.clone());
                }
                if rk.export_compile > 0 {
                    ch_ec.insert(st.module_id.clone());
                }
                if rk.export_runtime > 0 {
                    ch_er.insert(st.module_id.clone());
                }
            }
            for mods in test_codegen_buckets.values() {
                for m in mods.keys() {
                    distinct_mods.insert(m.clone());
                }
            }

            // 3-category unresolved cone classification.
            let mut cone_modules = distinct_mods.clone();
            cone_modules.insert(target_id.clone());
            let mut on_blast_cone: u64 = 0;
            let mut candidate_incoming: u64 = 0;
            let mut unattributed_global: u64 = 0;
            let mut reason_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut unresolved_items: Vec<(String, BlastRadiusItem)> = Vec::new();
            for ue in &unresolved_edges {
                *reason_counts.entry(ue.reason_code.clone()).or_default() += 1;
                if ue.to_id == target_id {
                    candidate_incoming += 1;
                    if req.include_unresolved {
                        unresolved_items.push((
                            ue.edge_id.clone(),
                            BlastRadiusItem {
                                module_id: ue.from_id.clone(),
                                component_kind: "unresolved".to_string(),
                                variant_scope: "unknown".to_string(),
                                bucket: "candidate_incoming".to_string(),
                                depth: 1,
                                knowledge: Knowledge::Unresolved,
                                truth_boundary: "static_declarations_only".to_string(),
                            },
                        ));
                    }
                } else if cone_modules.contains(&ue.from_id) {
                    on_blast_cone += 1;
                    if req.include_unresolved {
                        let reach_depth = min_depth_by_mod.get(&ue.from_id).copied().unwrap_or(0);
                        unresolved_items.push((
                            ue.edge_id.clone(),
                            BlastRadiusItem {
                                module_id: ue.from_id.clone(),
                                component_kind: "unresolved".to_string(),
                                variant_scope: "unknown".to_string(),
                                bucket: "on_blast_cone".to_string(),
                                depth: reach_depth,
                                knowledge: Knowledge::Unresolved,
                                truth_boundary: "static_declarations_only".to_string(),
                            },
                        ));
                    }
                } else {
                    unattributed_global += 1;
                }
            }
            let reasons: Vec<LimitationCount> = reason_counts
                .into_iter()
                .map(|(code, count)| LimitationCount { code, count })
                .collect();

            let test_codegen_counts: BTreeMap<String, u64> = test_codegen_buckets
                .iter()
                .map(|(k, v)| (k.clone(), v.len() as u64))
                .collect();

            let mut limitations = reasons.clone();
            if has_variant_unverified {
                limitations.push(LimitationCount {
                    code: "UNVERIFIED_VARIANT_TRANSITION".to_string(),
                    count: 1,
                });
            }
            if has_unknown_dep_role {
                limitations.push(LimitationCount {
                    code: "UNKNOWN_CONFIGURATION".to_string(),
                    count: 1,
                });
            }
            if has_unknown_applicability {
                limitations.push(LimitationCount {
                    code: "UNKNOWN_APPLICABILITY".to_string(),
                    count: 1,
                });
            }
            if !unresolved_edges.is_empty() {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_INCOMING_TARGETS".to_string(),
                    count: (candidate_incoming + unattributed_global) as usize,
                });
            }
            limitations.sort_by(|a, b| a.code.as_bytes().cmp(b.code.as_bytes()));

            // Build requested section items with exact collision-free keyset tuples.
            let mut keyed_all: Vec<KeyedItem<BlastRadiusItem>> = match req.section.as_str() {
                "summary" => Vec::new(),
                "compile_abi_impact" | "compile_classpath" => compile_abi_mods
                    .iter()
                    .map(|(m, (rk, d, st))| {
                        blast_keyed_item(
                            BlastRadiusItem {
                                module_id: m.clone(),
                                component_kind: st.component_kind.clone(),
                                variant_scope: st.variant_scope_string(),
                                bucket: "compile_abi_impact".to_string(),
                                depth: *d,
                                knowledge: rank_to_knowledge(*rk),
                                truth_boundary: "static_declarations_only".to_string(),
                            },
                            String::new(),
                        )
                    })
                    .collect(),
                "runtime_impact" | "runtime_classpath" => runtime_mods
                    .iter()
                    .map(|(m, (rk, d, st))| {
                        blast_keyed_item(
                            BlastRadiusItem {
                                module_id: m.clone(),
                                component_kind: st.component_kind.clone(),
                                variant_scope: st.variant_scope_string(),
                                bucket: "runtime_impact".to_string(),
                                depth: *d,
                                knowledge: rank_to_knowledge(*rk),
                                truth_boundary: "static_declarations_only".to_string(),
                            },
                            String::new(),
                        )
                    })
                    .collect(),
                "test_codegen_impact" => {
                    let mut out = Vec::new();
                    for (bucket, mods) in &test_codegen_buckets {
                        for (m, (rk, d, st)) in mods {
                            out.push(blast_keyed_item(
                                BlastRadiusItem {
                                    module_id: m.clone(),
                                    component_kind: st.component_kind.clone(),
                                    variant_scope: st.variant_scope_string(),
                                    bucket: bucket.clone(),
                                    depth: *d,
                                    knowledge: rank_to_knowledge(*rk),
                                    truth_boundary: "static_declarations_only".to_string(),
                                },
                                String::new(),
                            ));
                        }
                    }
                    out
                }
                "unresolved" => unresolved_items
                    .into_iter()
                    .map(|(edge_id, item)| blast_keyed_item(item, edge_id))
                    .collect(),
                specific => test_codegen_buckets
                    .get(specific)
                    .map(|mods| {
                        mods.iter()
                            .map(|(m, (rk, d, st))| {
                                blast_keyed_item(
                                    BlastRadiusItem {
                                        module_id: m.clone(),
                                        component_kind: st.component_kind.clone(),
                                        variant_scope: st.variant_scope_string(),
                                        bucket: specific.to_string(),
                                        depth: *d,
                                        knowledge: rank_to_knowledge(*rk),
                                        truth_boundary: "static_declarations_only".to_string(),
                                    },
                                    String::new(),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            };

            // Sort strictly by the EXACT cursor_key tuple (zero ordering/seek mismatch!).
            keyed_all.sort_by(|a, b| cmp_cursor_tuples(&a.cursor_key, &b.cursor_key));

            let (page_items, has_more) =
                paginate_keyed(keyed_all, incoming_cursor.as_deref(), limit);

            let analysis_status = if !unresolved_edges.is_empty()
                || has_variant_unverified
                || has_unknown_dep_role
                || has_unknown_applicability
            {
                "partial"
            } else {
                "complete"
            };
            let search_status = if budget_limited {
                "budget_limited"
            } else if depth_limited {
                "depth_limited"
            } else {
                "complete"
            };

            let summary = BlastRadiusSummary {
                truth_boundary: "static_declarations_only".to_string(),
                distinct_affected_modules: distinct_mods.len() as u64,
                channels: ChannelImpact {
                    owner_compile: ch_oc.len() as u64,
                    owner_runtime: ch_or.len() as u64,
                    export_compile: ch_ec.len() as u64,
                    export_runtime: ch_er.len() as u64,
                },
                compile_abi_impact: compile_abi_mods.len() as u64,
                runtime_impact: runtime_mods.len() as u64,
                test_codegen_impact: test_codegen_counts,
                unresolved_cone: UnresolvedConeSummary {
                    on_blast_cone,
                    candidate_incoming,
                    unattributed_global,
                    reasons,
                },
                count_is_lower_bound: budget_limited || depth_limited,
            };

            Ok(BlastRadiusResponse {
                summary,
                page: IndexedPage {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: analysis_status.to_string(),
                        search: search_status.to_string(),
                        delivery: if has_more { "has_more" } else { "complete" }.to_string(),
                        limitations,
                    },
                    items: page_items,
                    has_more_in_store: has_more,
                },
            })
        })
    }

    /// 2. `find_di_binding` — Hilt/Dagger/JSR-330 + Koin lookup with `COUNT(DISTINCT reg_id)`
    ///    cardinality, `include_tests: false` default, and null-safe `COLLATE BINARY` keyset pagination.
    pub fn find_di_binding(
        &self,
        req: &FindDiBindingRequest,
    ) -> Result<FindDiBindingResponse, QueryError> {
        let limit = validate_limit(req.limit)?;
        let effective_mode = validate_di_type_query(&req.type_query, &req.match_mode)
            .map_err(|msg| QueryError::InvalidInput(msg.to_string()))?;

        let params_hash = hash_params(&serde_json::json!({
            "type_query": req.type_query,
            "match_mode": effective_mode,
            "qualifier_filter": req.qualifier_filter,
            "build_id": req.build_id,
            "gradle_project": req.gradle_project,
            "source_set": req.source_set,
            "family": req.family,
            "include_tests": req.include_tests,
            "include_multibindings": req.include_multibindings,
            "include_unresolved": req.include_unresolved,
        }))?;

        self.with_read_tx(|conn, meta| {
            let incoming_cursor = if let Some(ref raw) = req.cursor {
                let decoded = decode_cursor(raw)?;
                validate_cursor_binding(
                    &decoded,
                    &meta.identity,
                    "find_di_binding",
                    params_hash,
                    None,
                    &[CursorKind::NonNullMarker, CursorKind::Text, CursorKind::Text],
                )?;
                Some(decoded.sort_tuple)
            } else {
                None
            };

            // Count distinct registrations and test exclusions across all matching exposures.
            let mut stmt = conn
                .prepare(
                    "SELECT b.node_id, b.binding_family, b.binding_kind, b.purpose, b.source_set,
                            b.build_id, b.gradle_project_id, b.multibinding_kind,
                            x.type_lookup_key, x.declared_type, x.qualifier_key,
                            x.declared_qualifier_json, x.is_primary,
                            n.knowledge, e.knowledge, sn.knowledge,
                            (SELECT f.path FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.line FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.col FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.end_line FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.end_col FROM node_evidence ne JOIN files f ON f.file_id = ne.file_id
                             WHERE ne.node_id = b.node_id
                             ORDER BY f.path COLLATE BINARY ASC, ne.line ASC, ne.col ASC LIMIT 1)
                     FROM di_exposes x
                     JOIN di_bindings b ON b.node_id = x.reg_id
                     JOIN nodes n ON n.id = b.node_id
                     JOIN edges e ON e.id = x.edge_id
                     JOIN nodes sn ON sn.id = x.service_id
                     ORDER BY (b.source_set IS NULL) ASC,
                              COALESCE(b.source_set, '') COLLATE BINARY ASC,
                              b.node_id COLLATE BINARY ASC,
                              x.is_primary DESC,
                              x.edge_id COLLATE BINARY ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;

            let mut matched_by_reg: BTreeMap<String, DiBindingItem> = BTreeMap::new();
            let mut definite_regs: BTreeSet<String> = BTreeSet::new();
            let mut heuristic_regs: BTreeSet<String> = BTreeSet::new();
            let mut blocker_regs: BTreeSet<String> = BTreeSet::new();
            let mut excluded_test_regs: BTreeSet<String> = BTreeSet::new();
            let mut unknown_purpose_regs: BTreeSet<String> = BTreeSet::new();

            let mut rows = stmt
                .query([])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let reg_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let family_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let binding_kind: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let purpose_str: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let source_set: String = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let build_id: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let gradle_project_id: Option<String> = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let multibinding_kind: Option<String> = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let type_lookup_key: String = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let declared_type: String = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let qualifier_key: String = r.get(10).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let declared_qualifier_json: String = r.get(11).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let _is_primary: i64 = r.get(12).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let binding_kn_str: String = r.get(13).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let edge_kn_str: String = r.get(14).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let svc_kn_str: String = r.get(15).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let path_opt: Option<String> = r.get(16).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let line_opt: Option<i64> = r.get(17).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let col_opt: Option<i64> = r.get(18).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let end_line_opt: Option<i64> = r.get(19).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let end_col_opt: Option<i64> = r.get(20).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                if !matches_di_type(&req.type_query, effective_mode, &type_lookup_key, &declared_type) {
                    continue;
                }
                // Preserve unresolved qualifiers through qualifier_filter as blocker candidates
                // so qualified lookups NEVER falsely return Missing!
                let is_unresolved_qualifier = qualifier_key.starts_with("unresolved:");
                if let Some(ref qf) = req.qualifier_filter
                    && !is_unresolved_qualifier
                    && !matches_di_qualifier_exact(&qualifier_key, &declared_qualifier_json, qf)?
                {
                    continue;
                }
                if let Some(ref bid) = req.build_id
                    && build_id != *bid
                {
                    continue;
                }
                if let Some(ref gp) = req.gradle_project
                    && !gradle_project_id
                        .as_deref()
                        .is_some_and(|id| matches_module_ref(id, gp))
                {
                    continue;
                }
                if let Some(ref ss) = req.source_set
                    && source_set != *ss
                {
                    continue;
                }
                let family = parse_binding_family(&family_str)?;
                if let Some(req_fam) = req.family
                    && family != req_fam
                {
                    continue;
                }
                if !req.include_multibindings && multibinding_kind.is_some() {
                    continue;
                }

                let purpose = parse_purpose(&purpose_str)?;
                let is_test = matches!(
                    purpose,
                    Purpose::Test | Purpose::TestSupport | Purpose::TestReplacement
                );
                if is_test && !req.include_tests {
                    excluded_test_regs.insert(reg_id);
                    continue;
                }
                if purpose == Purpose::Unknown {
                    unknown_purpose_regs.insert(reg_id.clone());
                }

                let binding_kn = parse_knowledge(&binding_kn_str)?;
                let edge_kn = parse_knowledge(&edge_kn_str)?;
                let svc_kn = parse_knowledge(&svc_kn_str)?;
                let exposure_kn = weakest_knowledge(weakest_knowledge(binding_kn, edge_kn), svc_kn);
                let is_blocker = exposure_kn == Knowledge::Unresolved || is_unresolved_qualifier;

                if is_blocker {
                    definite_regs.remove(&reg_id);
                    heuristic_regs.remove(&reg_id);
                    blocker_regs.insert(reg_id.clone());
                } else if exposure_kn == Knowledge::Heuristic {
                    if !blocker_regs.contains(&reg_id) {
                        definite_regs.remove(&reg_id);
                        heuristic_regs.insert(reg_id.clone());
                    }
                } else if !blocker_regs.contains(&reg_id) && !heuristic_regs.contains(&reg_id) {
                    definite_regs.insert(reg_id.clone());
                }

                // Keep displayed item knowledge synchronized with downgraded registration certainty!
                let effective_kn = if blocker_regs.contains(&reg_id) {
                    Knowledge::Unresolved
                } else if heuristic_regs.contains(&reg_id) {
                    Knowledge::Heuristic
                } else {
                    exposure_kn
                };

                let path = match path_opt {
                    Some(p) => RepoPath::new_non_empty(p)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid DI path: {e}")))?,
                    None => {
                        return Err(QueryError::CorruptIndex(format!(
                            "DI binding '{reg_id}' missing node_evidence row"
                        )));
                    }
                };
                let span = Span::new(
                    u32::try_from(line_opt.ok_or_else(|| {
                        QueryError::CorruptIndex(format!("DI binding '{reg_id}' missing line"))
                    })?)
                    .map_err(|_| QueryError::CorruptIndex("DI line out of range".to_string()))?,
                    u32::try_from(col_opt.ok_or_else(|| {
                        QueryError::CorruptIndex(format!("DI binding '{reg_id}' missing col"))
                    })?)
                    .map_err(|_| QueryError::CorruptIndex("DI col out of range".to_string()))?,
                    end_line_opt
                        .map(u32::try_from)
                        .transpose()
                        .map_err(|_| {
                            QueryError::CorruptIndex("DI end_line out of range".to_string())
                        })?,
                    end_col_opt
                        .map(u32::try_from)
                        .transpose()
                        .map_err(|_| {
                            QueryError::CorruptIndex("DI end_col out of range".to_string())
                        })?,
                )
                .map_err(|e| QueryError::CorruptIndex(format!("invalid DI span: {e}")))?;

                matched_by_reg
                    .entry(reg_id.clone())
                    .and_modify(|existing| {
                        existing.knowledge = weakest_knowledge(existing.knowledge, effective_kn);
                    })
                    .or_insert(DiBindingItem {
                        reg_id,
                        family,
                        binding_kind,
                        declared_type,
                        qualifier_key,
                        purpose,
                        source_set,
                        knowledge: effective_kn,
                        path,
                        span,
                    });
            }

            // Apply presentation filter ONLY AFTER full registration-level certainty
            // classification so an earlier exact exposure can never stay visible after a
            // later exposure downgrades the registration to unresolved!
            if !req.include_unresolved {
                matched_by_reg.retain(|reg_id, _| !blocker_regs.contains(reg_id));
            }

            let mut keyed: Vec<KeyedItem<DiBindingItem>> = matched_by_reg
                .into_values()
                .map(|item| {
                    let cursor_key = vec![
                        CursorValue::Int(0),
                        CursorValue::Text(item.source_set.clone()),
                        CursorValue::Text(item.reg_id.clone()),
                    ];
                    KeyedItem { item, cursor_key }
                })
                .collect();
            keyed.sort_by(|a, b| cmp_cursor_tuples(&a.cursor_key, &b.cursor_key));

            let (page_items, has_more) =
                paginate_keyed(keyed, incoming_cursor.as_deref(), limit);

            // Inspect DI diagnostics BEFORE finalizing lookup_outcome so query-relevant
            // unresolved extraction failures prevent false Missing answers.
            let mut di_diag_count: usize = 0;
            let mut has_relevant_di_diag_blocker = false;
            {
                let mut dstmt = conn
                    .prepare(
                        "SELECT params_json, related_node_id, file_id
                         FROM diagnostics
                         WHERE domain = 'di' AND reason_code IN ('AMBIGUOUS_BINDING','UNRESOLVED_SYMBOL')",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut drows = dstmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(dr) = drows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    di_diag_count += 1;
                    let params_json: String = dr.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let related: Option<String> = dr.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let file_id: Option<i64> = dr.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    if is_di_diag_relevant(
                        conn,
                        &params_json,
                        related.as_deref(),
                        file_id,
                        req,
                        effective_mode,
                    )? {
                        has_relevant_di_diag_blocker = true;
                    }
                }
            }

            let distinct_match_count = definite_regs.len();
            let blocker_count = blocker_regs.len();
            let possible_match_count = heuristic_regs.len() + blocker_regs.len();
            let excluded_test_count = excluded_test_regs.len();

            // Decision order: proven Multiple > Indeterminate (blocker, heuristic-only, or
            // relevant unresolved DI diagnostic) > Unique > Missing.
            let lookup_outcome = if definite_regs.len() >= 2 {
                LookupOutcome::Multiple
            } else if !blocker_regs.is_empty()
                || !heuristic_regs.is_empty()
                || has_relevant_di_diag_blocker
            {
                LookupOutcome::Indeterminate
            } else if definite_regs.len() == 1 {
                LookupOutcome::Unique
            } else {
                LookupOutcome::Missing
            };

            let mut limitations = Vec::new();
            if excluded_test_count > 0 {
                limitations.push(LimitationCount {
                    code: "EXCLUDED_TEST_BINDINGS".to_string(),
                    count: excluded_test_count,
                });
            }
            if blocker_count > 0 {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_DI_BINDINGS".to_string(),
                    count: blocker_count,
                });
            }
            if !unknown_purpose_regs.is_empty() {
                limitations.push(LimitationCount {
                    code: "UNKNOWN_PURPOSE_BINDINGS".to_string(),
                    count: unknown_purpose_regs.len(),
                });
            }
            if di_diag_count > 0 {
                limitations.push(LimitationCount {
                    code: "DI_DOMAIN_DIAGNOSTICS".to_string(),
                    count: di_diag_count,
                });
            }

            let coverage = DiCoverage {
                kotlin_bindings: "supported".to_string(),
                java_bindings: "unsupported".to_string(),
                java_consumers: "unsupported_known_gaps".to_string(),
                koin_delegated_injection: "unsupported".to_string(),
                koin_compose_injection: "unsupported".to_string(),
                koin_service_locators: "partial".to_string(),
                single_of_deps: "partial".to_string(),
                variant_selection: "declaration_only".to_string(),
            };

            Ok(FindDiBindingResponse {
                lookup_outcome,
                distinct_match_count,
                possible_match_count,
                blocker_count,
                excluded_test_count,
                coverage,
                page: IndexedPage {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: "partial".to_string(),
                        search: "complete".to_string(),
                        delivery: if has_more { "has_more" } else { "complete" }.to_string(),
                        limitations,
                    },
                    items: page_items,
                    has_more_in_store: has_more,
                },
            })
        })
    }

    /// 3. `load_room_diff_inputs` — lossless reload of `RoomSchemaSnapshot` + `AutoMigrationEvidence`
    ///    and selection handling (`NoExports`, `Unavailable`, `Single`, `Comparison`, `SelectionRequired`).
    pub fn load_room_diff_inputs(
        &self,
        req: &RoomDiffQueryRequest,
    ) -> Result<RoomDiffInputs, QueryError> {
        if req.from_version.is_some() != req.to_version.is_some() {
            return Err(QueryError::InvalidInput(
                "specify both from_version and to_version, or neither".to_string(),
            ));
        }
        if req.from_version.is_some_and(|v| v < 1) || req.to_version.is_some_and(|v| v < 1) {
            return Err(QueryError::InvalidInput(
                "from_version and to_version must be integers >= 1".to_string(),
            ));
        }

        self.with_read_tx(|conn, meta| {
            // Find matching Room schema histories.
            let mut histories: Vec<HistoryRow> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT h.history_id, h.export_root, h.database_fqn, h.db_id,
                                h.latest_seen_version, n.semantic_json
                         FROM room_schema_histories h
                         JOIN nodes n ON n.id = h.node_id
                         ORDER BY h.history_id COLLATE BINARY ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let history_id_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let export_root_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let database_fqn: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let db_id_str: Option<String> = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let latest_seen_opt: Option<i64> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let semantic_json: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    if let Some(ref req_hid) = req.history_id
                        && req_hid.as_str() != history_id_str
                    {
                        continue;
                    }
                    if let Some(ref req_root) = req.export_root
                        && req_root.as_str() != export_root_str
                    {
                        continue;
                    }
                    if let Some(ref req_fqn) = req.database_fqn
                        && req_fqn != &database_fqn
                    {
                        continue;
                    }

                    let latest_seen_version = latest_seen_opt
                        .map(i32::try_from)
                        .transpose()
                        .map_err(|_| QueryError::CorruptIndex("latest_seen_version overflow".to_string()))?;

                    histories.push(HistoryRow {
                        history_id: RoomHistoryId::from_raw(history_id_str)
                            .map_err(|e| QueryError::CorruptIndex(e.to_string()))?,
                        export_root: RepoPath::new(export_root_str)
                            .map_err(|e| QueryError::CorruptIndex(e.to_string()))?,
                        database_fqn,
                        db_id: db_id_str
                            .map(RoomDatabaseId::from_raw)
                            .transpose()
                            .map_err(|e| QueryError::CorruptIndex(e.to_string()))?,
                        latest_seen_version,
                        semantic_json,
                    });
                }
            }

            if histories.is_empty() {
                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::NoExports,
                    precomputed_report: None,
                });
            }
            if histories.len() > 1 {
                let total_candidates = histories.len();
                let candidates = histories
                    .into_iter()
                    .take(MAX_SELECTION_CANDIDATES)
                    .map(|h| h.history_id)
                    .collect();
                return Err(QueryError::SelectionRequired {
                    candidates,
                    total_candidates,
                });
            }

            let hist = histories.remove(0);
            let (overlay, issues) = parse_history_extras(&hist.semantic_json)?;

            // Load all schema versions for this history ordered ASC.
            let mut versions: Vec<RoomSchemaSnapshot> = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT v.node_id, v.schema_version, v.identity_hash, v.format_version,
                                v.setup_queries_json, v.unknown_fields_json, n.semantic_json
                         FROM room_schema_versions v
                         JOIN nodes n ON n.id = v.node_id
                         WHERE v.history_id = ?1
                         ORDER BY v.schema_version ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([hist.history_id.as_str()])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let ver_node_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let version_i64: i64 = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let identity_hash: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let format_version: i64 = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let setup_queries_json: String = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let unknown_fields_json: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let ver_semantic_json: String = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    let version = i32::try_from(version_i64)
                        .map_err(|_| QueryError::CorruptIndex("schema_version overflow".to_string()))?;
                    let setup_queries: Vec<String> = serde_json::from_str(&setup_queries_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid setup_queries_json: {e}")))?;
                    let unknown_fields: Vec<UnknownFieldSummary> =
                        serde_json::from_str(&unknown_fields_json).map_err(|e| {
                            QueryError::CorruptIndex(format!("invalid unknown_fields_json: {e}"))
                        })?;
                    let views = parse_views_from_semantic(&ver_semantic_json)?;
                    let tables = load_room_tables(conn, &ver_node_id)?;

                    let snap = RoomSchemaSnapshot {
                        history_id: hist.history_id.clone(),
                        export_root: hist.export_root.clone(),
                        database_fqn: hist.database_fqn.clone(),
                        version,
                        db_id: hist.db_id.clone(),
                        identity_hash,
                        format_version,
                        tables,
                        views,
                        setup_queries,
                        unknown_fields,
                    };
                    snap.validate()
                        .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
                    versions.push(snap);
                }
            }

            if versions.is_empty() {
                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::Unavailable {
                        history_id: hist.history_id,
                        issues,
                    },
                    precomputed_report: None,
                });
            }

            if let (Some(fv), Some(tv)) = (req.from_version, req.to_version) {
                let from = versions
                    .iter()
                    .find(|s| s.version == fv)
                    .cloned()
                    .ok_or_else(|| QueryError::NotFound(format!("Room schema version {fv}")))?;
                let to = versions
                    .iter()
                    .find(|s| s.version == tv)
                    .cloned()
                    .ok_or_else(|| QueryError::NotFound(format!("Room schema version {tv}")))?;

                let (lo, hi) = if fv <= tv { (fv, tv) } else { (tv, fv) };
                let skipped: Vec<i32> = versions
                    .iter()
                    .map(|s| s.version)
                    .filter(|&v| v > lo && v < hi)
                    .collect();
                let invalid_versions =
                    invalid_export_versions(&issues, &hist.export_root, &hist.database_fqn);
                let mut present: BTreeSet<i32> = versions.iter().map(|s| s.version).collect();
                present.extend(invalid_versions);
                let absent_version_ranges = compute_absent_ranges(lo, hi, &present);
                let report = analysis::room::diff::diff_snapshots(&from, &to, &overlay);
                let skipped_versions_total = skipped.len();
                let skipped_versions_preview = skipped.into_iter().take(MAX_SKIPPED_PREVIEW).collect();

                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::Comparison {
                        from: Box::new(from),
                        to: Box::new(to),
                        overlay,
                        skipped_versions_preview,
                        skipped_versions_total,
                        absent_version_ranges,
                        issues,
                    },
                    precomputed_report: Some(report),
                });
            }

            // Default selection: NEVER silently fall back past a malformed/unavailable latest export!
            if let Some(latest) = hist.latest_seen_version
                && !versions.iter().any(|s| s.version == latest)
            {
                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::Unavailable {
                        history_id: hist.history_id,
                        issues,
                    },
                    precomputed_report: None,
                });
            }

            if versions.len() == 1 {
                return Ok(RoomDiffInputs {
                    meta: meta.to_public(),
                    selection: RoomSelection::Single {
                        snapshot: Box::new(versions.remove(0)),
                        issues,
                    },
                    precomputed_report: None,
                });
            }

            let invalid_versions =
                invalid_export_versions(&issues, &hist.export_root, &hist.database_fqn);
            let mut present: BTreeSet<i32> = versions.iter().map(|s| s.version).collect();
            present.extend(invalid_versions);
            let to = versions.pop().expect("len >= 2");
            let from = versions.pop().expect("len >= 1");
            let absent_version_ranges =
                compute_absent_ranges(from.version, to.version, &present);
            let report = analysis::room::diff::diff_snapshots(&from, &to, &overlay);
            Ok(RoomDiffInputs {
                meta: meta.to_public(),
                selection: RoomSelection::Comparison {
                    from: Box::new(from),
                    to: Box::new(to),
                    overlay,
                    skipped_versions_preview: Vec::new(),
                    skipped_versions_total: 0,
                    absent_version_ranges,
                    issues,
                },
                precomputed_report: Some(report),
            })
        })
    }

    /// 4. `manifest_entrypoints` — paired `(module, source_set)` matching, same-filter multi-`<data>`
    ///    authority-preserving matching, query-time `interpret_exported`, and keyset cursor pagination.
    pub fn manifest_entrypoints(
        &self,
        req: &ManifestEntrypointsRequest,
    ) -> Result<IndexedPage<ManifestEntrypointItem>, QueryError> {
        let limit = validate_limit(req.limit)?;
        if !matches!(req.view.as_str(), "components" | "intent_filters") {
            return Err(QueryError::InvalidInput(format!(
                "unsupported view '{}'; expected 'components' or 'intent_filters'",
                req.view
            )));
        }

        let params_hash = hash_params(&serde_json::json!({
            "view": req.view,
            "component_id": req.component_id,
            "module": req.module,
            "source_set": req.source_set,
            "component_kind": req.component_kind,
            "exported_only": req.exported_only,
            "action": req.action,
            "scheme": req.scheme,
            "host": req.host,
            "port": req.port,
            "mime_type": req.mime_type,
            "path_prefix": req.path_prefix,
            "permission": req.permission,
            "include_unresolved": req.include_unresolved,
        }))?;

        let expected_kinds: &[CursorKind] = if req.view == "components" {
            &[CursorKind::NonNullMarker, CursorKind::Text, CursorKind::Text]
        } else {
            &[
                CursorKind::NonNullMarker,
                CursorKind::Text,
                CursorKind::Int,
                CursorKind::Text,
            ]
        };

        self.with_read_tx(|conn, meta| {
            let incoming_cursor = if let Some(ref raw) = req.cursor {
                let decoded = decode_cursor(raw)?;
                validate_cursor_binding(
                    &decoded,
                    &meta.identity,
                    "manifest_entrypoints",
                    params_hash,
                    None,
                    expected_kinds,
                )?;
                Some(decoded.sort_tuple)
            } else {
                None
            };

            let has_filter_criteria = req.action.is_some()
                || req.scheme.is_some()
                || req.host.is_some()
                || req.port.is_some()
                || req.mime_type.is_some()
                || req.path_prefix.is_some();

            // Load manifest files & paired source-set registrations.
            let mut manifest_files: BTreeMap<String, ManifestFileInfo> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT node_id, path, registered_source_sets_json, has_unresolved_source_set_config
                         FROM manifest_files",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let nid: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let path_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let regs_json: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let has_unresolved_ss: i64 = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let regs: Vec<SourceSetRegistration> = serde_json::from_str(&regs_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid registered_source_sets_json: {e}")))?;
                    let path = RepoPath::new_non_empty(path_str)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid manifest path: {e}")))?;
                    manifest_files.insert(
                        nid,
                        ManifestFileInfo {
                            path,
                            registered_source_sets: regs,
                            has_unresolved_source_set_config: has_unresolved_ss != 0,
                        },
                    );
                }
            }

            // Load intent filters keyed by component_id.
            let mut filters_by_comp: BTreeMap<String, Vec<LoadedFilter>> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT f.node_id, f.component_id, f.ordinal, f.auto_verify,
                                f.priority_raw, f.order_raw, f.actions_json, f.categories_json,
                                f.data_json, f.relative_filter_groups_json, f.merger_json,
                                (SELECT ne.line FROM node_evidence ne WHERE ne.node_id = f.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                                (SELECT ne.col FROM node_evidence ne WHERE ne.node_id = f.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                                (SELECT ne.end_line FROM node_evidence ne WHERE ne.node_id = f.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                                (SELECT ne.end_col FROM node_evidence ne WHERE ne.node_id = f.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1)
                         FROM manifest_intent_filters f
                         ORDER BY f.component_id COLLATE BINARY ASC, f.ordinal ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let fid_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let comp_id: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let ordinal_i64: i64 = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let auto_verify_str: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let priority_raw: Option<String> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let order_raw: Option<String> = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let actions_json: String = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let categories_json: String = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let data_json: String = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let rfg_json: String = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let merger_json: String = r.get(10).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let line: Option<i64> = r.get(11).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let col: Option<i64> = r.get(12).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let end_line: Option<i64> = r.get(13).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let end_col: Option<i64> = r.get(14).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    let actions: Vec<String> = serde_json::from_str(&actions_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid actions_json: {e}")))?;
                    let categories: Vec<String> = serde_json::from_str(&categories_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid categories_json: {e}")))?;
                    let data: Vec<DataElement> = serde_json::from_str(&data_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid data_json: {e}")))?;
                    let relative_filter_groups: Vec<UriRelativeFilterGroup> =
                        serde_json::from_str(&rfg_json).map_err(|e| {
                            QueryError::CorruptIndex(format!("invalid relative_filter_groups_json: {e}"))
                        })?;
                    let merger: MergerDirectives = serde_json::from_str(&merger_json)
                        .map_err(|e| QueryError::CorruptIndex(format!("invalid merger_json: {e}")))?;
                    let span = Span::new(
                        u32::try_from(line.ok_or_else(|| {
                            QueryError::CorruptIndex(format!(
                                "intent filter '{fid_str}' missing node_evidence row"
                            ))
                        })?)
                        .map_err(|_| QueryError::CorruptIndex("filter line out of range".to_string()))?,
                        u32::try_from(col.ok_or_else(|| {
                            QueryError::CorruptIndex(format!(
                                "intent filter '{fid_str}' missing node_evidence col"
                            ))
                        })?)
                        .map_err(|_| QueryError::CorruptIndex("filter col out of range".to_string()))?,
                        end_line
                            .map(u32::try_from)
                            .transpose()
                            .map_err(|_| {
                                QueryError::CorruptIndex(
                                    "filter end_line out of range".to_string(),
                                )
                            })?,
                        end_col
                            .map(u32::try_from)
                            .transpose()
                            .map_err(|_| {
                                QueryError::CorruptIndex("filter end_col out of range".to_string())
                            })?,
                    )
                    .map_err(|e| QueryError::CorruptIndex(format!("invalid filter span: {e}")))?;

                    let filter = IntentFilter {
                        actions,
                        categories,
                        auto_verify: parse_bool_decl(&auto_verify_str)?,
                        priority: opt_str_to_attr(priority_raw),
                        order: opt_str_to_attr(order_raw),
                        data,
                        relative_filter_groups,
                        merger,
                    };
                    let filter_id = ManifestIntentFilterId::from_raw(fid_str)
                        .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
                    let ordinal = u32::try_from(ordinal_i64)
                        .map_err(|_| QueryError::CorruptIndex("intent filter ordinal overflow".to_string()))?;
                    filters_by_comp.entry(comp_id).or_default().push(LoadedFilter {
                        filter_id,
                        ordinal,
                        filter,
                        span,
                    });
                }
            }

            let mut excluded_unresolved_exposure: usize = 0;
            let mut included_unresolved_exposure: usize = 0;
            let mut unresolved_source_set_manifests: BTreeSet<String> = BTreeSet::new();
            let mut keyed_items: Vec<KeyedItem<ManifestEntrypointItem>> = Vec::new();

            let mut comp_stmt = conn
                .prepare(
                    "SELECT c.node_id, c.manifest_file_id, c.component_kind, c.declared_name,
                            c.resolved_fqcn, c.declared_exported, c.merge_directive,
                            c.parent_directive, c.permission,
                            (SELECT ne.line FROM node_evidence ne WHERE ne.node_id = c.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.col FROM node_evidence ne WHERE ne.node_id = c.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.end_line FROM node_evidence ne WHERE ne.node_id = c.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1),
                            (SELECT ne.end_col FROM node_evidence ne WHERE ne.node_id = c.node_id ORDER BY ne.line ASC, ne.col ASC LIMIT 1)
                     FROM manifest_components c
                     ORDER BY (c.component_kind IS NULL) ASC,
                              COALESCE(c.component_kind, '') COLLATE BINARY ASC,
                              c.node_id COLLATE BINARY ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut rows = comp_stmt
                .query([])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(r) = rows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let comp_id_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mf_id: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let kind_str: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let declared_name: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let resolved_fqcn: Option<String> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let exported_str: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let merge_str: String = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let parent_str: Option<String> = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let permission: Option<String> = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let line: Option<i64> = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let col: Option<i64> = r.get(10).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let end_line: Option<i64> = r.get(11).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let end_col: Option<i64> = r.get(12).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                if let Some(ref req_cid) = req.component_id
                    && req_cid.as_str() != comp_id_str
                {
                    continue;
                }
                let kind = parse_component_kind(&kind_str)?;
                if let Some(req_kind) = req.component_kind
                    && kind != req_kind
                {
                    continue;
                }
                let mf = manifest_files.get(&mf_id).ok_or_else(|| {
                    QueryError::CorruptIndex("manifest_component references missing manifest_file".to_string())
                })?;

                // Paired (module, source_set) tuple matching against registered_source_sets_json!
                if req.module.is_some() || req.source_set.is_some() {
                    if mf.has_unresolved_source_set_config {
                        unresolved_source_set_manifests.insert(mf_id.clone());
                    }
                    if !matches_paired_source_set(
                        &mf.registered_source_sets,
                        req.module.as_deref(),
                        req.source_set.as_deref(),
                    ) {
                        continue;
                    }
                }
                if let Some(ref req_perm) = req.permission
                    && permission.as_deref() != Some(req_perm.as_str())
                {
                    continue;
                }

                let comp_filters = filters_by_comp.get(&comp_id_str).map(Vec::as_slice).unwrap_or(&[]);
                let matching_filters: Vec<&LoadedFilter> = if has_filter_criteria {
                    comp_filters
                        .iter()
                        .filter(|lf| filter_matches(&lf.filter, req))
                        .collect()
                } else {
                    comp_filters.iter().collect()
                };
                // Apply action/data filter matching BEFORE counting unresolved exposure exclusions
                // so unrelated components never pollute completeness!
                if has_filter_criteria && matching_filters.is_empty() {
                    continue;
                }

                let raw_filters: Vec<IntentFilter> =
                    comp_filters.iter().map(|lf| lf.filter.clone()).collect();
                let exported_decl = parse_bool_decl(&exported_str)?;
                let merge_action = parse_merger_action(&merge_str)?;
                let parent_dir = parent_str
                    .as_deref()
                    .map(parse_parent_directive)
                    .transpose()?;
                let exported_state = interpret_exported(
                    &exported_decl,
                    kind,
                    comp_filters.len(),
                    &merge_action,
                    parent_dir,
                );

                let is_unresolved_exposure = matches!(
                    exported_state,
                    ExportedState::Resource
                        | ExportedState::Placeholder
                        | ExportedState::Invalid
                        | ExportedState::AbsentExplicitRequired
                        | ExportedState::AbsentProviderLegacyDefault
                        | ExportedState::Unknown
                );
                if req.exported_only {
                    match exported_state {
                        ExportedState::True => {}
                        _ if is_unresolved_exposure => {
                            excluded_unresolved_exposure += 1;
                            continue;
                        }
                        _ => continue,
                    }
                }
                if !req.include_unresolved && is_unresolved_exposure {
                    excluded_unresolved_exposure += 1;
                    continue;
                }
                if is_unresolved_exposure {
                    included_unresolved_exposure += 1;
                }

                let comp_id = ManifestComponentId::from_raw(comp_id_str.clone())
                    .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
                let comp_span = Span::new(
                    u32::try_from(line.ok_or_else(|| {
                        QueryError::CorruptIndex(format!(
                            "manifest component '{comp_id_str}' missing node_evidence row"
                        ))
                    })?)
                    .map_err(|_| QueryError::CorruptIndex("component line out of range".to_string()))?,
                    u32::try_from(col.ok_or_else(|| {
                        QueryError::CorruptIndex(format!(
                            "manifest component '{comp_id_str}' missing node_evidence col"
                        ))
                    })?)
                    .map_err(|_| QueryError::CorruptIndex("component col out of range".to_string()))?,
                    end_line
                        .map(u32::try_from)
                        .transpose()
                        .map_err(|_| {
                            QueryError::CorruptIndex("component end_line out of range".to_string())
                        })?,
                    end_col
                        .map(u32::try_from)
                        .transpose()
                        .map_err(|_| {
                            QueryError::CorruptIndex("component end_col out of range".to_string())
                        })?,
                )
                .map_err(|e| QueryError::CorruptIndex(format!("invalid component span: {e}")))?;

                if req.view == "components" {
                    let launcher_only = is_launcher_only(&raw_filters);
                    let cursor_key = vec![
                        CursorValue::Int(0),
                        CursorValue::Text(kind.as_str().to_string()),
                        CursorValue::Text(comp_id_str),
                    ];
                    keyed_items.push(KeyedItem {
                        item: ManifestEntrypointItem::Component {
                            component_id: comp_id,
                            manifest_path: mf.path.clone(),
                            component_kind: kind,
                            declared_name,
                            resolved_fqcn,
                            exported_state,
                            launcher_only,
                            intent_filter_count: comp_filters.len(),
                            span: comp_span,
                        },
                        cursor_key,
                    });
                } else {
                    for lf in matching_filters {
                        let cursor_key = vec![
                            CursorValue::Int(0),
                            CursorValue::Text(comp_id_str.clone()),
                            CursorValue::Int(i64::from(lf.ordinal)),
                            CursorValue::Text(lf.filter_id.as_str().to_string()),
                        ];
                        keyed_items.push(KeyedItem {
                            item: ManifestEntrypointItem::IntentFilter {
                                filter_id: lf.filter_id.clone(),
                                component_id: comp_id.clone(),
                                ordinal: lf.ordinal,
                                manifest_path: mf.path.clone(),
                                filter: Box::new(lf.filter.clone()),
                                span: lf.span,
                            },
                            cursor_key,
                        });
                    }
                }
            }

            keyed_items.sort_by(|a, b| cmp_cursor_tuples(&a.cursor_key, &b.cursor_key));
            let (page_items, has_more) =
                paginate_keyed(keyed_items, incoming_cursor.as_deref(), limit);

            let mut limitations = Vec::new();
            if excluded_unresolved_exposure > 0 {
                limitations.push(LimitationCount {
                    code: "EXCLUDED_UNRESOLVED_EXPOSURE".to_string(),
                    count: excluded_unresolved_exposure,
                });
            }
            if included_unresolved_exposure > 0 {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_EXPOSURE_INCLUDED".to_string(),
                    count: included_unresolved_exposure,
                });
            }
            if !unresolved_source_set_manifests.is_empty() {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_SOURCE_SET_CONFIG".to_string(),
                    count: unresolved_source_set_manifests.len(),
                });
            }
            limitations.sort_by(|a, b| a.code.as_bytes().cmp(b.code.as_bytes()));

            let analysis_partial = excluded_unresolved_exposure > 0
                || included_unresolved_exposure > 0
                || !unresolved_source_set_manifests.is_empty();

            Ok(IndexedPage {
                meta: meta.to_public(),
                completeness: Completeness {
                    analysis: if analysis_partial {
                        "partial"
                    } else {
                        "complete"
                    }
                    .to_string(),
                    search: "complete".to_string(),
                    delivery: if has_more { "has_more" } else { "complete" }.to_string(),
                    limitations,
                },
                items: page_items,
                has_more_in_store: has_more,
            })
        })
    }

    /// 5. `trace_dependency_path` — O49 two-pass cycle-safe dominance traversal.
    ///
    /// - Pass 1: independent BFS over compatible `exact_verified` (`declared | derived`) edges.
    /// - Pass 2: independent visited set over compatible `exact_verified ∪ heuristic_or_unverified`
    ///   edges when Pass 1 finds no path.
    pub fn trace_dependency_path(
        &self,
        req: &TracePathRequest,
    ) -> Result<TracePathResponse, QueryError> {
        if !matches!(req.to_kind.as_str(), "auto" | "module" | "external") {
            return Err(QueryError::InvalidInput(format!(
                "unsupported to_kind '{}'",
                req.to_kind
            )));
        }
        if req.max_hops > MAX_TRACE_HOPS {
            return Err(QueryError::InvalidInput(format!(
                "max_hops {} exceeds maximum {MAX_TRACE_HOPS}",
                req.max_hops
            )));
        }

        self.with_read_tx(|conn, meta| {
            let from_id = resolve_module_target(conn, &req.from, "module")?;
            let to_id = resolve_trace_target(conn, &req.to, &req.to_kind)?;

            if from_id == to_id {
                return Ok(TracePathResponse {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: "complete".to_string(),
                        search: "complete".to_string(),
                        delivery: "complete".to_string(),
                        limitations: Vec::new(),
                    },
                    found: true,
                    shortest_length: Some(0),
                    stop_reason: "FOUND".to_string(),
                    hops: Vec::new(),
                    coverage: "complete".to_string(),
                    truncated: false,
                });
            }

            // Load forward adjacency list strictly from relationship-kind allowlist.
            let mut adj: BTreeMap<String, Vec<TraceEdge>> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT e.id, e.from_id, e.to_id, e.kind, e.knowledge,
                                gd.component_kind, gd.applicability_kind,
                                gd.applicability_json, gd.guards_json, gd.variant_hint
                         FROM edges e
                         LEFT JOIN gradle_deps gd ON gd.edge_id = e.id
                         WHERE e.domain = 'gradle'
                         ORDER BY e.from_id COLLATE BINARY ASC, e.id COLLATE BINARY ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let edge_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let e_from: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let e_to: String = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let kind: String = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let kn_str: String = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let comp_kind: Option<String> = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let app_kind: Option<String> = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let app_json: Option<String> = r.get(7).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let guards_json: Option<String> = r.get(8).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let variant_hint: Option<String> = r.get(9).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                    // Relationship-kind allowlist applies unconditionally (even if gradle_deps exists).
                    if !is_allowed_trace_edge_kind(&kind) {
                        continue;
                    }
                    if !req.include_tests
                        && comp_kind.as_deref().is_some_and(is_test_component_kind)
                    {
                        continue;
                    }
                    let knowledge = parse_knowledge(&kn_str)?;
                    let applicability = interpret_gradle_edge_applicability(
                        app_kind.as_deref(),
                        app_json.as_deref(),
                        guards_json.as_deref(),
                        variant_hint.as_deref(),
                    )?;
                    adj.entry(e_from.clone()).or_default().push(TraceEdge {
                        edge_id,
                        from_id: e_from,
                        to_id: e_to,
                        kind,
                        knowledge,
                        applicability,
                    });
                }
            }

            // O49 Pass 1: exact_verified edges only.
            let p1 = bfs_trace(&adj, &from_id, &to_id, req.max_hops, TracePass::ExactOnly);
            if let Some(hops) = p1.hops {
                let len = hops.len() as u32;
                return Ok(TracePathResponse {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: "complete".to_string(),
                        search: "complete".to_string(),
                        delivery: "complete".to_string(),
                        limitations: Vec::new(),
                    },
                    found: true,
                    shortest_length: Some(len),
                    stop_reason: "FOUND".to_string(),
                    hops,
                    coverage: "complete".to_string(),
                    truncated: false,
                });
            }

            // O49 Pass 2: independent visited set over exact_verified ∪ heuristic_or_unverified.
            let pass2_mode = if req.include_unresolved {
                TracePass::AllCompatible
            } else {
                TracePass::ExactAndHeuristic
            };
            let p2 = bfs_trace(&adj, &from_id, &to_id, req.max_hops, pass2_mode);
            if let Some(hops) = p2.hops {
                let len = hops.len() as u32;
                let has_non_exact = hops.iter().any(|h| {
                    matches!(h.knowledge, Knowledge::Heuristic | Knowledge::Unresolved)
                }) || p2.used_guarded_or_unknown;
                let mut limitations = Vec::new();
                if has_non_exact {
                    limitations.push(LimitationCount {
                        code: "UNVERIFIED_DECLARATION_PATH".to_string(),
                        count: 1,
                    });
                }
                return Ok(TracePathResponse {
                    meta: meta.to_public(),
                    completeness: Completeness {
                        analysis: if has_non_exact { "partial" } else { "complete" }.to_string(),
                        search: if p1.truncated || p2.truncated {
                            "budget_limited"
                        } else {
                            "complete"
                        }
                        .to_string(),
                        delivery: "complete".to_string(),
                        limitations,
                    },
                    found: true,
                    shortest_length: Some(len),
                    stop_reason: "FOUND".to_string(),
                    hops,
                    coverage: if has_non_exact || p1.truncated {
                        "partial"
                    } else {
                        "complete"
                    }
                    .to_string(),
                    truncated: p1.truncated || p2.truncated,
                });
            }

            let truncated = p1.truncated || p2.truncated;
            let unresolved_frontier_count = p1
                .unresolved_frontier_edges
                .union(&p2.unresolved_frontier_edges)
                .count();
            let analysis_incomplete = truncated || unresolved_frontier_count > 0;
            let mut limitations = Vec::new();
            if unresolved_frontier_count > 0 {
                limitations.push(LimitationCount {
                    code: "UNRESOLVED_FRONTIER".to_string(),
                    count: unresolved_frontier_count,
                });
            }
            let stop_reason = if truncated {
                p2.stop_reason
            } else if p1.hit_max_hops || p2.hit_max_hops {
                "MAX_HOPS".to_string()
            } else {
                "EXHAUSTED".to_string()
            };
            Ok(TracePathResponse {
                meta: meta.to_public(),
                completeness: Completeness {
                    analysis: if analysis_incomplete {
                        "partial"
                    } else {
                        "complete"
                    }
                    .to_string(),
                    search: if truncated {
                        "budget_limited"
                    } else if stop_reason == "MAX_HOPS" {
                        "depth_limited"
                    } else {
                        "complete"
                    }
                    .to_string(),
                    delivery: "complete".to_string(),
                    limitations,
                },
                found: false,
                shortest_length: None,
                stop_reason,
                hops: Vec::new(),
                coverage: if analysis_incomplete {
                    "partial"
                } else {
                    "complete"
                }
                .to_string(),
                truncated,
            })
        })
    }

    /// 6. `graph_status` — covering-index counts, confidence breakdown, `top_unresolved_reasons`,
    ///    `SnapshotMeta`, and `stored_files` list (closes read tx before caller runs freshness check!).
    pub fn graph_status(
        &self,
        req: &GraphStatusRequest,
    ) -> Result<GraphStatusStoreData, QueryError> {
        let unresolved_limit = req.unresolved_limit.min(MAX_LIMIT);
        self.with_read_tx(|conn, meta| {
            let mut node_counts_by_domain = BTreeMap::new();
            let mut knowledge_counts: BTreeMap<String, u64> = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT domain, knowledge, COUNT(*) FROM nodes GROUP BY domain, knowledge",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let d_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let kn_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let count_i64: i64 = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let count = u64::try_from(count_i64).unwrap_or(0);
                    let dom = DomainKind::from_db_str(&d_str)
                        .ok_or_else(|| QueryError::CorruptIndex(format!("unknown domain '{d_str}'")))?;
                    *node_counts_by_domain.entry(dom).or_insert(0) += count;
                    *knowledge_counts.entry(kn_str).or_insert(0) += count;
                }
            }

            let mut edge_counts_by_domain = BTreeMap::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT domain, knowledge, COUNT(*) FROM edges GROUP BY domain, knowledge",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let d_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let _kn_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let count_i64: i64 = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let count = u64::try_from(count_i64).unwrap_or(0);
                    let dom = DomainKind::from_db_str(&d_str)
                        .ok_or_else(|| QueryError::CorruptIndex(format!("unknown domain '{d_str}'")))?;
                    *edge_counts_by_domain.entry(dom).or_insert(0) += count;
                }
            }

            let mut top_unresolved_reasons = Vec::new();
            if req.include_top_unresolved && unresolved_limit > 0 {
                let mut stmt = conn
                    .prepare(
                        "SELECT reason_code, COUNT(*) AS cnt
                         FROM diagnostics
                         GROUP BY reason_code
                         ORDER BY cnt DESC, reason_code COLLATE BINARY ASC
                         LIMIT ?1",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let rows = stmt
                    .query_map([i64::try_from(unresolved_limit).unwrap_or(50)], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                for row in rows {
                    let (code, cnt) = row.map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    top_unresolved_reasons.push(LimitationCount {
                        code,
                        count: usize::try_from(cnt).unwrap_or(0),
                    });
                }
            }

            let mut stored_files = Vec::new();
            {
                let mut stmt = conn
                    .prepare(
                        "SELECT path, parser_kind, content_sha256, byte_len
                         FROM files
                         ORDER BY path COLLATE BINARY ASC",
                    )
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let mut rows = stmt
                    .query([])
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                while let Some(r) = rows
                    .next()
                    .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                {
                    let p_str: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let pk_str: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let sha = blob_to_array32(
                        r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?,
                        "files.content_sha256",
                    )?;
                    let byte_len_i64: i64 = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                    let path = RepoPath::new_non_empty(p_str)
                        .map_err(|e| QueryError::CorruptIndex(e.to_string()))?;
                    let parser_kind = analysis::contracts::ParserKind::from_db_str(&pk_str)
                        .ok_or_else(|| {
                            QueryError::CorruptIndex(format!("unknown parser_kind '{pk_str}'"))
                        })?;
                    let byte_len = u64::try_from(byte_len_i64).map_err(|_| {
                        QueryError::CorruptIndex("negative files.byte_len".to_string())
                    })?;
                    stored_files.push(DiscoveredFile {
                        path,
                        parser_kind,
                        content_sha256: sha,
                        byte_len,
                    });
                }
            }

            Ok(GraphStatusStoreData {
                meta: meta.clone(),
                stored_files,
                node_counts_by_domain,
                edge_counts_by_domain,
                knowledge_counts,
                top_unresolved_reasons,
            })
        })
    }
}

// --- Internal helpers ---

fn validate_limit(limit: usize) -> Result<usize, QueryError> {
    if limit == 0 || limit > MAX_LIMIT {
        return Err(QueryError::InvalidInput(format!(
            "limit must be in 1..={MAX_LIMIT}"
        )));
    }
    Ok(limit)
}

fn hash_params<T: Serialize>(val: &T) -> Result<[u8; 32], QueryError> {
    let bytes = canonical_json_bytes(val)
        .map_err(|e| QueryError::CorruptIndex(format!("failed to hash params: {e}")))?;
    Ok(Sha256::digest(&bytes).into())
}

fn cmp_cursor_tuples(a: &[CursorValue], b: &[CursorValue]) -> std::cmp::Ordering {
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = match (x, y) {
            (CursorValue::Int(i1), CursorValue::Int(i2)) => i1.cmp(i2),
            (CursorValue::Text(s1), CursorValue::Text(s2)) => s1.as_bytes().cmp(s2.as_bytes()),
            (CursorValue::Null, CursorValue::Null) => std::cmp::Ordering::Equal,
            (CursorValue::Null, _) => std::cmp::Ordering::Greater,
            (_, CursorValue::Null) => std::cmp::Ordering::Less,
            (CursorValue::Int(_), CursorValue::Text(_)) => std::cmp::Ordering::Less,
            (CursorValue::Text(_), CursorValue::Int(_)) => std::cmp::Ordering::Greater,
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn paginate_keyed<T>(
    items: Vec<KeyedItem<T>>,
    incoming: Option<&[CursorValue]>,
    limit: usize,
) -> (Vec<KeyedItem<T>>, bool) {
    let filtered: Vec<KeyedItem<T>> = match incoming {
        Some(cursor_key) => items
            .into_iter()
            .filter(|k| cmp_cursor_tuples(&k.cursor_key, cursor_key) == std::cmp::Ordering::Greater)
            .collect(),
        None => items,
    };
    let has_more = filtered.len() > limit;
    let page = filtered.into_iter().take(limit).collect();
    (page, has_more)
}

fn resolve_module_target(
    conn: &Connection,
    target: &str,
    target_kind: &str,
) -> Result<String, QueryError> {
    if target_kind == "module" || target_kind == "auto" {
        if let Some(id) = conn
            .query_row(
                "SELECT id FROM nodes WHERE id = ?1 AND domain = 'gradle' AND kind = 'module'",
                [target],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?
        {
            return Ok(id);
        }
        let mut stmt = conn
            .prepare(
                "SELECT id FROM nodes WHERE domain = 'gradle' AND kind = 'module' AND label = ?1
                 ORDER BY id COLLATE BINARY ASC LIMIT 2",
            )
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let matches: Vec<String> = stmt
            .query_map([target], |r| r.get(0))
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            .collect::<Result<_, _>>()
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        match matches.as_slice() {
            [single] => return Ok(single.clone()),
            [_, ..] => {
                return Err(QueryError::InvalidInput(format!(
                    "ambiguous module label '{target}'; specify exact ModuleId"
                )));
            }
            [] => {}
        }
    }
    if target_kind == "file" || target_kind == "auto" {
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT n.id
                 FROM files f
                 JOIN node_evidence ne ON ne.file_id = f.file_id
                 JOIN nodes n ON n.id = ne.node_id
                 WHERE f.path = ?1 AND n.domain = 'gradle' AND n.kind = 'module'
                 ORDER BY n.id COLLATE BINARY ASC LIMIT 2",
            )
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let matches: Vec<String> = stmt
            .query_map([target], |r| r.get(0))
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            .collect::<Result<_, _>>()
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        match matches.as_slice() {
            [single] => return Ok(single.clone()),
            [_, ..] => {
                return Err(QueryError::InvalidInput(format!(
                    "ambiguous file owner for '{target}'; specify exact ModuleId"
                )));
            }
            [] => {}
        }
    }
    Err(QueryError::NotFound(format!("target '{target}'")))
}

fn resolve_trace_target(
    conn: &Connection,
    target: &str,
    to_kind: &str,
) -> Result<String, QueryError> {
    match to_kind {
        "module" => resolve_module_target(conn, target, "module"),
        "external" => {
            if let Some(id) = conn
                .query_row(
                    "SELECT id FROM nodes WHERE id = ?1 AND domain = 'gradle' AND kind = 'external_coord'",
                    [target],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                return Ok(id);
            }
            let mut stmt = conn
                .prepare(
                    "SELECT id FROM nodes WHERE domain = 'gradle' AND kind = 'external_coord' AND label = ?1
                     ORDER BY id COLLATE BINARY ASC LIMIT 2",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let matches: Vec<String> = stmt
                .query_map([target], |r| r.get(0))
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                .collect::<Result<_, _>>()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            match matches.as_slice() {
                [single] => Ok(single.clone()),
                [_, ..] => Err(QueryError::InvalidInput(format!(
                    "ambiguous external coordinate '{target}'; specify exact ExternalCoordId"
                ))),
                [] => Err(QueryError::NotFound(format!("external target '{target}'"))),
            }
        }
        "auto" => match resolve_module_target(conn, target, "module") {
            Ok(id) => Ok(id),
            Err(QueryError::NotFound(_)) => resolve_trace_target(conn, target, "external"),
            Err(e) => Err(e),
        },
        _ => Err(QueryError::InvalidInput(format!(
            "unsupported to_kind '{to_kind}'"
        ))),
    }
}

// --- Blast radius lattice types ---

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct BlastState {
    module_id: String,
    component_kind: String,
    variant_dims: BTreeMap<String, String>,
}

impl BlastState {
    fn unverified_variant(&self) -> bool {
        self.variant_dims.contains_key("__unverified__")
    }

    fn variant_scope_string(&self) -> String {
        if self.unverified_variant() {
            "variant_unverified".to_string()
        } else {
            format_variant_dims(&self.variant_dims)
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct ChannelRank {
    owner_compile: u8,
    owner_runtime: u8,
    export_compile: u8,
    export_runtime: u8,
}

impl ChannelRank {
    fn clamp(&mut self, max: u8) {
        self.owner_compile = self.owner_compile.min(max);
        self.owner_runtime = self.owner_runtime.min(max);
        self.export_compile = self.export_compile.min(max);
        self.export_runtime = self.export_runtime.min(max);
    }

    fn max_rank(&self) -> u8 {
        self.owner_compile
            .max(self.owner_runtime)
            .max(self.export_compile)
            .max(self.export_runtime)
    }

    fn join_from(&mut self, other: &Self) -> bool {
        let mut changed = false;
        if other.owner_compile > self.owner_compile {
            self.owner_compile = other.owner_compile;
            changed = true;
        }
        if other.owner_runtime > self.owner_runtime {
            self.owner_runtime = other.owner_runtime;
            changed = true;
        }
        if other.export_compile > self.export_compile {
            self.export_compile = other.export_compile;
            changed = true;
        }
        if other.export_runtime > self.export_runtime {
            self.export_runtime = other.export_runtime;
            changed = true;
        }
        changed
    }
}

struct BlastEdge {
    consumer_module: String,
    component_kind: String,
    dep_role: String,
    applicability: EdgeApplicability,
    knowledge: Knowledge,
}

#[derive(Clone, Debug)]
struct EdgeApplicability {
    has_guards: bool,
    unknown_applicability: bool,
    variant_dims: BTreeMap<String, String>,
}

/// Shared applicability interpretation used identically by BOTH `module_blast_radius` and
/// `trace_dependency_path`. Rejects malformed dimension values by marking `unknown_applicability`
/// (never silently discarding constraints!).
fn interpret_gradle_edge_applicability(
    app_kind: Option<&str>,
    app_json: Option<&str>,
    guards_json: Option<&str>,
    variant_hint: Option<&str>,
) -> Result<EdgeApplicability, QueryError> {
    let has_guards = match guards_json {
        Some(g) => {
            let trimmed = g.trim();
            if trimmed == "[]" || trimmed.is_empty() {
                false
            } else {
                let val = parse_json_no_dup_keys(g)
                    .map_err(|e| QueryError::CorruptIndex(format!("invalid guards_json: {e}")))?;
                match val.as_array() {
                    Some(arr) => !arr.is_empty(),
                    None => true,
                }
            }
        }
        None => false,
    };
    let unknown_applicability = app_kind == Some("unknown");
    let variant_dims = parse_variant_dimensions(app_json, variant_hint)?;
    Ok(EdgeApplicability {
        has_guards,
        unknown_applicability,
        variant_dims,
    })
}

struct UnresolvedEdgeInfo {
    edge_id: String,
    from_id: String,
    to_id: String,
    reason_code: String,
}

struct RoleMatrix {
    owner_compile: bool,
    owner_runtime: bool,
    export_compile: bool,
    export_runtime: bool,
}

fn blast_keyed_item(item: BlastRadiusItem, tie_id: String) -> KeyedItem<BlastRadiusItem> {
    let cursor_key = vec![
        CursorValue::Int(0),
        CursorValue::Text(item.bucket.clone()),
        CursorValue::Text(item.module_id.clone()),
        CursorValue::Text(item.component_kind.clone()),
        CursorValue::Text(item.variant_scope.clone()),
        CursorValue::Text(tie_id),
    ];
    KeyedItem { item, cursor_key }
}

/// Transfer matrix jointly accounting for `component_kind` and `dep_role`.
/// Non-`main` component kinds NEVER export onto production `export_compile`/`export_runtime` channels!
fn dep_transfer_matrix(component_kind: &str, role: &str) -> RoleMatrix {
    if component_kind != "main" {
        return RoleMatrix {
            owner_compile: false,
            owner_runtime: false,
            export_compile: false,
            export_runtime: false,
        };
    }
    match role {
        "api" => RoleMatrix {
            owner_compile: true,
            owner_runtime: true,
            export_compile: true,
            export_runtime: true,
        },
        "implementation" => RoleMatrix {
            owner_compile: true,
            owner_runtime: true,
            export_compile: false,
            export_runtime: true,
        },
        "compile_only_api" => RoleMatrix {
            owner_compile: true,
            owner_runtime: false,
            export_compile: true,
            export_runtime: false,
        },
        "compile_only" => RoleMatrix {
            owner_compile: true,
            owner_runtime: false,
            export_compile: false,
            export_runtime: false,
        },
        "runtime_only" => RoleMatrix {
            owner_compile: false,
            owner_runtime: true,
            export_compile: false,
            export_runtime: true,
        },
        _ => RoleMatrix {
            owner_compile: false,
            owner_runtime: false,
            export_compile: false,
            export_runtime: false,
        },
    }
}

fn test_codegen_bucket(component_kind: &str, dep_role: &str) -> Option<&'static str> {
    match dep_role {
        "processor" => return Some("processor"),
        "lint_checks" | "lint_publish" | "ktlint_ruleset" | "detekt_plugins" => {
            return Some("lint");
        }
        "baseline_profile" => return Some("baseline_profile"),
        "android_test_util" => return Some("android_test"),
        _ => {}
    }
    match component_kind {
        "unit_test" => Some("unit_test"),
        "android_test" => Some("android_test"),
        "test_fixtures" => Some("test_fixtures"),
        "screenshot_test" => Some("screenshot_test"),
        "lint" => Some("lint"),
        "baseline_profile" => Some("baseline_profile"),
        _ => None,
    }
}

fn is_test_component_kind(kind: &str) -> bool {
    matches!(
        kind,
        "unit_test" | "android_test" | "test_fixtures" | "screenshot_test" | "baseline_profile"
    )
}

fn knowledge_rank(k: Knowledge) -> u8 {
    match k {
        Knowledge::Declared | Knowledge::Derived => 2,
        Knowledge::Heuristic | Knowledge::Unresolved => 1,
    }
}

fn rank_to_knowledge(rank: u8) -> Knowledge {
    if rank >= 2 {
        Knowledge::Derived
    } else {
        Knowledge::Heuristic
    }
}

fn record_best(
    map: &mut BTreeMap<String, (u8, u32, BlastState)>,
    module_id: &str,
    rank: u8,
    depth: u32,
    state: &BlastState,
) {
    match map.get_mut(module_id) {
        Some(existing) => {
            if rank > existing.0 || (rank == existing.0 && depth < existing.1) {
                *existing = (rank, depth, state.clone());
            }
        }
        None => {
            map.insert(module_id.to_string(), (rank, depth, state.clone()));
        }
    }
}

// --- Trace BFS helpers (O49 two-pass) ---

struct TraceEdge {
    edge_id: String,
    from_id: String,
    to_id: String,
    kind: String,
    knowledge: Knowledge,
    applicability: EdgeApplicability,
}

#[derive(Clone, Copy)]
enum TracePass {
    ExactOnly,
    ExactAndHeuristic,
    AllCompatible,
}

struct TraceOutcome {
    hops: Option<Vec<TracePathHop>>,
    truncated: bool,
    hit_max_hops: bool,
    used_guarded_or_unknown: bool,
    unresolved_frontier_edges: BTreeSet<String>,
    stop_reason: String,
}

fn is_allowed_trace_edge_kind(kind: &str) -> bool {
    matches!(
        kind,
        "dep" | "depends_on" | "gradle_dep" | "project_dependency" | "external_dependency"
    )
}

fn parse_variant_dimensions(
    applicability_json: Option<&str>,
    variant_hint: Option<&str>,
) -> Result<BTreeMap<String, String>, QueryError> {
    let mut dims = BTreeMap::new();
    if let Some(json_str) = applicability_json {
        let val = parse_json_no_dup_keys(json_str)
            .map_err(|e| QueryError::CorruptIndex(format!("invalid applicability_json: {e}")))?;
        if let Some(dim_val) = val.get("dimensions") {
            let Some(obj) = dim_val.as_object() else {
                return Err(QueryError::CorruptIndex(
                    "applicability_json.dimensions must be an object".to_string(),
                ));
            };
            if obj.is_empty() {
                return Err(QueryError::CorruptIndex(
                    "applicability_json.dimensions must not be empty".to_string(),
                ));
            }
            for (k, v) in obj {
                let Some(s) = v.as_str() else {
                    return Err(QueryError::CorruptIndex(
                        "applicability_json.dimensions values must be strings".to_string(),
                    ));
                };
                if s.is_empty() {
                    return Err(QueryError::CorruptIndex(
                        "applicability_json.dimensions values must not be empty".to_string(),
                    ));
                }
                if s != "all" {
                    dims.insert(k.clone(), s.to_string());
                }
            }
            return Ok(dims);
        }
    }
    if let Some(hint) = variant_hint
        && hint != "all"
    {
        if hint.contains('=') {
            for part in hint.split(',') {
                if let Some((k, v)) = part.split_once('=') {
                    let k = k.trim();
                    let v = v.trim();
                    if k.is_empty() || v.is_empty() {
                        return Err(QueryError::CorruptIndex(
                            "malformed variant_hint dimension pair".to_string(),
                        ));
                    }
                    if v != "all" {
                        dims.insert(k.to_string(), v.to_string());
                    }
                } else {
                    return Err(QueryError::CorruptIndex(
                        "malformed variant_hint dimension syntax".to_string(),
                    ));
                }
            }
        } else {
            dims.insert("variant".to_string(), hint.to_string());
        }
    }
    Ok(dims)
}

fn format_variant_dims(dims: &BTreeMap<String, String>) -> String {
    if dims.is_empty() {
        return "all".to_string();
    }
    dims.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

enum VariantMerge {
    Compatible(BTreeMap<String, String>),
    /// Differing undifferentiated `"variant"` hints (e.g., `demo` vs `debug`) whose Gradle
    /// dimension (flavor vs buildType) cannot be determined statically.
    Unverified(BTreeMap<String, String>),
    /// Strictly conflicting values for an identical known dimension key (e.g., `buildType`).
    Incompatible,
}

fn combine_variant_dims_detailed(
    current: &BTreeMap<String, String>,
    next: &BTreeMap<String, String>,
) -> VariantMerge {
    let mut combined = current.clone();
    let mut unverified = combined.contains_key("__unverified__");
    for (k, v) in next {
        if k == "variant" {
            match combined.get(k) {
                Some(existing) if existing != v => {
                    unverified = true;
                    combined.insert(
                        "__unverified__".to_string(),
                        "variant_unverified".to_string(),
                    );
                }
                Some(_) => {}
                None => {
                    combined.insert(k.clone(), v.clone());
                }
            }
            continue;
        }
        match combined.get(k) {
            Some(existing) if existing != v => return VariantMerge::Incompatible,
            Some(_) => {}
            None => {
                combined.insert(k.clone(), v.clone());
            }
        }
    }
    if unverified {
        VariantMerge::Unverified(combined)
    } else {
        VariantMerge::Compatible(combined)
    }
}

struct TraceArenaNode {
    parent: Option<usize>,
    hop: Option<TracePathHop>,
    guarded_or_unknown: bool,
}

fn bfs_trace(
    adj: &BTreeMap<String, Vec<TraceEdge>>,
    start: &str,
    target: &str,
    max_hops: u32,
    pass: TracePass,
) -> TraceOutcome {
    let mut visited: BTreeSet<(String, BTreeMap<String, String>)> = BTreeSet::new();
    let mut arena: Vec<TraceArenaNode> = vec![TraceArenaNode {
        parent: None,
        hop: None,
        guarded_or_unknown: false,
    }];
    let mut queue: VecDeque<(String, BTreeMap<String, String>, u32, usize)> = VecDeque::new();
    let empty_dims = BTreeMap::new();
    visited.insert((start.to_string(), empty_dims.clone()));
    queue.push_back((start.to_string(), empty_dims, 0, 0));

    let mut nodes_expanded: usize = 0;
    let mut edges_examined: usize = 0;
    let mut hit_max_hops = false;
    let mut unresolved_frontier_edges: BTreeSet<String> = BTreeSet::new();

    while let Some((node, var_dims, depth, arena_idx)) = queue.pop_front() {
        nodes_expanded += 1;
        if nodes_expanded > MAX_TRACE_NODES {
            return TraceOutcome {
                hops: None,
                truncated: true,
                hit_max_hops,
                used_guarded_or_unknown: false,
                unresolved_frontier_edges,
                stop_reason: "NODE_BUDGET".to_string(),
            };
        }
        if depth >= max_hops {
            if adj.get(&node).is_some_and(|e| !e.is_empty()) {
                hit_max_hops = true;
            }
            continue;
        }
        let Some(edges) = adj.get(&node) else {
            continue;
        };
        for edge in edges {
            edges_examined += 1;
            if edges_examined > MAX_TRACE_EDGES {
                return TraceOutcome {
                    hops: None,
                    truncated: true,
                    hit_max_hops,
                    used_guarded_or_unknown: false,
                    unresolved_frontier_edges,
                    stop_reason: "EDGE_BUDGET".to_string(),
                };
            }
            // Enforce accumulated variant compatibility BEFORE recording any unresolved frontier
            // sentinel edge so strictly incompatible branches never cause false partial-analysis
            // results, AND before `allowed` so `include_unresolved: false` still counts
            // compatible sentinels. Undifferentiated `"variant"` transitions are rejected in
            // Pass 1 (exact_verified) and explored in Pass 2 with explicit unverified tagging.
            let (next_dims, step_unverified) =
                match combine_variant_dims_detailed(&var_dims, &edge.applicability.variant_dims) {
                    VariantMerge::Compatible(merged) => (merged, false),
                    VariantMerge::Unverified(merged) => {
                        if matches!(pass, TracePass::ExactOnly) {
                            continue;
                        }
                        (merged, true)
                    }
                    VariantMerge::Incompatible => continue,
                };
            // Never traverse synthetic destination-less unresolved.ref: sentinel nodes,
            // but record compatible ones so negative results report partial analysis honestly.
            if edge.to_id.starts_with("unresolved.ref:") {
                unresolved_frontier_edges.insert(edge.edge_id.clone());
                continue;
            }
            let edge_is_exact_verified = matches!(
                edge.knowledge,
                Knowledge::Declared | Knowledge::Derived
            ) && !edge.applicability.has_guards
                && !edge.applicability.unknown_applicability;
            let allowed = match pass {
                TracePass::ExactOnly => edge_is_exact_verified,
                TracePass::ExactAndHeuristic => {
                    matches!(
                        edge.knowledge,
                        Knowledge::Declared | Knowledge::Derived | Knowledge::Heuristic
                    )
                }
                TracePass::AllCompatible => true,
            };
            if !allowed {
                continue;
            }
            let hop = TracePathHop {
                edge_id: edge.edge_id.clone(),
                from_id: edge.from_id.clone(),
                to_id: edge.to_id.clone(),
                kind: edge.kind.clone(),
                knowledge: edge.knowledge,
            };
            let edge_gu = edge.applicability.has_guards
                || edge.applicability.unknown_applicability
                || step_unverified;
            if edge.to_id == target {
                let mut hops = vec![hop];
                let mut used_gu = edge_gu;
                let mut cur = Some(arena_idx);
                while let Some(ci) = cur {
                    let entry = &arena[ci];
                    used_gu |= entry.guarded_or_unknown;
                    if let Some(ref h) = entry.hop {
                        hops.push(h.clone());
                    }
                    cur = entry.parent;
                }
                hops.reverse();
                return TraceOutcome {
                    hops: Some(hops),
                    truncated: false,
                    hit_max_hops,
                    used_guarded_or_unknown: used_gu,
                    unresolved_frontier_edges,
                    stop_reason: "FOUND".to_string(),
                };
            }
            let state_key = (edge.to_id.clone(), next_dims.clone());
            if visited.insert(state_key) {
                let next_idx = arena.len();
                arena.push(TraceArenaNode {
                    parent: Some(arena_idx),
                    hop: Some(hop),
                    guarded_or_unknown: edge_gu,
                });
                queue.push_back((edge.to_id.clone(), next_dims, depth + 1, next_idx));
            }
        }
    }

    TraceOutcome {
        hops: None,
        truncated: false,
        hit_max_hops,
        used_guarded_or_unknown: false,
        unresolved_frontier_edges,
        stop_reason: if hit_max_hops {
            "MAX_HOPS".to_string()
        } else {
            "EXHAUSTED".to_string()
        },
    }
}

// --- DI helpers ---

fn raw_classifier(type_name: &str) -> String {
    analysis::di::normalize_di_classifier(type_name)
}

fn matches_di_type(query: &str, mode: &str, type_lookup_key: &str, declared_type: &str) -> bool {
    let raw_lookup = raw_classifier(type_lookup_key);
    if mode == "exact_fqn" {
        // Match strictly against the resolved nominal classifier identity so unqualified
        // declared spellings (e.g. `Repository<User>` for `example.Repository<app.User>`)
        // never falsely match an explicit `exact_fqn` query, while genuine default-package
        // bindings (`type_lookup_key = "Repo"`) still match.
        raw_lookup == query
    } else {
        let raw_decl = raw_classifier(declared_type);
        let simple_lookup = raw_lookup.rsplit('.').next().unwrap_or(raw_lookup.as_str());
        let simple_decl = raw_decl.rsplit('.').next().unwrap_or(raw_decl.as_str());
        simple_lookup == query || simple_decl == query
    }
}

fn weakest_knowledge(a: Knowledge, b: Knowledge) -> Knowledge {
    let rank = |k: Knowledge| match k {
        Knowledge::Unresolved => 0u8,
        Knowledge::Heuristic => 1,
        Knowledge::Derived => 2,
        Knowledge::Declared => 3,
    };
    if rank(a) <= rank(b) { a } else { b }
}

/// Exact bijective qualifier matching (never substring matching against encoded keys/args/reg_id!).
fn matches_di_qualifier_exact(
    qualifier_key: &str,
    declared_qualifier_json: &str,
    filter: &str,
) -> Result<bool, QueryError> {
    if qualifier_key == filter {
        return Ok(true);
    }
    if filter.starts_with("known:")
        || filter.starts_with("unresolved:")
        || filter == "absent"
    {
        return Ok(false);
    }
    let val = parse_json_no_dup_keys(declared_qualifier_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid declared_qualifier_json: {e}")))?;
    Ok(val.get("kind").and_then(|v| v.as_str()) == Some("known")
        && val.get("key").and_then(|v| v.as_str()) == Some(filter))
}

// --- Room reload helpers ---

struct HistoryRow {
    history_id: RoomHistoryId,
    export_root: RepoPath,
    database_fqn: String,
    db_id: Option<RoomDatabaseId>,
    latest_seen_version: Option<i32>,
    semantic_json: String,
}

fn parse_history_extras(
    semantic_json: &str,
) -> Result<(Vec<AutoMigrationEvidence>, Vec<RoomExportIssue>), QueryError> {
    let val = parse_json_no_dup_keys(semantic_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid room history semantic_json: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(QueryError::CorruptIndex(
            "room history semantic_json must be an object".to_string(),
        ));
    };
    let overlay = match obj.get("auto_migration_evidence") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            QueryError::CorruptIndex(format!("invalid auto_migration_evidence JSON: {e}"))
        })?,
        None => Vec::new(),
    };
    let issues = match obj.get("issues") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            QueryError::CorruptIndex(format!("invalid Room issues JSON: {e}"))
        })?,
        None => Vec::new(),
    };
    Ok((overlay, issues))
}

fn parse_views_from_semantic(semantic_json: &str) -> Result<Vec<RoomView>, QueryError> {
    let val = parse_json_no_dup_keys(semantic_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid room version semantic_json: {e}")))?;
    let Some(views_val) = val.get("views") else {
        return Ok(Vec::new());
    };
    serde_json::from_value(views_val.clone())
        .map_err(|e| QueryError::CorruptIndex(format!("invalid Room views JSON: {e}")))
}

fn parse_content_sync_triggers(semantic_json: &str) -> Result<Vec<String>, QueryError> {
    let val = parse_json_no_dup_keys(semantic_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid room table semantic_json: {e}")))?;
    match val.get("content_sync_triggers") {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            QueryError::CorruptIndex(format!("invalid content_sync_triggers JSON: {e}"))
        }),
        None => Ok(Vec::new()),
    }
}

fn load_room_tables(conn: &Connection, ver_node_id: &str) -> Result<Vec<RoomTable>, QueryError> {
    let mut tables = Vec::new();
    let mut stmt = conn
        .prepare(
            "SELECT t.node_id, t.table_name, t.is_virtual, t.fts_version,
                    t.fts_options_json, t.raw_create_sql, n.semantic_json
             FROM room_tables t
             JOIN nodes n ON n.id = t.node_id
             WHERE t.schema_version_id = ?1
             ORDER BY t.rowid ASC",
        )
        .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
    let mut rows = stmt
        .query([ver_node_id])
        .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
    while let Some(r) = rows
        .next()
        .map_err(|e| QueryError::from(map_sqlite_error(e)))?
    {
        let table_id: String = r.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let table_name: String = r.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let is_virtual_i64: i64 = r.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let fts_version: Option<String> = r.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let fts_options_json: Option<String> = r.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let raw_create_sql: String = r.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        let tbl_semantic_json: String = r.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

        let fts_options = match fts_options_json {
            Some(j) => Some(serde_json::from_str::<BTreeMap<String, String>>(&j).map_err(|e| {
                QueryError::CorruptIndex(format!("invalid fts_options_json: {e}"))
            })?),
            None => None,
        };
        let content_sync_triggers = parse_content_sync_triggers(&tbl_semantic_json)?;

        // Load columns and reconstruct ordered primary_key_columns from pk_position.
        let mut columns = Vec::new();
        let mut pk_entries: Vec<(i64, String)> = Vec::new();
        {
            let mut cstmt = conn
                .prepare(
                    "SELECT column_name, field_path, affinity, not_null,
                            default_kind, default_expr, pk_position
                     FROM room_columns
                     WHERE table_id = ?1
                     ORDER BY rowid ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut crows = cstmt
                .query([&table_id])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(cr) = crows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let column_name: String = cr.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let field_path: String = cr.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let affinity: String = cr.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let not_null_i64: i64 = cr.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let default_kind_str: String = cr.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let default_expr: Option<String> = cr.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let pk_pos: Option<i64> = cr.get(6).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                let default_kind = match default_kind_str.as_str() {
                    "absent" => analysis::model::room::DefaultKind::Absent,
                    "null_literal" => analysis::model::room::DefaultKind::NullLiteral,
                    "expr" => analysis::model::room::DefaultKind::Expr {
                        value: default_expr.ok_or_else(|| {
                            QueryError::CorruptIndex("expr default missing default_expr".to_string())
                        })?,
                    },
                    other => {
                        return Err(QueryError::CorruptIndex(format!(
                            "unknown default_kind '{other}'"
                        )));
                    }
                };
                if let Some(pos) = pk_pos {
                    pk_entries.push((pos, column_name.clone()));
                }
                columns.push(RoomColumn {
                    column_name,
                    field_path,
                    affinity,
                    not_null: not_null_i64 != 0,
                    default_kind,
                });
            }
        }
        pk_entries.sort_by_key(|(pos, _)| *pos);
        for (idx, (pos, col_name)) in pk_entries.iter().enumerate() {
            let expected = (idx + 1) as i64;
            if *pos != expected {
                return Err(QueryError::CorruptIndex(format!(
                    "room table '{table_name}' primary key column '{col_name}' has non-contiguous pk_position {pos} (expected {expected})"
                )));
            }
        }
        let primary_key_columns = pk_entries.into_iter().map(|(_, name)| name).collect();

        // Load indices.
        let mut indices = Vec::new();
        {
            let mut istmt = conn
                .prepare(
                    "SELECT index_name, is_unique, columns_json, orders_state, orders_json, raw_create_sql
                     FROM room_indices
                     WHERE table_id = ?1
                     ORDER BY rowid ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut irows = istmt
                .query([&table_id])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(ir) = irows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let index_name: String = ir.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let is_unique_i64: i64 = ir.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let cols_json: String = ir.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let orders_state_str: String = ir.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let orders_json: String = ir.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let idx_sql: String = ir.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                let cols: Vec<String> = serde_json::from_str(&cols_json)
                    .map_err(|e| QueryError::CorruptIndex(format!("invalid index columns_json: {e}")))?;
                let orders_state = match orders_state_str.as_str() {
                    "omitted" => OrdersState::Omitted,
                    "empty" => OrdersState::Empty,
                    "explicit" => {
                        let orders: Vec<String> = serde_json::from_str(&orders_json).map_err(|e| {
                            QueryError::CorruptIndex(format!("invalid orders_json: {e}"))
                        })?;
                        OrdersState::Explicit { orders }
                    }
                    other => {
                        return Err(QueryError::CorruptIndex(format!(
                            "unknown orders_state '{other}'"
                        )));
                    }
                };
                indices.push(RoomIndex {
                    index_name,
                    is_unique: is_unique_i64 != 0,
                    columns: cols,
                    orders_state,
                    raw_create_sql: idx_sql,
                });
            }
        }

        // Load foreign keys.
        let mut foreign_keys = Vec::new();
        {
            let mut fstmt = conn
                .prepare(
                    "SELECT to_table_name, columns_json, ref_columns_json, on_delete, on_update, is_deferrable
                     FROM room_fks
                     WHERE from_table_id = ?1
                     ORDER BY rowid ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut frows = fstmt
                .query([&table_id])
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            while let Some(fr) = frows
                .next()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            {
                let to_table_name: String = fr.get(0).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let cols_json: String = fr.get(1).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let ref_cols_json: String = fr.get(2).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let on_delete: String = fr.get(3).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let on_update: String = fr.get(4).map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                let def_str: String = fr.get(5).map_err(|e| QueryError::from(map_sqlite_error(e)))?;

                let cols: Vec<String> = serde_json::from_str(&cols_json)
                    .map_err(|e| QueryError::CorruptIndex(format!("invalid fk columns_json: {e}")))?;
                let ref_cols: Vec<String> = serde_json::from_str(&ref_cols_json).map_err(|e| {
                    QueryError::CorruptIndex(format!("invalid fk ref_columns_json: {e}"))
                })?;
                let is_deferrable = match def_str.as_str() {
                    "true" => DeferrableState::True,
                    "false" => DeferrableState::False,
                    "unknown" => DeferrableState::Unknown,
                    other => {
                        return Err(QueryError::CorruptIndex(format!(
                            "unknown is_deferrable '{other}'"
                        )));
                    }
                };
                foreign_keys.push(RoomForeignKey {
                    to_table_name,
                    columns: cols,
                    ref_columns: ref_cols,
                    on_delete,
                    on_update,
                    is_deferrable,
                });
            }
        }

        tables.push(RoomTable {
            table_name,
            is_virtual: is_virtual_i64 != 0,
            fts_version,
            fts_options,
            content_sync_triggers,
            primary_key_columns,
            columns,
            indices,
            foreign_keys,
            raw_create_sql,
        });
    }
    Ok(tables)
}

/// Determines whether a DI diagnostic can affect the requested lookup.
fn is_di_diag_relevant(
    conn: &Connection,
    params_json: &str,
    related_node_id: Option<&str>,
    file_id: Option<i64>,
    req: &FindDiBindingRequest,
    match_mode: &str,
) -> Result<bool, QueryError> {
    // 1. Check explicit classifier in params_json FIRST.
    //    - Explicit mismatch rejects immediately (prevents global unrelated poisoning).
    //    - Explicit match records `classifier_matched = true` and MUST STILL pass all
    //      known ownership/purpose/filter checks below!
    let mut classifier_matched = false;
    let val = parse_json_no_dup_keys(params_json)
        .map_err(|e| QueryError::CorruptIndex(format!("invalid DI diagnostic params_json: {e}")))?;
    if let Some(obj) = val.as_object() {
        let mut saw_classifier = false;
        for key in ["type", "declared_type", "type_lookup_key", "symbol"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                saw_classifier = true;
                if matches_di_type(&req.type_query, match_mode, s, s) {
                    if !req.include_tests
                        && matches!(
                            obj.get("purpose").and_then(|v| v.as_str()),
                            Some("test" | "test_support" | "test_replacement")
                        )
                    {
                        return Ok(false);
                    }
                    if let Some(ref ss) = req.source_set
                        && let Some(dss) = obj.get("source_set").and_then(|v| v.as_str())
                        && dss != ss
                    {
                        return Ok(false);
                    }
                    classifier_matched = true;
                }
            }
        }
        if saw_classifier && !classifier_matched {
            return Ok(false);
        }
    }

    // 2. If related_node_id references a DI binding, enforce ALL ownership & exposure filters.
    if let Some(nid) = related_node_id {
        let binding_row: Option<(String, String, String, Option<String>, String)> = conn
            .query_row(
                "SELECT binding_family, purpose, build_id, gradle_project_id, source_set
                 FROM di_bindings WHERE node_id = ?1",
                [nid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
        if let Some((fam_str, purpose_str, build_id, gp_id, source_set)) = binding_row {
            let purpose = parse_purpose(&purpose_str)?;
            if !req.include_tests
                && matches!(
                    purpose,
                    Purpose::Test | Purpose::TestSupport | Purpose::TestReplacement
                )
            {
                return Ok(false);
            }
            if let Some(ref bid) = req.build_id
                && build_id != *bid
            {
                return Ok(false);
            }
            if let Some(ref gp) = req.gradle_project
                && !gp_id.as_deref().is_some_and(|id| matches_module_ref(id, gp))
            {
                return Ok(false);
            }
            if let Some(ref ss) = req.source_set
                && source_set != *ss
            {
                return Ok(false);
            }
            let fam = parse_binding_family(&fam_str)?;
            if let Some(req_fam) = req.family
                && fam != req_fam
            {
                return Ok(false);
            }
            if classifier_matched {
                return Ok(true);
            }
            let mut stmt = conn
                .prepare("SELECT type_lookup_key, declared_type FROM di_exposes WHERE reg_id = ?1")
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let rows = stmt
                .query_map([nid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let mut had_exposure = false;
            for row in rows {
                had_exposure = true;
                let (tlk, dt) = row.map_err(|e| QueryError::from(map_sqlite_error(e)))?;
                if matches_di_type(&req.type_query, match_mode, &tlk, &dt) {
                    return Ok(true);
                }
            }
            return Ok(!had_exposure);
        }
    }

    if classifier_matched {
        return Ok(true);
    }

    // 3. Truly unscoped global diagnostic (no classifier, no file, no binding node).
    Ok(related_node_id.is_none() && file_id.is_none())
}

/// Extracts numeric schema versions from `RoomExportIssue` filenames belonging strictly to
/// `(export_root, database_fqn)` (strict non-leading-zero positive `i32` stems like `11.json` -> `11`).
fn invalid_export_versions(
    issues: &[RoomExportIssue],
    export_root: &RepoPath,
    database_fqn: &str,
) -> BTreeSet<i32> {
    let mut out = BTreeSet::new();
    for iss in issues {
        if !crate::lower::issue_belongs_to_history(&iss.path, export_root, database_fqn) {
            continue;
        }
        let Some(fname) = iss.path.file_name() else {
            continue;
        };
        let Some(stem) = fname.strip_suffix(".json") else {
            continue;
        };
        if stem.is_empty()
            || !stem.bytes().all(|b| b.is_ascii_digit())
            || (stem.len() > 1 && stem.starts_with('0'))
        {
            continue;
        }
        if let Ok(v) = stem.parse::<i32>()
            && v >= 1
        {
            out.insert(v);
        }
    }
    out
}

/// Computes absent version ranges strictly in `O(present.len())` time (safe for sparse versions
/// up to `i32::MAX`!).
fn compute_absent_ranges(lo: i32, hi: i32, present: &BTreeSet<i32>) -> Vec<VersionRange> {
    let (start, end) = if lo <= hi { (lo, hi) } else { (hi, lo) };
    if end - start <= 1 {
        return Vec::new();
    }
    let mut ranges = Vec::new();
    let mut cursor = start + 1;
    for &v in present.range((start + 1)..end) {
        if v > cursor {
            ranges.push(VersionRange {
                start: cursor,
                end_inclusive: v - 1,
            });
        }
        cursor = v + 1;
    }
    if cursor < end {
        ranges.push(VersionRange {
            start: cursor,
            end_inclusive: end - 1,
        });
    }
    ranges
}

// --- Manifest helpers ---

struct ManifestFileInfo {
    path: RepoPath,
    registered_source_sets: Vec<SourceSetRegistration>,
    has_unresolved_source_set_config: bool,
}

struct LoadedFilter {
    filter_id: ManifestIntentFilterId,
    ordinal: u32,
    filter: IntentFilter,
    span: Span,
}

fn matches_module_ref(module_id: &str, query: &str) -> bool {
    module_id == query
        || module_id.ends_with(&format!("/{query}"))
        || module_id.ends_with(&format!("/{}", pct_enc(query)))
}

fn matches_paired_source_set(
    regs: &[SourceSetRegistration],
    req_module: Option<&str>,
    req_source_set: Option<&str>,
) -> bool {
    regs.iter().any(|reg| {
        let mod_ok = match req_module {
            Some(m) => reg
                .owner_module_id
                .as_ref()
                .is_some_and(|id| matches_module_ref(id.as_str(), m)),
            None => true,
        };
        let ss_ok = match req_source_set {
            Some(ss) => reg.source_set_name == ss,
            None => true,
        };
        mod_ok && ss_ok
    })
}

/// Same-filter multi-`<data>` matching preserving host+port pairing and requiring an authority
/// for `path_prefix` checks. Never matches across sibling `<intent-filter>` elements.
fn filter_matches(filter: &IntentFilter, req: &ManifestEntrypointsRequest) -> bool {
    if let Some(ref action) = req.action
        && !filter.actions.iter().any(|a| a == action)
    {
        return false;
    }
    if let Some(ref scheme) = req.scheme
        && !filter
            .data
            .iter()
            .any(|d| d.scheme.as_deref() == Some(scheme.as_str()))
    {
        return false;
    }
    if req.host.is_some() || req.port.is_some() {
        let authority_match = filter.data.iter().any(|d| {
            let host_ok = match req.host.as_deref() {
                Some(h) => d.host.as_deref() == Some(h),
                None => true,
            };
            let port_ok = match req.port.as_deref() {
                Some(p) => d.port.as_deref() == Some(p),
                None => true,
            };
            host_ok && port_ok
        });
        if !authority_match {
            return false;
        }
    }
    if let Some(ref mime) = req.mime_type
        && !filter
            .data
            .iter()
            .any(|d| d.mime_type.as_deref() == Some(mime.as_str()))
    {
        return false;
    }
    if let Some(ref pp) = req.path_prefix {
        let has_authority = filter.data.iter().any(|d| d.host.is_some());
        if !has_authority {
            return false;
        }
        let path_ok = filter.data.iter().any(|d| {
            d.path_prefix
                .as_deref()
                .is_some_and(|p| p.starts_with(pp.as_str()) || pp.starts_with(p))
                || d.path
                    .as_deref()
                    .is_some_and(|p| p.starts_with(pp.as_str()))
        });
        if !path_ok {
            return false;
        }
    }
    true
}

// --- Enum parse helpers ---

fn parse_knowledge(s: &str) -> Result<Knowledge, QueryError> {
    match s {
        "declared" => Ok(Knowledge::Declared),
        "derived" => Ok(Knowledge::Derived),
        "heuristic" => Ok(Knowledge::Heuristic),
        "unresolved" => Ok(Knowledge::Unresolved),
        _ => Err(QueryError::CorruptIndex(format!("unknown knowledge '{s}'"))),
    }
}

fn parse_binding_family(s: &str) -> Result<BindingFamily, QueryError> {
    match s {
        "dagger" => Ok(BindingFamily::Dagger),
        "koin" => Ok(BindingFamily::Koin),
        _ => Err(QueryError::CorruptIndex(format!("unknown binding_family '{s}'"))),
    }
}

fn parse_purpose(s: &str) -> Result<Purpose, QueryError> {
    match s {
        "production" => Ok(Purpose::Production),
        "test_support" => Ok(Purpose::TestSupport),
        "test" => Ok(Purpose::Test),
        "test_replacement" => Ok(Purpose::TestReplacement),
        "unknown" => Ok(Purpose::Unknown),
        _ => Err(QueryError::CorruptIndex(format!("unknown purpose '{s}'"))),
    }
}

fn parse_component_kind(s: &str) -> Result<ManifestComponentKind, QueryError> {
    match s {
        "activity" => Ok(ManifestComponentKind::Activity),
        "activity_alias" => Ok(ManifestComponentKind::ActivityAlias),
        "service" => Ok(ManifestComponentKind::Service),
        "receiver" => Ok(ManifestComponentKind::Receiver),
        "provider" => Ok(ManifestComponentKind::Provider),
        _ => Err(QueryError::CorruptIndex(format!("unknown component_kind '{s}'"))),
    }
}

fn parse_bool_decl(s: &str) -> Result<BooleanDeclaration, QueryError> {
    match s {
        "absent" => Ok(BooleanDeclaration::Absent),
        "true" => Ok(BooleanDeclaration::Literal { value: true }),
        "false" => Ok(BooleanDeclaration::Literal { value: false }),
        "resource" => Ok(BooleanDeclaration::Resource { raw: String::new() }),
        "placeholder" => Ok(BooleanDeclaration::Placeholder { raw: String::new() }),
        "invalid" => Ok(BooleanDeclaration::Invalid { raw: String::new() }),
        _ => Err(QueryError::CorruptIndex(format!("unknown boolean declaration '{s}'"))),
    }
}

fn parse_merger_action(s: &str) -> Result<MergerNodeAction, QueryError> {
    match s {
        "absent" => Ok(MergerNodeAction::Absent),
        "merge" => Ok(MergerNodeAction::Merge),
        "merge_only_attributes" => Ok(MergerNodeAction::MergeOnlyAttributes),
        "replace" => Ok(MergerNodeAction::Replace),
        "remove" => Ok(MergerNodeAction::Remove),
        "remove_all" => Ok(MergerNodeAction::RemoveAll),
        "strict" => Ok(MergerNodeAction::Strict),
        "unknown" => Ok(MergerNodeAction::Unknown { raw: String::new() }),
        _ => Err(QueryError::CorruptIndex(format!("unknown merge_directive '{s}'"))),
    }
}

fn parse_parent_directive(s: &str) -> Result<ParentRemovalDirective, QueryError> {
    match s {
        "remove" => Ok(ParentRemovalDirective::Remove),
        "remove_all" => Ok(ParentRemovalDirective::RemoveAll),
        _ => Err(QueryError::CorruptIndex(format!("unknown parent_directive '{s}'"))),
    }
}

fn opt_str_to_attr(s: Option<String>) -> StringAttribute {
    match s {
        None => StringAttribute::Absent,
        Some(v) if v.is_empty() => StringAttribute::Empty,
        Some(v) if v.starts_with("${") => StringAttribute::Placeholder { raw: v },
        Some(v) if v.starts_with('@') => StringAttribute::Resource { raw: v },
        Some(v) => StringAttribute::Literal { value: v },
    }
}

fn is_valid_nominal_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

/// Validates a nominal DI type query and resolves the effective match mode (`exact_fqn` or
/// `simple_name`). Shared identically by `store::query`, CLI validation, and MCP validation.
pub fn validate_di_type_query(query: &str, match_mode: &str) -> Result<&'static str, &'static str> {
    let effective_mode = match match_mode {
        "auto" => {
            if query.contains('.') {
                "exact_fqn"
            } else {
                "simple_name"
            }
        }
        "exact_fqn" => "exact_fqn",
        "simple_name" => "simple_name",
        _ => return Err("unsupported match_mode"),
    };
    if query.is_empty() || query.trim() != query {
        return Err("type must be non-empty without leading or trailing whitespace");
    }
    if query.contains('<') || query.contains('>') {
        return Err("generic type syntax is not supported; pass a nominal type name");
    }
    if !query.split('.').all(is_valid_nominal_segment) {
        return Err("type must be a literal unescaped nominal identifier or dot-qualified name");
    }
    if match_mode == "simple_name" && query.contains('.') {
        return Err("simple_name match_mode does not accept qualified names containing '.'");
    }
    Ok(effective_mode)
}

#[cfg(test)]
mod unit_tests {
    use super::{
        EdgeApplicability, QueryError, TraceEdge, TracePass, bfs_trace,
        interpret_gradle_edge_applicability, matches_di_type, raw_classifier,
    };
    use analysis::provenance::Knowledge;
    use std::collections::BTreeMap;

    #[test]
    fn di_type_matching_handles_generics_nested_and_exact_fqn_strictness() {
        // Parameterized exact_fqn & simple_name.
        assert!(matches_di_type(
            "kotlin.collections.Set",
            "exact_fqn",
            "kotlin.collections.Set<com.golden.di.StartupTask>",
            "kotlin.collections.Set<StartupTask>"
        ));
        assert!(matches_di_type(
            "Set",
            "simple_name",
            "kotlin.collections.Set<com.golden.di.StartupTask>",
            "kotlin.collections.Set<StartupTask>"
        ));
        // Unqualified exact_fqn must NOT match imported declared spelling.
        assert!(!matches_di_type(
            "Repository",
            "exact_fqn",
            "example.Repository<app.User>",
            "Repository<User>"
        ));
        assert!(matches_di_type(
            "example.Repository",
            "exact_fqn",
            "example.Repository<app.User>",
            "Repository<User>"
        ));
        // Genuine default-package exact_fqn MUST still match.
        assert!(matches_di_type("Repo", "exact_fqn", "Repo", "Repo"));
        // Nested generic outer preserves `.Inner`.
        assert_eq!(raw_classifier("example.Outer<app.T>.Inner"), "example.Outer.Inner");
        assert!(!matches_di_type(
            "example.Outer",
            "exact_fqn",
            "example.Outer<app.T>.Inner",
            "Outer<T>.Inner"
        ));
        assert!(matches_di_type(
            "example.Outer.Inner",
            "exact_fqn",
            "example.Outer<app.T>.Inner",
            "Outer<T>.Inner"
        ));
        assert!(matches_di_type(
            "Inner",
            "simple_name",
            "example.Outer<app.T>.Inner",
            "Outer<T>.Inner"
        ));
        // Nullable normalized, function-type arrow `->` ignored inside `<...>`, malformed unbalanced untouched.
        assert_eq!(raw_classifier("example.Repo<app.User>?"), "example.Repo");
        assert_eq!(raw_classifier("example.Repository<(app.User) -> app.Result>"), "example.Repository");
        assert!(matches_di_type(
            "example.Repository",
            "exact_fqn",
            "example.Repository<(app.User) -> app.Result>",
            "Repository<(User) -> Result>"
        ));
        assert_eq!(raw_classifier("Bad<T"), "Bad<T");
        assert!(!matches_di_type("Bad", "exact_fqn", "Bad<T", "Bad<T"));
    }

    #[test]
    fn bfs_trace_records_unresolved_frontier_on_negative_result() {
        let mut adj: BTreeMap<String, Vec<TraceEdge>> = BTreeMap::new();
        adj.insert(
            "mod:a".to_string(),
            vec![TraceEdge {
                edge_id: "e:unresolved".to_string(),
                from_id: "mod:a".to_string(),
                to_id: "unresolved.ref:gradle:1".to_string(),
                kind: "dep".to_string(),
                knowledge: Knowledge::Unresolved,
                applicability: EdgeApplicability {
                    has_guards: false,
                    unknown_applicability: false,
                    variant_dims: BTreeMap::new(),
                },
            }],
        );
        let outcome = bfs_trace(&adj, "mod:a", "mod:b", 5, TracePass::AllCompatible);
        assert!(outcome.hops.is_none());
        assert_eq!(outcome.stop_reason, "EXHAUSTED");
        assert_eq!(outcome.unresolved_frontier_edges.len(), 1);

        // `include_unresolved: false` uses ExactAndHeuristic and MUST still count reachable sentinels!
        let suppressed = bfs_trace(&adj, "mod:a", "mod:b", 5, TracePass::ExactAndHeuristic);
        assert!(suppressed.hops.is_none());
        assert_eq!(suppressed.stop_reason, "EXHAUSTED");
        assert_eq!(
            suppressed.unresolved_frontier_edges.len(),
            1,
            "ExactAndHeuristic must preserve unresolved frontier counts when include_unresolved=false"
        );

        // Variant-incompatible unresolved branch MUST NOT pollute negative trace completeness!
        let mut var_adj: BTreeMap<String, Vec<TraceEdge>> = BTreeMap::new();
        var_adj.insert(
            "mod:app".to_string(),
            vec![TraceEdge {
                edge_id: "e:dbg".to_string(),
                from_id: "mod:app".to_string(),
                to_id: "mod:feature".to_string(),
                kind: "dep".to_string(),
                knowledge: Knowledge::Derived,
                applicability: EdgeApplicability {
                    has_guards: false,
                    unknown_applicability: false,
                    variant_dims: BTreeMap::from([("buildType".to_string(), "debug".to_string())]),
                },
            }],
        );
        var_adj.insert(
            "mod:feature".to_string(),
            vec![TraceEdge {
                edge_id: "e:rel_unresolved".to_string(),
                from_id: "mod:feature".to_string(),
                to_id: "unresolved.ref:gradle:rel".to_string(),
                kind: "dep".to_string(),
                knowledge: Knowledge::Unresolved,
                applicability: EdgeApplicability {
                    has_guards: false,
                    unknown_applicability: false,
                    variant_dims: BTreeMap::from([("buildType".to_string(), "release".to_string())]),
                },
            }],
        );
        let incompat = bfs_trace(&var_adj, "mod:app", "mod:target", 5, TracePass::AllCompatible);
        assert!(incompat.hops.is_none());
        assert_eq!(incompat.stop_reason, "EXHAUSTED");
        assert!(
            incompat.unresolved_frontier_edges.is_empty(),
            "variant-incompatible release unresolved edge must not be counted on debug path: {:?}",
            incompat.unresolved_frontier_edges
        );

        let clean = bfs_trace(&BTreeMap::new(), "mod:a", "mod:b", 5, TracePass::AllCompatible);
        assert!(clean.hops.is_none());
        assert_eq!(clean.stop_reason, "EXHAUSTED");
        assert!(clean.unresolved_frontier_edges.is_empty());
    }

    #[test]
    fn malformed_gradle_applicability_fails_loud() {
        assert!(matches!(
            interpret_gradle_edge_applicability(
                Some("variant_scoped"),
                Some(r#"{"dimensions":{"flavor":42}}"#),
                Some("[]"),
                None,
            ),
            Err(QueryError::CorruptIndex(_))
        ));
    }
}
