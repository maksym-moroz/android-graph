//! Read-only `QueryEngine`, full domain query DTOs, pagination, and cursor validation.

mod blast;
mod di;
mod manifest;
mod room;
mod status;
mod trace;

pub use blast::*;
pub use di::*;
pub use manifest::*;
pub use room::*;
pub use status::*;
pub use trace::*;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::path::Path;

use analysis::contracts::{
    EXTRACTOR_VERSION, QUERY_SEMANTICS_VERSION, RESOLVER_VERSION, canonical_json_bytes,
    parse_json_no_dup_keys,
};
use analysis::id::{RoomHistoryId, pct_enc};
use analysis::model::di::{BindingFamily, Purpose};
use analysis::model::manifest::{
    BooleanDeclaration, ManifestComponentKind, MergerNodeAction, ParentRemovalDirective,
    StringAttribute,
};
use analysis::provenance::Knowledge;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::schema::{DbState, inspect_db_state, is_valid_db_instance_id, map_sqlite_error};
use crate::{PublicSnapshotMeta, SnapshotIdentity, SnapshotMeta, StoreError};

const DEFAULT_READER_BUSY_MS: u64 = 5_000;
pub(super) const MAX_SELECTION_CANDIDATES: usize = 10;
pub(super) const MAX_LIMIT: usize = 50;
pub(super) const MAX_BLAST_RELAXATIONS: usize = 200_000;
pub(super) const MAX_TRACE_NODES: usize = 10_000;
pub(super) const MAX_TRACE_EDGES: usize = 50_000;
pub(super) const MAX_TRACE_HOPS: u32 = 30;
pub(super) const MAX_SKIPPED_PREVIEW: usize = 20;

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
pub(crate) struct DecodedCursor {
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
pub(crate) fn decode_cursor(raw: &str) -> Result<DecodedCursor, QueryError> {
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
pub(crate) fn validate_cursor_binding(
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

// --- Query engine ---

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

    /// Reads only snapshot metadata inside a short read transaction (zero graph/file scans).
    pub fn snapshot_meta(&self) -> Result<SnapshotMeta, QueryError> {
        self.with_read_tx(|_, meta| Ok(meta.clone()))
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

}

pub(super) fn validate_limit(limit: usize) -> Result<usize, QueryError> {
    if limit == 0 || limit > MAX_LIMIT {
        return Err(QueryError::InvalidInput(format!(
            "limit must be in 1..={MAX_LIMIT}"
        )));
    }
    Ok(limit)
}

pub(super) fn hash_params<T: Serialize>(val: &T) -> Result<[u8; 32], QueryError> {
    let bytes = canonical_json_bytes(val)
        .map_err(|e| QueryError::CorruptIndex(format!("failed to hash params: {e}")))?;
    Ok(Sha256::digest(&bytes).into())
}

pub(super) fn cmp_cursor_tuples(a: &[CursorValue], b: &[CursorValue]) -> std::cmp::Ordering {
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

pub(super) fn paginate_keyed<T>(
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

pub(super) fn resolve_module_target(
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
        let file_exists: bool = conn
            .query_row("SELECT 1 FROM files WHERE path = ?1 LIMIT 1", [target], |_| {
                Ok(true)
            })
            .optional()
            .map_err(|e| QueryError::from(map_sqlite_error(e)))?
            .unwrap_or(false);
        if file_exists {
            let mut stmt = conn
                .prepare(
                    "SELECT id, semantic_json
                     FROM nodes
                     WHERE domain = 'gradle' AND kind = 'module'
                     ORDER BY id COLLATE BINARY ASC",
                )
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;
            let rows: Vec<(String, String)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?
                .collect::<Result<_, _>>()
                .map_err(|e| QueryError::from(map_sqlite_error(e)))?;

            let mut script_matches: Vec<String> = Vec::new();
            let mut best_prefix_len: Option<usize> = None;
            let mut prefix_matches: Vec<String> = Vec::new();
            for (id, sem_json) in rows {
                let Ok(val) = parse_json_no_dup_keys(&sem_json) else {
                    continue;
                };
                if val.get("build_script").and_then(|v| v.as_str()) == Some(target) {
                    script_matches.push(id);
                    continue;
                }
                if let Some(dir) = val.get("project_dir").and_then(|v| v.as_str()) {
                    let matches_dir = if dir.is_empty() {
                        !target.is_empty()
                    } else {
                        target == dir || target.starts_with(&format!("{dir}/"))
                    };
                    if matches_dir {
                        let len = dir.len();
                        match best_prefix_len {
                            None => {
                                best_prefix_len = Some(len);
                                prefix_matches.clear();
                                prefix_matches.push(id);
                            }
                            Some(best) if len > best => {
                                best_prefix_len = Some(len);
                                prefix_matches.clear();
                                prefix_matches.push(id);
                            }
                            Some(best) if len == best => {
                                prefix_matches.push(id);
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
            let chosen = if !script_matches.is_empty() {
                script_matches
            } else {
                prefix_matches
            };
            match chosen.as_slice() {
                [single] => return Ok(single.clone()),
                [_, ..] => {
                    return Err(QueryError::InvalidInput(format!(
                        "ambiguous file owner for '{target}'; specify exact ModuleId"
                    )));
                }
                [] => {}
            }
        }
    }
    Err(QueryError::NotFound(format!("target '{target}'")))
}

pub(super) fn resolve_trace_target(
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

pub(super) struct EdgeApplicability {
    pub(super) has_guards: bool,
    pub(super) unknown_applicability: bool,
    pub(super) variant_dims: BTreeMap<String, String>,
}

/// Shared applicability interpretation used identically by BOTH `module_blast_radius` and
/// `trace_dependency_path`. Rejects malformed dimension values by marking `unknown_applicability`
/// (never silently discarding constraints!).
pub(super) fn interpret_gradle_edge_applicability(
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


pub(super) fn parse_variant_dimensions(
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

pub(super) fn format_variant_dims(dims: &BTreeMap<String, String>) -> String {
    if dims.is_empty() {
        return "all".to_string();
    }
    dims.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct VariantScope {
    pub dims: BTreeMap<String, String>,
    pub unverified: bool,
}

impl VariantScope {
    pub(super) fn format_scope(&self) -> String {
        if self.unverified {
            "variant_unverified".to_string()
        } else {
            format_variant_dims(&self.dims)
        }
    }
}

pub(super) enum VariantMerge {
    Compatible(VariantScope),
    /// Differing undifferentiated `"variant"` hints (e.g., `demo` vs `debug`) whose Gradle
    /// dimension (flavor vs buildType) cannot be determined statically.
    Unverified(VariantScope),
    /// Strictly conflicting values for an identical known dimension key (e.g., `buildType`).
    Incompatible,
}

pub(super) fn combine_variant_dims_detailed(
    current: &VariantScope,
    next: &BTreeMap<String, String>,
) -> VariantMerge {
    let mut combined = current.dims.clone();
    let mut unverified = current.unverified;
    for (k, v) in next {
        if k == "variant" {
            match combined.get(k) {
                Some(existing) if existing != v => {
                    unverified = true;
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
    let scope = VariantScope {
        dims: combined,
        unverified,
    };
    if unverified {
        VariantMerge::Unverified(scope)
    } else {
        VariantMerge::Compatible(scope)
    }
}


pub(super) fn matches_module_ref(module_id: &str, query: &str) -> bool {
    module_id == query
        || module_id.ends_with(&format!("/{query}"))
        || module_id.ends_with(&format!("/{}", pct_enc(query)))
}


pub(super) fn parse_knowledge(s: &str) -> Result<Knowledge, QueryError> {
    match s {
        "declared" => Ok(Knowledge::Declared),
        "derived" => Ok(Knowledge::Derived),
        "heuristic" => Ok(Knowledge::Heuristic),
        "unresolved" => Ok(Knowledge::Unresolved),
        _ => Err(QueryError::CorruptIndex(format!("unknown knowledge '{s}'"))),
    }
}

pub(super) fn parse_binding_family(s: &str) -> Result<BindingFamily, QueryError> {
    match s {
        "dagger" => Ok(BindingFamily::Dagger),
        "koin" => Ok(BindingFamily::Koin),
        "metro" => Ok(BindingFamily::Metro),
        _ => Err(QueryError::CorruptIndex(format!("unknown binding_family '{s}'"))),
    }
}

pub(super) fn parse_purpose(s: &str) -> Result<Purpose, QueryError> {
    match s {
        "production" => Ok(Purpose::Production),
        "test_support" => Ok(Purpose::TestSupport),
        "test" => Ok(Purpose::Test),
        "test_replacement" => Ok(Purpose::TestReplacement),
        "unknown" => Ok(Purpose::Unknown),
        _ => Err(QueryError::CorruptIndex(format!("unknown purpose '{s}'"))),
    }
}

pub(super) fn parse_component_kind(s: &str) -> Result<ManifestComponentKind, QueryError> {
    match s {
        "activity" => Ok(ManifestComponentKind::Activity),
        "activity_alias" => Ok(ManifestComponentKind::ActivityAlias),
        "service" => Ok(ManifestComponentKind::Service),
        "receiver" => Ok(ManifestComponentKind::Receiver),
        "provider" => Ok(ManifestComponentKind::Provider),
        _ => Err(QueryError::CorruptIndex(format!("unknown component_kind '{s}'"))),
    }
}

pub(super) fn parse_bool_decl(s: &str) -> Result<BooleanDeclaration, QueryError> {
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

pub(super) fn parse_merger_action(s: &str) -> Result<MergerNodeAction, QueryError> {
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

pub(super) fn parse_parent_directive(s: &str) -> Result<ParentRemovalDirective, QueryError> {
    match s {
        "remove" => Ok(ParentRemovalDirective::Remove),
        "remove_all" => Ok(ParentRemovalDirective::RemoveAll),
        _ => Err(QueryError::CorruptIndex(format!("unknown parent_directive '{s}'"))),
    }
}

pub(super) fn opt_str_to_attr(s: Option<String>) -> StringAttribute {
    analysis::manifest::classify_string(s.as_deref())
}



#[cfg(test)]
mod unit_tests {
    use super::di::{matches_di_type, raw_classifier};
    use super::trace::{TraceEdge, TracePass, bfs_trace};
    use super::{EdgeApplicability, QueryError, interpret_gradle_edge_applicability};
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
