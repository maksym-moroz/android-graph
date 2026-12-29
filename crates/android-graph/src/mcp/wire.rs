//! Wire-size budgeting, dual output encoding, prefix-safe pagination, and privacy-safe error mapping.

use analysis::contracts::canonical_json_bytes;
use analysis::provenance::Knowledge;
use rmcp::model::{
    CallToolResult, ContentBlock, ProtocolVersion, RequestId, ServerJsonRpcMessage, ServerResult,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use store::SnapshotIdentity;
use store::query::{Completeness, KeyedItem, QueryError, encode_cursor};

use crate::types::AppError;

/// Maximum serialized UTF-8 byte length of a query `tools/call` JSON-RPC response line
/// (including envelope, `id`, dual `content[0].text` + `structuredContent`, and trailing `\n`).
pub const MAX_MCP_RESPONSE_BYTES: usize = 32_768;

/// Maximum inbound newline-delimited JSON-RPC frame size (256 KiB).
pub const MAX_REQUEST_LINE_BYTES: usize = 262_144;

/// Maximum serialized JSON byte length permitted for an inbound request `id` (enforced at transport).
pub const MAX_REQUEST_ID_BYTES: usize = 256;

/// Maximum candidate IDs surfaced in a `SelectionRequired` tool error.
pub const MAX_SELECTION_ERROR_CANDIDATES: usize = 10;

/// Returns the exact serialized JSON byte length of a JSON-RPC request `id`.
pub fn serialized_request_id_len(id: &RequestId) -> usize {
    serde_json::to_vec(id)
        .map(|buf| buf.len())
        .unwrap_or(usize::MAX)
}

/// Maps internal [`Knowledge`] variants to the MCP wire `confidence` vocabulary.
pub const fn knowledge_to_confidence(knowledge: Knowledge) -> &'static str {
    match knowledge {
        Knowledge::Declared | Knowledge::Derived => "exact",
        Knowledge::Heuristic => "heuristic",
        Knowledge::Unresolved => "unresolved",
    }
}

/// Computes the exact `effective_params_hash` matching `store::query`'s cursor binding.
pub fn hash_effective_params<T: Serialize>(value: &T) -> Result<[u8; 32], QueryError> {
    let bytes = canonical_json_bytes(value)
        .map_err(|e| QueryError::CorruptIndex(format!("failed to hash params: {e}")))?;
    Ok(Sha256::digest(&bytes).into())
}

/// Computes cumulative serialized byte lengths `prefix[k]` for `values[..k]` so descending
/// wire-budget scans can fast-reject oversized prefixes in O(1) without cloning or re-serializing.
pub fn cumulative_json_bytes(values: &[Value]) -> Vec<usize> {
    let mut prefix = Vec::with_capacity(values.len() + 1);
    prefix.push(0usize);
    let mut acc: usize = 0;
    for v in values {
        let len = serde_json::to_vec(v).map(|b| b.len()).unwrap_or(usize::MAX);
        acc = acc.saturating_add(len);
        prefix.push(acc);
    }
    prefix
}

/// Builds a successful dual-encoded `CallToolResult` with identical compact JSON in
/// `content[0].text` and `structuredContent`.
pub fn build_dual_success(payload: &Value) -> CallToolResult {
    let compact = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let mut result = CallToolResult::success(vec![ContentBlock::text(compact)]);
    result.structured_content = Some(payload.clone());
    // Clear 2026-07-28 resultType eagerly; rmcp shapes it if a newer peer ever negotiates it.
    result.result_type = None;
    result
}

/// Builds an error dual-encoded `CallToolResult` with identical compact JSON in
/// `content[0].text` and `structuredContent`.
pub fn build_dual_error(
    code: &str,
    message: &str,
    hint: Option<&str>,
    extra: Option<Map<String, Value>>,
) -> CallToolResult {
    let mut obj = Map::new();
    obj.insert("code".to_string(), Value::String(code.to_string()));
    obj.insert("message".to_string(), Value::String(message.to_string()));
    if let Some(h) = hint {
        obj.insert("hint".to_string(), Value::String(h.to_string()));
    }
    if let Some(more) = extra {
        for (k, v) in more {
            obj.insert(k, v);
        }
    }
    let value = Value::Object(obj);
    let compact = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    let mut result = CallToolResult::error(vec![ContentBlock::text(compact)]);
    result.structured_content = Some(value);
    result.result_type = None;
    result
}

/// Measures the exact UTF-8 byte length of the serialized JSON-RPC 2.0 response line emitted by
/// `rmcp` (matching `shape_result_for_protocol_version` plus the trailing `\n`).
pub fn serialized_wire_size(
    id: &RequestId,
    call_result: &CallToolResult,
    protocol_version: Option<&ProtocolVersion>,
) -> usize {
    let mut shaped = ServerResult::CallToolResult(call_result.clone());
    if protocol_version.is_some_and(|v| v.as_str() >= ProtocolVersion::V_2026_07_28.as_str()) {
        shaped.fill_missing_result_type();
        shaped.fill_missing_cache_hints();
    } else {
        shaped.strip_result_type_for_legacy_peer();
        shaped.strip_cache_hints_for_legacy_peer();
        shaped.strip_non_object_output_for_legacy_peer();
    }
    let msg = ServerJsonRpcMessage::response(shaped, id.clone());
    serde_json::to_vec(&msg)
        .map(|buf| buf.len() + 1)
        .unwrap_or(usize::MAX)
}

/// Emits a compact `ITEM_TOO_LARGE` tool error guaranteed to fit within `MAX_MCP_RESPONSE_BYTES`
/// for bounded IDs (enforced at `BoundedTransport`).
pub fn item_too_large_error(
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
) -> CallToolResult {
    let with_hint = build_dual_error(
        "ITEM_TOO_LARGE",
        "single item exceeds 32 KiB MCP response limit",
        Some("run android-graph query ... --format json for unbounded output"),
        None,
    );
    if serialized_wire_size(id, &with_hint, protocol_version) <= MAX_MCP_RESPONSE_BYTES {
        return with_hint;
    }
    build_dual_error("ITEM_TOO_LARGE", "response exceeds 32 KiB limit", None, None)
}

/// Single bounded error-construction path ensuring every tool error respects
/// `MAX_MCP_RESPONSE_BYTES` (dropping optional `extra`/`hint` only if a static message overflows).
pub fn bounded_dual_error(
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
    code: &str,
    message: &str,
    hint: Option<&str>,
    extra: Option<Map<String, Value>>,
) -> CallToolResult {
    let full = build_dual_error(code, message, hint, extra);
    if serialized_wire_size(id, &full, protocol_version) <= MAX_MCP_RESPONSE_BYTES {
        return full;
    }
    item_too_large_error(id, protocol_version)
}

/// Checks whether `payload` fits within `MAX_MCP_RESPONSE_BYTES` and otherwise returns
/// [`item_too_large_error`].
pub fn fit_or_item_too_large(
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
    payload: &Value,
) -> CallToolResult {
    let candidate = build_dual_success(payload);
    if serialized_wire_size(id, &candidate, protocol_version) <= MAX_MCP_RESPONSE_BYTES {
        candidate
    } else {
        item_too_large_error(id, protocol_version)
    }
}

/// Prefix-safe continuation pagination matching `MASTER_SPEC.md` §8.2.
///
/// Accepts pre-projected `projected_items` (1-to-1 with `items`) so items are projected and
/// measured exactly once. Uses `2 * prefix_bytes[k]` as a strict mathematical lower bound on the
/// dual-encoded wire size to skip oversized prefixes in O(1), while still measuring the exact
/// serialized envelope for every candidate that could fit (preserving correctness under
/// non-monotonic cursor sizes).
#[allow(clippy::too_many_arguments)]
pub fn paginate_to_wire<T, F>(
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
    snapshot: &SnapshotIdentity,
    tool: &str,
    params_hash: [u8; 32],
    budget_key: Option<&str>,
    items: &[KeyedItem<T>],
    projected_items: &[Value],
    has_more_in_store: bool,
    base_completeness: &Completeness,
    mut build_payload: F,
) -> CallToolResult
where
    F: FnMut(&[Value], Option<String>, Completeness) -> Value,
{
    debug_assert_eq!(items.len(), projected_items.len());
    if items.len() != projected_items.len() {
        return bounded_dual_error(
            id,
            protocol_version,
            "CORRUPT_INDEX",
            "internal pagination item count mismatch",
            None,
            None,
        );
    }

    if items.is_empty() {
        if has_more_in_store {
            return bounded_dual_error(
                id,
                protocol_version,
                "CORRUPT_INDEX",
                "empty page reported additional rows in store",
                None,
                None,
            );
        }
        let mut completeness = base_completeness.clone();
        completeness.delivery = "complete".to_string();
        let payload = build_payload(&[], None, completeness);
        return fit_or_item_too_large(id, protocol_version, &payload);
    }

    let prefix_bytes = cumulative_json_bytes(projected_items);
    for k in (1..=items.len()).rev() {
        // Every item appears verbatim in structuredContent and JSON-escaped inside content[0].text,
        // so 2 * prefix_bytes[k] is a strict lower bound on serialized_wire_size.
        if 2usize.saturating_mul(prefix_bytes[k]) > MAX_MCP_RESPONSE_BYTES {
            continue;
        }
        let more = k < items.len() || has_more_in_store;
        let cursor = more.then(|| {
            encode_cursor(
                snapshot,
                tool,
                params_hash,
                budget_key,
                &items[k - 1].cursor_key,
            )
        });
        let mut completeness = base_completeness.clone();
        completeness.delivery = if more { "has_more" } else { "complete" }.to_string();
        let payload = build_payload(&projected_items[..k], cursor, completeness);
        let candidate = build_dual_success(&payload);
        if serialized_wire_size(id, &candidate, protocol_version) <= MAX_MCP_RESPONSE_BYTES {
            return candidate;
        }
    }

    item_too_large_error(id, protocol_version)
}

/// Maps a [`QueryError`] into a bounded static privacy-safe MCP tool error (never echoing raw
/// query targets, local paths, or database cell values).
pub fn map_query_error(
    err: &QueryError,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
) -> CallToolResult {
    match err {
        QueryError::IndexMissing => bounded_dual_error(
            id,
            protocol_version,
            "INDEX_MISSING",
            "index database is missing or unpublished",
            Some("run android-graph index --repo <path>"),
            None,
        ),
        QueryError::IndexBusy => bounded_dual_error(
            id,
            protocol_version,
            "INDEX_BUSY",
            "index database is temporarily busy",
            Some("retry after the active writer finishes"),
            None,
        ),
        QueryError::IndexInaccessible => bounded_dual_error(
            id,
            protocol_version,
            "INDEX_INACCESSIBLE",
            "index database or sidecars are inaccessible",
            Some("check read permissions and local filesystem access"),
            None,
        ),
        QueryError::IncompatibleSchema => bounded_dual_error(
            id,
            protocol_version,
            "INCOMPATIBLE_SCHEMA",
            "index schema or environment is incompatible",
            Some("verify SQLite requirements and database schema compatibility"),
            None,
        ),
        QueryError::IncompatibleAnalysisVersion => bounded_dual_error(
            id,
            protocol_version,
            "INCOMPATIBLE_SCHEMA",
            "index analysis version is incompatible",
            Some("rerun android-graph index --full to rebuild the index in place"),
            None,
        ),
        QueryError::RootMismatch => bounded_dual_error(
            id,
            protocol_version,
            "ROOT_MISMATCH",
            "index database belongs to a different repository root",
            Some("reindex this repository or pass the matching --db path"),
            None,
        ),
        QueryError::InvalidInput(_) => bounded_dual_error(
            id,
            protocol_version,
            "INVALID_INPUT",
            "query input was rejected by the index engine",
            None,
            None,
        ),
        QueryError::InvalidCursor => bounded_dual_error(
            id,
            protocol_version,
            "INVALID_CURSOR",
            "cursor does not match tool, parameters, or expected key format",
            Some("restart pagination without a cursor"),
            None,
        ),
        QueryError::StaleCursor => bounded_dual_error(
            id,
            protocol_version,
            "STALE_CURSOR",
            "cursor no longer matches the current snapshot or query semantics",
            Some("restart pagination without a cursor"),
            None,
        ),
        QueryError::SelectionRequired {
            candidates,
            total_candidates,
        } => {
            let max_take = candidates.len().min(MAX_SELECTION_ERROR_CANDIDATES);
            for take in (0..=max_take).rev() {
                let capped: Vec<&str> = candidates.iter().take(take).map(|c| c.as_str()).collect();
                let mut extra = Map::new();
                extra.insert("candidates".to_string(), json!(capped));
                extra.insert("total_candidates".to_string(), json!(*total_candidates));
                let candidate = build_dual_error(
                    "SELECTION_REQUIRED",
                    "multiple Room schema histories match; specify history_id or export_root",
                    Some("pass history_id from candidates"),
                    Some(extra),
                );
                if serialized_wire_size(id, &candidate, protocol_version) <= MAX_MCP_RESPONSE_BYTES
                {
                    return candidate;
                }
            }
            bounded_dual_error(
                id,
                protocol_version,
                "SELECTION_REQUIRED",
                "multiple Room schema histories match; specify history_id or export_root",
                None,
                None,
            )
        }
        QueryError::NotFound(_) => bounded_dual_error(
            id,
            protocol_version,
            "NOT_FOUND",
            "requested item was not found in the index",
            None,
            None,
        ),
        QueryError::CorruptIndex(_) => bounded_dual_error(
            id,
            protocol_version,
            "CORRUPT_INDEX",
            "index database is corrupt or inconsistent",
            Some("rebuild the index with android-graph index"),
            None,
        ),
    }
}

/// Maps an [`AppError`] into a bounded static privacy-safe MCP tool error (never echoing raw
/// paths, source text, or unbounded error strings).
pub fn map_app_error(
    err: &AppError,
    id: &RequestId,
    protocol_version: Option<&ProtocolVersion>,
) -> CallToolResult {
    match err {
        AppError::Query(q) => map_query_error(q, id, protocol_version),
        AppError::Store(s) => {
            let q = QueryError::from(s.clone());
            map_query_error(&q, id, protocol_version)
        }
        AppError::Unsupported(_) => bounded_dual_error(
            id,
            protocol_version,
            "UNSUPPORTED",
            "requested operation is not supported in this build",
            None,
            None,
        ),
        AppError::InvalidArgument(_) => bounded_dual_error(
            id,
            protocol_version,
            "INVALID_INPUT",
            "invalid tool argument",
            None,
            None,
        ),
        AppError::Analysis(_) => bounded_dual_error(
            id,
            protocol_version,
            "ANALYSIS_ERROR",
            "analysis error while executing query",
            None,
            None,
        ),
        AppError::SourceIo(_) => bounded_dual_error(
            id,
            protocol_version,
            "SOURCE_IO_ERROR",
            "source filesystem error while executing query",
            None,
            None,
        ),
        AppError::Io(_) => bounded_dual_error(
            id,
            protocol_version,
            "IO_ERROR",
            "I/O error while executing query",
            None,
            None,
        ),
    }
}
