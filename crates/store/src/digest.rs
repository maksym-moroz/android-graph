//! Tagged length-delimited binary `canonical_digest` strictly matching `MASTER_SPEC.md` §7.3.
//!
//! Includes ONLY:
//! 1. `extractor_version`, `resolver_version`, `resolution_options_hash`, `PRAGMA user_version`
//! 2. `nodes` (`ORDER BY id COLLATE BINARY`)
//! 3. `edges` (`ORDER BY id COLLATE BINARY`)
//! 4. `node_evidence` joined to `files.path` (`ORDER BY node_id, files.path, line, col, snippet_role` binary)
//! 5. `edge_evidence` joined to `files.path` (`ORDER BY edge_id, files.path, line, col, snippet_role` binary)
//! 6. `diagnostics LEFT JOIN files` (`ORDER BY diagnostics.id COLLATE BINARY`, NULL path -> `0x00`)
//!
//! Excludes `db_instance_id`, `canonical_analysis_root`, `root_project_name`, `settings_path_from_repo`,
//! `input_manifest_digest`, `canonical_digest`, `write_generation`, `git_commit`, `git_dirty`,
//! `indexed_at`, and integer `file_id`.

use rusqlite::Connection;
use sha2::{Digest, Sha256};

use crate::StoreError;
use crate::schema::{
    META_EXTRACTOR_VERSION, META_RESOLUTION_OPTIONS_HASH, META_RESOLVER_VERSION, decode_hex32,
    map_sqlite_error, read_meta_value, read_user_version,
};

const TAG_NULL: u8 = 0x00;
const TAG_I64: u8 = 0x03;
const TAG_TEXT: u8 = 0x04;
const TAG_BLOB: u8 = 0x05;

fn feed_null(h: &mut Sha256) {
    h.update([TAG_NULL]);
}

fn feed_i64(h: &mut Sha256, v: i64) {
    h.update([TAG_I64]);
    h.update(v.to_be_bytes());
}

fn feed_opt_i64(h: &mut Sha256, v: Option<i64>) {
    match v {
        Some(n) => feed_i64(h, n),
        None => feed_null(h),
    }
}

fn feed_text(h: &mut Sha256, s: &str) -> Result<(), StoreError> {
    let len = u32::try_from(s.len())
        .map_err(|_| StoreError::CorruptIndex("canonical digest text field exceeds u32::MAX".to_string()))?;
    h.update([TAG_TEXT]);
    h.update(len.to_be_bytes());
    h.update(s.as_bytes());
    Ok(())
}

fn feed_opt_text(h: &mut Sha256, s: Option<&str>) -> Result<(), StoreError> {
    match s {
        Some(v) => feed_text(h, v),
        None => {
            feed_null(h);
            Ok(())
        }
    }
}

fn feed_blob(h: &mut Sha256, bytes: &[u8]) -> Result<(), StoreError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| StoreError::CorruptIndex("canonical digest blob field exceeds u32::MAX".to_string()))?;
    h.update([TAG_BLOB]);
    h.update(len.to_be_bytes());
    h.update(bytes);
    Ok(())
}

/// Computes the canonical digest from committed/in-tx SQLite rows using explicit version inputs.
pub fn compute_canonical_digest_with_versions(
    conn: &Connection,
    extractor_version: u32,
    resolver_version: u32,
    resolution_options_hash: &[u8; 32],
) -> Result<[u8; 32], StoreError> {
    let user_version = read_user_version(conn)?;
    let mut h = Sha256::new();
    feed_text(&mut h, "agm:canonical-digest:v1")?;

    // 1. Analysis versions & physical schema version.
    feed_i64(&mut h, i64::from(extractor_version));
    feed_i64(&mut h, i64::from(resolver_version));
    feed_blob(&mut h, resolution_options_hash)?;
    feed_i64(&mut h, user_version);

    // 2. nodes (ORDER BY id COLLATE BINARY).
    {
        feed_text(&mut h, "nodes")?;
        let mut stmt = conn
            .prepare(
                "SELECT id, domain, kind, label, knowledge, reason_code, reason_detail, semantic_json, semantic_hash
                 FROM nodes
                 ORDER BY id COLLATE BINARY ASC",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        let mut count: i64 = 0;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let id: String = r.get(0).map_err(map_sqlite_error)?;
            let domain: String = r.get(1).map_err(map_sqlite_error)?;
            let kind: String = r.get(2).map_err(map_sqlite_error)?;
            let label: String = r.get(3).map_err(map_sqlite_error)?;
            let knowledge: String = r.get(4).map_err(map_sqlite_error)?;
            let reason_code: Option<String> = r.get(5).map_err(map_sqlite_error)?;
            let reason_detail: Option<String> = r.get(6).map_err(map_sqlite_error)?;
            let semantic_json: String = r.get(7).map_err(map_sqlite_error)?;
            let semantic_hash: Vec<u8> = r.get(8).map_err(map_sqlite_error)?;
            feed_text(&mut h, &id)?;
            feed_text(&mut h, &domain)?;
            feed_text(&mut h, &kind)?;
            feed_text(&mut h, &label)?;
            feed_text(&mut h, &knowledge)?;
            feed_opt_text(&mut h, reason_code.as_deref())?;
            feed_opt_text(&mut h, reason_detail.as_deref())?;
            feed_text(&mut h, &semantic_json)?;
            feed_blob(&mut h, &semantic_hash)?;
            count += 1;
        }
        feed_i64(&mut h, count);
    }

    // 3. edges (ORDER BY id COLLATE BINARY).
    {
        feed_text(&mut h, "edges")?;
        let mut stmt = conn
            .prepare(
                "SELECT id, domain, kind, from_id, to_id, knowledge, reason_code, reason_detail, semantic_json, semantic_hash
                 FROM edges
                 ORDER BY id COLLATE BINARY ASC",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        let mut count: i64 = 0;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let id: String = r.get(0).map_err(map_sqlite_error)?;
            let domain: String = r.get(1).map_err(map_sqlite_error)?;
            let kind: String = r.get(2).map_err(map_sqlite_error)?;
            let from_id: String = r.get(3).map_err(map_sqlite_error)?;
            let to_id: String = r.get(4).map_err(map_sqlite_error)?;
            let knowledge: String = r.get(5).map_err(map_sqlite_error)?;
            let reason_code: Option<String> = r.get(6).map_err(map_sqlite_error)?;
            let reason_detail: Option<String> = r.get(7).map_err(map_sqlite_error)?;
            let semantic_json: String = r.get(8).map_err(map_sqlite_error)?;
            let semantic_hash: Vec<u8> = r.get(9).map_err(map_sqlite_error)?;
            feed_text(&mut h, &id)?;
            feed_text(&mut h, &domain)?;
            feed_text(&mut h, &kind)?;
            feed_text(&mut h, &from_id)?;
            feed_text(&mut h, &to_id)?;
            feed_text(&mut h, &knowledge)?;
            feed_opt_text(&mut h, reason_code.as_deref())?;
            feed_opt_text(&mut h, reason_detail.as_deref())?;
            feed_text(&mut h, &semantic_json)?;
            feed_blob(&mut h, &semantic_hash)?;
            count += 1;
        }
        feed_i64(&mut h, count);
    }

    // 4. node_evidence joined to files.path (reject dangling file_id via LEFT JOIN check).
    {
        feed_text(&mut h, "node_evidence")?;
        let mut stmt = conn
            .prepare(
                "SELECT ne.node_id, f.path, ne.line, ne.col, ne.end_line, ne.end_col, ne.snippet_role
                 FROM node_evidence ne
                 LEFT JOIN files f ON f.file_id = ne.file_id
                 ORDER BY ne.node_id COLLATE BINARY ASC,
                          f.path COLLATE BINARY ASC,
                          ne.line ASC,
                          ne.col ASC,
                          ne.snippet_role COLLATE BINARY ASC",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        let mut count: i64 = 0;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let node_id: String = r.get(0).map_err(map_sqlite_error)?;
            let path: Option<String> = r.get(1).map_err(map_sqlite_error)?;
            let path = path.ok_or_else(|| {
                StoreError::CorruptIndex("node_evidence references missing files row".to_string())
            })?;
            let line: i64 = r.get(2).map_err(map_sqlite_error)?;
            let col: i64 = r.get(3).map_err(map_sqlite_error)?;
            let end_line: Option<i64> = r.get(4).map_err(map_sqlite_error)?;
            let end_col: Option<i64> = r.get(5).map_err(map_sqlite_error)?;
            let snippet_role: String = r.get(6).map_err(map_sqlite_error)?;
            feed_text(&mut h, &node_id)?;
            feed_text(&mut h, &path)?;
            feed_i64(&mut h, line);
            feed_i64(&mut h, col);
            feed_opt_i64(&mut h, end_line);
            feed_opt_i64(&mut h, end_col);
            feed_text(&mut h, &snippet_role)?;
            count += 1;
        }
        feed_i64(&mut h, count);
    }

    // 5. edge_evidence joined to files.path (reject dangling file_id via LEFT JOIN check).
    {
        feed_text(&mut h, "edge_evidence")?;
        let mut stmt = conn
            .prepare(
                "SELECT ee.edge_id, f.path, ee.line, ee.col, ee.end_line, ee.end_col, ee.snippet_role
                 FROM edge_evidence ee
                 LEFT JOIN files f ON f.file_id = ee.file_id
                 ORDER BY ee.edge_id COLLATE BINARY ASC,
                          f.path COLLATE BINARY ASC,
                          ee.line ASC,
                          ee.col ASC,
                          ee.snippet_role COLLATE BINARY ASC",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        let mut count: i64 = 0;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let edge_id: String = r.get(0).map_err(map_sqlite_error)?;
            let path: Option<String> = r.get(1).map_err(map_sqlite_error)?;
            let path = path.ok_or_else(|| {
                StoreError::CorruptIndex("edge_evidence references missing files row".to_string())
            })?;
            let line: i64 = r.get(2).map_err(map_sqlite_error)?;
            let col: i64 = r.get(3).map_err(map_sqlite_error)?;
            let end_line: Option<i64> = r.get(4).map_err(map_sqlite_error)?;
            let end_col: Option<i64> = r.get(5).map_err(map_sqlite_error)?;
            let snippet_role: String = r.get(6).map_err(map_sqlite_error)?;
            feed_text(&mut h, &edge_id)?;
            feed_text(&mut h, &path)?;
            feed_i64(&mut h, line);
            feed_i64(&mut h, col);
            feed_opt_i64(&mut h, end_line);
            feed_opt_i64(&mut h, end_col);
            feed_text(&mut h, &snippet_role)?;
            count += 1;
        }
        feed_i64(&mut h, count);
    }

    // 6. diagnostics LEFT JOIN files (preserving global diagnostics with NULL path -> 0x00).
    {
        feed_text(&mut h, "diagnostics")?;
        let mut stmt = conn
            .prepare(
                "SELECT d.id, d.domain, d.severity, d.reason_code, d.message_key, d.params_json,
                        d.semantic_hash, d.file_id, f.path, d.line, d.col, d.end_line, d.end_col,
                        d.related_node_id
                 FROM diagnostics d
                 LEFT JOIN files f ON f.file_id = d.file_id
                 ORDER BY d.id COLLATE BINARY ASC",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        let mut count: i64 = 0;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let id: String = r.get(0).map_err(map_sqlite_error)?;
            let domain: String = r.get(1).map_err(map_sqlite_error)?;
            let severity: String = r.get(2).map_err(map_sqlite_error)?;
            let reason_code: String = r.get(3).map_err(map_sqlite_error)?;
            let message_key: String = r.get(4).map_err(map_sqlite_error)?;
            let params_json: String = r.get(5).map_err(map_sqlite_error)?;
            let semantic_hash: Vec<u8> = r.get(6).map_err(map_sqlite_error)?;
            let file_id: Option<i64> = r.get(7).map_err(map_sqlite_error)?;
            let path: Option<String> = r.get(8).map_err(map_sqlite_error)?;
            if file_id.is_some() && path.is_none() {
                return Err(StoreError::CorruptIndex(
                    "diagnostics references missing files row".to_string(),
                ));
            }
            let line: Option<i64> = r.get(9).map_err(map_sqlite_error)?;
            let col: Option<i64> = r.get(10).map_err(map_sqlite_error)?;
            let end_line: Option<i64> = r.get(11).map_err(map_sqlite_error)?;
            let end_col: Option<i64> = r.get(12).map_err(map_sqlite_error)?;
            let related_node_id: Option<String> = r.get(13).map_err(map_sqlite_error)?;
            feed_text(&mut h, &id)?;
            feed_text(&mut h, &domain)?;
            feed_text(&mut h, &severity)?;
            feed_text(&mut h, &reason_code)?;
            feed_text(&mut h, &message_key)?;
            feed_text(&mut h, &params_json)?;
            feed_blob(&mut h, &semantic_hash)?;
            feed_opt_text(&mut h, path.as_deref())?;
            feed_opt_i64(&mut h, line);
            feed_opt_i64(&mut h, col);
            feed_opt_i64(&mut h, end_line);
            feed_opt_i64(&mut h, end_col);
            feed_opt_text(&mut h, related_node_id.as_deref())?;
            count += 1;
        }
        feed_i64(&mut h, count);
    }

    Ok(h.finalize().into())
}

/// Computes `canonical_digest` reading version metadata directly from `meta`.
pub fn compute_canonical_digest(conn: &Connection) -> Result<[u8; 32], StoreError> {
    let ext: u32 = read_meta_value(conn, META_EXTRACTOR_VERSION)?
        .ok_or_else(|| StoreError::CorruptIndex("missing extractor_version in meta".to_string()))?
        .parse()
        .map_err(|_| StoreError::CorruptIndex("invalid extractor_version in meta".to_string()))?;
    let res: u32 = read_meta_value(conn, META_RESOLVER_VERSION)?
        .ok_or_else(|| StoreError::CorruptIndex("missing resolver_version in meta".to_string()))?
        .parse()
        .map_err(|_| StoreError::CorruptIndex("invalid resolver_version in meta".to_string()))?;
    let opts_hex = read_meta_value(conn, META_RESOLUTION_OPTIONS_HASH)?.ok_or_else(|| {
        StoreError::CorruptIndex("missing resolution_options_hash in meta".to_string())
    })?;
    let opts = decode_hex32(&opts_hex)
        .ok_or_else(|| StoreError::CorruptIndex("invalid resolution_options_hash hex".to_string()))?;
    compute_canonical_digest_with_versions(conn, ext, res, &opts)
}
