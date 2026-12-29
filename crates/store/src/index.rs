//! Live WAL writer, incremental baseline loader, 8-step atomic publication,
//! and verified `VACUUM INTO` static snapshot export.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::fs::File;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use analysis::contracts::{
    DomainKind, EXTRACTOR_VERSION, IntrinsicFile, ParseStatus, ParserKind, RESOLVER_VERSION,
    compute_facts_hash, parse_json_no_dup_keys,
};
use analysis::id::{DiagnosticId, NodeId};
use analysis::provenance::{
    Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, DiagnosticValue,
    ReasonCode, Span,
};
use analysis::source::RepoPath;
use rusqlite::{Connection, OpenFlags, params};

use crate::codec::{decode_facts, encode_facts};
use crate::digest::compute_canonical_digest_with_versions;
use crate::lower::{
    lower_domain, lower_file_diagnostics, verify_di_exposes_match, verify_foreign_keys,
};
use crate::schema::{
    DbState, META_CANONICAL_ANALYSIS_ROOT, META_CANONICAL_DIGEST, META_DB_INSTANCE_ID,
    META_EXTRACTOR_VERSION, META_GIT_COMMIT, META_GIT_DIRTY, META_INDEXED_AT,
    META_INPUT_MANIFEST_DIGEST, META_RESOLUTION_OPTIONS_HASH, META_RESOLVER_VERSION,
    META_ROOT_PROJECT_NAME, META_SETTINGS_PATH_FROM_REPO, META_WRITE_GENERATION, blob_to_array32,
    check_analysis_versions, check_sqlite_version, encode_hex32, inspect_db_state,
    install_schema_in_tx, map_sqlite_error, read_meta_value, set_optional_meta, upsert_meta_value,
};
use crate::{
    BaselineSnapshot, PublicationPlan, PublicSnapshotMeta, PublishReceipt, SnapshotIdentity,
    StoreError,
};

const READER_BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);

/// Single-writer SQLite WAL connection handle.
pub struct WriterConn {
    conn: Connection,
    expected_root: String,
    db_path: PathBuf,
}

impl WriterConn {
    /// Returns the underlying database path.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

/// Minimal baseline metadata for a full rebuild (safe across `extractor_version` /
/// `resolver_version` upgrades without deserializing incompatible cached `facts_blob` rows).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullRebuildBaseline {
    pub identity: SnapshotIdentity,
    pub stored_paths: Vec<RepoPath>,
}

/// Opens (or initializes) a live SQLite WAL writer connection.
///
/// Sets `busy_timeout(Duration::ZERO)` immediately before `PRAGMA journal_mode = WAL`
/// and verifies the returned journal mode is `"wal"`.
pub fn open_writer(db_path: &Path, expected_root: &str) -> Result<WriterConn, StoreError> {
    open_writer_inner(db_path, expected_root, false)
}

/// Opens (or initializes) a live SQLite WAL writer connection permitting stale
/// `extractor_version` / `resolver_version` so [`publish_full_rebuild`] can rebuild in place.
pub fn open_writer_for_full_rebuild(
    db_path: &Path,
    expected_root: &str,
) -> Result<WriterConn, StoreError> {
    open_writer_inner(db_path, expected_root, true)
}

fn open_writer_inner(
    db_path: &Path,
    expected_root: &str,
    allow_version_upgrade: bool,
) -> Result<WriterConn, StoreError> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|e| StoreError::Io(e.to_string()))?;
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).map_err(map_sqlite_error)?;

    // Override rusqlite's default 5000ms busy timeout BEFORE changing journal_mode!
    conn.busy_timeout(Duration::ZERO)
        .map_err(map_sqlite_error)?;

    check_sqlite_version(&conn)?;

    let mode: String = conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .map_err(map_sqlite_error)?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::IncompatibleSchema(format!(
            "PRAGMA journal_mode = WAL returned '{mode}' instead of 'wal'"
        )));
    }

    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -64000;
         PRAGMA wal_autocheckpoint = 1000;",
    )
    .map_err(map_sqlite_error)?;

    let fk_enabled: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .map_err(map_sqlite_error)?;
    if fk_enabled != 1 {
        return Err(StoreError::IncompatibleSchema(
            "PRAGMA foreign_keys did not enable".to_string(),
        ));
    }

    // Inspect and initialize inside ONE BEGIN IMMEDIATE transaction to eliminate the
    // competing-writer Uninitialized race.
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(map_sqlite_error)?;
    let init_res = (|| -> Result<(), StoreError> {
        match inspect_db_state(&conn)? {
            DbState::Uninitialized => {
                install_schema_in_tx(&conn)?;
            }
            DbState::InitializedUnpublished { .. } => {}
            DbState::Published(meta) => {
                if meta.canonical_analysis_root != expected_root {
                    return Err(StoreError::RootMismatch);
                }
                if !allow_version_upgrade {
                    check_analysis_versions(&meta)?;
                }
            }
            DbState::IncompatibleVersion(v) => {
                return Err(StoreError::IncompatibleSchema(format!(
                    "unsupported schema user_version {v}"
                )));
            }
            DbState::Inconsistent(msg) => {
                return Err(StoreError::CorruptIndex(msg));
            }
        }
        Ok(())
    })();
    match init_res {
        Ok(()) => conn.execute_batch("COMMIT;").map_err(|e| {
            let _ = conn.execute_batch("ROLLBACK;");
            map_sqlite_error(e)
        })?,
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            return Err(e);
        }
    }

    Ok(WriterConn {
        conn,
        expected_root: expected_root.to_string(),
        db_path: db_path.to_path_buf(),
    })
}

/// Opens a short read-only snapshot transaction for `--full` rebuild planning without decoding
/// cached `facts_blob` rows, allowing stale `extractor_version`/`resolver_version` upgrades.
pub fn read_full_rebuild_baseline(
    db_path: &Path,
    expected_root: &str,
) -> Result<Option<FullRebuildBaseline>, StoreError> {
    match db_path.try_exists() {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(StoreError::IndexInaccessible);
        }
        Err(e) => return Err(StoreError::Io(e.to_string())),
    }

    let conn = open_readonly_conn(db_path)?;
    conn.execute_batch("BEGIN;").map_err(map_sqlite_error)?;
    let result = (|| -> Result<Option<FullRebuildBaseline>, StoreError> {
        let meta = match inspect_db_state(&conn)? {
            DbState::Uninitialized | DbState::InitializedUnpublished { .. } => return Ok(None),
            DbState::Published(m) => *m,
            DbState::IncompatibleVersion(v) => {
                return Err(StoreError::IncompatibleSchema(format!(
                    "unsupported schema user_version {v}"
                )));
            }
            DbState::Inconsistent(msg) => return Err(StoreError::CorruptIndex(msg)),
        };
        if meta.canonical_analysis_root != expected_root {
            return Err(StoreError::RootMismatch);
        }
        let mut stmt = conn
            .prepare("SELECT path FROM files ORDER BY path COLLATE BINARY ASC")
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(map_sqlite_error)?;
        let mut stored_paths = Vec::new();
        for row in rows {
            let p = row.map_err(map_sqlite_error)?;
            stored_paths.push(
                RepoPath::new_non_empty(p)
                    .map_err(|e| StoreError::CorruptIndex(format!("invalid files.path: {e}")))?,
            );
        }
        Ok(Some(FullRebuildBaseline {
            identity: meta.identity,
            stored_paths,
        }))
    })();
    let _ = conn.execute_batch("END;");
    result
}

/// Opens a short read-only snapshot transaction outside the write lock to plan incremental indexing.
pub fn read_plan_snapshot(
    db_path: &Path,
    expected_root: &str,
) -> Result<Option<BaselineSnapshot>, StoreError> {
    match db_path.try_exists() {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(StoreError::IndexInaccessible);
        }
        Err(e) => return Err(StoreError::Io(e.to_string())),
    }

    let conn = open_readonly_conn(db_path)?;
    conn.execute_batch("BEGIN;").map_err(map_sqlite_error)?;
    let result = read_plan_snapshot_in_tx(&conn, expected_root);
    let _ = conn.execute_batch("END;");
    result
}

pub(crate) fn open_readonly_conn(db_path: &Path) -> Result<Connection, StoreError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags).map_err(map_sqlite_error)?;
    conn.busy_timeout(READER_BUSY_TIMEOUT)
        .map_err(map_sqlite_error)?;
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(map_sqlite_error)?;
    Ok(conn)
}

fn read_plan_snapshot_in_tx(
    conn: &Connection,
    expected_root: &str,
) -> Result<Option<BaselineSnapshot>, StoreError> {
    let meta = match inspect_db_state(conn)? {
        DbState::Uninitialized | DbState::InitializedUnpublished { .. } => return Ok(None),
        DbState::Published(m) => *m,
        DbState::IncompatibleVersion(v) => {
            return Err(StoreError::IncompatibleSchema(format!(
                "unsupported schema user_version {v}"
            )));
        }
        DbState::Inconsistent(msg) => return Err(StoreError::CorruptIndex(msg)),
    };

    if meta.canonical_analysis_root != expected_root {
        return Err(StoreError::RootMismatch);
    }
    check_analysis_versions(&meta)?;

    // Load domain_state digests.
    let mut domain_digests = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT domain, input_digest FROM domain_state")
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(map_sqlite_error)?;
        for row in rows {
            let (dom_str, digest_blob) = row.map_err(map_sqlite_error)?;
            let dom = DomainKind::from_db_str(&dom_str).ok_or_else(|| {
                StoreError::CorruptIndex(format!("unknown domain '{dom_str}' in domain_state"))
            })?;
            let digest = blob_to_array32(digest_blob, "domain_state.input_digest")?;
            domain_digests.insert(dom, digest);
        }
    }

    // Load file diagnostics grouped by file_id.
    let mut diags_by_file: BTreeMap<i64, Vec<Diagnostic>> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT d.id, d.severity, d.reason_code, d.message_key, d.params_json,
                        d.file_id, f.path, d.line, d.col, d.end_line, d.end_col, d.related_node_id
                 FROM diagnostics d
                 LEFT JOIN files f ON f.file_id = d.file_id
                 WHERE d.domain = 'file'
                 ORDER BY d.file_id ASC, d.id COLLATE BINARY ASC",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let id_str: String = r.get(0).map_err(map_sqlite_error)?;
            let sev_str: String = r.get(1).map_err(map_sqlite_error)?;
            let rsn_str: String = r.get(2).map_err(map_sqlite_error)?;
            let message_key: String = r.get(3).map_err(map_sqlite_error)?;
            let params_json: String = r.get(4).map_err(map_sqlite_error)?;
            let file_id: Option<i64> = r.get(5).map_err(map_sqlite_error)?;
            let path_str: Option<String> = r.get(6).map_err(map_sqlite_error)?;
            let line: Option<i64> = r.get(7).map_err(map_sqlite_error)?;
            let col: Option<i64> = r.get(8).map_err(map_sqlite_error)?;
            let end_line: Option<i64> = r.get(9).map_err(map_sqlite_error)?;
            let end_col: Option<i64> = r.get(10).map_err(map_sqlite_error)?;
            let related: Option<String> = r.get(11).map_err(map_sqlite_error)?;

            let file_id = file_id.ok_or_else(|| {
                StoreError::CorruptIndex("file diagnostic missing file_id".to_string())
            })?;
            let path_str = path_str.ok_or_else(|| {
                StoreError::CorruptIndex("file diagnostic references missing files row".to_string())
            })?;
            let path = RepoPath::new_non_empty(path_str)
                .map_err(|e| StoreError::CorruptIndex(format!("invalid file path: {e}")))?;
            let span = Span::new(
                u32::try_from(line.ok_or_else(|| {
                    StoreError::CorruptIndex("file diagnostic missing line".to_string())
                })?)
                .map_err(|_| StoreError::CorruptIndex("diagnostic line out of range".to_string()))?,
                u32::try_from(col.ok_or_else(|| {
                    StoreError::CorruptIndex("file diagnostic missing col".to_string())
                })?)
                .map_err(|_| StoreError::CorruptIndex("diagnostic col out of range".to_string()))?,
                end_line
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| StoreError::CorruptIndex("diagnostic end_line out of range".to_string()))?,
                end_col
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| StoreError::CorruptIndex("diagnostic end_col out of range".to_string()))?,
            )
            .map_err(|e| StoreError::CorruptIndex(format!("invalid diagnostic span: {e}")))?;

            let severity = parse_severity(&sev_str)?;
            let reason_code = parse_reason_code(&rsn_str)?;
            let params_val = parse_json_no_dup_keys(&params_json)
                .map_err(|e| StoreError::CorruptIndex(format!("invalid diagnostic params: {e}")))?;
            let params: BTreeMap<String, DiagnosticValue> = serde_json::from_value(params_val)
                .map_err(|e| StoreError::CorruptIndex(format!("invalid diagnostic params shape: {e}")))?;
            let related_node_id = related
                .map(NodeId::from_raw)
                .transpose()
                .map_err(|e| StoreError::CorruptIndex(format!("invalid related_node_id: {e}")))?;

            diags_by_file.entry(file_id).or_default().push(Diagnostic {
                id: DiagnosticId::from_raw(id_str)
                    .map_err(|e| StoreError::CorruptIndex(format!("invalid diagnostic id: {e}")))?,
                domain: DiagnosticScope::File,
                severity,
                reason_code,
                message_key,
                params,
                location: DiagnosticLocation::Source { path, span },
                related_node_id,
            });
        }
    }

    // Load cached files with decoded facts.
    let mut cached_files = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT file_id, path, content_sha256, byte_len, parser_kind,
                        extractor_version, parse_status, facts_hash, facts_blob
                 FROM files
                 ORDER BY path COLLATE BINARY ASC",
            )
            .map_err(map_sqlite_error)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_error)?;
        while let Some(r) = rows.next().map_err(map_sqlite_error)? {
            let file_id: i64 = r.get(0).map_err(map_sqlite_error)?;
            let path_str: String = r.get(1).map_err(map_sqlite_error)?;
            let content_sha256 =
                blob_to_array32(r.get(2).map_err(map_sqlite_error)?, "files.content_sha256")?;
            let byte_len_i64: i64 = r.get(3).map_err(map_sqlite_error)?;
            let byte_len = u64::try_from(byte_len_i64)
                .map_err(|_| StoreError::CorruptIndex("negative files.byte_len".to_string()))?;
            let pk_str: String = r.get(4).map_err(map_sqlite_error)?;
            let parser_kind = ParserKind::from_db_str(&pk_str).ok_or_else(|| {
                StoreError::CorruptIndex(format!("unknown parser_kind '{pk_str}'"))
            })?;
            let ext_ver_i64: i64 = r.get(5).map_err(map_sqlite_error)?;
            let extractor_version = u32::try_from(ext_ver_i64)
                .map_err(|_| StoreError::CorruptIndex("invalid files.extractor_version".to_string()))?;
            let ps_str: String = r.get(6).map_err(map_sqlite_error)?;
            let parse_status = ParseStatus::from_db_str(&ps_str).ok_or_else(|| {
                StoreError::CorruptIndex(format!("unknown parse_status '{ps_str}'"))
            })?;
            let facts_hash =
                blob_to_array32(r.get(7).map_err(map_sqlite_error)?, "files.facts_hash")?;
            let facts_blob: Vec<u8> = r.get(8).map_err(map_sqlite_error)?;
            let facts = decode_facts(&facts_blob)?;
            let path = RepoPath::new_non_empty(path_str)
                .map_err(|e| StoreError::CorruptIndex(format!("invalid files.path: {e}")))?;
            let mut file_diagnostics = diags_by_file.remove(&file_id).unwrap_or_default();
            file_diagnostics.sort();

            let expected_hash =
                compute_facts_hash(parser_kind, parse_status, &facts, &file_diagnostics)
                    .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
            if expected_hash != facts_hash {
                return Err(StoreError::CorruptIndex(format!(
                    "stored facts_hash mismatch for '{}'",
                    path.as_str()
                )));
            }

            cached_files.insert(
                path.clone(),
                IntrinsicFile {
                    path,
                    content_sha256,
                    byte_len,
                    parser_kind,
                    extractor_version,
                    parse_status,
                    facts_hash,
                    facts,
                    file_diagnostics,
                },
            );
        }
    }

    Ok(Some(BaselineSnapshot {
        identity: meta.identity,
        canonical_analysis_root: meta.canonical_analysis_root,
        resolution_options_hash: meta.resolution_options_hash,
        domain_digests,
        cached_files,
    }))
}

/// Executes the exact 8-step atomic `BEGIN IMMEDIATE` publication transaction (`MASTER_SPEC.md` §7.1).
pub fn publish(
    writer: &mut WriterConn,
    plan: &PublicationPlan,
    verify_coherence: impl FnOnce() -> Result<(), StoreError>,
) -> Result<PublishReceipt, StoreError> {
    publish_inner(writer, plan, false, verify_coherence)
}

/// Executes an atomic full rebuild publication permitting stale `extractor_version` /
/// `resolver_version` upgrades in place. Requires all 4 domains in `plan.affected_domains`.
pub fn publish_full_rebuild(
    writer: &mut WriterConn,
    plan: &PublicationPlan,
    verify_coherence: impl FnOnce() -> Result<(), StoreError>,
) -> Result<PublishReceipt, StoreError> {
    if plan.affected_domains.len() != 4 {
        return Err(StoreError::CorruptIndex(
            "full rebuild publication requires all 4 domains".to_string(),
        ));
    }
    publish_inner(writer, plan, true, verify_coherence)
}

fn publish_inner(
    writer: &mut WriterConn,
    plan: &PublicationPlan,
    allow_version_upgrade: bool,
    verify_coherence: impl FnOnce() -> Result<(), StoreError>,
) -> Result<PublishReceipt, StoreError> {
    if plan.canonical_analysis_root != writer.expected_root {
        return Err(StoreError::RootMismatch);
    }

    validate_plan(plan)?;

    let tx_started = writer
        .conn
        .execute_batch("BEGIN IMMEDIATE;")
        .map_err(map_sqlite_error);
    tx_started?;

    let outcome = publish_in_tx(&writer.conn, plan, allow_version_upgrade, verify_coherence);
    match outcome {
        Ok(receipt) => {
            if receipt.is_noop {
                writer.conn.execute_batch("ROLLBACK;").map_err(map_sqlite_error)?;
            } else {
                writer.conn.execute_batch("COMMIT;").map_err(|e| {
                    let _ = writer.conn.execute_batch("ROLLBACK;");
                    map_sqlite_error(e)
                })?;
            }
            Ok(receipt)
        }
        Err(e) => {
            let _ = writer.conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

fn validate_plan(plan: &PublicationPlan) -> Result<(), StoreError> {
    if plan.settings_path.as_ref().is_some_and(RepoPath::is_root) {
        return Err(StoreError::CorruptIndex(
            "settings_path must not be the repository root".to_string(),
        ));
    }
    let mut upsert_paths = BTreeSet::new();
    for f in &plan.upserted_files {
        if f.path.is_root() {
            return Err(StoreError::CorruptIndex(
                "IntrinsicFile.path must not be the repository root".to_string(),
            ));
        }
        if !upsert_paths.insert(f.path.as_str()) {
            return Err(StoreError::CorruptIndex(format!(
                "duplicate upserted file path '{}'",
                f.path.as_str()
            )));
        }
        for d in &f.file_diagnostics {
            if d.domain != DiagnosticScope::File {
                return Err(StoreError::CorruptIndex(
                    "IntrinsicFile.file_diagnostics must have domain = 'file'".to_string(),
                ));
            }
        }
    }
    let mut removed_paths = BTreeSet::new();
    for p in &plan.removed_files {
        if !removed_paths.insert(p.as_str()) {
            return Err(StoreError::CorruptIndex(format!(
                "duplicate removed file path '{}'",
                p.as_str()
            )));
        }
        if upsert_paths.contains(p.as_str()) {
            return Err(StoreError::CorruptIndex(format!(
                "file path '{}' appears in both upserted_files and removed_files",
                p.as_str()
            )));
        }
    }
    let mut seen_domains = BTreeSet::new();
    for d in &plan.affected_domains {
        if !seen_domains.insert(d.domain) {
            return Err(StoreError::CorruptIndex(format!(
                "duplicate domain '{}' in affected_domains",
                d.domain.as_str()
            )));
        }
    }
    Ok(())
}

fn publish_in_tx(
    conn: &Connection,
    plan: &PublicationPlan,
    allow_version_upgrade: bool,
    verify_coherence: impl FnOnce() -> Result<(), StoreError>,
) -> Result<PublishReceipt, StoreError> {
    // Step 1: Revalidate canonical_analysis_root and snapshot identity / baseline: None invariant.
    let state = inspect_db_state(conn)?;
    let prev_meta = match (&plan.baseline, state) {
        (Some(expected), DbState::Published(meta)) => {
            if meta.canonical_analysis_root != plan.canonical_analysis_root {
                return Err(StoreError::RootMismatch);
            }
            if !allow_version_upgrade {
                check_analysis_versions(&meta)?;
            }
            if &meta.identity != expected {
                return Err(StoreError::GenerationConflict);
            }
            Some(*meta)
        }
        (Some(_), DbState::Uninitialized | DbState::InitializedUnpublished { .. }) => {
            return Err(StoreError::GenerationConflict);
        }
        (None, DbState::Uninitialized) => {
            install_schema_in_tx(conn)?;
            None
        }
        (None, DbState::InitializedUnpublished { .. }) => None,
        (None, DbState::Published(_)) => {
            return Err(StoreError::GenerationConflict);
        }
        (_, DbState::IncompatibleVersion(v)) => {
            return Err(StoreError::IncompatibleSchema(format!(
                "unsupported schema user_version {v}"
            )));
        }
        (_, DbState::Inconsistent(msg)) => {
            return Err(StoreError::CorruptIndex(msg));
        }
    };

    let db_instance_id = match &prev_meta {
        Some(m) => m.identity.db_instance_id.clone(),
        None => read_meta_value(conn, META_DB_INSTANCE_ID)?
            .ok_or_else(|| StoreError::CorruptIndex("missing db_instance_id".to_string()))?,
    };

    // Encode all upserted facts strictly before mutating DB.
    let mut encoded_upserts: Vec<(&IntrinsicFile, Vec<u8>)> =
        Vec::with_capacity(plan.upserted_files.len());
    for file in &plan.upserted_files {
        let mut sorted_diags = file.file_diagnostics.clone();
        sorted_diags.sort();
        let expected_hash =
            compute_facts_hash(file.parser_kind, file.parse_status, &file.facts, &sorted_diags)
                .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
        if expected_hash != file.facts_hash {
            return Err(StoreError::CorruptIndex(format!(
                "upserted facts_hash mismatch for '{}'",
                file.path.as_str()
            )));
        }
        let blob = encode_facts(&file.facts)?;
        encoded_upserts.push((file, blob));
    }

    // Full rebuild must account for every pre-existing row in `files` so stale old-version rows
    // can never survive into the upgraded snapshot.
    if allow_version_upgrade && prev_meta.is_some() {
        let covered: BTreeSet<&str> = plan
            .upserted_files
            .iter()
            .map(|f| f.path.as_str())
            .chain(plan.removed_files.iter().map(RepoPath::as_str))
            .collect();
        let mut stmt = conn
            .prepare("SELECT path FROM files")
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(map_sqlite_error)?;
        for row in rows {
            let p = row.map_err(map_sqlite_error)?;
            if !covered.contains(p.as_str()) {
                return Err(StoreError::CorruptIndex(format!(
                    "full rebuild plan does not cover existing file '{p}'"
                )));
            }
        }
    }

    // Step 2: True no-op check (preserves write_generation identically; full rebuild always carries
    // all 4 domains so `is_true_noop` returns false).
    if let Some(ref meta) = prev_meta
        && is_true_noop(conn, meta, plan, &encoded_upserts)?
    {
        verify_coherence()?;
        return Ok(PublishReceipt {
            identity: meta.identity.clone(),
            is_noop: true,
            upserted_files: 0,
            removed_files: 0,
            affected_domains: Vec::new(),
        });
    }

    // Step 3: Clear changed/removed 'file' diagnostics first, then affected-domain diagnostics & edges.
    {
        let mut del_file_diags = conn
            .prepare(
                "DELETE FROM diagnostics
                 WHERE domain = 'file' AND file_id = (SELECT file_id FROM files WHERE path = ?1)",
            )
            .map_err(map_sqlite_error)?;
        for path in &plan.removed_files {
            del_file_diags
                .execute([path.as_str()])
                .map_err(map_sqlite_error)?;
        }
        for file in &plan.upserted_files {
            del_file_diags
                .execute([file.path.as_str()])
                .map_err(map_sqlite_error)?;
        }
    }

    {
        let mut del_dom_diags = conn
            .prepare("DELETE FROM diagnostics WHERE domain = ?1")
            .map_err(map_sqlite_error)?;
        let mut del_dom_edges = conn
            .prepare("DELETE FROM edges WHERE domain = ?1")
            .map_err(map_sqlite_error)?;
        for d in &plan.affected_domains {
            del_dom_diags
                .execute([d.domain.as_str()])
                .map_err(map_sqlite_error)?;
            del_dom_edges
                .execute([d.domain.as_str()])
                .map_err(map_sqlite_error)?;
        }
    }

    // Step 4: Delete affected-domain nodes (cascading owned projections & evidence; deferred NO ACTION
    // preserves surviving cross-domain edges whose endpoint node IDs return in Step 7).
    {
        let mut del_dom_nodes = conn
            .prepare("DELETE FROM nodes WHERE domain = ?1")
            .map_err(map_sqlite_error)?;
        for d in &plan.affected_domains {
            del_dom_nodes
                .execute([d.domain.as_str()])
                .map_err(map_sqlite_error)?;
        }
    }

    // Step 5: Delete removed files rows (ON DELETE RESTRICT fails loudly if unaffected evidence references one).
    {
        let mut del_file = conn
            .prepare("DELETE FROM files WHERE path = ?1")
            .map_err(map_sqlite_error)?;
        for path in &plan.removed_files {
            del_file
                .execute([path.as_str()])
                .map_err(map_sqlite_error)?;
        }
    }

    // Step 6: UPSERT changed/added files preserving file_id (NEVER INSERT OR REPLACE),
    // then insert replacement 'file' diagnostics.
    let mut upserted_file_ids: Vec<(i64, &IntrinsicFile)> =
        Vec::with_capacity(encoded_upserts.len());
    {
        let mut upsert_stmt = conn
            .prepare(
                "INSERT INTO files (
                    path, content_sha256, byte_len, parser_kind, extractor_version,
                    parse_status, facts_hash, facts_blob
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(path) DO UPDATE SET
                    content_sha256 = excluded.content_sha256,
                    byte_len = excluded.byte_len,
                    parser_kind = excluded.parser_kind,
                    extractor_version = excluded.extractor_version,
                    parse_status = excluded.parse_status,
                    facts_hash = excluded.facts_hash,
                    facts_blob = excluded.facts_blob
                RETURNING file_id",
            )
            .map_err(map_sqlite_error)?;
        for (file, blob) in &encoded_upserts {
            let byte_len = i64::try_from(file.byte_len)
                .map_err(|_| StoreError::CorruptIndex("file byte_len exceeds i64::MAX".to_string()))?;
            let fid: i64 = upsert_stmt
                .query_row(
                    params![
                        file.path.as_str(),
                        file.content_sha256.as_slice(),
                        byte_len,
                        file.parser_kind.as_str(),
                        i64::from(file.extractor_version),
                        file.parse_status.as_str(),
                        file.facts_hash.as_slice(),
                        blob.as_slice(),
                    ],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_error)?;
            upserted_file_ids.push((fid, *file));
        }
    }

    for (fid, file) in upserted_file_ids {
        lower_file_diagnostics(conn, fid, file.path.as_str(), &file.file_diagnostics)?;
    }

    // Build full file_id map for domain lowering.
    let mut file_ids = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT file_id, path FROM files")
            .map_err(map_sqlite_error)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(map_sqlite_error)?;
        for row in rows {
            let (fid, path) = row.map_err(map_sqlite_error)?;
            file_ids.insert(path, fid);
        }
    }

    // Step 7: Lower affected domains into domain_state, canonical tables, and typed projections.
    let mut affected_kinds = Vec::with_capacity(plan.affected_domains.len());
    for dom in &plan.affected_domains {
        lower_domain(conn, dom, &file_ids)?;
        affected_kinds.push(dom.domain);
    }

    // Step 8: Verify coherence, deferred FKs, di_exposes invariant, compute canonical_digest,
    // bump write_generation, update meta.
    verify_coherence()?;
    verify_foreign_keys(conn)?;
    verify_di_exposes_match(conn)?;

    let canonical_digest = compute_canonical_digest_with_versions(
        conn,
        EXTRACTOR_VERSION,
        RESOLVER_VERSION,
        &plan.resolution_options_hash,
    )?;
    let next_gen = match prev_meta.as_ref() {
        None => 1,
        Some(m) => m
            .identity
            .write_generation
            .checked_add(1)
            .ok_or_else(|| StoreError::CorruptIndex("write_generation overflow".to_string()))?,
    };
    let indexed_at = format_utc_iso8601(SystemTime::now());

    upsert_meta_value(conn, META_EXTRACTOR_VERSION, &EXTRACTOR_VERSION.to_string())?;
    upsert_meta_value(conn, META_RESOLVER_VERSION, &RESOLVER_VERSION.to_string())?;
    upsert_meta_value(
        conn,
        META_RESOLUTION_OPTIONS_HASH,
        &encode_hex32(&plan.resolution_options_hash),
    )?;
    upsert_meta_value(
        conn,
        META_CANONICAL_ANALYSIS_ROOT,
        &plan.canonical_analysis_root,
    )?;
    set_optional_meta(
        conn,
        META_ROOT_PROJECT_NAME,
        plan.root_project_name.as_deref(),
    )?;
    set_optional_meta(
        conn,
        META_SETTINGS_PATH_FROM_REPO,
        plan.settings_path.as_ref().map(|p| p.as_str()),
    )?;
    upsert_meta_value(
        conn,
        META_INPUT_MANIFEST_DIGEST,
        &encode_hex32(&plan.input_manifest_digest),
    )?;
    upsert_meta_value(conn, META_CANONICAL_DIGEST, &encode_hex32(&canonical_digest))?;
    upsert_meta_value(conn, META_WRITE_GENERATION, &next_gen.to_string())?;
    set_optional_meta(conn, META_GIT_COMMIT, plan.git_commit.as_deref())?;
    set_optional_meta(
        conn,
        META_GIT_DIRTY,
        plan.git_dirty.map(|b| if b { "true" } else { "false" }),
    )?;
    upsert_meta_value(conn, META_INDEXED_AT, &indexed_at)?;

    Ok(PublishReceipt {
        identity: SnapshotIdentity {
            db_instance_id,
            write_generation: next_gen,
            canonical_digest,
        },
        is_noop: false,
        upserted_files: plan.upserted_files.len(),
        removed_files: plan.removed_files.len(),
        affected_domains: affected_kinds,
    })
}

fn is_true_noop(
    conn: &Connection,
    meta: &crate::SnapshotMeta,
    plan: &PublicationPlan,
    encoded_upserts: &[(&IntrinsicFile, Vec<u8>)],
) -> Result<bool, StoreError> {
    if !plan.removed_files.is_empty() || !plan.affected_domains.is_empty() {
        return Ok(false);
    }
    if plan.input_manifest_digest != meta.input_manifest_digest
        || plan.resolution_options_hash != meta.resolution_options_hash
        || plan.root_project_name != meta.root_project_name
        || plan.settings_path != meta.settings_path_from_repo
        || plan.git_commit != meta.git_commit
        || plan.git_dirty != meta.git_dirty
    {
        return Ok(false);
    }

    let mut file_stmt = conn
        .prepare(
            "SELECT file_id, content_sha256, byte_len, parser_kind, extractor_version,
                    parse_status, facts_hash, facts_blob
             FROM files WHERE path = ?1",
        )
        .map_err(map_sqlite_error)?;
    let mut diag_stmt = conn
        .prepare(
            "SELECT id, severity, reason_code, message_key, params_json, semantic_hash,
                    line, col, end_line, end_col, related_node_id
             FROM diagnostics
             WHERE domain = 'file' AND file_id = ?1
             ORDER BY id COLLATE BINARY ASC",
        )
        .map_err(map_sqlite_error)?;

    for (file, blob) in encoded_upserts {
        let mut rows = file_stmt
            .query([file.path.as_str()])
            .map_err(map_sqlite_error)?;
        let Some(r) = rows.next().map_err(map_sqlite_error)? else {
            return Ok(false);
        };
        let fid: i64 = r.get(0).map_err(map_sqlite_error)?;
        let sha: Vec<u8> = r.get(1).map_err(map_sqlite_error)?;
        let byte_len: i64 = r.get(2).map_err(map_sqlite_error)?;
        let parser_kind: String = r.get(3).map_err(map_sqlite_error)?;
        let ext_ver: i64 = r.get(4).map_err(map_sqlite_error)?;
        let parse_status: String = r.get(5).map_err(map_sqlite_error)?;
        let facts_hash: Vec<u8> = r.get(6).map_err(map_sqlite_error)?;
        let existing_blob: Vec<u8> = r.get(7).map_err(map_sqlite_error)?;

        if sha.as_slice() != file.content_sha256.as_slice()
            || byte_len != i64::try_from(file.byte_len).unwrap_or(-1)
            || parser_kind != file.parser_kind.as_str()
            || ext_ver != i64::from(file.extractor_version)
            || parse_status != file.parse_status.as_str()
            || facts_hash.as_slice() != file.facts_hash.as_slice()
            || existing_blob.as_slice() != blob.as_slice()
        {
            return Ok(false);
        }

        // Compare file diagnostics exactly.
        let mut expected_diags = file.file_diagnostics.clone();
        expected_diags.sort_by(|a, b| a.id.as_str().as_bytes().cmp(b.id.as_str().as_bytes()));

        let mut existing_diags = Vec::new();
        let mut drows = diag_stmt.query([fid]).map_err(map_sqlite_error)?;
        while let Some(dr) = drows.next().map_err(map_sqlite_error)? {
            let id: String = dr.get(0).map_err(map_sqlite_error)?;
            let severity: String = dr.get(1).map_err(map_sqlite_error)?;
            let reason_code: String = dr.get(2).map_err(map_sqlite_error)?;
            let message_key: String = dr.get(3).map_err(map_sqlite_error)?;
            let params_json: String = dr.get(4).map_err(map_sqlite_error)?;
            let semantic_hash: Vec<u8> = dr.get(5).map_err(map_sqlite_error)?;
            let line: Option<i64> = dr.get(6).map_err(map_sqlite_error)?;
            let col: Option<i64> = dr.get(7).map_err(map_sqlite_error)?;
            let end_line: Option<i64> = dr.get(8).map_err(map_sqlite_error)?;
            let end_col: Option<i64> = dr.get(9).map_err(map_sqlite_error)?;
            let related: Option<String> = dr.get(10).map_err(map_sqlite_error)?;
            existing_diags.push((
                id,
                severity,
                reason_code,
                message_key,
                params_json,
                semantic_hash,
                line,
                col,
                end_line,
                end_col,
                related,
            ));
        }

        if existing_diags.len() != expected_diags.len() {
            return Ok(false);
        }
        for (ex, exp) in existing_diags.iter().zip(expected_diags.iter()) {
            let exp_params = analysis::contracts::canonical_json_object_string(&exp.params)
                .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
            let exp_hash = analysis::contracts::compute_diagnostic_semantic_hash(exp)
                .map_err(|e| StoreError::CorruptIndex(e.to_string()))?;
            let (exp_line, exp_col, exp_end_line, exp_end_col) = match &exp.location {
                DiagnosticLocation::Source { span, .. } => (
                    Some(i64::from(span.line())),
                    Some(i64::from(span.col())),
                    span.end_line().map(i64::from),
                    span.end_col().map(i64::from),
                ),
                DiagnosticLocation::Global { .. } => return Ok(false),
            };
            if ex.0 != exp.id.as_str()
                || ex.1 != exp.severity.as_str()
                || ex.2 != exp.reason_code.as_str()
                || ex.3 != exp.message_key
                || ex.4 != exp_params
                || ex.5.as_slice() != exp_hash.as_slice()
                || ex.6 != exp_line
                || ex.7 != exp_col
                || ex.8 != exp_end_line
                || ex.9 != exp_end_col
                || ex.10.as_deref() != exp.related_node_id.as_ref().map(|n| n.as_str())
            {
                return Ok(false);
            }
        }
    }

    Ok(true)
}

/// Exports a verified sidecar-free static snapshot via `VACUUM INTO` (`MASTER_SPEC.md` §7.2).
pub fn export_static_snapshot(
    db_path: &Path,
    out_path: &Path,
) -> Result<PublicSnapshotMeta, StoreError> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::create_dir_all(parent).map_err(|e| StoreError::Io(e.to_string()))?;
    }

    // Atomic no-clobber static export: refuse overwriting source DB, any existing destination
    // (including unreadable or concurrently created WAL DBs), or any path with WAL/SHM sidecars.
    if paths_refer_to_same_file(db_path, out_path) {
        return Err(StoreError::IncompatibleSchema(
            "export destination must differ from live source database".to_string(),
        ));
    }
    if has_wal_sidecars(out_path)? {
        return Err(StoreError::IncompatibleSchema(
            "export destination has existing WAL/SHM sidecars".to_string(),
        ));
    }
    match out_path.try_exists() {
        Ok(true) => {
            return Err(StoreError::IncompatibleSchema(
                "export destination already exists; refusing to overwrite".to_string(),
            ));
        }
        Ok(false) => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(StoreError::IndexInaccessible);
        }
        Err(e) => return Err(StoreError::Io(e.to_string())),
    }

    let tmp_path = create_exclusive_temp_file(parent, out_path)?;
    let mut cleanup = TempFileGuard::new(tmp_path.clone());

    // Execute VACUUM INTO from a read-only handle (without query_only, which blocks VACUUM INTO)
    // and close immediately.
    {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let src = Connection::open_with_flags(db_path, flags).map_err(map_sqlite_error)?;
        src.busy_timeout(READER_BUSY_TIMEOUT)
            .map_err(map_sqlite_error)?;
        src.execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(map_sqlite_error)?;
        match inspect_db_state(&src)? {
            DbState::Published(_) => {}
            DbState::Uninitialized | DbState::InitializedUnpublished { .. } => {
                return Err(StoreError::IndexMissing);
            }
            DbState::IncompatibleVersion(v) => {
                return Err(StoreError::IncompatibleSchema(format!(
                    "unsupported schema user_version {v}"
                )));
            }
            DbState::Inconsistent(msg) => return Err(StoreError::CorruptIndex(msg)),
        }
        let tmp_str = tmp_path
            .to_str()
            .ok_or_else(|| StoreError::Io("non-UTF-8 export temp path".to_string()))?;
        src.execute("VACUUM INTO ?1", [tmp_str])
            .map_err(map_sqlite_error)?;
    }

    // Reopen temp snapshot, switch to journal_mode=DELETE, verify integrity and canonical_digest.
    let public_meta = {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let tmp_conn = Connection::open_with_flags(&tmp_path, flags).map_err(map_sqlite_error)?;
        tmp_conn
            .busy_timeout(Duration::ZERO)
            .map_err(map_sqlite_error)?;

        let mode: String = tmp_conn
            .query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))
            .map_err(map_sqlite_error)?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(StoreError::IncompatibleSchema(format!(
                "exported snapshot journal_mode returned '{mode}' instead of 'delete'"
            )));
        }
        tmp_conn
            .execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(map_sqlite_error)?;

        let meta = match inspect_db_state(&tmp_conn)? {
            DbState::Published(m) => *m,
            DbState::Uninitialized | DbState::InitializedUnpublished { .. } => {
                return Err(StoreError::CorruptIndex(
                    "exported snapshot is unexpectedly unpublished".to_string(),
                ));
            }
            DbState::IncompatibleVersion(v) => {
                return Err(StoreError::IncompatibleSchema(format!(
                    "exported snapshot has unsupported user_version {v}"
                )));
            }
            DbState::Inconsistent(msg) => return Err(StoreError::CorruptIndex(msg)),
        };

        check_analysis_versions(&meta)?;

        let mut qc_stmt = tmp_conn
            .prepare("PRAGMA quick_check")
            .map_err(map_sqlite_error)?;
        let qc_rows: Vec<String> = qc_stmt
            .query_map([], |r| r.get(0))
            .map_err(map_sqlite_error)?
            .collect::<Result<_, _>>()
            .map_err(map_sqlite_error)?;
        if qc_rows.as_slice() != ["ok"] {
            return Err(StoreError::CorruptIndex(format!(
                "exported snapshot quick_check failed: {}",
                qc_rows.join("; ")
            )));
        }

        verify_foreign_keys(&tmp_conn)?;
        verify_di_exposes_match(&tmp_conn)?;

        let computed = compute_canonical_digest_with_versions(
            &tmp_conn,
            meta.extractor_version,
            meta.resolver_version,
            &meta.resolution_options_hash,
        )?;
        if computed != meta.identity.canonical_digest {
            return Err(StoreError::CorruptIndex(
                "exported snapshot canonical_digest mismatch".to_string(),
            ));
        }

        meta.to_public()
    };

    // Open with write access so Windows `FlushFileBuffers` succeeds (`GENERIC_WRITE` required),
    // fsync temp file, publish atomically with NO-CLOBBER semantics (`hard_link` fails atomically
    // with AlreadyExists if another writer created out_path concurrently), unlink temp name, and
    // fsync parent dir on Unix.
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(&tmp_path)
        .and_then(|f| f.sync_all())
        .map_err(|e| StoreError::Io(e.to_string()))?;
    publish_no_clobber(&tmp_path, out_path)?;
    cleanup.mark_committed();
    if let Err(e) = sync_parent_dir(parent) {
        return Err(StoreError::Io(format!(
            "destination was published, but parent directory fsync failed (outcome may not be durable): {e}"
        )));
    }

    Ok(public_meta)
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> std::io::Result<()> {
    File::open(parent).and_then(|d| d.sync_all())
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> std::io::Result<()> {
    // Non-Unix (Windows) cannot open directories via `File::open` without `FILE_FLAG_BACKUP_SEMANTICS`,
    // and `store` has zero `windows-sys` / `unsafe` dependencies per MASTER_SPEC §3.
    // Documented platform boundary: NTFS directory metadata durability is left to OS journaling.
    Ok(())
}

/// Atomically publishes `tmp_path` to `out_path` without overwriting any existing entry.
///
/// `std::fs::hard_link` maps to `link(2)` on Unix and `CreateHardLinkW` on Windows NTFS — both
/// fail atomically with `ErrorKind::AlreadyExists` if `out_path` already exists or is created
/// concurrently. Filesystems without hard-link support fail explicitly rather than falling back
/// to a racy overwrite.
fn publish_no_clobber(tmp_path: &Path, out_path: &Path) -> Result<(), StoreError> {
    match std::fs::hard_link(tmp_path, out_path) {
        Ok(()) => {
            // Remove temp directory entry; surface failure loudly instead of leaving an orphan link.
            std::fs::remove_file(tmp_path).map_err(|e| {
                StoreError::Io(format!(
                    "destination was published, but failed to remove temp link '{}': {e}",
                    tmp_path.display()
                ))
            })?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(
            StoreError::IncompatibleSchema(
                "export destination was created concurrently; refusing to overwrite".to_string(),
            ),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(StoreError::IndexInaccessible)
        }
        Err(e) => Err(StoreError::Io(e.to_string())),
    }
}

struct TempFileGuard {
    path: PathBuf,
    committed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }

    fn mark_committed(&mut self) {
        self.committed = true;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let _ = std::fs::remove_file(&self.path);
        for ext in ["-wal", "-shm", "-journal"] {
            let mut side = self.path.as_os_str().to_os_string();
            side.push(ext);
            let _ = std::fs::remove_file(side);
        }
    }
}

fn create_exclusive_temp_file(parent: &Path, out_path: &Path) -> Result<PathBuf, StoreError> {
    let stem = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot.db");
    let pid = std::process::id();
    for attempt in 0u32..64 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(".{stem}.{pid}.{nanos}.{attempt}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(_file) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(StoreError::Io(e.to_string())),
        }
    }
    Err(StoreError::Io(
        "failed to create unique export temp file after 64 attempts".to_string(),
    ))
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn has_wal_sidecars(path: &Path) -> Result<bool, StoreError> {
    let s = path.as_os_str();
    for ext in ["-wal", "-shm"] {
        let mut side = s.to_os_string();
        side.push(ext);
        match Path::new(&side).try_exists() {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(StoreError::IndexInaccessible);
            }
            Err(e) => return Err(StoreError::Io(e.to_string())),
        }
    }
    Ok(false)
}

fn parse_severity(s: &str) -> Result<DiagnosticSeverity, StoreError> {
    match s {
        "error" => Ok(DiagnosticSeverity::Error),
        "warning" => Ok(DiagnosticSeverity::Warning),
        "info" => Ok(DiagnosticSeverity::Info),
        _ => Err(StoreError::CorruptIndex(format!(
            "unknown diagnostic severity '{s}'"
        ))),
    }
}

fn parse_reason_code(s: &str) -> Result<ReasonCode, StoreError> {
    ReasonCode::ALL
        .iter()
        .copied()
        .find(|r| r.as_str() == s)
        .ok_or_else(|| StoreError::CorruptIndex(format!("unknown reason_code '{s}'")))
}

/// Formats `SystemTime` as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) without extra crates.
fn format_utc_iso8601(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}
