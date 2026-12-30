//! Canonical SQLite storage, codec, lowering, digest, diff, and read-only query engine.

mod codec;
pub mod diff;
mod digest;
pub mod index;
mod lower;
pub mod query;
mod schema;

use std::collections::BTreeMap;

use analysis::contracts::{ConfigAssumption, DomainKind, DomainOutput, IntrinsicFile};
use analysis::source::RepoPath;
use serde::{Deserialize, Serialize};

/// Unique identity of a published SQLite graph snapshot.
///
/// `db_instance_id` is generated via SQLite `lower(hex(randomblob(16)))` on initialization
/// and excluded from `canonical_digest`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotIdentity {
    pub db_instance_id: String,
    pub write_generation: u64,
    pub canonical_digest: [u8; 32],
}

/// Privacy-safe snapshot metadata safe for MCP wire serialization (omits `canonical_analysis_root`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublicSnapshotMeta {
    pub identity: SnapshotIdentity,
    pub extractor_version: u32,
    pub resolver_version: u32,
    pub query_semantics_version: u32,
    pub resolution_options_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_config_hash: Option<[u8; 32]>,
    pub root_project_name: Option<String>,
    pub settings_path_from_repo: Option<RepoPath>,
    pub input_manifest_digest: [u8; 32],
    pub git_commit: Option<String>,
    pub git_dirty: Option<bool>,
    pub indexed_at: String,
}

/// Internal/CLI snapshot metadata captured inside a single read transaction.
///
/// Intentionally does NOT derive `Serialize` so `canonical_analysis_root` cannot be emitted
/// accidentally into MCP JSON responses; convert via [`SnapshotMeta::to_public`] at wire boundaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotMeta {
    pub identity: SnapshotIdentity,
    pub extractor_version: u32,
    pub resolver_version: u32,
    pub query_semantics_version: u32,
    pub resolution_options_hash: [u8; 32],
    pub repo_config_hash: Option<[u8; 32]>,
    pub config_assumptions: Vec<ConfigAssumption>,
    pub canonical_analysis_root: String,
    pub root_project_name: Option<String>,
    pub settings_path_from_repo: Option<RepoPath>,
    pub input_manifest_digest: [u8; 32],
    pub git_commit: Option<String>,
    pub git_dirty: Option<bool>,
    pub indexed_at: String,
}

impl SnapshotMeta {
    pub fn to_public(&self) -> PublicSnapshotMeta {
        PublicSnapshotMeta {
            identity: self.identity.clone(),
            extractor_version: self.extractor_version,
            resolver_version: self.resolver_version,
            query_semantics_version: self.query_semantics_version,
            resolution_options_hash: self.resolution_options_hash,
            repo_config_hash: self.repo_config_hash,
            root_project_name: self.root_project_name.clone(),
            settings_path_from_repo: self.settings_path_from_repo.clone(),
            input_manifest_digest: self.input_manifest_digest,
            git_commit: self.git_commit.clone(),
            git_dirty: self.git_dirty,
            indexed_at: self.indexed_at.clone(),
        }
    }
}

/// Prior committed snapshot loaded outside the write lock for incremental planning.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BaselineSnapshot {
    pub identity: SnapshotIdentity,
    pub canonical_analysis_root: String,
    pub resolution_options_hash: [u8; 32],
    pub domain_digests: BTreeMap<DomainKind, [u8; 32]>,
    pub cached_files: BTreeMap<RepoPath, IntrinsicFile>,
}

/// Atomic publication plan handed to [`index::publish`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationPlan {
    /// `None` requires the DB to have no committed graph generation (Uninitialized or Initialized-unpublished).
    pub baseline: Option<SnapshotIdentity>,
    pub canonical_analysis_root: String,
    pub resolution_options_hash: [u8; 32],
    pub repo_config_hash: Option<[u8; 32]>,
    pub config_assumptions: Vec<ConfigAssumption>,
    pub input_manifest_digest: [u8; 32],
    pub root_project_name: Option<String>,
    pub settings_path: Option<RepoPath>,
    pub git_commit: Option<String>,
    pub git_dirty: Option<bool>,
    pub upserted_files: Vec<IntrinsicFile>,
    pub removed_files: Vec<RepoPath>,
    pub affected_domains: Vec<DomainOutput>,
}

/// Receipt returned after [`index::publish`] commits (or confirms a true no-op).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublishReceipt {
    pub identity: SnapshotIdentity,
    pub is_noop: bool,
    pub upserted_files: usize,
    pub removed_files: usize,
    pub affected_domains: Vec<DomainKind>,
}

/// Errors produced by write, export, codec, and diff store operations.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum StoreError {
    #[error("index database is missing or unpublished")]
    IndexMissing,
    #[error("index database is locked by another writer")]
    IndexBusy,
    #[error("index database or WAL sidecars are inaccessible")]
    IndexInaccessible,
    #[error("index schema is incompatible: {0}")]
    IncompatibleSchema(String),
    #[error("index analysis version is incompatible: {0}")]
    IncompatibleAnalysisVersion(String),
    #[error("index canonical_analysis_root does not match expected repository root")]
    RootMismatch,
    #[error("baseline snapshot identity no longer matches committed generation")]
    GenerationConflict,
    #[error("input files changed during publication verification")]
    ConcurrentMutation,
    #[error("index database is corrupt or inconsistent: {0}")]
    CorruptIndex(String),
    #[error("foreign key verification failed: {0}")]
    ForeignKeyViolation(String),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("SQLite error: {0}")]
    Sqlite(String),
}

#[cfg(test)]
mod tests;
