//! Shared application error, configuration, and freshness types.

use std::path::PathBuf;

use analysis::contracts::GradleSettingsConfig;
use serde::{Deserialize, Serialize};
use store::StoreError;
use store::query::QueryError;

use crate::source::SourceIoError;

/// Shared application-level error type across CLI, indexer, projections, and MCP frontends.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error(transparent)]
    Analysis(#[from] analysis::contracts::AnalysisError),
    #[error(transparent)]
    SourceIo(#[from] SourceIoError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Query(#[from] QueryError),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexOptions {
    pub repo_root: PathBuf,
    pub db_path: Option<PathBuf>,
    pub full: bool,
    pub gradle_settings: GradleSettingsConfig,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreshnessOptions {
    pub verify: bool,
    pub timeout_ms: u64,
}

impl FreshnessOptions {
    pub const DEFAULT_QUICK_TIMEOUT_MS: u64 = 250;
    pub const DEFAULT_VERIFY_TIMEOUT_MS: u64 = 15_000;

    pub const fn for_verify(verify: bool) -> Self {
        Self {
            verify,
            timeout_ms: if verify {
                Self::DEFAULT_VERIFY_TIMEOUT_MS
            } else {
                Self::DEFAULT_QUICK_TIMEOUT_MS
            },
        }
    }
}

impl Default for FreshnessOptions {
    fn default() -> Self {
        Self::for_verify(false)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessState {
    Fresh,
    Stale,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Freshness {
    pub state: FreshnessState,
    pub check: String,
    pub checked_started_at: String,
    pub checked_finished_at: String,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiffOptions {
    pub base_db: PathBuf,
    pub head_db: PathBuf,
    pub allow_different_project: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DoctorOptions {
    pub repo_root: Option<PathBuf>,
    pub db_path: Option<PathBuf>,
    pub verify: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExtractorKind {
    Modules,
    RoomSchema,
    Di,
    Manifest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractorView {
    Di,
    Graph,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionsEmitOptions {
    pub extractor: ExtractorKind,
    pub view: Option<ExtractorView>,
    pub contract: u32,
    pub completeness: Option<String>,
    pub projections_stdin: bool,
    pub repo_root: Option<PathBuf>,
    pub out_path: Option<PathBuf>,
    pub gradle_settings: GradleSettingsConfig,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpServeOptions {
    pub repo_root: PathBuf,
    pub db_path: Option<PathBuf>,
}

/// Computes the default per-user cache DB path keyed by SHA-256 of `canonical_analysis_root`.
///
/// Never uses `HEAD` or `--git-common-dir`.
pub fn default_db_path(canonical_analysis_root: &str) -> Result<PathBuf, AppError> {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(canonical_analysis_root.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    let base = cache_base_dir()
        .ok_or_else(|| AppError::Unsupported("unable to resolve per-user cache directory".into()))?;
    Ok(base.join("android-graph").join(hex).join("graph.db"))
}

fn abs_env_dir(name: &str) -> Option<PathBuf> {
    let val = std::env::var_os(name)?;
    if val.is_empty() {
        return None;
    }
    let path = PathBuf::from(val);
    path.is_absolute().then_some(path)
}

fn cache_base_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        abs_env_dir("HOME").map(|h| h.join("Library").join("Caches"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = abs_env_dir("XDG_CACHE_HOME") {
            return Some(xdg);
        }
        abs_env_dir("HOME").map(|h| h.join(".cache"))
    }
    #[cfg(windows)]
    {
        abs_env_dir("LOCALAPPDATA")
    }
}
