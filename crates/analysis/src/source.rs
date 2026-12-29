//! Pure repository path, sanitized declared literal, source buffer, and inventory types (zero filesystem I/O).

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::contracts::ParserKind;

/// Validation error for [`RepoPath`] and [`SafeRelativeLiteral`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RepoPathError {
    #[error("repo path must not contain control characters")]
    ControlChar,
    #[error("repo path must use '/' separators, not '\\'")]
    ContainsBackslash,
    #[error("repo path must not be absolute (leading '/')")]
    LeadingSlash,
    #[error("repo path must not have a trailing '/'")]
    TrailingSlash,
    #[error("repo path must not contain ':' (Windows drive prefix or alternate data stream)")]
    ContainsColon,
    #[error("repo path must not contain Windows reserved device name")]
    ReservedDeviceName,
    #[error("repo path must not contain empty segments")]
    EmptySegment,
    #[error("repo path must not contain '.' segments")]
    CurrentDirSegment,
    #[error("repo path must not contain '..' segments")]
    ParentDirSegment,
    #[error("expected a non-empty repo-relative path")]
    EmptyPath,
}

/// Validated repository-relative POSIX raw UTF-8 path (per `MASTER_SPEC.md` §5.2).
///
/// The empty string `""` represents the repository root (used by `project_dir`).
/// Non-empty paths reject leading/trailing `/`, `//`, `.`, `..`, `\`, and control chars.
/// Windows-specific restrictions (drive prefixes, `:`, reserved device names) live in
/// [`RepoPath::validate_windows_safe`] so valid POSIX repositories remain indexable on Unix.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RepoPath(String);

impl RepoPath {
    /// Returns the canonical repository-root path (`""`).
    pub fn root() -> Self {
        Self(String::new())
    }

    /// Validates a repository-relative POSIX path, allowing `""` for the repository root.
    pub fn new(raw: impl Into<String>) -> Result<Self, RepoPathError> {
        let s = raw.into();
        validate_repo_path(&s)?;
        Ok(Self(s))
    }

    /// Validates a non-empty repository-relative POSIX path (for files and non-root entries).
    pub fn new_non_empty(raw: impl Into<String>) -> Result<Self, RepoPathError> {
        let s = raw.into();
        if s.is_empty() {
            return Err(RepoPathError::EmptyPath);
        }
        validate_repo_path(&s)?;
        Ok(Self(s))
    }

    /// Additional cross-platform check applied strictly at Windows filesystem boundaries.
    pub fn validate_windows_safe(&self) -> Result<(), RepoPathError> {
        for seg in self.segments() {
            if seg.contains(':') {
                return Err(RepoPathError::ContainsColon);
            }
            let stem = seg.split('.').next().unwrap_or(seg);
            let upper = stem.to_ascii_uppercase();
            if matches!(
                upper.as_str(),
                "CON"
                    | "PRN"
                    | "AUX"
                    | "NUL"
                    | "COM1"
                    | "COM2"
                    | "COM3"
                    | "COM4"
                    | "COM5"
                    | "COM6"
                    | "COM7"
                    | "COM8"
                    | "COM9"
                    | "LPT1"
                    | "LPT2"
                    | "LPT3"
                    | "LPT4"
                    | "LPT5"
                    | "LPT6"
                    | "LPT7"
                    | "LPT8"
                    | "LPT9"
            ) {
                return Err(RepoPathError::ReservedDeviceName);
            }
        }
        Ok(())
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }

    pub fn parent(&self) -> Option<Self> {
        if self.0.is_empty() {
            return None;
        }
        match self.0.rfind('/') {
            Some(idx) => Some(Self(self.0[..idx].to_string())),
            None => Some(Self::root()),
        }
    }

    pub fn file_name(&self) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        match self.0.rfind('/') {
            Some(idx) => Some(&self.0[idx + 1..]),
            None => Some(&self.0),
        }
    }

    pub fn join_segment(&self, segment: &str) -> Result<Self, RepoPathError> {
        if segment.is_empty() || segment.contains('/') {
            return Err(RepoPathError::EmptySegment);
        }
        validate_posix_segment(segment)?;
        if self.0.is_empty() {
            Self::new_non_empty(segment)
        } else {
            Self::new_non_empty(format!("{}/{}", self.0, segment))
        }
    }

    pub fn segments(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.0.split('/').filter(|s| !s.is_empty())
    }
}

fn validate_posix_segment(seg: &str) -> Result<(), RepoPathError> {
    if seg.is_empty() {
        return Err(RepoPathError::EmptySegment);
    }
    if seg.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(RepoPathError::ControlChar);
    }
    if seg.contains('\\') {
        return Err(RepoPathError::ContainsBackslash);
    }
    if seg == "." {
        return Err(RepoPathError::CurrentDirSegment);
    }
    if seg == ".." {
        return Err(RepoPathError::ParentDirSegment);
    }
    Ok(())
}

fn validate_repo_path(s: &str) -> Result<(), RepoPathError> {
    if s.is_empty() {
        return Ok(());
    }
    if s.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return Err(RepoPathError::ControlChar);
    }
    if s.contains('\\') {
        return Err(RepoPathError::ContainsBackslash);
    }
    if s.starts_with('/') {
        return Err(RepoPathError::LeadingSlash);
    }
    if s.ends_with('/') {
        return Err(RepoPathError::TrailingSlash);
    }
    for seg in s.split('/') {
        validate_posix_segment(seg)?;
    }
    Ok(())
}

impl TryFrom<String> for RepoPath {
    type Error = RepoPathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<RepoPath> for String {
    fn from(value: RepoPath) -> Self {
        value.0
    }
}

impl AsRef<str> for RepoPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated relative path literal safe to persist in `files.facts_blob` for incremental replay.
///
/// Permits `..` and `.` and trailing `/` (needed to replay declarations like `../build-plugin`
/// against real symlinked directory stacks), while rejecting empty strings, leading `/`,
/// backslashes, control chars, and Windows drive prefixes.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SafeRelativeLiteral(String);

impl SafeRelativeLiteral {
    pub fn new(raw: impl Into<String>) -> Result<Self, RepoPathError> {
        let s = raw.into();
        if s.is_empty() {
            return Err(RepoPathError::EmptyPath);
        }
        if s.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err(RepoPathError::ControlChar);
        }
        if s.contains('\\') {
            return Err(RepoPathError::ContainsBackslash);
        }
        if s.starts_with('/') {
            return Err(RepoPathError::LeadingSlash);
        }
        let b = s.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return Err(RepoPathError::ContainsColon);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn literal_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_bytes()).into()
    }
}

impl TryFrom<String> for SafeRelativeLiteral {
    type Error = RepoPathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SafeRelativeLiteral> for String {
    fn from(value: SafeRelativeLiteral) -> Self {
        value.0
    }
}

/// Clean-room persistable representation of a source-declared path literal.
///
/// Intrinsically invalid or absolute declarations (e.g. `includeBuild("/home/alice/private")`)
/// collapse to [`DeclaredLiteral::InvalidOrAbsolute`] at extraction time so zero unsafe host text
/// can ever enter `files.facts_blob`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum DeclaredLiteral {
    Relative(SafeRelativeLiteral),
    InvalidOrAbsolute { literal_sha256: [u8; 32] },
}

impl DeclaredLiteral {
    /// Classifies a raw source literal safely at extraction time (never stores unsafe raw text).
    pub fn from_source_literal(raw: &str) -> Self {
        match SafeRelativeLiteral::new(raw) {
            Ok(rel) => Self::Relative(rel),
            Err(_) => Self::InvalidOrAbsolute {
                literal_sha256: Sha256::digest(raw.as_bytes()).into(),
            },
        }
    }

    pub fn literal_sha256(&self) -> [u8; 32] {
        match self {
            Self::Relative(rel) => rel.literal_sha256(),
            Self::InvalidOrAbsolute { literal_sha256 } => *literal_sha256,
        }
    }
}

/// Kind of source-declared path reference resolved during two-pass inventory finalization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclaredPathKind {
    BuildInclusion,
    CatalogFile,
    /// Sole kind allowed to override the default `build/` discovery exclude.
    RoomSchemaDir,
    ManifestSrcFile,
}

impl DeclaredPathKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuildInclusion => "build_inclusion",
            Self::CatalogFile => "catalog_file",
            Self::RoomSchemaDir => "room_schema_dir",
            Self::ManifestSrcFile => "manifest_src_file",
        }
    }
}

/// Persistable, sanitized source-declared path reference relative to `base`'s owning directory.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DeclaredPathRef {
    pub base: RepoPath,
    pub literal: DeclaredLiteral,
    pub kind: DeclaredPathKind,
}

impl DeclaredPathRef {
    pub fn from_raw_literal(base: RepoPath, raw_literal: &str, kind: DeclaredPathKind) -> Self {
        Self {
            base,
            literal: DeclaredLiteral::from_source_literal(raw_literal),
            kind,
        }
    }

    pub fn literal_sha256(&self) -> [u8; 32] {
        self.literal.literal_sha256()
    }
}

/// Borrowed source file contents passed from caller-owned I/O into pure `analysis`.
#[derive(Clone, Copy, Debug)]
pub struct SourceFile<'a> {
    pub path: &'a RepoPath,
    pub bytes: &'a [u8],
}

impl<'a> SourceFile<'a> {
    pub fn sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.bytes);
        hasher.finalize().into()
    }

    pub fn decode_utf8(&self) -> Result<&'a str, std::str::Utf8Error> {
        std::str::from_utf8(self.bytes)
    }
}

/// Filesystem resolution outcome captured in `RepoInventory` without exposing host paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionOutcome {
    RegularFile,
    Directory,
    SymlinkInRepo,
    SymlinkOutsideRepo,
    SymlinkBroken,
    SymlinkCycle,
    Missing,
}

impl ResolutionOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegularFile => "regular_file",
            Self::Directory => "directory",
            Self::SymlinkInRepo => "symlink_in_repo",
            Self::SymlinkOutsideRepo => "symlink_outside_repo",
            Self::SymlinkBroken => "symlink_broken",
            Self::SymlinkCycle => "symlink_cycle",
            Self::Missing => "missing",
        }
    }
}

/// Target kind of a resolved filesystem entry (preserved so symlinked files and directories stay distinct).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedTargetKind {
    File,
    Directory,
    NonRegular,
}

impl ResolvedTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::NonRegular => "non_regular",
        }
    }
}

/// Resolution outcome for a [`DeclaredPathRef`], distinguishing authorization, wrong target kind,
/// and escaping literals from `Missing`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "outcome", rename_all = "snake_case")]
pub enum DeclaredResolutionOutcome {
    Resolved(ResolutionOutcome),
    WrongTargetKind(ResolvedTargetKind),
    InvalidOrEscaping,
    OutOfScope,
}

/// Clean-room resolution record for a [`DeclaredPathRef`] (never stores raw escaping literals).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DeclaredPathResolution {
    pub base: RepoPath,
    pub kind: DeclaredPathKind,
    pub literal_sha256: [u8; 32],
    pub resolved_path: Option<RepoPath>,
    /// Preserved for `RegularFile | Directory | SymlinkInRepo` so dir-vs-file symlink swaps are detected.
    pub target_kind: Option<ResolvedTargetKind>,
    pub outcome: DeclaredResolutionOutcome,
}

/// Discovered file entry with content hash captured by the caller.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DiscoveredFile {
    pub path: RepoPath,
    pub parser_kind: ParserKind,
    pub content_sha256: [u8; 32],
    pub byte_len: u64,
}

/// Recorded resolution entry for a logical repo-relative path (capturing symlink topology).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PathResolutionEntry {
    pub logical_path: RepoPath,
    pub resolved_path: Option<RepoPath>,
    pub outcome: ResolutionOutcome,
}

/// Complete sorted repository inventory snapshot captured during planning.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RepoInventory {
    pub files: Vec<DiscoveredFile>,
    pub resolutions: Vec<PathResolutionEntry>,
    pub declared_resolutions: Vec<DeclaredPathResolution>,
    /// Validated in-repo Room schema directories replayed during `verify_unchanged`.
    pub room_schema_roots: Vec<RepoPath>,
    pub referenced_missing_paths: Vec<RepoPath>,
}

impl RepoInventory {
    pub fn empty() -> Self {
        Self {
            files: Vec::new(),
            resolutions: Vec::new(),
            declared_resolutions: Vec::new(),
            room_schema_roots: Vec::new(),
            referenced_missing_paths: Vec::new(),
        }
    }
}
