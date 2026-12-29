//! Source spans, compact delta-based line indexing, knowledge levels, reason codes, and diagnostics.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::id::{DiagnosticId, NodeId};
use crate::source::RepoPath;

const UTF8_BOM: &str = "\u{FEFF}";

/// Compact cumulative delta entry for a single multi-byte UTF-8 scalar on a line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MultiByteDelta {
    /// Start byte offset (relative to full source) of this multi-byte scalar.
    start: usize,
    /// Exclusive end byte offset of this multi-byte scalar.
    end: usize,
    /// Cumulative `(bytes - chars)` excess across all multi-byte scalars up to and including this one.
    cumulative_excess: usize,
}

/// Self-contained map from UTF-8 byte offsets to 1-indexed `(line, col)` Unicode scalar positions.
///
/// - Leading UTF-8 BOM (`\u{FEFF}`) maps byte `0` and `bom_len` to `(1, 1)`; interior BOM bytes return `None`.
/// - `\r\n`, `\n`, and bare `\r` each advance `line` by 1 and reset `col` to 1.
/// - Offsets pointing to the LF byte inside `\r\n` return the column immediately after `\r`
///   consistently on both ASCII and Unicode lines.
/// - Stores delta entries ONLY for multi-byte UTF-8 characters (a 64 MiB ASCII line with 1 emoji
///   uses a single 24-byte entry, never per-character checkpoints).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LineIndex {
    bom_len: usize,
    raw_len: usize,
    /// Byte offset where each 1-indexed line begins.
    line_starts: Vec<usize>,
    /// Populated ONLY for lines containing multi-byte UTF-8 characters.
    non_ascii_deltas: BTreeMap<usize, Vec<MultiByteDelta>>,
}

impl LineIndex {
    pub fn new(source: &str) -> Self {
        let bom_len = if source.starts_with(UTF8_BOM) {
            UTF8_BOM.len()
        } else {
            0
        };
        let bytes = source.as_bytes();
        let mut line_starts = vec![bom_len];
        let mut i = bom_len;
        while i < bytes.len() {
            match bytes[i] {
                b'\r' => {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                    line_starts.push(i);
                }
                b'\n' => {
                    i += 1;
                    line_starts.push(i);
                }
                _ => {
                    i += 1;
                }
            }
        }

        let mut non_ascii_deltas = BTreeMap::new();
        for line_idx in 0..line_starts.len() {
            let start = line_starts[line_idx];
            let end = line_starts
                .get(line_idx + 1)
                .copied()
                .unwrap_or(bytes.len());
            let slice = &source[start..end];
            if !slice.is_ascii() {
                let mut deltas = Vec::new();
                let mut cumulative_excess = 0usize;
                for (rel_byte, ch) in slice.char_indices() {
                    let len = ch.len_utf8();
                    if len > 1 {
                        cumulative_excess += len - 1;
                        let abs_start = start + rel_byte;
                        deltas.push(MultiByteDelta {
                            start: abs_start,
                            end: abs_start + len,
                            cumulative_excess,
                        });
                    }
                }
                non_ascii_deltas.insert(line_idx, deltas);
            }
        }

        Self {
            bom_len,
            raw_len: source.len(),
            line_starts,
            non_ascii_deltas,
        }
    }

    pub fn bom_len(&self) -> usize {
        self.bom_len
    }

    pub fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    /// Converts a UTF-8 byte offset within the indexed source to a 1-indexed `(line, col)` scalar position.
    ///
    /// Time complexity: `O(log lines + log multibyte_chars_on_line)`.
    /// Returns `None` for out-of-bounds offsets or interior bytes of a multi-byte UTF-8 sequence (including BOM).
    pub fn position(&self, byte_offset: usize) -> Option<(u32, u32)> {
        if byte_offset > self.raw_len {
            return None;
        }
        if byte_offset == 0 || byte_offset == self.bom_len {
            return Some((1, 1));
        }
        if byte_offset < self.bom_len {
            return None;
        }
        let line_idx = match self.line_starts.binary_search(&byte_offset) {
            Ok(idx) => idx,
            Err(idx) => idx - 1,
        };
        let start = self.line_starts[line_idx];
        let excess = if let Some(deltas) = self.non_ascii_deltas.get(&line_idx) {
            match deltas.binary_search_by_key(&byte_offset, |d| d.start) {
                Ok(0) => 0,
                Ok(idx) => deltas[idx - 1].cumulative_excess,
                Err(0) => 0,
                Err(idx) => {
                    let prev = deltas[idx - 1];
                    if byte_offset < prev.end {
                        // Interior byte of a multi-byte UTF-8 sequence.
                        return None;
                    }
                    prev.cumulative_excess
                }
            }
        } else {
            0
        };
        let line = u32::try_from(line_idx + 1).ok()?;
        let col = u32::try_from((byte_offset - start) - excess + 1).ok()?;
        Some((line, col))
    }

    /// Builds a validated exclusive-end [`Span`] from UTF-8 byte offsets `[start_byte, end_byte)`.
    pub fn span(&self, start_byte: usize, end_byte: usize) -> Option<Span> {
        if start_byte > end_byte {
            return None;
        }
        let (line, col) = self.position(start_byte)?;
        let (end_line, end_col) = self.position(end_byte)?;
        Span::new(line, col, Some(end_line), Some(end_col)).ok()
    }
}

/// 1-indexed Unicode scalar span with optional exclusive end position.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(try_from = "SpanRaw", into = "SpanRaw")]
pub struct Span {
    line: u32,
    col: u32,
    end_line: Option<u32>,
    end_col: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct SpanRaw {
    line: u32,
    col: u32,
    end_line: Option<u32>,
    end_col: Option<u32>,
}

/// Validation error for [`Span`].
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SpanError {
    #[error("span line and col must be >= 1")]
    ZeroCoordinate,
    #[error("span end_line and end_col must both be present or both absent")]
    PartialEnd,
    #[error("span end must not precede start")]
    ReversedEnd,
}

impl Span {
    pub fn new(
        line: u32,
        col: u32,
        end_line: Option<u32>,
        end_col: Option<u32>,
    ) -> Result<Self, SpanError> {
        if line < 1 || col < 1 {
            return Err(SpanError::ZeroCoordinate);
        }
        match (end_line, end_col) {
            (None, None) => Ok(Self {
                line,
                col,
                end_line: None,
                end_col: None,
            }),
            (Some(el), Some(ec)) => {
                if el < 1 || ec < 1 {
                    return Err(SpanError::ZeroCoordinate);
                }
                if el < line || (el == line && ec < col) {
                    return Err(SpanError::ReversedEnd);
                }
                Ok(Self {
                    line,
                    col,
                    end_line: Some(el),
                    end_col: Some(ec),
                })
            }
            _ => Err(SpanError::PartialEnd),
        }
    }

    pub fn point(line: u32, col: u32) -> Result<Self, SpanError> {
        Self::new(line, col, None, None)
    }

    pub fn line(&self) -> u32 {
        self.line
    }

    pub fn col(&self) -> u32 {
        self.col
    }

    pub fn end_line(&self) -> Option<u32> {
        self.end_line
    }

    pub fn end_col(&self) -> Option<u32> {
        self.end_col
    }
}

impl TryFrom<SpanRaw> for Span {
    type Error = SpanError;

    fn try_from(raw: SpanRaw) -> Result<Self, Self::Error> {
        Self::new(raw.line, raw.col, raw.end_line, raw.end_col)
    }
}

impl From<Span> for SpanRaw {
    fn from(s: Span) -> Self {
        Self {
            line: s.line,
            col: s.col,
            end_line: s.end_line,
            end_col: s.end_col,
        }
    }
}

/// Source-backed provenance anchor for a node or edge claim.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct Evidence {
    pub path: RepoPath,
    pub span: Span,
    pub snippet_role: String,
}

impl Evidence {
    /// Key matching SQLite's `PRIMARY KEY (owner_id, file_id, line, col, snippet_role)`.
    pub fn sqlite_pk_key(&self) -> (&str, u32, u32, &str) {
        (
            self.path.as_str(),
            self.span.line(),
            self.span.col(),
            self.snippet_role.as_str(),
        )
    }
}

/// Internal 4-state knowledge classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Knowledge {
    Declared,
    Derived,
    Heuristic,
    Unresolved,
}

impl Knowledge {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Derived => "derived",
            Self::Heuristic => "heuristic",
            Self::Unresolved => "unresolved",
        }
    }

    pub const fn mcp_confidence(self) -> &'static str {
        match self {
            Self::Declared | Self::Derived => "exact",
            Self::Heuristic => "heuristic",
            Self::Unresolved => "unresolved",
        }
    }

    pub const fn projections_confidence(self) -> &'static str {
        match self {
            Self::Declared => "authoritative",
            Self::Derived => "derived",
            Self::Heuristic | Self::Unresolved => "inferred",
        }
    }

    pub const fn requires_reason_code(self) -> bool {
        matches!(self, Self::Heuristic | Self::Unresolved)
    }
}

/// Closed set of 22 uncertainty/diagnostic reason codes.
///
/// `store::schema` generates SQLite `CHECK` constraints directly from [`ReasonCode::ALL`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    UnsupportedExpression,
    UnsupportedDsl,
    UnknownConfiguration,
    UnresolvedSymbol,
    MissingCatalogEntry,
    ConditionalSubstitution,
    ConditionalBranch,
    ConditionalRegistration,
    ConventionPluginPartial,
    AmbiguousBinding,
    DuplicateDeclaration,
    ConflictingRoomExport,
    MissingRoomSchema,
    PlaceholderUnresolved,
    ExternalBuildUnavailable,
    MalformedInput,
    UnsupportedFormatVersion,
    PathOutsideRepo,
    SourceDecodeError,
    SymlinkError,
    VariantApplicabilityUnknown,
    DynamicContextMutation,
}

impl ReasonCode {
    pub const ALL: &'static [ReasonCode] = &[
        Self::UnsupportedExpression,
        Self::UnsupportedDsl,
        Self::UnknownConfiguration,
        Self::UnresolvedSymbol,
        Self::MissingCatalogEntry,
        Self::ConditionalSubstitution,
        Self::ConditionalBranch,
        Self::ConditionalRegistration,
        Self::ConventionPluginPartial,
        Self::AmbiguousBinding,
        Self::DuplicateDeclaration,
        Self::ConflictingRoomExport,
        Self::MissingRoomSchema,
        Self::PlaceholderUnresolved,
        Self::ExternalBuildUnavailable,
        Self::MalformedInput,
        Self::UnsupportedFormatVersion,
        Self::PathOutsideRepo,
        Self::SourceDecodeError,
        Self::SymlinkError,
        Self::VariantApplicabilityUnknown,
        Self::DynamicContextMutation,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedExpression => "UNSUPPORTED_EXPRESSION",
            Self::UnsupportedDsl => "UNSUPPORTED_DSL",
            Self::UnknownConfiguration => "UNKNOWN_CONFIGURATION",
            Self::UnresolvedSymbol => "UNRESOLVED_SYMBOL",
            Self::MissingCatalogEntry => "MISSING_CATALOG_ENTRY",
            Self::ConditionalSubstitution => "CONDITIONAL_SUBSTITUTION",
            Self::ConditionalBranch => "CONDITIONAL_BRANCH",
            Self::ConditionalRegistration => "CONDITIONAL_REGISTRATION",
            Self::ConventionPluginPartial => "CONVENTION_PLUGIN_PARTIAL",
            Self::AmbiguousBinding => "AMBIGUOUS_BINDING",
            Self::DuplicateDeclaration => "DUPLICATE_DECLARATION",
            Self::ConflictingRoomExport => "CONFLICTING_ROOM_EXPORT",
            Self::MissingRoomSchema => "MISSING_ROOM_SCHEMA",
            Self::PlaceholderUnresolved => "PLACEHOLDER_UNRESOLVED",
            Self::ExternalBuildUnavailable => "EXTERNAL_BUILD_UNAVAILABLE",
            Self::MalformedInput => "MALFORMED_INPUT",
            Self::UnsupportedFormatVersion => "UNSUPPORTED_FORMAT_VERSION",
            Self::PathOutsideRepo => "PATH_OUTSIDE_REPO",
            Self::SourceDecodeError => "SOURCE_DECODE_ERROR",
            Self::SymlinkError => "SYMLINK_ERROR",
            Self::VariantApplicabilityUnknown => "VARIANT_APPLICABILITY_UNKNOWN",
            Self::DynamicContextMutation => "DYNAMIC_CONTEXT_MUTATION",
        }
    }

    pub fn sql_check_list() -> String {
        Self::ALL
            .iter()
            .map(|c| format!("'{}'", c.as_str()))
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Diagnostic ownership domain matching SQLite `diagnostics.domain`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticScope {
    Gradle,
    Room,
    Manifest,
    Di,
    File,
}

impl DiagnosticScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gradle => "gradle",
            Self::Room => "room",
            Self::Manifest => "manifest",
            Self::Di => "di",
            Self::File => "file",
        }
    }
}

/// Diagnostic severity matching SQLite `diagnostics.severity`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl DiagnosticSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

/// Closed allowlist of graph-wide diagnostics and synthetic global unresolved nodes permitted to omit file location.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalDiagnosticKind {
    MissingRootSettings,
    NoRoomSchemaExports,
    ExternalBuildUnavailable,
    CoverageGapJavaDiBindings,
    CoverageGapJavaDiConsumers,
    CoverageGapKoinDelegatedInjection,
    CoverageGapKoinComposeInjection,
    CoverageGapBuildSrc,
    IncompleteDomainCoverage,
}

impl GlobalDiagnosticKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingRootSettings => "missing_root_settings",
            Self::NoRoomSchemaExports => "no_room_schema_exports",
            Self::ExternalBuildUnavailable => "external_build_unavailable",
            Self::CoverageGapJavaDiBindings => "coverage_gap_java_di_bindings",
            Self::CoverageGapJavaDiConsumers => "coverage_gap_java_di_consumers",
            Self::CoverageGapKoinDelegatedInjection => "coverage_gap_koin_delegated_injection",
            Self::CoverageGapKoinComposeInjection => "coverage_gap_koin_compose_injection",
            Self::CoverageGapBuildSrc => "coverage_gap_build_src",
            Self::IncompleteDomainCoverage => "incomplete_domain_coverage",
        }
    }
}

/// Diagnostic location enforcing either complete `(path, span)` or an allowlisted global kind.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DiagnosticLocation {
    Source { path: RepoPath, span: Span },
    Global { global_kind: GlobalDiagnosticKind },
}

/// Deterministic, float-free JSON value for sanitized diagnostic parameters.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DiagnosticValue {
    Null,
    Bool(bool),
    Int(i64),
    String(String),
    Array(Vec<DiagnosticValue>),
    Object(BTreeMap<String, DiagnosticValue>),
}

/// Structured, sanitized diagnostic record.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct Diagnostic {
    pub id: DiagnosticId,
    pub domain: DiagnosticScope,
    pub severity: DiagnosticSeverity,
    pub reason_code: ReasonCode,
    pub message_key: String,
    pub params: BTreeMap<String, DiagnosticValue>,
    pub location: DiagnosticLocation,
    pub related_node_id: Option<NodeId>,
}

impl Diagnostic {
    pub(crate) fn file(
        path: &RepoPath,
        reason: ReasonCode,
        severity: DiagnosticSeverity,
        key: &str,
        span: Span,
        ordinal: usize,
    ) -> Self {
        Self {
            id: DiagnosticId::new("file", reason.as_str(), path.as_str(), ordinal),
            domain: DiagnosticScope::File,
            severity,
            reason_code: reason,
            message_key: key.to_string(),
            params: BTreeMap::new(),
            location: DiagnosticLocation::Source {
                path: path.clone(),
                span,
            },
            related_node_id: None,
        }
    }
}
