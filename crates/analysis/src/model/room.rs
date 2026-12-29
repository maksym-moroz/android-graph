//! Room schema snapshot, sanitized Phase A JSON candidate, migration diff, and DAO SQL models.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use crate::contracts::AnalysisError;
use crate::id::{RoomDaoId, RoomDatabaseId, RoomHistoryId, RoomSchemaVersionId, sqlite_ident_fold};
use crate::provenance::{Evidence, Span};
use crate::source::RepoPath;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DefaultKind {
    Absent,
    NullLiteral,
    Expr { value: String },
}

impl DefaultKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::NullLiteral => "null_literal",
            Self::Expr { .. } => "expr",
        }
    }

    pub fn expr(&self) -> Option<&str> {
        match self {
            Self::Expr { value } => Some(value.as_str()),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OrdersState {
    Omitted,
    Empty,
    Explicit { orders: Vec<String> },
}

impl OrdersState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Omitted => "omitted",
            Self::Empty => "empty",
            Self::Explicit { .. } => "explicit",
        }
    }

    pub fn orders_slice(&self) -> &[String] {
        match self {
            Self::Explicit { orders } => orders.as_slice(),
            Self::Omitted | Self::Empty => &[],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeferrableState {
    True,
    False,
    Unknown,
}

impl DeferrableState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnknownFieldScope {
    Document,
    Database,
    Entity { table: String },
    Field { table: String, column: String },
    PrimaryKey { table: String },
    Index { table: String, index: String },
    ForeignKey { table: String, endpoint: String },
    View { view: String },
    FtsOptions { table: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct UnknownFieldSummary {
    pub scope: UnknownFieldScope,
    pub key: String,
    pub value_sha256: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomColumn {
    pub column_name: String,
    pub field_path: String,
    pub affinity: String,
    pub not_null: bool,
    pub default_kind: DefaultKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomIndex {
    pub index_name: String,
    pub is_unique: bool,
    pub columns: Vec<String>,
    pub orders_state: OrdersState,
    pub raw_create_sql: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomForeignKey {
    pub to_table_name: String,
    pub columns: Vec<String>,
    pub ref_columns: Vec<String>,
    pub on_delete: String,
    pub on_update: String,
    pub is_deferrable: DeferrableState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomTable {
    pub table_name: String,
    pub is_virtual: bool,
    pub fts_version: Option<String>,
    pub fts_options: Option<BTreeMap<String, String>>,
    pub content_sync_triggers: Vec<String>,
    /// Single authoritative ordered primary-key representation (empty for FTS4 `columnNames: []`).
    pub primary_key_columns: Vec<String>,
    pub columns: Vec<RoomColumn>,
    pub indices: Vec<RoomIndex>,
    pub foreign_keys: Vec<RoomForeignKey>,
    pub raw_create_sql: String,
}

impl RoomTable {
    /// Derives 1-based primary-key position from the sole authoritative `primary_key_columns`.
    pub fn pk_position(&self, column_name: &str) -> Option<NonZeroU32> {
        let target = sqlite_ident_fold(column_name);
        self.primary_key_columns
            .iter()
            .position(|c| sqlite_ident_fold(c) == target)
            .and_then(|idx| NonZeroU32::new(u32::try_from(idx + 1).ok()?))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomView {
    pub view_name: String,
    pub raw_create_sql: String,
}

/// Lossless internal Room schema snapshot (supports zero-table and view-only versions).
///
/// Single authoritative source from which `store::lower` derives `room_tables`, `room_columns`,
/// `room_indices`, and `room_fks` (no duplicate projection arrays).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomSchemaSnapshot {
    pub history_id: RoomHistoryId,
    pub export_root: RepoPath,
    pub database_fqn: String,
    pub version: i32,
    pub db_id: Option<RoomDatabaseId>,
    pub identity_hash: String,
    pub format_version: i64,
    pub tables: Vec<RoomTable>,
    pub views: Vec<RoomView>,
    pub setup_queries: Vec<String>,
    pub unknown_fields: Vec<UnknownFieldSummary>,
}

impl RoomSchemaSnapshot {
    /// Validates structural invariants matching SQLite `room_*` `CHECK` constraints.
    pub fn validate(&self) -> Result<(), AnalysisError> {
        if self.version < 1 {
            return Err(AnalysisError::DomainInvariant(
                "Room schema version must be >= 1".to_string(),
            ));
        }
        if self.format_version < 1 {
            return Err(AnalysisError::DomainInvariant(
                "Room format_version must be >= 1".to_string(),
            ));
        }
        let mut object_names = BTreeSet::new();
        let mut index_names = BTreeSet::new();
        for table in &self.tables {
            if !object_names.insert(sqlite_ident_fold(&table.table_name)) {
                return Err(AnalysisError::DomainInvariant(
                    "duplicate Room table/view name".to_string(),
                ));
            }
            if !table.is_virtual && (table.fts_version.is_some() || table.fts_options.is_some()) {
                return Err(AnalysisError::DomainInvariant(
                    "non-virtual Room table cannot carry FTS metadata".to_string(),
                ));
            }
            let mut col_names = BTreeSet::new();
            for col in &table.columns {
                if !col_names.insert(sqlite_ident_fold(&col.column_name)) {
                    return Err(AnalysisError::DomainInvariant(
                        "duplicate Room column name".to_string(),
                    ));
                }
            }
            let mut pk_seen = BTreeSet::new();
            for pk_col in &table.primary_key_columns {
                let folded = sqlite_ident_fold(pk_col);
                if !col_names.contains(&folded) {
                    return Err(AnalysisError::DomainInvariant(
                        "Room primary key column missing from table columns".to_string(),
                    ));
                }
                if !pk_seen.insert(folded) {
                    return Err(AnalysisError::DomainInvariant(
                        "duplicate Room primary key column".to_string(),
                    ));
                }
            }
            for idx in &table.indices {
                if idx.columns.is_empty() {
                    return Err(AnalysisError::DomainInvariant(
                        "Room index must declare at least one column".to_string(),
                    ));
                }
                for ic in &idx.columns {
                    if !col_names.contains(&sqlite_ident_fold(ic)) {
                        return Err(AnalysisError::DomainInvariant(
                            "Room index column missing from table columns".to_string(),
                        ));
                    }
                }
                if let OrdersState::Explicit { orders } = &idx.orders_state
                    && orders.len() != idx.columns.len()
                {
                    return Err(AnalysisError::DomainInvariant(
                        "explicit Room index orders length must match columns length".to_string(),
                    ));
                }
                if !index_names.insert(sqlite_ident_fold(&idx.index_name)) {
                    return Err(AnalysisError::DomainInvariant(
                        "duplicate Room index name".to_string(),
                    ));
                }
            }
            for fk in &table.foreign_keys {
                if fk.columns.is_empty() || fk.columns.len() != fk.ref_columns.len() {
                    return Err(AnalysisError::DomainInvariant(
                        "Room foreign key columns must be non-empty and equal length".to_string(),
                    ));
                }
                for lc in &fk.columns {
                    if !col_names.contains(&sqlite_ident_fold(lc)) {
                        return Err(AnalysisError::DomainInvariant(
                            "Room foreign key local column missing from table columns".to_string(),
                        ));
                    }
                }
            }
        }
        for view in &self.views {
            if !object_names.insert(sqlite_ident_fold(&view.view_name)) {
                return Err(AnalysisError::DomainInvariant(
                    "duplicate Room table/view name".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Sanitized, context-independent Phase A representation of a JSON file.
///
/// Unrelated JSON files collapse to [`RoomJsonCandidate::NotRoom`] with zero raw keys, values,
/// or source strings persisted into `files.facts_blob`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoomJsonCandidate {
    /// Valid JSON lacking Room export structure (`formatVersion` + `database` object).
    /// Zero source contents retained.
    NotRoom,
    /// Unparseable JSON or duplicate object keys (sanitized reason key only).
    Malformed { reason_key: String },
    /// Invalid UTF-8 bytes on a `.json` file (preserves Room domain visibility for `Unavailable`).
    InvalidUtf8,
    /// Contains a `database` object alongside an integer `formatVersion != 1`.
    UnsupportedFormatVersion { format_version: i64 },
    /// Structurally parsed Room `formatVersion == 1` export (unknown fields stored as SHA-256 digests only).
    ParsedV1(Box<RoomRawExport>),
}

/// Sanitized Room v1 export payload parsed in Phase A prior to Phase B history grouping and validation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomRawExport {
    pub version: i64,
    pub identity_hash: String,
    pub tables: Vec<RoomTable>,
    pub views: Vec<RoomView>,
    pub setup_queries: Vec<String>,
    pub unknown_fields: Vec<UnknownFieldSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutoMigrationSpecKind {
    RenameTable {
        from_table_name: String,
        to_table_name: String,
    },
    RenameColumn {
        table_name: String,
        from_column_name: String,
        to_column_name: String,
    },
    DeleteTable {
        table_name: String,
    },
    DeleteColumn {
        table_name: String,
        column_name: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutoMigrationEvidence {
    pub db_id: Option<RoomDatabaseId>,
    pub from_version: i32,
    pub to_version: i32,
    pub spec_class: Option<String>,
    pub kind: AutoMigrationSpecKind,
    pub evidence: Evidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomExportIssueKind {
    MalformedJson,
    UnsupportedFormatVersion,
    FilenameVersionMismatch,
    LeadingZeroVersion,
    DuplicateNumericVersion,
    NonNumericFileInHistoryDir,
    ConflictingExport,
    InvalidSchemaVersion,
    InvalidReference,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomExportIssue {
    pub kind: RoomExportIssueKind,
    pub path: RepoPath,
    pub span: Option<Span>,
    pub message_key: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct VersionRange {
    pub start: i32,
    pub end_inclusive: i32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoomSelection {
    NoExports,
    Unavailable {
        history_id: RoomHistoryId,
        issues: Vec<RoomExportIssue>,
    },
    Single {
        snapshot: Box<RoomSchemaSnapshot>,
        issues: Vec<RoomExportIssue>,
    },
    Comparison {
        from: Box<RoomSchemaSnapshot>,
        to: Box<RoomSchemaSnapshot>,
        overlay: Vec<AutoMigrationEvidence>,
        skipped_versions_preview: Vec<i32>,
        skipped_versions_total: usize,
        absent_version_ranges: Vec<VersionRange>,
        issues: Vec<RoomExportIssue>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomChangeSeverity {
    Destructive,
    High,
    Warning,
    Info,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct RoomDiffEntry {
    pub change_id: String,
    pub change_code: String,
    pub severity: RoomChangeSeverity,
    pub object_key: String,
    pub table_name: Option<String>,
    pub declared_by_spec: bool,
    pub detail: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomDiffReport {
    pub history_id: RoomHistoryId,
    pub from_version: i32,
    pub to_version: i32,
    pub is_downgrade: bool,
    pub structural_changes: Vec<RoomDiffEntry>,
    pub declaration_evidence: Vec<AutoMigrationEvidence>,
    pub interpreted_findings: Vec<RoomDiffEntry>,
    pub potential_data_loss: bool,
    pub raw_ddl_changed_objects: Vec<String>,
    pub coverage_incomplete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoomAccessKind {
    SqlRead,
    SqlWrite,
    RelationRead,
    JunctionRead,
    InvalidationDependency,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomDaoMethodFact {
    pub method_name: String,
    pub param_types: Vec<String>,
    pub sql_literals: Vec<String>,
    pub accesses: Vec<(RoomAccessKind, String)>,
    pub incomplete_coverage: bool,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomDaoFact {
    pub class_fqn: String,
    pub methods: Vec<RoomDaoMethodFact>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomEntityFact {
    pub class_fqn: String,
    pub table_name: Option<String>,
    pub is_fts: bool,
    pub span: Span,
}

/// Preserves reference origin for `@AutoMigration(spec = ...)` so explicit imports are never
/// rebound to same-package decoys and incompatible default-package classes never mask local specs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutoMigrationSpecRef {
    Resolved { fqn: String },
    DottedUnimported { raw: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomDatabaseSourceFact {
    pub class_fqn: String,
    pub version: Option<i32>,
    pub export_schema: Option<bool>,
    pub entity_refs: Vec<String>,
    pub auto_migrations: Vec<(i32, i32, Option<AutoMigrationSpecRef>, Span)>,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomAutoMigrationSpecFact {
    pub class_fqn: String,
    pub operations: Vec<(AutoMigrationSpecKind, Span)>,
    pub span: Span,
}

/// Intrinsic Phase A Room facts (sanitized candidate JSON; zero raw unrelated source blobs).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomFileFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    pub json_candidate: Option<RoomJsonCandidate>,
    pub databases: Vec<RoomDatabaseSourceFact>,
    pub entities: Vec<RoomEntityFact>,
    pub daos: Vec<RoomDaoFact>,
    pub auto_migration_specs: Vec<RoomAutoMigrationSpecFact>,
}

/// Projection row lowered into `room_schema_histories`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomHistoryProjection {
    pub history_id: RoomHistoryId,
    pub export_root: RepoPath,
    pub database_fqn: String,
    pub db_id: Option<RoomDatabaseId>,
    pub latest_seen_version: Option<i32>,
}

/// Complete authoritative Room domain projection payload emitted by `room::resolve`.
///
/// `store::lower` derives `room_tables`, `room_columns`, `room_indices`, and `room_fks`
/// directly from `snapshots` so there is strictly one authoritative representation per fact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoomProjections {
    pub histories: Vec<RoomHistoryProjection>,
    pub snapshots: Vec<(RoomSchemaVersionId, RoomSchemaSnapshot)>,
    pub daos: Vec<(RoomDaoId, RoomDaoFact)>,
    pub auto_migration_evidence: Vec<AutoMigrationEvidence>,
    pub issues: Vec<RoomExportIssue>,
}
