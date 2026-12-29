//! Canonical SQLite storage, codec, lowering, digest, diff, and read-only query engine.

pub mod codec;
pub mod diff;
pub mod digest;
pub mod index;
pub mod lower;
pub mod query;
pub mod schema;

use std::collections::BTreeMap;

use analysis::contracts::{DomainKind, DomainOutput, IntrinsicFile};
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
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use analysis::contracts::{
        DomainKind, DomainOutput, DomainProjections, EXTRACTOR_VERSION, EdgeRecord, IntrinsicFile,
        NodeRecord, ParseStatus, ParsedFileFacts, ParserKind, compute_facts_hash,
    };
    use analysis::id::{
        BuildId, DeclarationId, DiagnosticId, DiModuleId, DiRegistrationId, DiServiceId, EdgeId,
        ManifestComponentId, ManifestFileId, ManifestIntentFilterId, ModuleId, RoomColumnId,
        RoomHistoryId, RoomIndexId, RoomSchemaVersionId, RoomTableId,
    };
    use analysis::model::di::{
        BindingFamily, BindingOwner, DaggerOriginTag, DiBindingProjection, DiBindingVariant,
        DiExposeProjection, DiModuleKind, DiModuleProjection, DiProjections, KoinDeclaredOverride,
        KoinScope, Lifetime, Purpose, QualifierRef,
    };
    use analysis::model::gradle::{
        ApplicabilityKind, ComponentKind, DepOrigin, DepRole, DepVersionSpec, GradleDepProjection,
        GradleProjections, TargetRequest, VersionConstraintKind,
    };
    use analysis::model::manifest::{
        BooleanDeclaration, DataElement, ExportedState, IntentFilter, ManifestComponent,
        ManifestComponentKind, ManifestComponentProjection, ManifestFileProjection,
        ManifestProjections, MergerDirectives, MergerNodeAction, NamespaceEvidence,
        NamespaceResolution, SourceSetRegistration, SourceSetRegistrationOrigin, StringAttribute,
    };
    use analysis::model::room::{
        DefaultKind, DeferrableState, OrdersState, RoomColumn, RoomForeignKey,
        RoomHistoryProjection, RoomIndex, RoomProjections, RoomSchemaSnapshot, RoomSelection,
        RoomTable, RoomView,
    };
    use analysis::provenance::{
        Diagnostic, DiagnosticLocation, DiagnosticScope, DiagnosticSeverity, Evidence,
        GlobalDiagnosticKind, Knowledge, ReasonCode, Span,
    };
    use analysis::source::RepoPath;
    use rusqlite::{Connection, OpenFlags};

    use crate::codec::{decode_facts, encode_facts};
    use crate::diff::{SnapshotDiffKind, SnapshotDiffOptions, diff_snapshots};
    use crate::digest::compute_canonical_digest;
    use crate::index::{export_static_snapshot, open_writer, publish, read_plan_snapshot};
    use crate::query::{
        BlastRadiusRequest, CursorKind, CursorValue, FindDiBindingRequest, GraphStatusRequest,
        LookupOutcome, ManifestEntrypointItem, ManifestEntrypointsRequest, QueryEngine,
        QueryError, RoomDiffQueryRequest, TracePathRequest, decode_cursor, encode_cursor,
        validate_cursor_binding,
    };
    use crate::schema::{
        DbState, EXPECTED_INDEXES, EXPECTED_TABLES, check_sqlite_version, inspect_db_state,
        install_schema_atomic,
    };
    use crate::{PublicationPlan, SnapshotIdentity, StoreError};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-store-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn mk_file(path: &str, byte: u8, status: ParseStatus, diags: Vec<Diagnostic>) -> IntrinsicFile {
        let rp = RepoPath::new_non_empty(path).unwrap();
        let facts = ParsedFileFacts::default();
        let facts_hash =
            compute_facts_hash(ParserKind::GradleKts, status, &facts, &diags).unwrap();
        IntrinsicFile {
            path: rp,
            content_sha256: [byte; 32],
            byte_len: 100,
            parser_kind: ParserKind::GradleKts,
            extractor_version: EXTRACTOR_VERSION,
            parse_status: status,
            facts_hash,
            facts,
            file_diagnostics: diags,
        }
    }

    fn ev(path: &str, line: u32, col: u32) -> Evidence {
        Evidence {
            path: RepoPath::new_non_empty(path).unwrap(),
            span: Span::new(line, col, Some(line), Some(col + 1)).unwrap(),
            snippet_role: "decl".to_string(),
        }
    }

    fn empty_obj() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    fn gradle_node(id: &ModuleId, label: &str, path: &str, line: u32) -> NodeRecord {
        NodeRecord::new_source_backed(
            id.as_node_id(),
            DomainKind::Gradle,
            "module",
            label,
            Knowledge::Declared,
            None,
            None,
            &empty_obj(),
            vec![ev(path, line, 1)],
        )
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn gradle_dep(
        from: &ModuleId,
        to: &ModuleId,
        cfg: &str,
        comp: ComponentKind,
        role: DepRole,
        variant: Option<&str>,
        knowledge: Knowledge,
        reason: Option<ReasonCode>,
        path: &str,
        line: u32,
    ) -> (EdgeRecord, GradleDepProjection) {
        let eid = EdgeId::new("depends_on", &from.as_node_id(), &to.as_node_id(), cfg);
        let edge = EdgeRecord::new_source_backed(
            eid.clone(),
            DomainKind::Gradle,
            "depends_on",
            from.as_node_id(),
            to.as_node_id(),
            knowledge,
            reason,
            None,
            &empty_obj(),
            vec![ev(path, line, 1)],
        )
        .unwrap();
        let proj = GradleDepProjection {
            edge_id: eid,
            config_name: cfg.to_string(),
            component_kind: comp,
            dep_role: role,
            target_request: TargetRequest::Default,
            applicability_kind: if variant.is_some() {
                ApplicabilityKind::VariantScoped
            } else {
                ApplicabilityKind::Main
            },
            variant_hint: variant.map(str::to_string),
            applicability_json: "{}".to_string(),
            source_set: None,
            origin: DepOrigin::Direct,
            substitution_rule_id: None,
            modifiers: Vec::new(),
            guards: Vec::new(),
            version_spec: DepVersionSpec::NotApplicable,
            version_constraint_kind: VersionConstraintKind::None,
        };
        (edge, proj)
    }

    #[test]
    fn ddl_install_and_4_state_lifecycle() {
        let dir = temp_dir("lifecycle");
        let db = dir.join("graph.db");

        // In-memory DDL check.
        let mem = Connection::open_in_memory().unwrap();
        check_sqlite_version(&mem).unwrap();
        assert_eq!(inspect_db_state(&mem).unwrap(), DbState::Uninitialized);
        install_schema_atomic(&mem).unwrap();
        assert_eq!(EXPECTED_TABLES.len(), 22);
        assert_eq!(EXPECTED_INDEXES.len(), 24);
        assert!(matches!(
            inspect_db_state(&mem).unwrap(),
            DbState::InitializedUnpublished { .. }
        ));
        let qc: String = mem.query_row("PRAGMA quick_check", [], |r| r.get(0)).unwrap();
        assert_eq!(qc, "ok");
        let fk_cnt: i64 = mem
            .prepare("PRAGMA foreign_key_check")
            .unwrap()
            .query_map([], |_| Ok(1i64))
            .unwrap()
            .count() as i64;
        assert_eq!(fk_cnt, 0);

        // Writer initializes DB; reader returns IndexMissing until first commit.
        let mut writer = open_writer(&db, "/repo").unwrap();
        assert_eq!(
            QueryEngine::open(&db, "/repo", false).err(),
            Some(QueryError::IndexMissing)
        );
        assert_eq!(read_plan_snapshot(&db, "/repo").unwrap(), None);

        // First publish transitions to Published.
        let f1 = mk_file("settings.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let plan = PublicationPlan {
            baseline: None,
            canonical_analysis_root: "/repo".to_string(),
            resolution_options_hash: [0u8; 32],
            input_manifest_digest: [1u8; 32],
            root_project_name: Some("Demo".to_string()),
            settings_path: Some(RepoPath::new_non_empty("settings.gradle.kts").unwrap()),
            git_commit: Some("abc".to_string()),
            git_dirty: Some(false),
            upserted_files: vec![f1],
            removed_files: Vec::new(),
            affected_domains: Vec::new(),
        };
        let receipt = publish(&mut writer, &plan, || Ok(())).unwrap();
        assert!(!receipt.is_noop);
        assert_eq!(receipt.identity.write_generation, 1);

        // Corrupt state detected as CorruptIndex.
        mem.execute("INSERT INTO meta(key, value) VALUES('extra', 'bad')", [])
            .unwrap();
        assert!(matches!(
            inspect_db_state(&mem).unwrap(),
            DbState::Inconsistent(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codec_and_cursor_validation() {
        let facts = ParsedFileFacts::default();
        let encoded = encode_facts(&facts).unwrap();
        assert_eq!(decode_facts(&encoded).unwrap(), facts);
        assert!(decode_facts(br#"{"gradle":null,"gradle":null,"room":null,"manifest":null,"di":null}"#).is_err());
        assert!(decode_facts(br#"{"gradle":null,"room":null,"manifest":null,"di":null,"extra":1}"#).is_err());
        assert!(decode_facts(br#"{}"#).is_err());
        assert!(decode_facts(&[0xff, 0xfe]).is_err());

        let snap = SnapshotIdentity {
            db_instance_id: "0123456789abcdef0123456789abcdef".to_string(),
            write_generation: 7,
            canonical_digest: [9u8; 32],
        };
        let cursor = encode_cursor(
            &snap,
            "manifest_entrypoints",
            [4u8; 32],
            Some("default"),
            &[
                CursorValue::Int(0),
                CursorValue::Text("a".to_string()),
                CursorValue::Text("id1".to_string()),
            ],
        );
        let round = decode_cursor(&cursor).unwrap();
        let kinds = [CursorKind::NonNullMarker, CursorKind::Text, CursorKind::Text];
        assert!(
            validate_cursor_binding(
                &round,
                &snap,
                "manifest_entrypoints",
                [4u8; 32],
                Some("default"),
                &kinds
            )
            .is_ok()
        );
        let mut bad_marker = round.clone();
        bad_marker.sort_tuple[0] = CursorValue::Int(1);
        assert_eq!(
            validate_cursor_binding(
                &bad_marker,
                &snap,
                "manifest_entrypoints",
                [4u8; 32],
                Some("default"),
                &kinds
            ),
            Err(QueryError::InvalidCursor)
        );
        assert_eq!(
            validate_cursor_binding(
                &round,
                &snap,
                "other_tool",
                [4u8; 32],
                Some("default"),
                &kinds
            ),
            Err(QueryError::InvalidCursor)
        );
        let bad_type = encode_cursor(
            &snap,
            "manifest_entrypoints",
            [4u8; 32],
            Some("default"),
            &[
                CursorValue::Text("0".to_string()),
                CursorValue::Text("a".to_string()),
                CursorValue::Text("id1".to_string()),
            ],
        );
        let bad_round = decode_cursor(&bad_type).unwrap();
        assert_eq!(
            validate_cursor_binding(
                &bad_round,
                &snap,
                "manifest_entrypoints",
                [4u8; 32],
                Some("default"),
                &kinds
            ),
            Err(QueryError::InvalidCursor)
        );
        let mut other = snap.clone();
        other.write_generation = 8;
        assert_eq!(
            validate_cursor_binding(
                &round,
                &other,
                "manifest_entrypoints",
                [4u8; 32],
                Some("default"),
                &kinds
            ),
            Err(QueryError::StaleCursor)
        );
    }

    #[test]
    fn incremental_vs_clean_digest_noop_and_metadata_exclusions() {
        let dir = temp_dir("digest");
        let db_inc = dir.join("inc.db");
        let db_clean = dir.join("clean.db");

        let b = BuildId::root();
        let m_a = ModuleId::new(&b, ":a");
        let m_b = ModuleId::new(&b, ":b");

        let f_a = mk_file("a/build.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let f_b = mk_file("b/build.gradle.kts", 2, ParseStatus::Ok, Vec::new());
        let (e_ab, p_ab) = gradle_dep(
            &m_a,
            &m_b,
            "implementation",
            ComponentKind::Main,
            DepRole::Implementation,
            None,
            Knowledge::Declared,
            None,
            "a/build.gradle.kts",
            5,
        );
        let g_diag = Diagnostic {
            id: DiagnosticId::new("gradle", "MISSING_ROOM_SCHEMA", "global", 0),
            domain: DiagnosticScope::Gradle,
            severity: DiagnosticSeverity::Info,
            reason_code: ReasonCode::MissingRoomSchema,
            message_key: "no_room".to_string(),
            params: BTreeMap::new(),
            location: DiagnosticLocation::Global {
                global_kind: GlobalDiagnosticKind::NoRoomSchemaExports,
            },
            related_node_id: None,
        };
        let gradle_out_v1 = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [10u8; 32],
            nodes: vec![
                gradle_node(&m_a, ":a", "a/build.gradle.kts", 1),
                gradle_node(&m_b, ":b", "b/build.gradle.kts", 1),
            ],
            edges: vec![e_ab],
            diagnostics: vec![g_diag],
            projections: DomainProjections::Gradle(GradleProjections {
                deps: vec![p_ab],
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        // Initial publish on inc DB.
        let mut w_inc = open_writer(&db_inc, "/repo-a").unwrap();
        let r1 = publish(
            &mut w_inc,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo-a".to_string(),
                resolution_options_hash: [7u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("Alpha".to_string()),
                settings_path: None,
                git_commit: Some("1111".to_string()),
                git_dirty: Some(false),
                upserted_files: vec![f_a.clone(), f_b.clone()],
                removed_files: Vec::new(),
                affected_domains: vec![gradle_out_v1.clone()],
            },
            || Ok(()),
        )
        .unwrap();

        // True no-op preserves write_generation.
        let r_noop = publish(
            &mut w_inc,
            &PublicationPlan {
                baseline: Some(r1.identity.clone()),
                canonical_analysis_root: "/repo-a".to_string(),
                resolution_options_hash: [7u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("Alpha".to_string()),
                settings_path: None,
                git_commit: Some("1111".to_string()),
                git_dirty: Some(false),
                upserted_files: vec![f_a.clone()],
                removed_files: Vec::new(),
                affected_domains: Vec::new(),
            },
            || Ok(()),
        )
        .unwrap();
        assert!(r_noop.is_noop);
        assert_eq!(r_noop.identity.write_generation, 1);

        // No-op still invokes verify_coherence and aborts on drift.
        let drift = publish(
            &mut w_inc,
            &PublicationPlan {
                baseline: Some(r1.identity.clone()),
                canonical_analysis_root: "/repo-a".to_string(),
                resolution_options_hash: [7u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("Alpha".to_string()),
                settings_path: None,
                git_commit: Some("1111".to_string()),
                git_dirty: Some(false),
                upserted_files: vec![f_a.clone()],
                removed_files: Vec::new(),
                affected_domains: Vec::new(),
            },
            || Err(StoreError::ConcurrentMutation),
        );
        assert_eq!(drift, Err(StoreError::ConcurrentMutation));

        // Incremental update removing f_b and changing node line + metadata.
        let f_a_v2 = mk_file("a/build.gradle.kts", 9, ParseStatus::Ok, Vec::new());
        let (e_aa, p_aa) = gradle_dep(
            &m_a,
            &m_a,
            "implementation",
            ComponentKind::Main,
            DepRole::Implementation,
            None,
            Knowledge::Declared,
            None,
            "a/build.gradle.kts",
            12,
        );
        let gradle_out_v2 = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [20u8; 32],
            nodes: vec![gradle_node(&m_a, ":a", "a/build.gradle.kts", 3)],
            edges: vec![e_aa],
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(GradleProjections {
                deps: vec![p_aa],
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };
        let r2 = publish(
            &mut w_inc,
            &PublicationPlan {
                baseline: Some(r1.identity.clone()),
                canonical_analysis_root: "/repo-a".to_string(),
                resolution_options_hash: [7u8; 32],
                input_manifest_digest: [2u8; 32],
                root_project_name: Some("AlphaRenamed".to_string()),
                settings_path: None,
                git_commit: Some("2222".to_string()),
                git_dirty: Some(true),
                upserted_files: vec![f_a_v2.clone()],
                removed_files: vec![f_b.path.clone()],
                affected_domains: vec![gradle_out_v2.clone()],
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(r2.identity.write_generation, 2);

        // Clean DB with DIFFERENT db_instance_id, root, project name, git_commit, git_dirty, input_manifest_digest.
        let mut w_clean = open_writer(&db_clean, "/repo-clean").unwrap();
        let r_clean = publish(
            &mut w_clean,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo-clean".to_string(),
                resolution_options_hash: [7u8; 32],
                input_manifest_digest: [99u8; 32],
                root_project_name: Some("CleanName".to_string()),
                settings_path: Some(RepoPath::new_non_empty("a/build.gradle.kts").unwrap()),
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_a_v2],
                removed_files: Vec::new(),
                affected_domains: vec![gradle_out_v2],
            },
            || Ok(()),
        )
        .unwrap();
        assert_ne!(r2.identity.db_instance_id, r_clean.identity.db_instance_id);
        assert_eq!(r2.identity.canonical_digest, r_clean.identity.canonical_digest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn competing_writers_busy_and_delete_recreate_generation_conflict() {
        let dir = temp_dir("busy");
        let db = dir.join("graph.db");

        let mut w1 = open_writer(&db, "/repo").unwrap();
        let f = mk_file("settings.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let r1 = publish(
            &mut w1,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: None,
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f.clone()],
                removed_files: Vec::new(),
                affected_domains: Vec::new(),
            },
            || Ok(()),
        )
        .unwrap();

        // Hold an active write lock on a separate connection and verify IndexBusy.
        let holder = Connection::open(&db).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE;").unwrap();
        let busy_res = publish(
            &mut w1,
            &PublicationPlan {
                baseline: Some(r1.identity.clone()),
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [2u8; 32],
                root_project_name: None,
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f.clone()],
                removed_files: Vec::new(),
                affected_domains: Vec::new(),
            },
            || Ok(()),
        );
        assert_eq!(busy_res, Err(StoreError::IndexBusy));
        holder.execute_batch("ROLLBACK;").unwrap();

        // baseline: None on published DB returns GenerationConflict.
        let none_conflict = publish(
            &mut w1,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [2u8; 32],
                root_project_name: None,
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: Vec::new(),
                removed_files: Vec::new(),
                affected_domains: Vec::new(),
            },
            || Ok(()),
        );
        assert_eq!(none_conflict, Err(StoreError::GenerationConflict));
        drop(holder);
        drop(w1);

        // Delete & recreate DB -> new db_instance_id -> old baseline fails GenerationConflict.
        for ext in ["", "-wal", "-shm"] {
            let mut p = db.as_os_str().to_os_string();
            p.push(ext);
            let _ = std::fs::remove_file(p);
        }
        let mut w2 = open_writer(&db, "/repo").unwrap();
        let r2 = publish(
            &mut w2,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: None,
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f],
                removed_files: Vec::new(),
                affected_domains: Vec::new(),
            },
            || Ok(()),
        )
        .unwrap();
        assert_ne!(r1.identity.db_instance_id, r2.identity.db_instance_id);
        let stale = publish(
            &mut w2,
            &PublicationPlan {
                baseline: Some(r1.identity),
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [3u8; 32],
                root_project_name: None,
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: Vec::new(),
                removed_files: Vec::new(),
                affected_domains: Vec::new(),
            },
            || Ok(()),
        );
        assert_eq!(stale, Err(StoreError::GenerationConflict));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deferred_fk_preserves_cross_domain_edge_and_restrict_blocks_file_delete() {
        let dir = temp_dir("fk");
        let db = dir.join("graph.db");
        let mut writer = open_writer(&db, "/repo").unwrap();

        let b = BuildId::root();
        let m_app = ModuleId::new(&b, ":app");
        let di_mod = DiModuleId::new("hilt", &b, ":app", "main", "AppMod", 0);
        let di_reg = DiRegistrationId::new(di_mod.as_str(), "provideFoo", 0);
        let di_svc = DiServiceId::new("dagger", "com.example.Foo", "absent");

        let f_g = mk_file("app/build.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let f_d = mk_file("app/src/main/AppMod.kt", 2, ParseStatus::Ok, Vec::new());

        let gradle_out = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [1u8; 32],
            nodes: vec![gradle_node(&m_app, ":app", "app/build.gradle.kts", 1)],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(GradleProjections {
                deps: Vec::new(),
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        let di_exp_edge = EdgeId::new("exposes", &di_svc.as_node_id(), &di_reg.as_node_id(), "");
        let di_owner_edge = EdgeId::new("owned_by", &di_reg.as_node_id(), &m_app.as_node_id(), "");
        let di_out = DomainOutput {
            domain: DomainKind::Di,
            input_digest: [2u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(
                    di_mod.as_node_id(),
                    DomainKind::Di,
                    "di_module",
                    "AppMod",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty_obj(),
                    vec![ev("app/src/main/AppMod.kt", 1, 1)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    di_reg.as_node_id(),
                    DomainKind::Di,
                    "di_binding",
                    "provideFoo",
                    Knowledge::Declared,
                    None,
                    None,
                    &empty_obj(),
                    vec![ev("app/src/main/AppMod.kt", 5, 1)],
                )
                .unwrap(),
                NodeRecord::new_source_backed(
                    di_svc.as_node_id(),
                    DomainKind::Di,
                    "di_service",
                    "com.example.Foo",
                    Knowledge::Derived,
                    None,
                    None,
                    &empty_obj(),
                    vec![ev("app/src/main/AppMod.kt", 5, 1)],
                )
                .unwrap(),
            ],
            edges: vec![
                EdgeRecord::new_source_backed(
                    di_exp_edge.clone(),
                    DomainKind::Di,
                    "exposes",
                    di_svc.as_node_id(),
                    di_reg.as_node_id(),
                    Knowledge::Declared,
                    None,
                    None,
                    &empty_obj(),
                    vec![ev("app/src/main/AppMod.kt", 5, 1)],
                )
                .unwrap(),
                EdgeRecord::new_source_backed(
                    di_owner_edge.clone(),
                    DomainKind::Di,
                    "owned_by",
                    di_reg.as_node_id(),
                    m_app.as_node_id(),
                    Knowledge::Derived,
                    None,
                    None,
                    &empty_obj(),
                    vec![ev("app/src/main/AppMod.kt", 5, 1)],
                )
                .unwrap(),
            ],
            diagnostics: Vec::new(),
            projections: DomainProjections::Di(DiProjections {
                modules: vec![DiModuleProjection {
                    node_id: di_mod.clone(),
                    binding_family: BindingFamily::Dagger,
                    kind: DiModuleKind::DaggerModule,
                    build_id: b.clone(),
                    gradle_project_id: Some(m_app.clone()),
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    installed_in: vec!["SingletonComponent".to_string()],
                    replaces: Vec::new(),
                    implements_expect_id: None,
                }],
                bindings: vec![DiBindingProjection {
                    node_id: di_reg.clone(),
                    variant: DiBindingVariant::Dagger {
                        origin_tag: DaggerOriginTag::Hilt,
                    },
                    owner: BindingOwner::Module { id: di_mod },
                    gradle_project_id: Some(m_app.clone()),
                    build_id: b,
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    binding_kind: "provides".to_string(),
                    lifetime: Some(Lifetime::Singleton),
                    scope_label: Some("Singleton".to_string()),
                    multibinding_kind: None,
                }],
                exposes: vec![DiExposeProjection {
                    edge_id: di_exp_edge,
                    service_id: di_svc,
                    reg_id: di_reg,
                    is_primary: true,
                    type_lookup_key: "com.example.Foo".to_string(),
                    qualifier_key: "absent".to_string(),
                    registry_key: None,
                    declared_type: "com.example.Foo".to_string(),
                    declared_qualifier: QualifierRef::Absent,
                }],
                requests: Vec::new(),
            }),
        };

        let r1 = publish(
            &mut writer,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: None,
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_g, f_d.clone()],
                removed_files: Vec::new(),
                affected_domains: vec![gradle_out.clone(), di_out],
            },
            || Ok(()),
        )
        .unwrap();

        // Refresh ONLY Gradle (delete & reinsert :app); surviving DI -> :app edge MUST remain!
        let r2 = publish(
            &mut writer,
            &PublicationPlan {
                baseline: Some(r1.identity),
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [2u8; 32],
                root_project_name: None,
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: Vec::new(),
                removed_files: Vec::new(),
                affected_domains: vec![gradle_out],
            },
            || Ok(()),
        )
        .unwrap();
        let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let surviving: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM edges WHERE id = ?1",
                [di_owner_edge.as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(surviving, 1);

        // Removing f_d while DI evidence still references it MUST fail with ForeignKeyViolation (ON DELETE RESTRICT).
        let restrict_res = publish(
            &mut writer,
            &PublicationPlan {
                baseline: Some(r2.identity),
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [3u8; 32],
                root_project_name: None,
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: Vec::new(),
                removed_files: vec![f_d.path],
                affected_domains: Vec::new(),
            },
            || Ok(()),
        );
        assert!(
            matches!(restrict_res, Err(StoreError::ForeignKeyViolation(_))),
            "expected ForeignKeyViolation, got {restrict_res:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vacuum_into_static_snapshot_export_and_cross_snapshot_diff() {
        let dir = temp_dir("export-diff");
        let base_db = dir.join("base.db");
        let head_db = dir.join("head.db");
        let export_db = dir.join("exported.db");

        let b = BuildId::root();
        let m_a = ModuleId::new(&b, ":a");
        let f_a = mk_file("a/build.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let f_b = mk_file("b/build.gradle.kts", 2, ParseStatus::Ok, Vec::new());

        let mut wb = open_writer(&base_db, "/repo").unwrap();
        let rb = publish(
            &mut wb,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("App".to_string()),
                settings_path: None,
                git_commit: Some("aaa".to_string()),
                git_dirty: Some(false),
                upserted_files: vec![f_a.clone(), f_b],
                removed_files: Vec::new(),
                affected_domains: vec![DomainOutput {
                    domain: DomainKind::Gradle,
                    input_digest: [1u8; 32],
                    nodes: vec![
                        gradle_node(&m_a, ":a", "a/build.gradle.kts", 1),
                        gradle_node(&ModuleId::new(&b, ":b"), ":b", "b/build.gradle.kts", 1),
                    ],
                    edges: Vec::new(),
                    diagnostics: Vec::new(),
                    projections: DomainProjections::Gradle(GradleProjections {
                        deps: Vec::new(),
                        inclusions: Vec::new(),
                        declarations: Vec::new(),
                    }),
                }],
            },
            || Ok(()),
        )
        .unwrap();

        // Static snapshot export verified and sidecar-free.
        let exp_meta = export_static_snapshot(&base_db, &export_db).unwrap();
        assert_eq!(exp_meta.identity.canonical_digest, rb.identity.canonical_digest);
        assert!(!dir.join("exported.db-wal").exists());
        assert!(!dir.join("exported.db-shm").exists());
        let ro = Connection::open_with_flags(&export_db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let jmode: String = ro.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
        assert_eq!(jmode.to_ascii_lowercase(), "delete");
        assert_eq!(compute_canonical_digest(&ro).unwrap(), rb.identity.canonical_digest);

        // Head DB has b/build.gradle.kts regressed to ParseStatus::Error and :b missing -> UNKNOWN_DUE_TO_COVERAGE_REGRESSION!
        let f_b_err = mk_file("b/build.gradle.kts", 3, ParseStatus::Error, Vec::new());
        let mut wh = open_writer(&head_db, "/other-checkout").unwrap();
        publish(
            &mut wh,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/other-checkout".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [2u8; 32],
                root_project_name: Some("App".to_string()),
                settings_path: None,
                git_commit: Some("bbb".to_string()),
                git_dirty: Some(false),
                upserted_files: vec![f_a, f_b_err],
                removed_files: Vec::new(),
                affected_domains: vec![DomainOutput {
                    domain: DomainKind::Gradle,
                    input_digest: [2u8; 32],
                    nodes: vec![
                        gradle_node(&m_a, ":a", "a/build.gradle.kts", 1),
                        gradle_node(&ModuleId::new(&b, ":c"), ":c", "a/build.gradle.kts", 2),
                    ],
                    edges: Vec::new(),
                    diagnostics: Vec::new(),
                    projections: DomainProjections::Gradle(GradleProjections {
                        deps: Vec::new(),
                        inclusions: Vec::new(),
                        declarations: Vec::new(),
                    }),
                }],
            },
            || Ok(()),
        )
        .unwrap();

        let report = diff_snapshots(&base_db, &head_db, &SnapshotDiffOptions::default()).unwrap();
        let b_entry = report
            .entries
            .iter()
            .find(|e| e.id == ModuleId::new(&b, ":b").as_str())
            .unwrap();
        assert_eq!(b_entry.change, SnapshotDiffKind::UnknownDueToCoverageRegression);
        let c_entry = report
            .entries
            .iter()
            .find(|e| e.id == ModuleId::new(&b, ":c").as_str())
            .unwrap();
        assert_eq!(c_entry.change, SnapshotDiffKind::Added);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn null_safe_collate_binary_keyset_seek() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE t (k TEXT COLLATE NOCASE, id TEXT PRIMARY KEY) STRICT;
             INSERT INTO t(k, id) VALUES ('a', '1'), ('Z', '2'), ('', '3'), (NULL, '4'), (NULL, '5');",
        )
        .unwrap();

        let mut out = Vec::new();
        let mut last: Option<(i64, String, String)> = None;
        loop {
            let row: Option<(i64, String, String)> = match &last {
                None => conn
                    .query_row(
                        "SELECT (k IS NULL), COALESCE(k, '') COLLATE BINARY, id COLLATE BINARY
                         FROM t
                         ORDER BY (k IS NULL) ASC, COALESCE(k, '') COLLATE BINARY ASC, id COLLATE BINARY ASC
                         LIMIT 1",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .ok(),
                Some((is_null, k, id)) => conn
                    .query_row(
                        "SELECT (k IS NULL), COALESCE(k, '') COLLATE BINARY, id COLLATE BINARY
                         FROM t
                         WHERE ((k IS NULL), COALESCE(k, '') COLLATE BINARY, id COLLATE BINARY) > (?1, ?2, ?3)
                         ORDER BY (k IS NULL) ASC, COALESCE(k, '') COLLATE BINARY ASC, id COLLATE BINARY ASC
                         LIMIT 1",
                        rusqlite::params![is_null, k, id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .ok(),
            };
            let Some(next) = row else { break };
            out.push(next.clone());
            last = Some(next);
        }
        assert_eq!(
            out,
            vec![
                (0, "".to_string(), "3".to_string()),
                (0, "Z".to_string(), "2".to_string()),
                (0, "a".to_string(), "1".to_string()),
                (1, "".to_string(), "4".to_string()),
                (1, "".to_string(), "5".to_string()),
            ]
        );
    }

    #[test]
    fn blast_radius_cycle_safe_lattice_and_o49_two_pass_trace() {
        let dir = temp_dir("queries");
        let db = dir.join("graph.db");
        let mut writer = open_writer(&db, "/repo").unwrap();

        let b = BuildId::root();
        let m_ui = ModuleId::new(&b, ":core:ui");
        let m_scr = ModuleId::new(&b, ":screener");
        let m_app = ModuleId::new(&b, ":app");
        let m_demo = ModuleId::new(&b, ":demo");
        let m_prod = ModuleId::new(&b, ":prod");
        let m_end = ModuleId::new(&b, ":end");

        let f = mk_file("build.gradle.kts", 1, ParseStatus::Ok, Vec::new());

        // Real Signal-Android 2-node cycle + variant mutual exclusion + O49 two-pass case:
        // m_app --unresolved--> m_scr --exact--> m_end
        // m_app --exact--> m_ui --exact--> m_scr --exact--> m_end
        let (e1, p1) = gradle_dep(&m_ui, &m_scr, "testFixturesApi", ComponentKind::TestFixtures, DepRole::Api, None, Knowledge::Declared, None, "build.gradle.kts", 1);
        let (e2, p2) = gradle_dep(&m_scr, &m_ui, "implementation", ComponentKind::Main, DepRole::Implementation, None, Knowledge::Declared, None, "build.gradle.kts", 2);
        let (e3, p3) = gradle_dep(&m_app, &m_ui, "api", ComponentKind::Main, DepRole::Api, None, Knowledge::Declared, None, "build.gradle.kts", 3);
        let (e4, p4) = gradle_dep(&m_app, &m_scr, "unknownCfg", ComponentKind::Main, DepRole::Implementation, None, Knowledge::Unresolved, Some(ReasonCode::UnknownConfiguration), "build.gradle.kts", 4);
        let (e5, p5) = gradle_dep(&m_scr, &m_end, "implementation", ComponentKind::Main, DepRole::Implementation, None, Knowledge::Declared, None, "build.gradle.kts", 5);
        // Incompatible known-dimension variant chain: m_demo --flavor=demo--> m_prod --flavor=prod--> m_end
        let (e6, mut p6) = gradle_dep(&m_demo, &m_prod, "demoImplementation", ComponentKind::Main, DepRole::Implementation, Some("flavor=demo"), Knowledge::Declared, None, "build.gradle.kts", 6);
        p6.applicability_json = r#"{"dimensions":{"flavor":"demo"}}"#.to_string();
        let (e7, mut p7) = gradle_dep(&m_prod, &m_end, "prodImplementation", ComponentKind::Main, DepRole::Implementation, Some("flavor=prod"), Knowledge::Declared, None, "build.gradle.kts", 7);
        p7.applicability_json = r#"{"dimensions":{"flavor":"prod"}}"#.to_string();

        // Initial publish on queries test.
        publish(
            &mut writer,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("Graph".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f],
                removed_files: Vec::new(),
                affected_domains: vec![DomainOutput {
                    domain: DomainKind::Gradle,
                    input_digest: [1u8; 32],
                    nodes: vec![
                        gradle_node(&m_ui, ":core:ui", "build.gradle.kts", 1),
                        gradle_node(&m_scr, ":screener", "build.gradle.kts", 2),
                        gradle_node(&m_app, ":app", "build.gradle.kts", 3),
                        gradle_node(&m_demo, ":demo", "build.gradle.kts", 4),
                        gradle_node(&m_prod, ":prod", "build.gradle.kts", 5),
                        gradle_node(&m_end, ":end", "build.gradle.kts", 6),
                    ],
                    edges: vec![e1, e2, e3, e4, e5, e6, e7],
                    diagnostics: Vec::new(),
                    projections: DomainProjections::Gradle(GradleProjections {
                        deps: vec![p1, p2, p3, p4, p5, p6, p7],
                        inclusions: Vec::new(),
                        declarations: Vec::new(),
                    }),
                }],
            },
            || Ok(()),
        )
        .unwrap();

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();

        // Blast radius terminates cleanly on cycle and tracks unresolved cone.
        let br = qe
            .module_blast_radius(&BlastRadiusRequest {
                target: ":core:ui".to_string(),
                target_kind: "module".to_string(),
                max_depth: None,
                section: "compile_abi_impact".to_string(),
                include_tests: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(br.summary.truth_boundary, "static_declarations_only");
        assert!(br.summary.compile_abi_impact >= 2);
        assert!(br.summary.unresolved_cone.on_blast_cone >= 1);

        // O49 trace with include_tests: true traverses exact 3-hop path (through testFixturesApi)
        // preferring Pass 1 exact path over 2-hop unresolved shortcut!
        let tr = qe
            .trace_dependency_path(&TracePathRequest {
                from: ":app".to_string(),
                to: ":end".to_string(),
                to_kind: "module".to_string(),
                max_hops: 10,
                include_tests: true,
                include_unresolved: true,
            })
            .unwrap();
        assert!(tr.found);
        assert_eq!(tr.shortest_length, Some(3));
        assert!(tr.hops.iter().all(|h| h.knowledge == Knowledge::Declared));
        assert_eq!(tr.coverage, "complete");

        // With include_tests: false, testFixturesApi is excluded so Pass 1 fails and Pass 2
        // returns the 2-hop unresolved shortcut tagged partial + UNVERIFIED_DECLARATION_PATH!
        let tr_no_tests = qe
            .trace_dependency_path(&TracePathRequest {
                from: ":app".to_string(),
                to: ":end".to_string(),
                to_kind: "module".to_string(),
                max_hops: 10,
                include_tests: false,
                include_unresolved: true,
            })
            .unwrap();
        assert!(tr_no_tests.found);
        assert_eq!(tr_no_tests.shortest_length, Some(2));
        assert_eq!(tr_no_tests.coverage, "partial");
        assert!(
            tr_no_tests
                .completeness
                .limitations
                .iter()
                .any(|l| l.code == "UNVERIFIED_DECLARATION_PATH")
        );

        // Incompatible variant chain demo -> prod rejected!
        let tr_var = qe
            .trace_dependency_path(&TracePathRequest {
                from: ":demo".to_string(),
                to: ":end".to_string(),
                to_kind: "module".to_string(),
                max_hops: 10,
                include_tests: false,
                include_unresolved: true,
            })
            .unwrap();
        assert!(!tr_var.found);

        // Graph status covering counts.
        let st = qe
            .graph_status(&GraphStatusRequest {
                verify: false,
                include_top_unresolved: true,
                unresolved_limit: 10,
            })
            .unwrap();
        assert_eq!(st.node_counts_by_domain.get(&DomainKind::Gradle), Some(&6));
        assert_eq!(st.edge_counts_by_domain.get(&DomainKind::Gradle), Some(&7));
        assert_eq!(st.stored_files.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_turn1_regressions_blast_isolation_pagination_and_o49_eligibility() {
        let dir = temp_dir("turn1-gradle");
        let db = dir.join("graph.db");
        let mut writer = open_writer(&db, "/repo").unwrap();

        let b = BuildId::root();
        let m_target = ModuleId::new(&b, ":target");
        let m_lib = ModuleId::new(&b, ":lib");
        let m_app = ModuleId::new(&b, ":app");
        let m_app2 = ModuleId::new(&b, ":app2");
        let m_heur = ModuleId::new(&b, ":heur");
        let m_proc = ModuleId::new(&b, ":proc");
        let m_end = ModuleId::new(&b, ":end");
        let m_v1 = ModuleId::new(&b, ":v1");
        let m_v2 = ModuleId::new(&b, ":v2");
        let f = mk_file("build.gradle.kts", 1, ParseStatus::Ok, Vec::new());

        // App --impl--> Lib --testApi--> Target: testApi MUST NOT export production impact to App!
        let (e_tl, p_tl) = gradle_dep(&m_lib, &m_target, "testApi", ComponentKind::UnitTest, DepRole::Api, None, Knowledge::Declared, None, "build.gradle.kts", 1);
        let (e_al, p_al) = gradle_dep(&m_app, &m_lib, "implementation", ComponentKind::Main, DepRole::Implementation, None, Knowledge::Declared, None, "build.gradle.kts", 2);
        // Prefix-related modules (:app vs :app2) directly on :target + 2 unresolved edges on :app!
        let (e_at, p_at) = gradle_dep(&m_app, &m_target, "api", ComponentKind::Main, DepRole::Api, None, Knowledge::Declared, None, "build.gradle.kts", 3);
        let (e_a2t, p_a2t) = gradle_dep(&m_app2, &m_target, "api", ComponentKind::Main, DepRole::Api, None, Knowledge::Declared, None, "build.gradle.kts", 4);
        let (e_u1, p_u1) = gradle_dep(&m_app, &m_target, "u1", ComponentKind::Main, DepRole::Implementation, None, Knowledge::Unresolved, Some(ReasonCode::UnknownConfiguration), "build.gradle.kts", 5);
        let (e_u2, p_u2) = gradle_dep(&m_app, &m_target, "u2", ComponentKind::Main, DepRole::Implementation, None, Knowledge::Unresolved, Some(ReasonCode::UnknownConfiguration), "build.gradle.kts", 6);
        // Heuristic upstream + exact final processor edge MUST stay Heuristic!
        let (e_ht, p_ht) = gradle_dep(&m_heur, &m_target, "api", ComponentKind::Main, DepRole::Api, None, Knowledge::Heuristic, Some(ReasonCode::ConventionPluginPartial), "build.gradle.kts", 7);
        let (e_ph, p_ph) = gradle_dep(&m_proc, &m_heur, "ksp", ComponentKind::Main, DepRole::Processor, None, Knowledge::Declared, None, "build.gradle.kts", 8);
        // Unknown applicability Declared edge MUST NOT win O49 Pass 1!
        let (e_ua, mut p_ua) = gradle_dep(&m_app, &m_end, "unknownApp", ComponentKind::Main, DepRole::Api, None, Knowledge::Declared, None, "build.gradle.kts", 9);
        p_ua.applicability_kind = ApplicabilityKind::Unknown;
        // Independent variant dimensions: build_type=debug + flavor=demo MUST be compatible!
        let (e_vd1, mut p_vd1) = gradle_dep(&m_v1, &m_v2, "debugImpl", ComponentKind::Main, DepRole::Implementation, Some("build_type=debug"), Knowledge::Declared, None, "build.gradle.kts", 10);
        p_vd1.applicability_json = r#"{"dimensions":{"build_type":"debug"}}"#.to_string();
        let (e_vd2, mut p_vd2) = gradle_dep(&m_v2, &m_end, "demoImpl", ComponentKind::Main, DepRole::Implementation, Some("flavor=demo"), Knowledge::Declared, None, "build.gradle.kts", 11);
        p_vd2.applicability_json = r#"{"dimensions":{"flavor":"demo"}}"#.to_string();

        let r1 = publish(
            &mut writer,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("Reg".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f],
                removed_files: Vec::new(),
                affected_domains: vec![DomainOutput {
                    domain: DomainKind::Gradle,
                    input_digest: [1u8; 32],
                    nodes: vec![
                        gradle_node(&m_target, ":target", "build.gradle.kts", 1),
                        gradle_node(&m_lib, ":lib", "build.gradle.kts", 2),
                        gradle_node(&m_app, ":app", "build.gradle.kts", 3),
                        gradle_node(&m_app2, ":app2", "build.gradle.kts", 4),
                        gradle_node(&m_heur, ":heur", "build.gradle.kts", 5),
                        gradle_node(&m_proc, ":proc", "build.gradle.kts", 6),
                        gradle_node(&m_end, ":end", "build.gradle.kts", 7),
                        gradle_node(&m_v1, ":v1", "build.gradle.kts", 8),
                        gradle_node(&m_v2, ":v2", "build.gradle.kts", 9),
                    ],
                    edges: vec![e_tl, e_al, e_at, e_a2t, e_u1, e_u2, e_ht, e_ph, e_ua, e_vd1, e_vd2],
                    diagnostics: Vec::new(),
                    projections: DomainProjections::Gradle(GradleProjections {
                        deps: vec![p_tl, p_al, p_at, p_a2t, p_u1, p_u2, p_ht, p_ph, p_ua, p_vd1, p_vd2],
                        inclusions: Vec::new(),
                        declarations: Vec::new(),
                    }),
                }],
            },
            || Ok(()),
        )
        .unwrap();

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();

        // 1. Heuristic upstream + exact processor edge MUST remain Heuristic!
        let proc_page = qe
            .module_blast_radius(&BlastRadiusRequest {
                target: ":target".to_string(),
                target_kind: "module".to_string(),
                max_depth: None,
                section: "processor".to_string(),
                include_tests: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(proc_page.page.items.len(), 1);
        assert_eq!(proc_page.page.items[0].item.knowledge, Knowledge::Heuristic);

        // 2. 1-item pagination over compile_abi_impact visits BOTH :app AND :app2 (no prefix skip!).
        let mut seen_mods = Vec::new();
        let mut cursor = None;
        loop {
            let p = qe
                .module_blast_radius(&BlastRadiusRequest {
                    target: ":target".to_string(),
                    target_kind: "module".to_string(),
                    max_depth: None,
                    section: "compile_abi_impact".to_string(),
                    include_tests: false,
                    include_unresolved: false,
                    limit: 1,
                    cursor: cursor.clone(),
                })
                .unwrap();
            assert_eq!(p.page.items.len(), 1);
            let k = &p.page.items[0];
            seen_mods.push(k.item.module_id.clone());
            if !p.page.has_more_in_store {
                break;
            }
            let params_hash = {
                use sha2::{Digest, Sha256};
                let bytes = analysis::contracts::canonical_json_bytes(&serde_json::json!({
                    "target": ":target",
                    "target_kind": "module",
                    "max_depth": null,
                    "section": "compile_abi_impact",
                    "include_tests": false,
                    "include_unresolved": false,
                }))
                .unwrap();
                let d: [u8; 32] = Sha256::digest(&bytes).into();
                d
            };
            cursor = Some(encode_cursor(
                &p.page.meta.identity,
                "module_blast_radius",
                params_hash,
                Some("relax:200000"),
                &k.cursor_key,
            ));
        }
        assert!(seen_mods.contains(&m_app.as_str().to_string()));
        assert!(seen_mods.contains(&m_app2.as_str().to_string()));
        assert!(!seen_mods.contains(&m_lib.as_str().to_string())); // testApi isolated!

        // 3. 1-item pagination over unresolved section preserves BOTH u1 and u2 from :app!
        let mut seen_unresolved = 0usize;
        let mut ucur = None;
        loop {
            let p = qe
                .module_blast_radius(&BlastRadiusRequest {
                    target: ":target".to_string(),
                    target_kind: "module".to_string(),
                    max_depth: None,
                    section: "unresolved".to_string(),
                    include_tests: true,
                    include_unresolved: true,
                    limit: 1,
                    cursor: ucur.clone(),
                })
                .unwrap();
            seen_unresolved += p.page.items.len();
            if !p.page.has_more_in_store {
                break;
            }
            let params_hash = {
                use sha2::{Digest, Sha256};
                let bytes = analysis::contracts::canonical_json_bytes(&serde_json::json!({
                    "target": ":target",
                    "target_kind": "module",
                    "max_depth": null,
                    "section": "unresolved",
                    "include_tests": true,
                    "include_unresolved": true,
                }))
                .unwrap();
                let d: [u8; 32] = Sha256::digest(&bytes).into();
                d
            };
            ucur = Some(encode_cursor(
                &p.page.meta.identity,
                "module_blast_radius",
                params_hash,
                Some("relax:200000"),
                &p.page.items[0].cursor_key,
            ));
        }
        assert_eq!(seen_unresolved, 2);

        // 4. O49: unknown-applicability Declared edge falls to Pass 2 (coverage: partial)!
        let tr_ua = qe
            .trace_dependency_path(&TracePathRequest {
                from: ":app".to_string(),
                to: ":end".to_string(),
                to_kind: "module".to_string(),
                max_hops: 5,
                include_tests: true,
                include_unresolved: true,
            })
            .unwrap();
        assert!(tr_ua.found);
        assert_eq!(tr_ua.coverage, "partial");

        // 5. Independent variant dimensions (build_type=debug + flavor=demo) succeed!
        let tr_vd = qe
            .trace_dependency_path(&TracePathRequest {
                from: ":v1".to_string(),
                to: ":end".to_string(),
                to_kind: "module".to_string(),
                max_hops: 5,
                include_tests: false,
                include_unresolved: false,
            })
            .unwrap();
        assert!(tr_vd.found);
        assert_eq!(tr_vd.shortest_length, Some(2));
        assert_eq!(tr_vd.coverage, "complete");

        // 6. Export refuses overwriting existing WAL-mode DB even after sidecars are gone!
        let other_wal = dir.join("other-wal.db");
        {
            let _w = open_writer(&other_wal, "/other").unwrap();
        }
        let _ = std::fs::remove_file(dir.join("other-wal.db-wal"));
        let _ = std::fs::remove_file(dir.join("other-wal.db-shm"));
        assert!(matches!(
            export_static_snapshot(&db, &other_wal),
            Err(StoreError::IncompatibleSchema(_))
        ));

        // 7. Tampered facts_hash rejected on publish!
        let mut bad_f = mk_file("tampered.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        bad_f.facts_hash = [0xAA; 32];
        assert!(matches!(
            publish(
                &mut writer,
                &PublicationPlan {
                    baseline: Some(r1.identity),
                    canonical_analysis_root: "/repo".to_string(),
                    resolution_options_hash: [0u8; 32],
                    input_manifest_digest: [9u8; 32],
                    root_project_name: None,
                    settings_path: None,
                    git_commit: None,
                    git_dirty: None,
                    upserted_files: vec![bad_f],
                    removed_files: Vec::new(),
                    affected_domains: Vec::new(),
                },
                || Ok(()),
            ),
            Err(StoreError::CorruptIndex(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_turn1_regressions_room_malformed_latest_and_di_certainty() {
        let dir = temp_dir("turn1-room-di");
        let db = dir.join("graph.db");
        let mut writer = open_writer(&db, "/repo").unwrap();

        let b = BuildId::root();
        let m_app = ModuleId::new(&b, ":app");
        let f = mk_file("app/A.kt", 1, ParseStatus::Ok, Vec::new());

        // Room history where latest_seen_version == 11, only v10 is valid -> MUST return Unavailable!
        let hist_id = RoomHistoryId::new("app/schemas", "com.example.Db");
        let v10_id = RoomSchemaVersionId::new(&hist_id, 10);
        let snap10 = RoomSchemaSnapshot {
            history_id: hist_id.clone(),
            export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
            database_fqn: "com.example.Db".to_string(),
            version: 10,
            db_id: None,
            identity_hash: "h10".to_string(),
            format_version: 1,
            tables: Vec::new(),
            views: Vec::new(),
            setup_queries: Vec::new(),
            unknown_fields: Vec::new(),
        };
        let r_out = DomainOutput {
            domain: DomainKind::Room,
            input_digest: [1u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(hist_id.as_node_id(), DomainKind::Room, "room_history", "Db", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(v10_id.as_node_id(), DomainKind::Room, "room_schema_ver", "v10", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 1, 1)]).unwrap(),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Room(RoomProjections {
                histories: vec![RoomHistoryProjection {
                    history_id: hist_id.clone(),
                    export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
                    database_fqn: "com.example.Db".to_string(),
                    db_id: None,
                    latest_seen_version: Some(11),
                }],
                snapshots: vec![(v10_id, snap10)],
                daos: Vec::new(),
                auto_migration_evidence: Vec::new(),
                issues: Vec::new(),
            }),
        };

        // DI: heuristic-only -> Indeterminate; 2 definite + 1 blocker -> Multiple; exact qualifier match!
        let dm = DiModuleId::new("hilt", &b, ":app", "main", "M", 0);
        let reg_h = DiRegistrationId::new(dm.as_str(), "heurBind", 0);
        let reg_d1 = DiRegistrationId::new(dm.as_str(), "def1", 1);
        let reg_d2 = DiRegistrationId::new(dm.as_str(), "def2", 2);
        let reg_blk = DiRegistrationId::new(dm.as_str(), "blk", 3);
        let svc_h = DiServiceId::new("dagger", "com.example.Heur", "absent");
        let svc_m = DiServiceId::new("dagger", "com.example.Multi", "known:q:1:foo");
        let eh = EdgeId::new("exposes", &svc_h.as_node_id(), &reg_h.as_node_id(), "");
        let ed1 = EdgeId::new("exposes", &svc_m.as_node_id(), &reg_d1.as_node_id(), "");
        let ed2 = EdgeId::new("exposes", &svc_m.as_node_id(), &reg_d2.as_node_id(), "");
        let eb = EdgeId::new("exposes", &svc_m.as_node_id(), &reg_blk.as_node_id(), "");

        let d_out = DomainOutput {
            domain: DomainKind::Di,
            input_digest: [2u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(dm.as_node_id(), DomainKind::Di, "di_module", "M", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(reg_h.as_node_id(), DomainKind::Di, "di_binding", "h", Knowledge::Heuristic, Some(ReasonCode::VariantApplicabilityUnknown), None, &empty_obj(), vec![ev("app/A.kt", 2, 1)]).unwrap(),
                NodeRecord::new_source_backed(reg_d1.as_node_id(), DomainKind::Di, "di_binding", "d1", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 3, 1)]).unwrap(),
                NodeRecord::new_source_backed(reg_d2.as_node_id(), DomainKind::Di, "di_binding", "d2", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 4, 1)]).unwrap(),
                NodeRecord::new_source_backed(reg_blk.as_node_id(), DomainKind::Di, "di_binding", "b", Knowledge::Unresolved, Some(ReasonCode::UnresolvedSymbol), None, &empty_obj(), vec![ev("app/A.kt", 5, 1)]).unwrap(),
                NodeRecord::new_source_backed(svc_h.as_node_id(), DomainKind::Di, "di_service", "Heur", Knowledge::Derived, None, None, &empty_obj(), vec![ev("app/A.kt", 2, 1)]).unwrap(),
                NodeRecord::new_source_backed(svc_m.as_node_id(), DomainKind::Di, "di_service", "Multi", Knowledge::Derived, None, None, &empty_obj(), vec![ev("app/A.kt", 3, 1)]).unwrap(),
            ],
            edges: vec![
                EdgeRecord::new_source_backed(eh.clone(), DomainKind::Di, "exposes", svc_h.as_node_id(), reg_h.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 2, 1)]).unwrap(),
                EdgeRecord::new_source_backed(ed1.clone(), DomainKind::Di, "exposes", svc_m.as_node_id(), reg_d1.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 3, 1)]).unwrap(),
                EdgeRecord::new_source_backed(ed2.clone(), DomainKind::Di, "exposes", svc_m.as_node_id(), reg_d2.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 4, 1)]).unwrap(),
                EdgeRecord::new_source_backed(eb.clone(), DomainKind::Di, "exposes", svc_m.as_node_id(), reg_blk.as_node_id(), Knowledge::Unresolved, Some(ReasonCode::UnresolvedSymbol), None, &empty_obj(), vec![ev("app/A.kt", 5, 1)]).unwrap(),
            ],
            diagnostics: Vec::new(),
            projections: DomainProjections::Di(DiProjections {
                modules: vec![DiModuleProjection {
                    node_id: dm.clone(),
                    binding_family: BindingFamily::Dagger,
                    kind: DiModuleKind::DaggerModule,
                    build_id: b.clone(),
                    gradle_project_id: Some(m_app.clone()),
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    installed_in: Vec::new(),
                    replaces: Vec::new(),
                    implements_expect_id: None,
                }],
                bindings: vec![
                    DiBindingProjection { node_id: reg_h.clone(), variant: DiBindingVariant::Dagger { origin_tag: DaggerOriginTag::Hilt }, owner: BindingOwner::Module { id: dm.clone() }, gradle_project_id: Some(m_app.clone()), build_id: b.clone(), source_set: "main".to_string(), purpose: Purpose::Production, binding_kind: "provides".to_string(), lifetime: None, scope_label: None, multibinding_kind: None },
                    DiBindingProjection { node_id: reg_d1.clone(), variant: DiBindingVariant::Dagger { origin_tag: DaggerOriginTag::Hilt }, owner: BindingOwner::Module { id: dm.clone() }, gradle_project_id: Some(m_app.clone()), build_id: b.clone(), source_set: "main".to_string(), purpose: Purpose::Production, binding_kind: "provides".to_string(), lifetime: None, scope_label: None, multibinding_kind: None },
                    DiBindingProjection { node_id: reg_d2.clone(), variant: DiBindingVariant::Dagger { origin_tag: DaggerOriginTag::Hilt }, owner: BindingOwner::Module { id: dm.clone() }, gradle_project_id: Some(m_app.clone()), build_id: b.clone(), source_set: "main".to_string(), purpose: Purpose::Production, binding_kind: "provides".to_string(), lifetime: None, scope_label: None, multibinding_kind: None },
                    DiBindingProjection { node_id: reg_blk.clone(), variant: DiBindingVariant::Dagger { origin_tag: DaggerOriginTag::Hilt }, owner: BindingOwner::Module { id: dm }, gradle_project_id: Some(m_app.clone()), build_id: b, source_set: "main".to_string(), purpose: Purpose::Production, binding_kind: "provides".to_string(), lifetime: None, scope_label: None, multibinding_kind: None },
                ],
                exposes: vec![
                    DiExposeProjection { edge_id: eh, service_id: svc_h, reg_id: reg_h, is_primary: true, type_lookup_key: "com.example.Heur".to_string(), qualifier_key: "absent".to_string(), registry_key: None, declared_type: "com.example.Heur".to_string(), declared_qualifier: QualifierRef::Absent },
                    DiExposeProjection { edge_id: ed1, service_id: svc_m.clone(), reg_id: reg_d1, is_primary: true, type_lookup_key: "com.example.Multi".to_string(), qualifier_key: "known:q:1:foo".to_string(), registry_key: None, declared_type: "com.example.Multi".to_string(), declared_qualifier: QualifierRef::Known { key: "q".to_string(), args: vec!["foo".to_string()] } },
                    DiExposeProjection { edge_id: ed2, service_id: svc_m.clone(), reg_id: reg_d2, is_primary: true, type_lookup_key: "com.example.Multi".to_string(), qualifier_key: "known:q:1:foo".to_string(), registry_key: None, declared_type: "com.example.Multi".to_string(), declared_qualifier: QualifierRef::Known { key: "q".to_string(), args: vec!["foo".to_string()] } },
                    DiExposeProjection { edge_id: eb, service_id: svc_m, reg_id: reg_blk, is_primary: true, type_lookup_key: "com.example.Multi".to_string(), qualifier_key: "known:q:1:foo".to_string(), registry_key: None, declared_type: "com.example.Multi".to_string(), declared_qualifier: QualifierRef::Known { key: "q".to_string(), args: vec!["foo".to_string()] } },
                ],
                requests: Vec::new(),
            }),
        };

        let g_out = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [3u8; 32],
            nodes: vec![gradle_node(&m_app, ":app", "app/A.kt", 1)],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(GradleProjections {
                deps: Vec::new(),
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        publish(
            &mut writer,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("RD".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f],
                removed_files: Vec::new(),
                affected_domains: vec![g_out, r_out, d_out],
            },
            || Ok(()),
        )
        .unwrap();

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();

        // Malformed latest export returns Unavailable, NOT Single(v10)!
        let rm = qe
            .load_room_diff_inputs(&RoomDiffQueryRequest {
                history_id: Some(hist_id),
                export_root: None,
                database_fqn: None,
                from_version: None,
                to_version: None,
            })
            .unwrap();
        assert!(matches!(rm.selection, RoomSelection::Unavailable { .. }));

        // Heuristic-only DI binding yields Indeterminate (never Unique!).
        let h_res = qe
            .find_di_binding(&FindDiBindingRequest {
                type_query: "com.example.Heur".to_string(),
                match_mode: "auto".to_string(),
                qualifier_filter: None,
                build_id: None,
                gradle_project: None,
                source_set: None,
                family: None,
                include_tests: false,
                include_multibindings: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(h_res.lookup_outcome, LookupOutcome::Indeterminate);
        assert_eq!(h_res.distinct_match_count, 0);
        assert_eq!(h_res.possible_match_count, 1);

        // Multiple definite + blocker yields Multiple (not masked by blocker!).
        let m_res = qe
            .find_di_binding(&FindDiBindingRequest {
                type_query: "com.example.Multi".to_string(),
                match_mode: "auto".to_string(),
                qualifier_filter: Some("q".to_string()),
                build_id: None,
                gradle_project: None,
                source_set: None,
                family: None,
                include_tests: false,
                include_multibindings: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(m_res.lookup_outcome, LookupOutcome::Multiple);
        assert_eq!(m_res.distinct_match_count, 2);
        assert_eq!(m_res.blocker_count, 1);

        // Substring of qualifier arg ("foo") MUST NOT match qualifier key "q"!
        let q_miss = qe
            .find_di_binding(&FindDiBindingRequest {
                type_query: "com.example.Multi".to_string(),
                match_mode: "auto".to_string(),
                qualifier_filter: Some("foo".to_string()),
                build_id: None,
                gradle_project: None,
                source_set: None,
                family: None,
                include_tests: false,
                include_multibindings: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(q_miss.lookup_outcome, LookupOutcome::Missing);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_turn1_regressions_diff_sparse_room_and_strict_lowering() {
        let dir = temp_dir("turn1-diff-sparse");
        let base_db = dir.join("base.db");
        let head_db = dir.join("head.db");
        let mut wb = open_writer(&base_db, "/repo").unwrap();

        let b = BuildId::root();
        let m_a = ModuleId::new(&b, ":a");
        let f_ok = mk_file("a/A.kt", 1, ParseStatus::Ok, Vec::new());
        let f_rm = mk_file("a/Rm.json", 2, ParseStatus::Ok, Vec::new());
        let f_del = mk_file("a/Del.kt", 3, ParseStatus::Ok, Vec::new());

        let hist_id = RoomHistoryId::new("a/schemas", "com.example.Db");
        let v1_id = RoomSchemaVersionId::new(&hist_id, 1);
        let v_hi_id = RoomSchemaVersionId::new(&hist_id, 2_000_000_000);
        let mk_snap = |v: i32| RoomSchemaSnapshot {
            history_id: hist_id.clone(),
            export_root: RepoPath::new_non_empty("a/schemas").unwrap(),
            database_fqn: "com.example.Db".to_string(),
            version: v,
            db_id: None,
            identity_hash: format!("h{v}"),
            format_version: 1,
            tables: Vec::new(),
            views: Vec::new(),
            setup_queries: Vec::new(),
            unknown_fields: Vec::new(),
        };

        // Strict lowering rejects RoomSchemaSnapshot.views missing from version semantic_json.
        let view = RoomView {
            view_name: "v".to_string(),
            raw_create_sql: "CREATE VIEW v AS SELECT 1".to_string(),
        };
        let mut bad_snap = mk_snap(1);
        bad_snap.views = vec![view];
        let bad_room = DomainOutput {
            domain: DomainKind::Room,
            input_digest: [9u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(hist_id.as_node_id(), DomainKind::Room, "room_history", "Db", Knowledge::Declared, None, None, &empty_obj(), vec![ev("a/Rm.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(v1_id.as_node_id(), DomainKind::Room, "room_schema_ver", "v1", Knowledge::Declared, None, None, &empty_obj(), vec![ev("a/Rm.json", 1, 1)]).unwrap(),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Room(RoomProjections {
                histories: vec![RoomHistoryProjection {
                    history_id: hist_id.clone(),
                    export_root: RepoPath::new_non_empty("a/schemas").unwrap(),
                    database_fqn: "com.example.Db".to_string(),
                    db_id: None,
                    latest_seen_version: Some(1),
                }],
                snapshots: vec![(v1_id.clone(), bad_snap)],
                daos: Vec::new(),
                auto_migration_evidence: Vec::new(),
                issues: Vec::new(),
            }),
        };
        assert!(matches!(
            publish(
                &mut wb,
                &PublicationPlan {
                    baseline: None,
                    canonical_analysis_root: "/repo".to_string(),
                    resolution_options_hash: [0u8; 32],
                    input_manifest_digest: [1u8; 32],
                    root_project_name: Some("P".to_string()),
                    settings_path: None,
                    git_commit: None,
                    git_dirty: None,
                    upserted_files: vec![f_rm.clone()],
                    removed_files: Vec::new(),
                    affected_domains: vec![bad_room],
                },
                || Ok(()),
            ),
            Err(StoreError::CorruptIndex(_))
        ));

        // Base DB with sparse Room versions (1 and 2_000_000_000) + Gradle nodes on f_ok and f_del.
        let r_base = DomainOutput {
            domain: DomainKind::Room,
            input_digest: [1u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(hist_id.as_node_id(), DomainKind::Room, "room_history", "Db", Knowledge::Declared, None, None, &empty_obj(), vec![ev("a/Rm.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(v1_id.as_node_id(), DomainKind::Room, "room_schema_ver", "v1", Knowledge::Declared, None, None, &empty_obj(), vec![ev("a/Rm.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(v_hi_id.as_node_id(), DomainKind::Room, "room_schema_ver", "vhi", Knowledge::Declared, None, None, &empty_obj(), vec![ev("a/Rm.json", 1, 1)]).unwrap(),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Room(RoomProjections {
                histories: vec![RoomHistoryProjection {
                    history_id: hist_id.clone(),
                    export_root: RepoPath::new_non_empty("a/schemas").unwrap(),
                    database_fqn: "com.example.Db".to_string(),
                    db_id: None,
                    latest_seen_version: Some(2_000_000_000),
                }],
                snapshots: vec![(v1_id.clone(), mk_snap(1)), (v_hi_id, mk_snap(2_000_000_000))],
                daos: Vec::new(),
                auto_migration_evidence: Vec::new(),
                issues: Vec::new(),
            }),
        };
        let m_del = ModuleId::new(&b, ":del");
        let g_base = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [2u8; 32],
            nodes: vec![
                gradle_node(&m_a, ":a", "a/A.kt", 1),
                gradle_node(&m_del, ":del", "a/Del.kt", 1),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(GradleProjections {
                deps: Vec::new(),
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };
        publish(
            &mut wb,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("P".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_ok, f_rm, f_del],
                removed_files: Vec::new(),
                affected_domains: vec![g_base, r_base],
            },
            || Ok(()),
        )
        .unwrap();

        // Sparse Room absent_version_ranges completes instantly in O(N)!
        let qe = QueryEngine::open(&base_db, "/repo", false).unwrap();
        let rm = qe
            .load_room_diff_inputs(&RoomDiffQueryRequest {
                history_id: Some(hist_id.clone()),
                export_root: None,
                database_fqn: None,
                from_version: None,
                to_version: None,
            })
            .unwrap();
        match rm.selection {
            RoomSelection::Comparison { absent_version_ranges, .. } => {
                assert_eq!(absent_version_ranges.len(), 1);
                assert_eq!(absent_version_ranges[0].start, 2);
                assert_eq!(absent_version_ranges[0].end_inclusive, 1_999_999_999);
            }
            other => panic!("expected Comparison, got {other:?}"),
        }

        // Head DB: a/A.kt regressed ok -> partial (so :a loss is UnknownDueToCoverageRegression),
        // a/Del.kt intentionally deleted (so :del loss is Removed),
        // Room domain row stays present with 0 exports (so v1 loss is UnknownDueToCoverageRegression!).
        let mut wh = open_writer(&head_db, "/repo").unwrap();
        let f_partial = mk_file("a/A.kt", 9, ParseStatus::Partial, Vec::new());
        let g_head = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [3u8; 32],
            nodes: Vec::new(),
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(GradleProjections {
                deps: Vec::new(),
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };
        let r_head = DomainOutput {
            domain: DomainKind::Room,
            input_digest: [4u8; 32],
            nodes: Vec::new(),
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Room(RoomProjections {
                histories: Vec::new(),
                snapshots: Vec::new(),
                daos: Vec::new(),
                auto_migration_evidence: Vec::new(),
                issues: Vec::new(),
            }),
        };
        publish(
            &mut wh,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [2u8; 32],
                root_project_name: Some("P".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_partial],
                removed_files: Vec::new(),
                affected_domains: vec![g_head, r_head],
            },
            || Ok(()),
        )
        .unwrap();

        let report = diff_snapshots(&base_db, &head_db, &SnapshotDiffOptions::default()).unwrap();
        let a_entry = report.entries.iter().find(|e| e.id == m_a.as_str()).unwrap();
        assert_eq!(a_entry.change, SnapshotDiffKind::UnknownDueToCoverageRegression);
        let del_entry = report.entries.iter().find(|e| e.id == m_del.as_str()).unwrap();
        assert_eq!(del_entry.change, SnapshotDiffKind::Removed);
        let v1_entry = report.entries.iter().find(|e| e.id == v1_id.as_str()).unwrap();
        assert_eq!(v1_entry.change, SnapshotDiffKind::UnknownDueToCoverageRegression);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_turn2_settlement_gate_all_7_counterexamples() {
        use analysis::model::room::{
            AutoMigrationEvidence, AutoMigrationSpecKind, RoomExportIssue, RoomExportIssueKind,
        };

        let dir = temp_dir("turn2-gate");
        let db = dir.join("gate.db");
        let mut writer = open_writer(&db, "/repo").unwrap();

        let b = BuildId::root();
        let m_app = ModuleId::new(&b, ":app");
        let m_target = ModuleId::new(&b, ":target");
        let m_lib_iso = ModuleId::new(&b, ":lib_iso");
        let m_app_iso = ModuleId::new(&b, ":app_iso");
        let m_ua = ModuleId::new(&b, ":ua");

        let f_kt = mk_file("app/A.kt", 1, ParseStatus::Ok, Vec::new());
        let f_rm = mk_file("app/schemas/com.example.DbA/10.json", 2, ParseStatus::Ok, Vec::new());
        let f_rm11 = mk_file("app/schemas/com.example.DbA/11.json", 3, ParseStatus::Error, Vec::new());
        let f_rm12 = mk_file("app/schemas/com.example.DbA/12.json", 4, ParseStatus::Ok, Vec::new());

        // 1. Same-length mismatched auto_migration_evidence rejected loudly!
        let h_a = RoomHistoryId::new("app/schemas", "com.example.DbA");
        let v10 = RoomSchemaVersionId::new(&h_a, 10);
        let mig_1_2 = AutoMigrationEvidence {
            db_id: None,
            from_version: 1,
            to_version: 2,
            spec_class: None,
            kind: AutoMigrationSpecKind::DeleteTable { table_name: "t1".to_string() },
            evidence: ev("app/A.kt", 1, 1),
        };
        let mig_3_4 = AutoMigrationEvidence {
            db_id: None,
            from_version: 3,
            to_version: 4,
            spec_class: None,
            kind: AutoMigrationSpecKind::DeleteTable { table_name: "t2".to_string() },
            evidence: ev("app/A.kt", 2, 1),
        };
        let bad_mig_sem = serde_json::json!({ "auto_migration_evidence": [mig_3_4] });
        let bad_mig_out = DomainOutput {
            domain: DomainKind::Room,
            input_digest: [1u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(h_a.as_node_id(), DomainKind::Room, "room_history", "DbA", Knowledge::Declared, None, None, &bad_mig_sem, vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(v10.as_node_id(), DomainKind::Room, "room_schema_ver", "v10", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Room(RoomProjections {
                histories: vec![RoomHistoryProjection {
                    history_id: h_a.clone(),
                    export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
                    database_fqn: "com.example.DbA".to_string(),
                    db_id: None,
                    latest_seen_version: Some(10),
                }],
                snapshots: vec![(v10.clone(), RoomSchemaSnapshot {
                    history_id: h_a.clone(),
                    export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
                    database_fqn: "com.example.DbA".to_string(),
                    version: 10,
                    db_id: None,
                    identity_hash: "h10".to_string(),
                    format_version: 1,
                    tables: Vec::new(),
                    views: Vec::new(),
                    setup_queries: Vec::new(),
                    unknown_fields: Vec::new(),
                })],
                daos: Vec::new(),
                auto_migration_evidence: vec![mig_1_2],
                issues: Vec::new(),
            }),
        };
        assert!(matches!(
            publish(
                &mut writer,
                &PublicationPlan {
                    baseline: None,
                    canonical_analysis_root: "/repo".to_string(),
                    resolution_options_hash: [0u8; 32],
                    input_manifest_digest: [1u8; 32],
                    root_project_name: Some("Gate".to_string()),
                    settings_path: None,
                    git_commit: None,
                    git_dirty: None,
                    upserted_files: vec![f_kt.clone(), f_rm.clone()],
                    removed_files: Vec::new(),
                    affected_domains: vec![bad_mig_out],
                },
                || Ok(()),
            ),
            Err(StoreError::CorruptIndex(_))
        ));

        // 2. Non-table room_fk endpoint (targeting room_schema_ver) rejected loudly!
        let tbl_id = RoomTableId::new(&v10, "items");
        let col_id = RoomColumnId::for_table(&tbl_id, "id");
        let bad_fk_edge = EdgeId::new("room_fk", &tbl_id.as_node_id(), &v10.as_node_id(), "bad");
        let bad_fk_sem = serde_json::json!({
            "to_table_name": "items",
            "columns": ["id"],
            "ref_columns": ["id"],
            "on_delete": "CASCADE",
            "on_update": "NO ACTION",
            "is_deferrable": "unknown",
        });
        let bad_fk_out = DomainOutput {
            domain: DomainKind::Room,
            input_digest: [2u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(h_a.as_node_id(), DomainKind::Room, "room_history", "DbA", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(v10.as_node_id(), DomainKind::Room, "room_schema_ver", "v10", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(tbl_id.as_node_id(), DomainKind::Room, "room_table", "items", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(col_id.as_node_id(), DomainKind::Room, "room_column", "id", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
            ],
            edges: vec![
                EdgeRecord::new_source_backed(bad_fk_edge, DomainKind::Room, "room_fk", tbl_id.as_node_id(), v10.as_node_id(), Knowledge::Declared, None, None, &bad_fk_sem, vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
            ],
            diagnostics: Vec::new(),
            projections: DomainProjections::Room(RoomProjections {
                histories: vec![RoomHistoryProjection {
                    history_id: h_a.clone(),
                    export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
                    database_fqn: "com.example.DbA".to_string(),
                    db_id: None,
                    latest_seen_version: Some(10),
                }],
                snapshots: vec![(v10.clone(), RoomSchemaSnapshot {
                    history_id: h_a.clone(),
                    export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
                    database_fqn: "com.example.DbA".to_string(),
                    version: 10,
                    db_id: None,
                    identity_hash: "h10".to_string(),
                    format_version: 1,
                    tables: vec![RoomTable {
                        table_name: "items".to_string(),
                        is_virtual: false,
                        fts_version: None,
                        fts_options: None,
                        content_sync_triggers: Vec::new(),
                        primary_key_columns: vec!["id".to_string()],
                        columns: vec![RoomColumn { column_name: "id".to_string(), field_path: "id".to_string(), affinity: "INTEGER".to_string(), not_null: true, default_kind: DefaultKind::Absent }],
                        indices: Vec::new(),
                        foreign_keys: vec![RoomForeignKey { to_table_name: "items".to_string(), columns: vec!["id".to_string()], ref_columns: vec!["id".to_string()], on_delete: "CASCADE".to_string(), on_update: "NO ACTION".to_string(), is_deferrable: DeferrableState::Unknown }],
                        raw_create_sql: "CREATE TABLE items (id INTEGER PRIMARY KEY)".to_string(),
                    }],
                    views: Vec::new(),
                    setup_queries: Vec::new(),
                    unknown_fields: Vec::new(),
                })],
                daos: Vec::new(),
                auto_migration_evidence: Vec::new(),
                issues: Vec::new(),
            }),
        };
        assert!(matches!(
            publish(
                &mut writer,
                &PublicationPlan {
                    baseline: None,
                    canonical_analysis_root: "/repo".to_string(),
                    resolution_options_hash: [0u8; 32],
                    input_manifest_digest: [1u8; 32],
                    root_project_name: Some("Gate".to_string()),
                    settings_path: None,
                    git_commit: None,
                    git_dirty: None,
                    upserted_files: vec![f_kt.clone(), f_rm.clone()],
                    removed_files: Vec::new(),
                    affected_domains: vec![bad_fk_out],
                },
                || Ok(()),
            ),
            Err(StoreError::CorruptIndex(_))
        ));

        // Now publish a clean DB covering:
        // - Counterexample 4: unresolved qualifier candidate on qualified DI query -> Indeterminate
        // - Counterexample 5: blast radius unknown applicability -> Heuristic + partial
        // - Isolation with include_tests: true on AppIsolated --impl--> LibIsolated --testApi--> Target
        // - Counterexample 6: malformed intermediate Room 11.json NOT in absent_version_ranges!
        let (e_ti, p_ti) = gradle_dep(&m_lib_iso, &m_target, "testApi", ComponentKind::UnitTest, DepRole::Api, None, Knowledge::Declared, None, "app/A.kt", 1);
        let (e_ai, p_ai) = gradle_dep(&m_app_iso, &m_lib_iso, "implementation", ComponentKind::Main, DepRole::Implementation, None, Knowledge::Declared, None, "app/A.kt", 2);
        let (e_ua, mut p_ua) = gradle_dep(&m_ua, &m_target, "ua", ComponentKind::Main, DepRole::Api, None, Knowledge::Declared, None, "app/A.kt", 3);
        p_ua.applicability_kind = ApplicabilityKind::Unknown;

        let g_out = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [1u8; 32],
            nodes: vec![
                gradle_node(&m_app, ":app", "app/A.kt", 1),
                gradle_node(&m_target, ":target", "app/A.kt", 1),
                gradle_node(&m_lib_iso, ":lib_iso", "app/A.kt", 1),
                gradle_node(&m_app_iso, ":app_iso", "app/A.kt", 1),
                gradle_node(&m_ua, ":ua", "app/A.kt", 1),
            ],
            edges: vec![e_ti, e_ai, e_ua],
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(GradleProjections {
                deps: vec![p_ti, p_ai, p_ua],
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        let dm = DiModuleId::new("hilt", &b, ":app", "main", "M", 0);
        let reg_uq = DiRegistrationId::new(dm.as_str(), "uq", 0);
        let svc_uq = DiServiceId::new("dagger", "com.example.RepoQ", &format!("unresolved:{}", reg_uq.as_str()));
        let e_uq = EdgeId::new("exposes", &svc_uq.as_node_id(), &reg_uq.as_node_id(), "");
        let d_out = DomainOutput {
            domain: DomainKind::Di,
            input_digest: [2u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(dm.as_node_id(), DomainKind::Di, "di_module", "M", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(reg_uq.as_node_id(), DomainKind::Di, "di_binding", "uq", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 2, 1)]).unwrap(),
                NodeRecord::new_source_backed(svc_uq.as_node_id(), DomainKind::Di, "di_service", "RepoQ", Knowledge::Derived, None, None, &empty_obj(), vec![ev("app/A.kt", 2, 1)]).unwrap(),
            ],
            edges: vec![
                EdgeRecord::new_source_backed(e_uq.clone(), DomainKind::Di, "exposes", svc_uq.as_node_id(), reg_uq.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/A.kt", 2, 1)]).unwrap(),
            ],
            diagnostics: Vec::new(),
            projections: DomainProjections::Di(DiProjections {
                modules: vec![DiModuleProjection {
                    node_id: dm.clone(),
                    binding_family: BindingFamily::Dagger,
                    kind: DiModuleKind::DaggerModule,
                    build_id: b.clone(),
                    gradle_project_id: Some(m_app.clone()),
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    installed_in: Vec::new(),
                    replaces: Vec::new(),
                    implements_expect_id: None,
                }],
                bindings: vec![DiBindingProjection {
                    node_id: reg_uq.clone(),
                    variant: DiBindingVariant::Dagger { origin_tag: DaggerOriginTag::Hilt },
                    owner: BindingOwner::Module { id: dm },
                    gradle_project_id: Some(m_app),
                    build_id: b,
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    binding_kind: "provides".to_string(),
                    lifetime: None,
                    scope_label: None,
                    multibinding_kind: None,
                }],
                exposes: vec![DiExposeProjection {
                    edge_id: e_uq,
                    service_id: svc_uq,
                    reg_id: reg_uq.clone(),
                    is_primary: true,
                    type_lookup_key: "com.example.RepoQ".to_string(),
                    qualifier_key: format!("unresolved:{}", reg_uq.as_str()),
                    registry_key: None,
                    declared_type: "com.example.RepoQ".to_string(),
                    declared_qualifier: QualifierRef::Unresolved { reg_id: reg_uq },
                }],
                requests: Vec::new(),
            }),
        };

        let v12 = RoomSchemaVersionId::new(&h_a, 12);
        let issue11 = RoomExportIssue {
            kind: RoomExportIssueKind::MalformedJson,
            path: RepoPath::new_non_empty("app/schemas/com.example.DbA/11.json").unwrap(),
            span: Some(Span::point(1, 1).unwrap()),
            message_key: "invalid_json".to_string(),
        };
        let hist_sem = serde_json::json!({ "issues": [issue11] });
        let r_out = DomainOutput {
            domain: DomainKind::Room,
            input_digest: [3u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(h_a.as_node_id(), DomainKind::Room, "room_history", "DbA", Knowledge::Declared, None, None, &hist_sem, vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(v10.as_node_id(), DomainKind::Room, "room_schema_ver", "v10", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(v12.as_node_id(), DomainKind::Room, "room_schema_ver", "v12", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/12.json", 1, 1)]).unwrap(),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Room(RoomProjections {
                histories: vec![RoomHistoryProjection {
                    history_id: h_a.clone(),
                    export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
                    database_fqn: "com.example.DbA".to_string(),
                    db_id: None,
                    latest_seen_version: Some(12),
                }],
                snapshots: vec![
                    (v10, RoomSchemaSnapshot { history_id: h_a.clone(), export_root: RepoPath::new_non_empty("app/schemas").unwrap(), database_fqn: "com.example.DbA".to_string(), version: 10, db_id: None, identity_hash: "h10".to_string(), format_version: 1, tables: Vec::new(), views: Vec::new(), setup_queries: Vec::new(), unknown_fields: Vec::new() }),
                    (v12, RoomSchemaSnapshot { history_id: h_a.clone(), export_root: RepoPath::new_non_empty("app/schemas").unwrap(), database_fqn: "com.example.DbA".to_string(), version: 12, db_id: None, identity_hash: "h12".to_string(), format_version: 1, tables: Vec::new(), views: Vec::new(), setup_queries: Vec::new(), unknown_fields: Vec::new() }),
                ],
                daos: Vec::new(),
                auto_migration_evidence: Vec::new(),
                issues: vec![issue11],
            }),
        };

        publish(
            &mut writer,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("Gate".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_kt, f_rm, f_rm11, f_rm12],
                removed_files: Vec::new(),
                affected_domains: vec![g_out, d_out, r_out],
            },
            || Ok(()),
        )
        .unwrap();

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();

        // Counterexample 4: unresolved qualifier on qualified query -> Indeterminate (NOT Missing!).
        let di_q = qe
            .find_di_binding(&FindDiBindingRequest {
                type_query: "com.example.RepoQ".to_string(),
                match_mode: "auto".to_string(),
                qualifier_filter: Some("prod".to_string()),
                build_id: None,
                gradle_project: None,
                source_set: None,
                family: None,
                include_tests: false,
                include_multibindings: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(di_q.lookup_outcome, LookupOutcome::Indeterminate);
        assert_eq!(di_q.blocker_count, 1);

        // Counterexample 5 + include_tests: true isolation proof!
        let br = qe
            .module_blast_radius(&BlastRadiusRequest {
                target: ":target".to_string(),
                target_kind: "module".to_string(),
                max_depth: None,
                section: "compile_abi_impact".to_string(),
                include_tests: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(br.page.completeness.analysis, "partial");
        assert!(br.page.completeness.limitations.iter().any(|l| l.code == "UNKNOWN_APPLICABILITY"));
        let ua_item = br.page.items.iter().find(|k| k.item.module_id == m_ua.as_str()).unwrap();
        assert_eq!(ua_item.item.knowledge, Knowledge::Heuristic);
        // AppIsolated MUST NOT appear in production compile_abi_impact even with include_tests: true!
        assert!(!br.page.items.iter().any(|k| k.item.module_id == m_app_iso.as_str()));

        // Counterexample 6: malformed 11.json is NOT inside absent_version_ranges!
        let rm = qe
            .load_room_diff_inputs(&RoomDiffQueryRequest {
                history_id: Some(h_a),
                export_root: None,
                database_fqn: None,
                from_version: Some(10),
                to_version: Some(12),
            })
            .unwrap();
        match rm.selection {
            RoomSelection::Comparison { absent_version_ranges, .. } => {
                assert!(absent_version_ranges.is_empty(), "expected empty absent ranges, got {absent_version_ranges:?}");
            }
            other => panic!("expected Comparison, got {other:?}"),
        }

        // Counterexample 2: export refuses overwriting existing unreadable file!
        let existing_unreadable = dir.join("unreadable.db");
        std::fs::write(&existing_unreadable, b"not-a-db").unwrap();
        assert!(matches!(
            export_static_snapshot(&db, &existing_unreadable),
            Err(StoreError::IncompatibleSchema(_))
        ));

        // Counterexample 3: scoped Room history regression (A loses export while B gains v2;
        // unrelated DAO deletion in B stays Removed!).
        let b_db = dir.join("b.db");
        let h_db = dir.join("h.db");
        let mut wb = open_writer(&b_db, "/repo").unwrap();
        let mut wh = open_writer(&h_db, "/repo").unwrap();
        let fa = mk_file("ha/1.json", 1, ParseStatus::Ok, Vec::new());
        let fb1 = mk_file("hb/1.json", 2, ParseStatus::Ok, Vec::new());
        let fb2 = mk_file("hb/2.json", 3, ParseStatus::Ok, Vec::new());
        let fdao = mk_file("hb/Dao.kt", 4, ParseStatus::Ok, Vec::new());
        let ha_id = RoomHistoryId::new("ha", "com.example.A");
        let hb_id = RoomHistoryId::new("hb", "com.example.B");
        let ha_v1 = RoomSchemaVersionId::new(&ha_id, 1);
        let hb_v1 = RoomSchemaVersionId::new(&hb_id, 1);
        let hb_v2 = RoomSchemaVersionId::new(&hb_id, 2);
        let dao_b = analysis::id::RoomDaoId::new(&m_target, "hb", "com.example.DaoB");
        let snap_for = |h: &RoomHistoryId, root: &str, fqn: &str, v: i32| RoomSchemaSnapshot {
            history_id: h.clone(),
            export_root: RepoPath::new_non_empty(root).unwrap(),
            database_fqn: fqn.to_string(),
            version: v,
            db_id: None,
            identity_hash: format!("{fqn}-{v}"),
            format_version: 1,
            tables: Vec::new(),
            views: Vec::new(),
            setup_queries: Vec::new(),
            unknown_fields: Vec::new(),
        };
        publish(&mut wb, &PublicationPlan {
            baseline: None,
            canonical_analysis_root: "/repo".to_string(),
            resolution_options_hash: [0u8; 32],
            input_manifest_digest: [1u8; 32],
            root_project_name: Some("Scope".to_string()),
            settings_path: None,
            git_commit: None,
            git_dirty: None,
            upserted_files: vec![fa.clone(), fb1.clone(), fdao.clone()],
            removed_files: Vec::new(),
            affected_domains: vec![DomainOutput {
                domain: DomainKind::Room,
                input_digest: [1u8; 32],
                nodes: vec![
                    NodeRecord::new_source_backed(ha_id.as_node_id(), DomainKind::Room, "room_history", "A", Knowledge::Declared, None, None, &empty_obj(), vec![ev("ha/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(ha_v1.as_node_id(), DomainKind::Room, "room_schema_ver", "v1", Knowledge::Declared, None, None, &empty_obj(), vec![ev("ha/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(hb_id.as_node_id(), DomainKind::Room, "room_history", "B", Knowledge::Declared, None, None, &empty_obj(), vec![ev("hb/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(hb_v1.as_node_id(), DomainKind::Room, "room_schema_ver", "v1", Knowledge::Declared, None, None, &empty_obj(), vec![ev("hb/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(dao_b.as_node_id(), DomainKind::Room, "room_dao", "DaoB", Knowledge::Declared, None, None, &empty_obj(), vec![ev("hb/Dao.kt", 1, 1)]).unwrap(),
                ],
                edges: Vec::new(),
                diagnostics: Vec::new(),
                projections: DomainProjections::Room(RoomProjections {
                    histories: vec![
                        RoomHistoryProjection { history_id: ha_id.clone(), export_root: RepoPath::new_non_empty("ha").unwrap(), database_fqn: "com.example.A".to_string(), db_id: None, latest_seen_version: Some(1) },
                        RoomHistoryProjection { history_id: hb_id.clone(), export_root: RepoPath::new_non_empty("hb").unwrap(), database_fqn: "com.example.B".to_string(), db_id: None, latest_seen_version: Some(1) },
                    ],
                    snapshots: vec![
                        (ha_v1.clone(), snap_for(&ha_id, "ha", "com.example.A", 1)),
                        (hb_v1, snap_for(&hb_id, "hb", "com.example.B", 1)),
                    ],
                    daos: Vec::new(),
                    auto_migration_evidence: Vec::new(),
                    issues: Vec::new(),
                }),
            }],
        }, || Ok(())).unwrap();

        publish(&mut wh, &PublicationPlan {
            baseline: None,
            canonical_analysis_root: "/repo".to_string(),
            resolution_options_hash: [0u8; 32],
            input_manifest_digest: [2u8; 32],
            root_project_name: Some("Scope".to_string()),
            settings_path: None,
            git_commit: None,
            git_dirty: None,
            upserted_files: vec![fb1, fb2],
            removed_files: Vec::new(),
            affected_domains: vec![DomainOutput {
                domain: DomainKind::Room,
                input_digest: [2u8; 32],
                nodes: vec![
                    NodeRecord::new_source_backed(hb_id.as_node_id(), DomainKind::Room, "room_history", "B", Knowledge::Declared, None, None, &empty_obj(), vec![ev("hb/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(RoomSchemaVersionId::new(&hb_id, 1).as_node_id(), DomainKind::Room, "room_schema_ver", "v1", Knowledge::Declared, None, None, &empty_obj(), vec![ev("hb/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(hb_v2.as_node_id(), DomainKind::Room, "room_schema_ver", "v2", Knowledge::Declared, None, None, &empty_obj(), vec![ev("hb/2.json", 1, 1)]).unwrap(),
                ],
                edges: Vec::new(),
                diagnostics: Vec::new(),
                projections: DomainProjections::Room(RoomProjections {
                    histories: vec![RoomHistoryProjection { history_id: hb_id.clone(), export_root: RepoPath::new_non_empty("hb").unwrap(), database_fqn: "com.example.B".to_string(), db_id: None, latest_seen_version: Some(2) }],
                    snapshots: vec![
                        (RoomSchemaVersionId::new(&hb_id, 1), snap_for(&hb_id, "hb", "com.example.B", 1)),
                        (hb_v2, snap_for(&hb_id, "hb", "com.example.B", 2)),
                    ],
                    daos: Vec::new(),
                    auto_migration_evidence: Vec::new(),
                    issues: Vec::new(),
                }),
            }],
        }, || Ok(())).unwrap();

        let scoped_diff = diff_snapshots(&b_db, &h_db, &SnapshotDiffOptions::default()).unwrap();
        let a_loss = scoped_diff.entries.iter().find(|e| e.id == ha_v1.as_str()).unwrap();
        assert_eq!(a_loss.change, SnapshotDiffKind::UnknownDueToCoverageRegression);
        let dao_del = scoped_diff.entries.iter().find(|e| e.id == dao_b.as_str()).unwrap();
        assert_eq!(dao_del.change, SnapshotDiffKind::Removed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_turn3_final_settlement_regressions() {
        use analysis::model::room::{RoomExportIssue, RoomExportIssueKind};
        use analysis::provenance::DiagnosticValue;

        let dir = temp_dir("turn3-gate");
        let b = BuildId::root();
        let m_app = ModuleId::new(&b, ":app");

        // 1 & 2. Room partial version loss (A v1 dropped from surviving A v2) AND owned
        // table/column/index/FK propagation -> ALL marked UnknownDueToCoverageRegression,
        // while unrelated DaoB deletion stays Removed!
        let base_db = dir.join("base.db");
        let head_db = dir.join("head.db");
        let mut wb = open_writer(&base_db, "/repo").unwrap();
        let mut wh = open_writer(&head_db, "/repo").unwrap();

        let ha_id = RoomHistoryId::new("app/schemas", "com.example.DbA");
        let hb_id = RoomHistoryId::new("app/schemas", "com.example.DbB");
        let ha_v1 = RoomSchemaVersionId::new(&ha_id, 1);
        let ha_v2 = RoomSchemaVersionId::new(&ha_id, 2);
        let tbl = RoomTableId::new(&ha_v1, "users");
        let col = RoomColumnId::for_table(&tbl, "id");
        let idx = RoomIndexId::new(&tbl, "idx_id");
        let fk_eid = EdgeId::new("room_fk", &tbl.as_node_id(), &tbl.as_node_id(), "fk0");
        let dao_b = analysis::id::RoomDaoId::new(&m_app, "app/src", "com.example.DaoB");

        let f_a1 = mk_file("app/schemas/com.example.DbA/1.json", 1, ParseStatus::Ok, Vec::new());
        let f_a2 = mk_file("app/schemas/com.example.DbA/2.json", 2, ParseStatus::Ok, Vec::new());
        let f_dao = mk_file("app/src/DaoB.kt", 3, ParseStatus::Ok, Vec::new());
        let fk_sem = serde_json::json!({
            "to_table_name": "users",
            "columns": ["id"],
            "ref_columns": ["id"],
            "on_delete": "CASCADE",
            "on_update": "NO ACTION",
            "is_deferrable": "unknown",
        });

        let snap_a1 = RoomSchemaSnapshot {
            history_id: ha_id.clone(),
            export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
            database_fqn: "com.example.DbA".to_string(),
            version: 1,
            db_id: None,
            identity_hash: "a1".to_string(),
            format_version: 1,
            tables: vec![RoomTable {
                table_name: "users".to_string(),
                is_virtual: false,
                fts_version: None,
                fts_options: None,
                content_sync_triggers: Vec::new(),
                primary_key_columns: vec!["id".to_string()],
                columns: vec![RoomColumn { column_name: "id".to_string(), field_path: "id".to_string(), affinity: "INTEGER".to_string(), not_null: true, default_kind: DefaultKind::Absent }],
                indices: vec![RoomIndex { index_name: "idx_id".to_string(), is_unique: true, columns: vec!["id".to_string()], orders_state: OrdersState::Empty, raw_create_sql: "CREATE UNIQUE INDEX idx_id ON users(id)".to_string() }],
                foreign_keys: vec![RoomForeignKey { to_table_name: "users".to_string(), columns: vec!["id".to_string()], ref_columns: vec!["id".to_string()], on_delete: "CASCADE".to_string(), on_update: "NO ACTION".to_string(), is_deferrable: DeferrableState::Unknown }],
                raw_create_sql: "CREATE TABLE users (id INTEGER PRIMARY KEY)".to_string(),
            }],
            views: Vec::new(),
            setup_queries: Vec::new(),
            unknown_fields: Vec::new(),
        };
        let snap_a2 = RoomSchemaSnapshot {
            version: 2,
            identity_hash: "a2".to_string(),
            tables: Vec::new(),
            ..snap_a1.clone()
        };

        publish(&mut wb, &PublicationPlan {
            baseline: None,
            canonical_analysis_root: "/repo".to_string(),
            resolution_options_hash: [0u8; 32],
            input_manifest_digest: [1u8; 32],
            root_project_name: Some("T3".to_string()),
            settings_path: None,
            git_commit: None,
            git_dirty: None,
            upserted_files: vec![f_a1, f_a2.clone(), f_dao],
            removed_files: Vec::new(),
            affected_domains: vec![DomainOutput {
                domain: DomainKind::Room,
                input_digest: [1u8; 32],
                nodes: vec![
                    NodeRecord::new_source_backed(ha_id.as_node_id(), DomainKind::Room, "room_history", "DbA", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(ha_v1.as_node_id(), DomainKind::Room, "room_schema_ver", "v1", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(ha_v2.as_node_id(), DomainKind::Room, "room_schema_ver", "v2", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/2.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(tbl.as_node_id(), DomainKind::Room, "room_table", "users", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(col.as_node_id(), DomainKind::Room, "room_column", "id", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(idx.as_node_id(), DomainKind::Room, "room_index", "idx_id", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/1.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(dao_b.as_node_id(), DomainKind::Room, "room_dao", "DaoB", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/src/DaoB.kt", 1, 1)]).unwrap(),
                ],
                edges: vec![
                    EdgeRecord::new_source_backed(fk_eid.clone(), DomainKind::Room, "room_fk", tbl.as_node_id(), tbl.as_node_id(), Knowledge::Declared, None, None, &fk_sem, vec![ev("app/schemas/com.example.DbA/1.json", 1, 1)]).unwrap(),
                ],
                diagnostics: Vec::new(),
                projections: DomainProjections::Room(RoomProjections {
                    histories: vec![RoomHistoryProjection { history_id: ha_id.clone(), export_root: RepoPath::new_non_empty("app/schemas").unwrap(), database_fqn: "com.example.DbA".to_string(), db_id: None, latest_seen_version: Some(2) }],
                    snapshots: vec![(ha_v1.clone(), snap_a1), (ha_v2.clone(), snap_a2.clone())],
                    daos: Vec::new(),
                    auto_migration_evidence: Vec::new(),
                    issues: Vec::new(),
                }),
            }],
        }, || Ok(())).unwrap();

        publish(&mut wh, &PublicationPlan {
            baseline: None,
            canonical_analysis_root: "/repo".to_string(),
            resolution_options_hash: [0u8; 32],
            input_manifest_digest: [2u8; 32],
            root_project_name: Some("T3".to_string()),
            settings_path: None,
            git_commit: None,
            git_dirty: None,
            upserted_files: vec![f_a2],
            removed_files: Vec::new(),
            affected_domains: vec![DomainOutput {
                domain: DomainKind::Room,
                input_digest: [2u8; 32],
                nodes: vec![
                    NodeRecord::new_source_backed(ha_id.as_node_id(), DomainKind::Room, "room_history", "DbA", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/2.json", 1, 1)]).unwrap(),
                    NodeRecord::new_source_backed(ha_v2.as_node_id(), DomainKind::Room, "room_schema_ver", "v2", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/2.json", 1, 1)]).unwrap(),
                ],
                edges: Vec::new(),
                diagnostics: Vec::new(),
                projections: DomainProjections::Room(RoomProjections {
                    histories: vec![RoomHistoryProjection { history_id: ha_id.clone(), export_root: RepoPath::new_non_empty("app/schemas").unwrap(), database_fqn: "com.example.DbA".to_string(), db_id: None, latest_seen_version: Some(2) }],
                    snapshots: vec![(ha_v2, snap_a2)],
                    daos: Vec::new(),
                    auto_migration_evidence: Vec::new(),
                    issues: Vec::new(),
                }),
            }],
        }, || Ok(())).unwrap();

        let report = diff_snapshots(&base_db, &head_db, &SnapshotDiffOptions::default()).unwrap();
        for owned_id in [ha_v1.as_str(), tbl.as_str(), col.as_str(), idx.as_str(), fk_eid.as_str()] {
            let entry = report.entries.iter().find(|e| e.id == owned_id).unwrap();
            assert_eq!(entry.change, SnapshotDiffKind::UnknownDueToCoverageRegression, "expected regression for {owned_id}");
        }
        let dao_entry = report.entries.iter().find(|e| e.id == dao_b.as_str()).unwrap();
        assert_eq!(dao_entry.change, SnapshotDiffKind::Removed);

        // 3. Shared export_root with two DB FQNs: malformed 11.json in DbB MUST NOT pollute DbA's absent ranges!
        // 4. Definite production DI binding alongside unrelated global diagnostic + excluded test diagnostic -> Unique!
        let shared_db = dir.join("shared.db");
        let mut ws = open_writer(&shared_db, "/repo").unwrap();
        let f_da10 = mk_file("app/schemas/com.example.DbA/10.json", 1, ParseStatus::Ok, Vec::new());
        let f_da12 = mk_file("app/schemas/com.example.DbA/12.json", 2, ParseStatus::Ok, Vec::new());
        let f_db11 = mk_file("app/schemas/com.example.DbB/11.json", 3, ParseStatus::Error, Vec::new());
        let f_di = mk_file("app/Di.kt", 4, ParseStatus::Ok, Vec::new());

        let issue_b11 = RoomExportIssue {
            kind: RoomExportIssueKind::MalformedJson,
            path: RepoPath::new_non_empty("app/schemas/com.example.DbB/11.json").unwrap(),
            span: Some(Span::point(1, 1).unwrap()),
            message_key: "invalid_json".to_string(),
        };
        let hb_sem = serde_json::json!({ "issues": [issue_b11] });
        let ha_v10 = RoomSchemaVersionId::new(&ha_id, 10);
        let ha_v12 = RoomSchemaVersionId::new(&ha_id, 12);

        let dm = DiModuleId::new("hilt", &b, ":app", "main", "M", 0);
        let reg_prod = DiRegistrationId::new(dm.as_str(), "prodRepo", 0);
        let reg_test = DiRegistrationId::new(dm.as_str(), "testRepo", 1);
        let svc_repo = DiServiceId::new("dagger", "com.example.Repository", "absent");
        let ep = EdgeId::new("exposes", &svc_repo.as_node_id(), &reg_prod.as_node_id(), "");
        let et = EdgeId::new("exposes", &svc_repo.as_node_id(), &reg_test.as_node_id(), "");

        let mut unrel_params = BTreeMap::new();
        unrel_params.insert("type".to_string(), DiagnosticValue::String("com.example.UnrelatedService".to_string()));
        let unrel_diag = Diagnostic {
            id: DiagnosticId::new("di", "UNRESOLVED_SYMBOL", "global", 0),
            domain: DiagnosticScope::Di,
            severity: DiagnosticSeverity::Warning,
            reason_code: ReasonCode::UnresolvedSymbol,
            message_key: "unresolved_type".to_string(),
            params: unrel_params,
            location: DiagnosticLocation::Global { global_kind: GlobalDiagnosticKind::IncompleteDomainCoverage },
            related_node_id: None,
        };
        let test_diag = Diagnostic {
            id: DiagnosticId::new("di", "UNRESOLVED_SYMBOL", "test", 0),
            domain: DiagnosticScope::Di,
            severity: DiagnosticSeverity::Warning,
            reason_code: ReasonCode::UnresolvedSymbol,
            message_key: "unresolved_test".to_string(),
            params: BTreeMap::from([(
                "type".to_string(),
                DiagnosticValue::String("com.example.Repository".to_string()),
            )]),
            location: DiagnosticLocation::Source { path: RepoPath::new_non_empty("app/Di.kt").unwrap(), span: Span::point(5, 1).unwrap() },
            related_node_id: Some(reg_test.as_node_id()),
        };

        publish(&mut ws, &PublicationPlan {
            baseline: None,
            canonical_analysis_root: "/repo".to_string(),
            resolution_options_hash: [0u8; 32],
            input_manifest_digest: [1u8; 32],
            root_project_name: Some("Shared".to_string()),
            settings_path: None,
            git_commit: None,
            git_dirty: None,
            upserted_files: vec![f_da10, f_da12, f_db11, f_di],
            removed_files: Vec::new(),
            affected_domains: vec![
                DomainOutput {
                    domain: DomainKind::Gradle,
                    input_digest: [1u8; 32],
                    nodes: vec![gradle_node(&m_app, ":app", "app/Di.kt", 1)],
                    edges: Vec::new(),
                    diagnostics: Vec::new(),
                    projections: DomainProjections::Gradle(GradleProjections { deps: Vec::new(), inclusions: Vec::new(), declarations: Vec::new() }),
                },
                DomainOutput {
                    domain: DomainKind::Room,
                    input_digest: [2u8; 32],
                    nodes: vec![
                        NodeRecord::new_source_backed(ha_id.as_node_id(), DomainKind::Room, "room_history", "DbA", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
                        NodeRecord::new_source_backed(hb_id.as_node_id(), DomainKind::Room, "room_history", "DbB", Knowledge::Declared, None, None, &hb_sem, vec![ev("app/schemas/com.example.DbB/11.json", 1, 1)]).unwrap(),
                        NodeRecord::new_source_backed(ha_v10.as_node_id(), DomainKind::Room, "room_schema_ver", "v10", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/10.json", 1, 1)]).unwrap(),
                        NodeRecord::new_source_backed(ha_v12.as_node_id(), DomainKind::Room, "room_schema_ver", "v12", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/com.example.DbA/12.json", 1, 1)]).unwrap(),
                    ],
                    edges: Vec::new(),
                    diagnostics: Vec::new(),
                    projections: DomainProjections::Room(RoomProjections {
                        histories: vec![
                            RoomHistoryProjection { history_id: ha_id.clone(), export_root: RepoPath::new_non_empty("app/schemas").unwrap(), database_fqn: "com.example.DbA".to_string(), db_id: None, latest_seen_version: Some(12) },
                            RoomHistoryProjection { history_id: hb_id, export_root: RepoPath::new_non_empty("app/schemas").unwrap(), database_fqn: "com.example.DbB".to_string(), db_id: None, latest_seen_version: Some(11) },
                        ],
                        snapshots: vec![
                            (ha_v10, RoomSchemaSnapshot { history_id: ha_id.clone(), export_root: RepoPath::new_non_empty("app/schemas").unwrap(), database_fqn: "com.example.DbA".to_string(), version: 10, db_id: None, identity_hash: "10".to_string(), format_version: 1, tables: Vec::new(), views: Vec::new(), setup_queries: Vec::new(), unknown_fields: Vec::new() }),
                            (ha_v12, RoomSchemaSnapshot { history_id: ha_id.clone(), export_root: RepoPath::new_non_empty("app/schemas").unwrap(), database_fqn: "com.example.DbA".to_string(), version: 12, db_id: None, identity_hash: "12".to_string(), format_version: 1, tables: Vec::new(), views: Vec::new(), setup_queries: Vec::new(), unknown_fields: Vec::new() }),
                        ],
                        daos: Vec::new(),
                        auto_migration_evidence: Vec::new(),
                        issues: vec![issue_b11],
                    }),
                },
                DomainOutput {
                    domain: DomainKind::Di,
                    input_digest: [3u8; 32],
                    nodes: vec![
                        NodeRecord::new_source_backed(dm.as_node_id(), DomainKind::Di, "di_module", "M", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 1, 1)]).unwrap(),
                        NodeRecord::new_source_backed(reg_prod.as_node_id(), DomainKind::Di, "di_binding", "p", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 2, 1)]).unwrap(),
                        NodeRecord::new_source_backed(reg_test.as_node_id(), DomainKind::Di, "di_binding", "t", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 5, 1)]).unwrap(),
                        NodeRecord::new_source_backed(svc_repo.as_node_id(), DomainKind::Di, "di_service", "Repository", Knowledge::Derived, None, None, &empty_obj(), vec![ev("app/Di.kt", 2, 1)]).unwrap(),
                    ],
                    edges: vec![
                        EdgeRecord::new_source_backed(ep.clone(), DomainKind::Di, "exposes", svc_repo.as_node_id(), reg_prod.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 2, 1)]).unwrap(),
                        EdgeRecord::new_source_backed(et.clone(), DomainKind::Di, "exposes", svc_repo.as_node_id(), reg_test.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 5, 1)]).unwrap(),
                    ],
                    diagnostics: vec![unrel_diag, test_diag],
                    projections: DomainProjections::Di(DiProjections {
                        modules: vec![DiModuleProjection { node_id: dm.clone(), binding_family: BindingFamily::Dagger, kind: DiModuleKind::DaggerModule, build_id: b.clone(), gradle_project_id: Some(m_app.clone()), source_set: "main".to_string(), purpose: Purpose::Production, installed_in: Vec::new(), replaces: Vec::new(), implements_expect_id: None }],
                        bindings: vec![
                            DiBindingProjection { node_id: reg_prod.clone(), variant: DiBindingVariant::Dagger { origin_tag: DaggerOriginTag::Hilt }, owner: BindingOwner::Module { id: dm.clone() }, gradle_project_id: Some(m_app.clone()), build_id: b.clone(), source_set: "main".to_string(), purpose: Purpose::Production, binding_kind: "provides".to_string(), lifetime: None, scope_label: None, multibinding_kind: None },
                            DiBindingProjection { node_id: reg_test.clone(), variant: DiBindingVariant::Dagger { origin_tag: DaggerOriginTag::Hilt }, owner: BindingOwner::Module { id: dm }, gradle_project_id: Some(m_app), build_id: b, source_set: "test".to_string(), purpose: Purpose::Test, binding_kind: "provides".to_string(), lifetime: None, scope_label: None, multibinding_kind: None },
                        ],
                        exposes: vec![
                            DiExposeProjection { edge_id: ep, service_id: svc_repo.clone(), reg_id: reg_prod, is_primary: true, type_lookup_key: "com.example.Repository".to_string(), qualifier_key: "absent".to_string(), registry_key: None, declared_type: "com.example.Repository".to_string(), declared_qualifier: QualifierRef::Absent },
                            DiExposeProjection { edge_id: et, service_id: svc_repo, reg_id: reg_test, is_primary: true, type_lookup_key: "com.example.Repository".to_string(), qualifier_key: "absent".to_string(), registry_key: None, declared_type: "com.example.Repository".to_string(), declared_qualifier: QualifierRef::Absent },
                        ],
                        requests: Vec::new(),
                    }),
                },
            ],
        }, || Ok(())).unwrap();

        let qs = QueryEngine::open(&shared_db, "/repo", false).unwrap();

        // DbA absent ranges MUST still contain 11 (DbB's malformed 11.json does not bleed into DbA!).
        let dba = qs.load_room_diff_inputs(&RoomDiffQueryRequest {
            history_id: Some(ha_id),
            export_root: None,
            database_fqn: None,
            from_version: Some(10),
            to_version: Some(12),
        }).unwrap();
        match dba.selection {
            RoomSelection::Comparison { absent_version_ranges, .. } => {
                assert_eq!(absent_version_ranges.len(), 1);
                assert_eq!(absent_version_ranges[0].start, 11);
                assert_eq!(absent_version_ranges[0].end_inclusive, 11);
            }
            other => panic!("expected Comparison, got {other:?}"),
        }

        // Unrelated global diagnostic + excluded test diagnostic MUST NOT poison Unique outcome!
        let di_u = qs.find_di_binding(&FindDiBindingRequest {
            type_query: "com.example.Repository".to_string(),
            match_mode: "auto".to_string(),
            qualifier_filter: None,
            build_id: None,
            gradle_project: None,
            source_set: None,
            family: None,
            include_tests: false,
            include_multibindings: true,
            include_unresolved: true,
            limit: 10,
            cursor: None,
        }).unwrap();
        assert_eq!(di_u.lookup_outcome, LookupOutcome::Unique);
        assert_eq!(di_u.distinct_match_count, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn di_room_and_manifest_query_engines() {
        let dir = temp_dir("domain-queries");
        let db = dir.join("graph.db");
        let mut writer = open_writer(&db, "/repo").unwrap();

        let b = BuildId::root();
        let m_app = ModuleId::new(&b, ":app");
        let m_feat = ModuleId::new(&b, ":feat");
        let f_kt = mk_file("app/Di.kt", 1, ParseStatus::Ok, Vec::new());
        let f_rm = mk_file("app/schemas/1.json", 2, ParseStatus::Ok, Vec::new());
        let f_mf = mk_file("app/src/benchmarkShared/AndroidManifest.xml", 3, ParseStatus::Ok, Vec::new());

        // Gradle nodes.
        let g_out = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [1u8; 32],
            nodes: vec![
                gradle_node(&m_app, ":app", "app/Di.kt", 1),
                gradle_node(&m_feat, ":feat", "app/Di.kt", 2),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(GradleProjections {
                deps: Vec::new(),
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        // DI: 1 Koin reg exposing 2 services (must count as Unique!) + 1 test reg excluded by default.
        let kmod = DiModuleId::new("koin", &b, ":app", "main", "appMod", 0);
        let kreg_prod = DiRegistrationId::new(kmod.as_str(), "singleRepo", 0);
        let kreg_test = DiRegistrationId::new(kmod.as_str(), "testRepo", 1);
        let s_primary = DiServiceId::new("koin", "com.example.Repo", "absent");
        let s_secondary = DiServiceId::new("koin", "com.example.RepoBase", "absent");
        let e_p = EdgeId::new("exposes", &s_primary.as_node_id(), &kreg_prod.as_node_id(), "p");
        let e_s = EdgeId::new("exposes", &s_secondary.as_node_id(), &kreg_prod.as_node_id(), "s");
        let e_t = EdgeId::new("exposes", &s_primary.as_node_id(), &kreg_test.as_node_id(), "t");

        let class_repo = DeclarationId::new(&m_app, "app", "RepoImpl", 0);
        let class_fake = DeclarationId::new(&m_app, "app", "FakeRepo", 0);
        let d_out = DomainOutput {
            domain: DomainKind::Di,
            input_digest: [2u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(kmod.as_node_id(), DomainKind::Di, "di_module", "appMod", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(class_repo.as_node_id(), DomainKind::Di, "di_class", "RepoImpl", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 2, 1)]).unwrap(),
                NodeRecord::new_source_backed(class_fake.as_node_id(), DomainKind::Di, "di_class", "FakeRepo", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 5, 1)]).unwrap(),
                NodeRecord::new_source_backed(kreg_prod.as_node_id(), DomainKind::Di, "di_binding", "singleRepo", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 3, 1)]).unwrap(),
                NodeRecord::new_source_backed(kreg_test.as_node_id(), DomainKind::Di, "di_binding", "testRepo", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 6, 1)]).unwrap(),
                NodeRecord::new_source_backed(s_primary.as_node_id(), DomainKind::Di, "di_service", "com.example.Repo", Knowledge::Derived, None, None, &empty_obj(), vec![ev("app/Di.kt", 3, 1)]).unwrap(),
                NodeRecord::new_source_backed(s_secondary.as_node_id(), DomainKind::Di, "di_service", "com.example.RepoBase", Knowledge::Derived, None, None, &empty_obj(), vec![ev("app/Di.kt", 3, 1)]).unwrap(),
            ],
            edges: vec![
                EdgeRecord::new_source_backed(e_p.clone(), DomainKind::Di, "exposes", s_primary.as_node_id(), kreg_prod.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 3, 1)]).unwrap(),
                EdgeRecord::new_source_backed(e_s.clone(), DomainKind::Di, "exposes", s_secondary.as_node_id(), kreg_prod.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 3, 1)]).unwrap(),
                EdgeRecord::new_source_backed(e_t.clone(), DomainKind::Di, "exposes", s_primary.as_node_id(), kreg_test.as_node_id(), Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/Di.kt", 6, 1)]).unwrap(),
            ],
            diagnostics: Vec::new(),
            projections: DomainProjections::Di(DiProjections {
                modules: vec![DiModuleProjection {
                    node_id: kmod,
                    binding_family: BindingFamily::Koin,
                    kind: DiModuleKind::KoinModule,
                    build_id: b.clone(),
                    gradle_project_id: Some(m_app.clone()),
                    source_set: "main".to_string(),
                    purpose: Purpose::Production,
                    installed_in: Vec::new(),
                    replaces: Vec::new(),
                    implements_expect_id: None,
                }],
                bindings: vec![
                    DiBindingProjection {
                        node_id: kreg_prod.clone(),
                        variant: DiBindingVariant::Koin { koin_scope: KoinScope::Root, source_order: Some(0), declared_override: KoinDeclaredOverride::Omitted },
                        owner: BindingOwner::Class { id: class_repo },
                        gradle_project_id: Some(m_app.clone()),
                        build_id: b.clone(),
                        source_set: "main".to_string(),
                        purpose: Purpose::Production,
                        binding_kind: "single".to_string(),
                        lifetime: Some(Lifetime::Singleton),
                        scope_label: None,
                        multibinding_kind: None,
                    },
                    DiBindingProjection {
                        node_id: kreg_test.clone(),
                        variant: DiBindingVariant::Koin { koin_scope: KoinScope::Root, source_order: Some(1), declared_override: KoinDeclaredOverride::ExplicitTrue },
                        owner: BindingOwner::Class { id: class_fake },
                        gradle_project_id: Some(m_app.clone()),
                        build_id: b,
                        source_set: "test".to_string(),
                        purpose: Purpose::TestReplacement,
                        binding_kind: "single".to_string(),
                        lifetime: Some(Lifetime::Singleton),
                        scope_label: None,
                        multibinding_kind: None,
                    },
                ],
                exposes: vec![
                    DiExposeProjection { edge_id: e_p, service_id: s_primary.clone(), reg_id: kreg_prod.clone(), is_primary: true, type_lookup_key: "com.example.Repo".to_string(), qualifier_key: "absent".to_string(), registry_key: None, declared_type: "com.example.Repo".to_string(), declared_qualifier: QualifierRef::Absent },
                    DiExposeProjection { edge_id: e_s, service_id: s_secondary, reg_id: kreg_prod, is_primary: false, type_lookup_key: "com.example.RepoBase".to_string(), qualifier_key: "absent".to_string(), registry_key: None, declared_type: "com.example.RepoBase".to_string(), declared_qualifier: QualifierRef::Absent },
                    DiExposeProjection { edge_id: e_t, service_id: s_primary, reg_id: kreg_test, is_primary: true, type_lookup_key: "com.example.Repo".to_string(), qualifier_key: "absent".to_string(), registry_key: None, declared_type: "com.example.Repo".to_string(), declared_qualifier: QualifierRef::Absent },
                ],
                requests: Vec::new(),
            }),
        };

        // Room snapshot with table, column, index, FK, view, and FTS-less checks.
        let hist_id = RoomHistoryId::new("app/schemas", "com.example.AppDb");
        let ver_id = RoomSchemaVersionId::new(&hist_id, 1);
        let tbl_id = RoomTableId::new(&ver_id, "items");
        let col_id = RoomColumnId::for_table(&tbl_id, "id");
        let idx_id = RoomIndexId::new(&tbl_id, "idx_items_id");
        let fk_edge_id = EdgeId::new("room_fk", &tbl_id.as_node_id(), &tbl_id.as_node_id(), "fk0");
        let view = RoomView { view_name: "items_view".to_string(), raw_create_sql: "CREATE VIEW items_view AS SELECT id FROM items".to_string() };
        let snap = RoomSchemaSnapshot {
            history_id: hist_id.clone(),
            export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
            database_fqn: "com.example.AppDb".to_string(),
            version: 1,
            db_id: None,
            identity_hash: "deadbeef".to_string(),
            format_version: 1,
            tables: vec![RoomTable {
                table_name: "items".to_string(),
                is_virtual: false,
                fts_version: None,
                fts_options: None,
                content_sync_triggers: Vec::new(),
                primary_key_columns: vec!["id".to_string()],
                columns: vec![RoomColumn {
                    column_name: "id".to_string(),
                    field_path: "id".to_string(),
                    affinity: "INTEGER".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                }],
                indices: vec![RoomIndex {
                    index_name: "idx_items_id".to_string(),
                    is_unique: true,
                    columns: vec!["id".to_string()],
                    orders_state: OrdersState::Empty,
                    raw_create_sql: "CREATE UNIQUE INDEX idx_items_id ON items(id)".to_string(),
                }],
                foreign_keys: vec![RoomForeignKey {
                    to_table_name: "items".to_string(),
                    columns: vec!["id".to_string()],
                    ref_columns: vec!["id".to_string()],
                    on_delete: "CASCADE".to_string(),
                    on_update: "NO ACTION".to_string(),
                    is_deferrable: DeferrableState::Unknown,
                }],
                raw_create_sql: "CREATE TABLE items (id INTEGER NOT NULL PRIMARY KEY)".to_string(),
            }],
            views: vec![view.clone()],
            setup_queries: vec!["PRAGMA foreign_keys=ON".to_string()],
            unknown_fields: Vec::new(),
        };
        let ver_sem = serde_json::json!({ "views": [view] });
        let fk_sem = serde_json::json!({
            "to_table_name": "items",
            "columns": ["id"],
            "ref_columns": ["id"],
            "on_delete": "CASCADE",
            "on_update": "NO ACTION",
            "is_deferrable": "unknown",
        });
        let r_out = DomainOutput {
            domain: DomainKind::Room,
            input_digest: [3u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(hist_id.as_node_id(), DomainKind::Room, "room_history", "AppDb", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/1.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(ver_id.as_node_id(), DomainKind::Room, "room_schema_ver", "v1", Knowledge::Declared, None, None, &ver_sem, vec![ev("app/schemas/1.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(tbl_id.as_node_id(), DomainKind::Room, "room_table", "items", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/1.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(col_id.as_node_id(), DomainKind::Room, "room_column", "id", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/1.json", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(idx_id.as_node_id(), DomainKind::Room, "room_index", "idx_items_id", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/schemas/1.json", 1, 1)]).unwrap(),
            ],
            edges: vec![
                EdgeRecord::new_source_backed(fk_edge_id, DomainKind::Room, "room_fk", tbl_id.as_node_id(), tbl_id.as_node_id(), Knowledge::Declared, None, None, &fk_sem, vec![ev("app/schemas/1.json", 1, 1)]).unwrap(),
            ],
            diagnostics: Vec::new(),
            projections: DomainProjections::Room(RoomProjections {
                histories: vec![RoomHistoryProjection {
                    history_id: hist_id.clone(),
                    export_root: RepoPath::new_non_empty("app/schemas").unwrap(),
                    database_fqn: "com.example.AppDb".to_string(),
                    db_id: None,
                    latest_seen_version: Some(1),
                }],
                snapshots: vec![(ver_id, snap.clone())],
                daos: Vec::new(),
                auto_migration_evidence: Vec::new(),
                issues: Vec::new(),
            }),
        };

        // Manifest: paired (module, source_set) + same-filter split <data> with host/port pairing.
        let mf_id = ManifestFileId::try_new("app/src/benchmarkShared/AndroidManifest.xml").unwrap();
        let comp_id = ManifestComponentId::new(&mf_id, "activity", ".DeepActivity", 0);
        let f0_id = ManifestIntentFilterId::new(&comp_id, 0);
        let f1_id = ManifestIntentFilterId::new(&comp_id, 1);
        let filter0 = IntentFilter {
            actions: vec!["android.intent.action.VIEW".to_string()],
            categories: vec!["android.intent.category.DEFAULT".to_string()],
            auto_verify: BooleanDeclaration::Literal { value: true },
            priority: StringAttribute::Absent,
            order: StringAttribute::Absent,
            data: vec![
                DataElement { scheme: Some("https".to_string()), host: Some("a.example".to_string()), port: Some("8443".to_string()), ..Default::default() },
                DataElement { path_prefix: Some("/open".to_string()), ..Default::default() },
            ],
            relative_filter_groups: Vec::new(),
            merger: MergerDirectives::default(),
        };
        let filter1 = IntentFilter {
            actions: vec!["android.intent.action.VIEW".to_string()],
            categories: Vec::new(),
            auto_verify: BooleanDeclaration::Absent,
            priority: StringAttribute::Absent,
            order: StringAttribute::Absent,
            data: vec![DataElement { host: Some("b.example".to_string()), port: Some("9000".to_string()), ..Default::default() }],
            relative_filter_groups: Vec::new(),
            merger: MergerDirectives::default(),
        };
        let m_out = DomainOutput {
            domain: DomainKind::Manifest,
            input_digest: [4u8; 32],
            nodes: vec![
                NodeRecord::new_source_backed(mf_id.as_node_id(), DomainKind::Manifest, "manifest_file", "AndroidManifest.xml", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/src/benchmarkShared/AndroidManifest.xml", 1, 1)]).unwrap(),
                NodeRecord::new_source_backed(comp_id.as_node_id(), DomainKind::Manifest, "manifest_component", ".DeepActivity", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/src/benchmarkShared/AndroidManifest.xml", 3, 1)]).unwrap(),
                NodeRecord::new_source_backed(f0_id.as_node_id(), DomainKind::Manifest, "manifest_intent_filter", "f0", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/src/benchmarkShared/AndroidManifest.xml", 4, 1)]).unwrap(),
                NodeRecord::new_source_backed(f1_id.as_node_id(), DomainKind::Manifest, "manifest_intent_filter", "f1", Knowledge::Declared, None, None, &empty_obj(), vec![ev("app/src/benchmarkShared/AndroidManifest.xml", 8, 1)]).unwrap(),
            ],
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: DomainProjections::Manifest(ManifestProjections {
                files: vec![ManifestFileProjection {
                    node_id: mf_id.clone(),
                    path: RepoPath::new_non_empty("app/src/benchmarkShared/AndroidManifest.xml").unwrap(),
                    physical_module_dir: Some(RepoPath::new_non_empty("app").unwrap()),
                    source_directory: Some("benchmarkShared".to_string()),
                    registered_source_sets: vec![
                        SourceSetRegistration {
                            owner_build_file: RepoPath::new_non_empty("app/Di.kt").unwrap(),
                            owner_module_id: Some(m_app.clone()),
                            source_set_name: "mocked".to_string(),
                            origin: SourceSetRegistrationOrigin::ManifestSrcFile,
                        },
                        SourceSetRegistration {
                            owner_build_file: RepoPath::new_non_empty("app/Di.kt").unwrap(),
                            owner_module_id: Some(m_feat),
                            source_set_name: "benchmark".to_string(),
                            origin: SourceSetRegistrationOrigin::ManifestSrcFile,
                        },
                    ],
                    has_unresolved_source_set_config: false,
                    namespace: NamespaceEvidence {
                        resolution: NamespaceResolution::ResolvedGradle("com.example".to_string()),
                        manifest_package: None,
                        observations: Vec::new(),
                    },
                    application: None,
                    uses_permissions: Vec::new(),
                    top_level_directives: Vec::new(),
                }],
                components: vec![ManifestComponentProjection {
                    node_id: comp_id,
                    manifest_file_id: mf_id,
                    component: ManifestComponent {
                        component_kind: ManifestComponentKind::Activity,
                        declared_name: ".DeepActivity".to_string(),
                        target_activity: None,
                        declared_exported: BooleanDeclaration::Absent,
                        declared_enabled: BooleanDeclaration::Absent,
                        permission: StringAttribute::Absent,
                        read_permission: StringAttribute::Absent,
                        write_permission: StringAttribute::Absent,
                        authorities: Vec::new(),
                        grant_uri_permissions: BooleanDeclaration::Absent,
                        intent_filters: vec![filter0, filter1],
                        merger: MergerDirectives { node: MergerNodeAction::Absent, ..Default::default() },
                        parent_directive: None,
                        child_directives: Vec::new(),
                        span: Span::new(3, 1, Some(3), Some(10)).unwrap(),
                    },
                    resolved_fqcn: Some("com.example.DeepActivity".to_string()),
                }],
            }),
        };

        publish(
            &mut writer,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("Full".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_kt, f_rm, f_mf],
                removed_files: Vec::new(),
                affected_domains: vec![g_out, d_out, r_out, m_out],
            },
            || Ok(()),
        )
        .unwrap();

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();

        // DI: Unique match with test excluded; generic query rejected.
        let di_res = qe
            .find_di_binding(&FindDiBindingRequest {
                type_query: "com.example.Repo".to_string(),
                match_mode: "auto".to_string(),
                qualifier_filter: None,
                build_id: None,
                gradle_project: None,
                source_set: None,
                family: None,
                include_tests: false,
                include_multibindings: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(di_res.lookup_outcome, LookupOutcome::Unique);
        assert_eq!(di_res.distinct_match_count, 1);
        assert_eq!(di_res.excluded_test_count, 1);
        assert!(matches!(
            qe.find_di_binding(&FindDiBindingRequest {
                type_query: "Repository<User>".to_string(),
                match_mode: "auto".to_string(),
                qualifier_filter: None,
                build_id: None,
                gradle_project: None,
                source_set: None,
                family: None,
                include_tests: false,
                include_multibindings: true,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            }),
            Err(QueryError::InvalidInput(_))
        ));

        // Room lossless round-trip reload.
        let room_in = qe
            .load_room_diff_inputs(&RoomDiffQueryRequest {
                history_id: Some(hist_id),
                export_root: None,
                database_fqn: None,
                from_version: None,
                to_version: None,
            })
            .unwrap();
        match room_in.selection {
            RoomSelection::Single { snapshot, .. } => assert_eq!(*snapshot, snap),
            other => panic!("expected Single selection, got {other:?}"),
        }

        // Manifest: paired (module, source_set) rejects mismatched pair (:app, benchmark).
        let mismatch = qe
            .manifest_entrypoints(&ManifestEntrypointsRequest {
                view: "components".to_string(),
                component_id: None,
                module: Some(":app".to_string()),
                source_set: Some("benchmark".to_string()),
                component_kind: None,
                exported_only: false,
                action: None,
                scheme: None,
                host: None,
                port: None,
                mime_type: None,
                path_prefix: None,
                permission: None,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert!(mismatch.items.is_empty());

        // Host+port pairing across sibling filters MUST NOT match (a.example:9000 does not exist!).
        let cross_filter = qe
            .manifest_entrypoints(&ManifestEntrypointsRequest {
                view: "intent_filters".to_string(),
                component_id: None,
                module: None,
                source_set: None,
                component_kind: None,
                exported_only: false,
                action: None,
                scheme: None,
                host: Some("a.example".to_string()),
                port: Some("9000".to_string()),
                mime_type: None,
                path_prefix: None,
                permission: None,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert!(cross_filter.items.is_empty());

        // Same-filter split <data> matches (https + a.example:8443 + /open)!
        let matched = qe
            .manifest_entrypoints(&ManifestEntrypointsRequest {
                view: "components".to_string(),
                component_id: None,
                module: Some(":app".to_string()),
                source_set: Some("mocked".to_string()),
                component_kind: None,
                exported_only: false,
                action: Some("android.intent.action.VIEW".to_string()),
                scheme: Some("https".to_string()),
                host: Some("a.example".to_string()),
                port: Some("8443".to_string()),
                mime_type: None,
                path_prefix: Some("/open".to_string()),
                permission: None,
                include_unresolved: true,
                limit: 10,
                cursor: None,
            })
            .unwrap();
        assert_eq!(matched.items.len(), 1);
        match &matched.items[0].item {
            ManifestEntrypointItem::Component { exported_state, launcher_only, .. } => {
                assert_eq!(*exported_state, ExportedState::AbsentExplicitRequired);
                assert!(!launcher_only);
            }
            other => panic!("expected Component item, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_four_real_extractors_lower_and_query_end_to_end() {
        use analysis::contracts::{ParserKind, ResolutionOptions};
        use analysis::dispatch::extract_intrinsic;
        use analysis::source::{DiscoveredFile, RepoInventory, SourceFile};

        let dir = temp_dir("e2e-4domains");
        let db = dir.join("graph.db");

        let raw_files: Vec<(&str, ParserKind, &str)> = vec![
            (
                "settings.gradle.kts",
                ParserKind::GradleKts,
                r#"
rootProject.name = "DemoApp"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")
include(":app", ":core:db")
"#,
            ),
            (
                "app/build.gradle.kts",
                ParserKind::GradleKts,
                r#"
android { namespace = "com.example.app" }
dependencies {
    implementation(projects.core.db)
}
"#,
            ),
            (
                "core/db/build.gradle.kts",
                ParserKind::GradleKts,
                r#"
android { namespace = "com.example.core.db" }
"#,
            ),
            (
                "app/src/main/AndroidManifest.xml",
                ParserKind::Xml,
                r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application>
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <data android:scheme="https" android:host="demo.example" android:pathPrefix="/items" />
      </intent-filter>
    </activity>
  </application>
</manifest>"#,
            ),
            (
                "core/db/schemas/com.example.core.db.AppDb/1.json",
                ParserKind::Json,
                r#"{
  "formatVersion": 1,
  "database": {
    "version": 1,
    "identityHash": "hash1",
    "entities": [
      {
        "tableName": "users",
        "createSql": "CREATE TABLE IF NOT EXISTS `${TABLE_NAME}` (`id` INTEGER NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": []
      },
      {
        "tableName": "posts",
        "createSql": "CREATE TABLE IF NOT EXISTS `${TABLE_NAME}` (`id` INTEGER NOT NULL, `user_id` INTEGER NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "userId", "columnName": "user_id", "affinity": "INTEGER", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [{ "name": "idx_posts_user", "unique": false, "columnNames": ["user_id"], "orders": [], "createSql": "CREATE INDEX IF NOT EXISTS `idx_posts_user` ON `${TABLE_NAME}` (`user_id`)" }],
        "foreignKeys": [
          { "table": "users", "onDelete": "CASCADE", "onUpdate": "NO ACTION", "columns": ["user_id"], "referencedColumns": ["id"] }
        ]
      }
    ],
    "views": [],
    "setupQueries": []
  }
}"#,
            ),
            (
                "core/db/src/main/kotlin/com/example/core/db/DbModule.kt",
                ParserKind::Kotlin,
                r#"
package com.example.core.db
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

interface Repo
class DefaultRepo : Repo

@Module
@InstallIn(SingletonComponent::class)
object DbModule {
    @Provides
    @Singleton
    fun provideRepo(): Repo = DefaultRepo()
}
"#,
            ),
        ];

        let mut intrinsics = Vec::new();
        let mut disc = Vec::new();
        for (p, kind, content) in &raw_files {
            let rp = RepoPath::new(*p).unwrap();
            let sf = SourceFile { path: &rp, bytes: content.as_bytes() };
            let intr = extract_intrinsic(sf, *kind).unwrap();
            disc.push(DiscoveredFile {
                path: intr.path.clone(),
                parser_kind: intr.parser_kind,
                content_sha256: intr.content_sha256,
                byte_len: intr.byte_len,
            });
            intrinsics.push(intr);
        }
        disc.sort_by(|a, b| a.path.cmp(&b.path));
        let inv = RepoInventory {
            files: disc,
            resolutions: Vec::new(),
            referenced_missing_paths: Vec::new(),
            declared_resolutions: Vec::new(),
            room_schema_roots: Vec::new(),
        };
        let opts = ResolutionOptions::default();

        let g_facts: Vec<_> = intrinsics
            .iter()
            .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
            .collect();
        let (g_out, g_ctx) = analysis::gradle::resolve([1u8; 32], &g_facts, &inv, &opts);
        g_out.validate().expect("gradle DomainOutput valid");

        let r_facts: Vec<_> = intrinsics
            .iter()
            .filter_map(|f| f.facts.room.as_ref().map(|r| (f, r)))
            .collect();
        let r_out = analysis::room::resolve([2u8; 32], &r_facts, &inv, &g_ctx, &opts);
        r_out.validate().expect("room DomainOutput valid");

        let m_facts: Vec<_> = intrinsics
            .iter()
            .filter_map(|f| f.facts.manifest.as_ref().map(|m| (f, m)))
            .collect();
        let m_out = analysis::manifest::resolve([3u8; 32], &m_facts, &inv, &g_ctx, &opts);
        m_out.validate().expect("manifest DomainOutput valid");

        let d_facts: Vec<_> = intrinsics
            .iter()
            .filter_map(|f| f.facts.di.as_ref().map(|d| (f, d)))
            .collect();
        let d_out = analysis::di::resolve([4u8; 32], &d_facts, &inv, &g_ctx, &opts);
        d_out.validate().expect("di DomainOutput valid");

        let mut writer = open_writer(&db, "/demo-repo").unwrap();
        let pub_meta = publish(
            &mut writer,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/demo-repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [9u8; 32],
                root_project_name: g_ctx.root_project_name.clone(),
                settings_path: g_ctx.settings_path.clone(),
                git_commit: None,
                git_dirty: None,
                upserted_files: intrinsics,
                removed_files: Vec::new(),
                affected_domains: vec![g_out, r_out, m_out, d_out],
            },
            || Ok(()),
        )
        .expect("all 4 real domains must publish cleanly into SQLite");
        assert_eq!(pub_meta.identity.write_generation, 1);

        let qe = QueryEngine::open(&db, "/demo-repo", false).unwrap();
        let blast = qe
            .module_blast_radius(&BlastRadiusRequest {
                target: ":core:db".to_string(),
                target_kind: "module".to_string(),
                max_depth: None,
                section: "summary".to_string(),
                include_tests: true,
                include_unresolved: true,
                limit: 20,
                cursor: None,
            })
            .unwrap();
        assert_eq!(blast.summary.compile_abi_impact, 1);
        assert_eq!(blast.summary.runtime_impact, 1);

        let di = qe
            .find_di_binding(&FindDiBindingRequest {
                type_query: "Repo".to_string(),
                match_mode: "simple_name".to_string(),
                qualifier_filter: None,
                build_id: None,
                gradle_project: None,
                source_set: None,
                family: None,
                include_tests: false,
                include_multibindings: true,
                include_unresolved: true,
                limit: 20,
                cursor: None,
            })
            .unwrap();
        assert_eq!(di.page.items.len(), 1);

        let room = qe
            .load_room_diff_inputs(&RoomDiffQueryRequest {
                history_id: None,
                export_root: None,
                database_fqn: None,
                from_version: None,
                to_version: None,
            })
            .unwrap();
        assert!(matches!(room.selection, analysis::model::room::RoomSelection::Single { .. }));

        let mf = qe
            .manifest_entrypoints(&ManifestEntrypointsRequest {
                view: "components".to_string(),
                component_id: None,
                module: Some(":app".to_string()),
                source_set: None,
                component_kind: None,
                exported_only: true,
                action: Some("android.intent.action.VIEW".to_string()),
                scheme: Some("https".to_string()),
                host: Some("demo.example".to_string()),
                port: None,
                mime_type: None,
                path_prefix: Some("/items".to_string()),
                permission: None,
                include_unresolved: true,
                limit: 20,
                cursor: None,
            })
            .unwrap();
        assert_eq!(mf.items.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pre_patch_v1_db_rejects_incremental_and_rebuilds_cleanly_in_place() {
        use crate::digest::compute_canonical_digest_with_versions;
        use crate::index::{
            open_writer_for_full_rebuild, publish_full_rebuild, read_full_rebuild_baseline,
        };
        use crate::schema::{
            META_CANONICAL_DIGEST, META_EXTRACTOR_VERSION, META_RESOLVER_VERSION, encode_hex32,
        };
        use analysis::contracts::canonical_json_bytes;
        use sha2::{Digest, Sha256};

        let empty_domain = |domain: DomainKind, input_digest: [u8; 32]| {
            let projections = match domain {
                DomainKind::Gradle => DomainProjections::Gradle(GradleProjections {
                    deps: Vec::new(),
                    inclusions: Vec::new(),
                    declarations: Vec::new(),
                }),
                DomainKind::Room => DomainProjections::Room(RoomProjections {
                    histories: Vec::new(),
                    snapshots: Vec::new(),
                    daos: Vec::new(),
                    auto_migration_evidence: Vec::new(),
                    issues: Vec::new(),
                }),
                DomainKind::Manifest => DomainProjections::Manifest(ManifestProjections {
                    files: Vec::new(),
                    components: Vec::new(),
                }),
                DomainKind::Di => DomainProjections::Di(DiProjections {
                    modules: Vec::new(),
                    bindings: Vec::new(),
                    exposes: Vec::new(),
                    requests: Vec::new(),
                }),
            };
            DomainOutput {
                domain,
                input_digest,
                nodes: Vec::new(),
                edges: Vec::new(),
                diagnostics: Vec::new(),
                projections,
            }
        };

        let dir = temp_dir("v1-upgrade");
        let db = dir.join("graph.db");
        let clean_db = dir.join("clean.db");

        // Build a coherent legacy v1 DB where BOTH files carry `extractor_version = 1`, exact
        // canonical-JSON SHA-256 `facts_hash` matching old v1 `RoomFileFacts` (no `package_name`
        // and old untagged `auto_migrations` string tuple), plus a coherent v1 `canonical_digest`.
        let stale_file = mk_file("stale.kt", 9, ParseStatus::Ok, Vec::new());
        let current_file = mk_file("app/AppDb.kt", 1, ParseStatus::Ok, Vec::new());
        let mut w = open_writer(&db, "/repo").unwrap();
        let r1 = publish(
            &mut w,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [1u8; 32],
                root_project_name: Some("demo".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![stale_file, current_file.clone()],
                removed_files: Vec::new(),
                affected_domains: vec![
                    empty_domain(DomainKind::Gradle, [1u8; 32]),
                    empty_domain(DomainKind::Room, [2u8; 32]),
                    empty_domain(DomainKind::Manifest, [3u8; 32]),
                    empty_domain(DomainKind::Di, [4u8; 32]),
                ],
            },
            || Ok(()),
        )
        .unwrap();
        drop(w);

        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let old_facts_val = serde_json::json!({
                "gradle": null,
                "manifest": null,
                "di": null,
                "room": {
                    "json_candidate": null,
                    "databases": [{
                        "class_fqn": "app.db.AppDb",
                        "version": 2,
                        "export_schema": false,
                        "entity_refs": [],
                        "auto_migrations": [[1, 2, "Migrations.V1to2", {"line": 1, "col": 1, "end_line": 1, "end_col": 1}]],
                        "span": {"line": 1, "col": 1, "end_line": 1, "end_col": 1}
                    }],
                    "entities": [],
                    "daos": [],
                    "auto_migration_specs": []
                }
            });
            let old_facts_bytes = canonical_json_bytes(&old_facts_val).unwrap();
            let payload_bytes = canonical_json_bytes(&serde_json::json!({
                "parser_kind": "kotlin",
                "parse_status": "ok",
                "facts": old_facts_val,
                "file_diagnostics": []
            }))
            .unwrap();
            let old_hash: [u8; 32] = Sha256::digest(&payload_bytes).into();
            conn.execute(
                "UPDATE files SET parser_kind = 'kotlin', extractor_version = 1, facts_hash = ?1, facts_blob = ?2",
                rusqlite::params![old_hash.as_slice(), old_facts_bytes.as_slice()],
            )
            .unwrap();
            conn.execute(
                "UPDATE meta SET value = '1' WHERE key = ?1",
                [META_EXTRACTOR_VERSION],
            )
            .unwrap();
            conn.execute(
                "UPDATE meta SET value = '1' WHERE key = ?1",
                [META_RESOLVER_VERSION],
            )
            .unwrap();
            let v1_digest = compute_canonical_digest_with_versions(&conn, 1, 1, &[0u8; 32]).unwrap();
            conn.execute(
                "UPDATE meta SET value = ?1 WHERE key = ?2",
                rusqlite::params![encode_hex32(&v1_digest), META_CANONICAL_DIGEST],
            )
            .unwrap();
        }

        // 1. QueryEngine and incremental read_plan_snapshot strictly return IncompatibleAnalysisVersion
        //    (never CorruptIndex and never conflated with unsupported SQLite user_version).
        assert!(matches!(
            QueryEngine::open(&db, "/repo", false),
            Err(QueryError::IncompatibleAnalysisVersion)
        ));
        assert!(matches!(
            read_plan_snapshot(&db, "/repo"),
            Err(StoreError::IncompatibleAnalysisVersion(_))
        ));

        // 2. Full rebuild refuses an incomplete plan omitting stale.kt, then succeeds when complete.
        let fb = read_full_rebuild_baseline(&db, "/repo").unwrap().unwrap();
        assert_eq!(fb.identity.write_generation, r1.identity.write_generation);
        assert_eq!(fb.stored_paths.len(), 2);

        let removed: Vec<RepoPath> = fb
            .stored_paths
            .into_iter()
            .filter(|p| p.as_str() != current_file.path.as_str())
            .collect();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].as_str(), "stale.kt");

        let mut wf = open_writer_for_full_rebuild(&db, "/repo").unwrap();
        assert!(matches!(
            publish_full_rebuild(
                &mut wf,
                &PublicationPlan {
                    baseline: Some(fb.identity.clone()),
                    canonical_analysis_root: "/repo".to_string(),
                    resolution_options_hash: [0u8; 32],
                    input_manifest_digest: [5u8; 32],
                    root_project_name: Some("demo".to_string()),
                    settings_path: None,
                    git_commit: None,
                    git_dirty: None,
                    upserted_files: vec![current_file.clone()],
                    removed_files: Vec::new(),
                    affected_domains: vec![
                        empty_domain(DomainKind::Gradle, [11u8; 32]),
                        empty_domain(DomainKind::Room, [12u8; 32]),
                        empty_domain(DomainKind::Manifest, [13u8; 32]),
                        empty_domain(DomainKind::Di, [14u8; 32]),
                    ],
                },
                || Ok(()),
            ),
            Err(StoreError::CorruptIndex(_))
        ));

        let r2 = publish_full_rebuild(
            &mut wf,
            &PublicationPlan {
                baseline: Some(fb.identity),
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [5u8; 32],
                root_project_name: Some("demo".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![current_file.clone()],
                removed_files: removed,
                affected_domains: vec![
                    empty_domain(DomainKind::Gradle, [11u8; 32]),
                    empty_domain(DomainKind::Room, [12u8; 32]),
                    empty_domain(DomainKind::Manifest, [13u8; 32]),
                    empty_domain(DomainKind::Di, [14u8; 32]),
                ],
            },
            || Ok(()),
        )
        .unwrap();
        drop(wf);
        assert_eq!(r2.identity.write_generation, 2);

        // Compare against a clean v2 DB.
        let mut wc = open_writer(&clean_db, "/repo").unwrap();
        let rc = publish(
            &mut wc,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [5u8; 32],
                root_project_name: Some("demo".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![current_file],
                removed_files: Vec::new(),
                affected_domains: vec![
                    empty_domain(DomainKind::Gradle, [11u8; 32]),
                    empty_domain(DomainKind::Room, [12u8; 32]),
                    empty_domain(DomainKind::Manifest, [13u8; 32]),
                    empty_domain(DomainKind::Di, [14u8; 32]),
                ],
            },
            || Ok(()),
        )
        .unwrap();
        drop(wc);
        assert_eq!(r2.identity.canonical_digest, rc.identity.canonical_digest);
        // Upgraded DB is now readable by QueryEngine and read_plan_snapshot.
        assert!(QueryEngine::open(&db, "/repo", false).is_ok());
        assert!(read_plan_snapshot(&db, "/repo").unwrap().is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn empty_domain(domain: DomainKind, input_digest: [u8; 32]) -> DomainOutput {
        DomainOutput {
            domain,
            input_digest,
            nodes: Vec::new(),
            edges: Vec::new(),
            diagnostics: Vec::new(),
            projections: match domain {
                DomainKind::Gradle => {
                    DomainProjections::Gradle(analysis::model::gradle::GradleProjections {
                        deps: Vec::new(),
                        inclusions: Vec::new(),
                        declarations: Vec::new(),
                    })
                }
                DomainKind::Room => {
                    DomainProjections::Room(analysis::model::room::RoomProjections {
                        histories: Vec::new(),
                        snapshots: Vec::new(),
                        daos: Vec::new(),
                        auto_migration_evidence: Vec::new(),
                        issues: Vec::new(),
                    })
                }
                DomainKind::Manifest => {
                    DomainProjections::Manifest(analysis::model::manifest::ManifestProjections {
                        files: Vec::new(),
                        components: Vec::new(),
                    })
                }
                DomainKind::Di => DomainProjections::Di(analysis::model::di::DiProjections {
                    modules: Vec::new(),
                    bindings: Vec::new(),
                    exposes: Vec::new(),
                    requests: Vec::new(),
                }),
            },
        }
    }

    #[test]
    fn blast_radius_clamps_variant_unverified_and_prefers_verified_paths() {
        let dir = temp_dir("blast-variant-clamp");
        let db = dir.join("graph.db");
        let b = BuildId::root();

        let m_base = ModuleId::new(&b, ":base");
        let m_mid = ModuleId::new(&b, ":mid");
        let m_via_ok = ModuleId::new(&b, ":via_ok");
        let m_via_ok2 = ModuleId::new(&b, ":via_ok2");
        let m_app = ModuleId::new(&b, ":app");
        let m_conflict_only = ModuleId::new(&b, ":conflict_only");
        let m_dim_demo = ModuleId::new(&b, ":dim_demo");
        let m_dim_prod = ModuleId::new(&b, ":dim_prod");
        let m_dim_dbg = ModuleId::new(&b, ":dim_dbg");
        let m_dim_rel_mid = ModuleId::new(&b, ":dim_rel_mid");
        let m_dim_rel_end = ModuleId::new(&b, ":dim_rel_end");

        let f_mid = mk_file("mid/build.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let f_ok = mk_file("via_ok/build.gradle.kts", 2, ParseStatus::Ok, Vec::new());
        let f_app = mk_file("app/build.gradle.kts", 3, ParseStatus::Ok, Vec::new());
        let f_con = mk_file("conflict_only/build.gradle.kts", 4, ParseStatus::Ok, Vec::new());

        let (e1, p1) = gradle_dep(
            &m_mid,
            &m_base,
            "demoApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("demo"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            1,
        );
        let (e2, p2) = gradle_dep(
            &m_conflict_only,
            &m_mid,
            "debugImplementation",
            ComponentKind::Main,
            DepRole::Implementation,
            Some("debug"),
            Knowledge::Declared,
            None,
            "conflict_only/build.gradle.kts",
            1,
        );
        // Verified LONGER path (:app -> :via_ok -> :via_ok2 -> :base, depth 3) must beat
        // shorter conflicting path (:app -> :mid -> :base, depth 2)!
        let (e3, p3) = gradle_dep(
            &m_app,
            &m_mid,
            "debugApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("debug"),
            Knowledge::Declared,
            None,
            "app/build.gradle.kts",
            1,
        );
        let (e4, p4) = gradle_dep(
            &m_via_ok2,
            &m_base,
            "api",
            ComponentKind::Main,
            DepRole::Api,
            None,
            Knowledge::Declared,
            None,
            "via_ok/build.gradle.kts",
            1,
        );
        let (e4b, p4b) = gradle_dep(
            &m_via_ok,
            &m_via_ok2,
            "api",
            ComponentKind::Main,
            DepRole::Api,
            None,
            Knowledge::Declared,
            None,
            "via_ok/build.gradle.kts",
            2,
        );
        let (e5, p5) = gradle_dep(
            &m_app,
            &m_via_ok,
            "implementation",
            ComponentKind::Main,
            DepRole::Implementation,
            None,
            Knowledge::Declared,
            None,
            "app/build.gradle.kts",
            2,
        );
        // Known-dimension conflict: :dim_demo --flavor=demo--> :dim_prod --flavor=prod--> :base (must be rejected!).
        let (e6, mut p6) = gradle_dep(
            &m_dim_prod,
            &m_base,
            "prodApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("flavor=prod"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            3,
        );
        p6.applicability_json = r#"{"dimensions":{"flavor":"prod"}}"#.to_string();
        let (e7, mut p7) = gradle_dep(
            &m_dim_demo,
            &m_dim_prod,
            "demoImplementation",
            ComponentKind::Main,
            DepRole::Implementation,
            Some("flavor=demo"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            4,
        );
        p7.applicability_json = r#"{"dimensions":{"flavor":"demo"}}"#.to_string();
        // Known dimension preserved across undifferentiated uncertainty (walking reverse from :base):
        // :dim_dbg --buildType=debug--> :dim_rel_end --prodApi--> :dim_rel_mid --demoApi--> :dim_rel_base(=:base with release)
        // Here: :base <-(buildType=release)- :dim_rel_end <-(demo)- :dim_rel_mid <-(prod)- :dim_dbg (buildType=debug)
        let (e8, mut p8) = gradle_dep(
            &m_dim_rel_end,
            &m_base,
            "releaseApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("buildType=release"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            5,
        );
        p8.applicability_json = r#"{"dimensions":{"buildType":"release"}}"#.to_string();
        let (e9, p9) = gradle_dep(
            &m_dim_rel_mid,
            &m_dim_rel_end,
            "demoApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("demo"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            6,
        );
        let (e10, p10) = gradle_dep(
            &m_dim_dbg,
            &m_dim_rel_mid,
            "prodApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("prod"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            7,
        );
        let m_dim_dbg2 = ModuleId::new(&b, ":dim_dbg_blocked");
        let (e11, mut p11) = gradle_dep(
            &m_dim_dbg2,
            &m_dim_dbg,
            "debugImplementation",
            ComponentKind::Main,
            DepRole::Implementation,
            Some("buildType=debug"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            8,
        );
        p11.applicability_json = r#"{"dimensions":{"buildType":"debug"}}"#.to_string();

        let gradle_out = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [21u8; 32],
            nodes: vec![
                gradle_node(&m_base, ":base", "mid/build.gradle.kts", 1),
                gradle_node(&m_mid, ":mid", "mid/build.gradle.kts", 2),
                gradle_node(&m_via_ok, ":via_ok", "via_ok/build.gradle.kts", 1),
                gradle_node(&m_via_ok2, ":via_ok2", "via_ok/build.gradle.kts", 2),
                gradle_node(&m_app, ":app", "app/build.gradle.kts", 1),
                gradle_node(&m_conflict_only, ":conflict_only", "conflict_only/build.gradle.kts", 1),
                gradle_node(&m_dim_demo, ":dim_demo", "mid/build.gradle.kts", 3),
                gradle_node(&m_dim_prod, ":dim_prod", "mid/build.gradle.kts", 4),
                gradle_node(&m_dim_rel_end, ":dim_rel_end", "mid/build.gradle.kts", 5),
                gradle_node(&m_dim_rel_mid, ":dim_rel_mid", "mid/build.gradle.kts", 6),
                gradle_node(&m_dim_dbg, ":dim_dbg", "mid/build.gradle.kts", 7),
                gradle_node(&m_dim_dbg2, ":dim_dbg_blocked", "mid/build.gradle.kts", 8),
            ],
            edges: vec![e1, e2, e3, e4, e4b, e5, e6, e7, e8, e9, e10, e11],
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(analysis::model::gradle::GradleProjections {
                deps: vec![p1, p2, p3, p4, p4b, p5, p6, p7, p8, p9, p10, p11],
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        let mut w = open_writer(&db, "/repo").unwrap();
        publish(
            &mut w,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [9u8; 32],
                root_project_name: Some("demo".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_mid, f_ok, f_app, f_con],
                removed_files: Vec::new(),
                affected_domains: vec![
                    gradle_out,
                    empty_domain(DomainKind::Room, [22u8; 32]),
                    empty_domain(DomainKind::Manifest, [23u8; 32]),
                    empty_domain(DomainKind::Di, [24u8; 32]),
                ],
            },
            || Ok(()),
        )
        .unwrap();
        drop(w);

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();
        let resp = qe
            .module_blast_radius(&BlastRadiusRequest {
                target: ":base".to_string(),
                target_kind: "module".to_string(),
                max_depth: Some(6),
                section: "compile_abi_impact".to_string(),
                include_tests: false,
                include_unresolved: false,
                limit: 50,
                cursor: None,
            })
            .unwrap();

        let conflict_item = resp
            .page
            .items
            .iter()
            .map(|k| &k.item)
            .find(|i| i.module_id == m_conflict_only.as_node_id().as_str())
            .expect(":conflict_only must appear");
        assert_eq!(conflict_item.variant_scope, "variant_unverified");
        assert_eq!(
            conflict_item.knowledge,
            Knowledge::Heuristic,
            "variant_unverified transition must clamp rank to Heuristic, never Derived"
        );
        assert!(
            resp.page
                .completeness
                .limitations
                .iter()
                .any(|l| l.code == "UNVERIFIED_VARIANT_TRANSITION")
        );

        let app_item = resp
            .page
            .items
            .iter()
            .map(|k| &k.item)
            .find(|i| i.module_id == m_app.as_node_id().as_str())
            .expect(":app must appear");
        assert_eq!(app_item.knowledge, Knowledge::Derived);
        assert_eq!(app_item.variant_scope, "all");
        assert_eq!(app_item.depth, 3, "longer verified depth-3 path must beat shorter depth-2 unverified path");

        assert!(
            !resp
                .page
                .items
                .iter()
                .any(|k| k.item.module_id == m_dim_demo.as_node_id().as_str()),
            "known flavor=demo vs flavor=prod conflict must be rejected by blast radius"
        );
        assert!(
            !resp
                .page
                .items
                .iter()
                .any(|k| k.item.module_id == m_dim_dbg2.as_node_id().as_str()),
            "known buildType=release preserved across demo->prod must still reject buildType=debug"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trace_allows_undifferentiated_variant_in_pass2_but_blocks_known_dim_conflict() {
        let dir = temp_dir("trace-variant-dims");
        let db = dir.join("graph.db");
        let b = BuildId::root();

        let m_app = ModuleId::new(&b, ":app");
        let m_mid = ModuleId::new(&b, ":mid");
        let m_lib = ModuleId::new(&b, ":lib");
        let m_dbg = ModuleId::new(&b, ":dbg");
        let m_rel = ModuleId::new(&b, ":rel");

        let f_app = mk_file("app/build.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let f_mid = mk_file("mid/build.gradle.kts", 2, ParseStatus::Ok, Vec::new());
        let f_dbg = mk_file("dbg/build.gradle.kts", 3, ParseStatus::Ok, Vec::new());

        let (e1, p1) = gradle_dep(
            &m_app,
            &m_mid,
            "demoImplementation",
            ComponentKind::Main,
            DepRole::Implementation,
            Some("demo"),
            Knowledge::Declared,
            None,
            "app/build.gradle.kts",
            1,
        );
        let (e2, p2) = gradle_dep(
            &m_mid,
            &m_lib,
            "debugApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("debug"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            1,
        );

        let (e3, mut p3) = gradle_dep(
            &m_app,
            &m_dbg,
            "debugImplementation",
            ComponentKind::Main,
            DepRole::Implementation,
            Some("buildType=debug"),
            Knowledge::Declared,
            None,
            "app/build.gradle.kts",
            2,
        );
        p3.applicability_json = r#"{"dimensions":{"buildType":"debug"}}"#.to_string();

        let (e4, mut p4) = gradle_dep(
            &m_dbg,
            &m_rel,
            "releaseApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("buildType=release"),
            Knowledge::Declared,
            None,
            "dbg/build.gradle.kts",
            1,
        );
        p4.applicability_json = r#"{"dimensions":{"buildType":"release"}}"#.to_string();

        let gradle_out = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [31u8; 32],
            nodes: vec![
                gradle_node(&m_app, ":app", "app/build.gradle.kts", 1),
                gradle_node(&m_mid, ":mid", "mid/build.gradle.kts", 1),
                gradle_node(&m_lib, ":lib", "mid/build.gradle.kts", 2),
                gradle_node(&m_dbg, ":dbg", "dbg/build.gradle.kts", 1),
                gradle_node(&m_rel, ":rel", "dbg/build.gradle.kts", 2),
            ],
            edges: vec![e1, e2, e3, e4],
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(analysis::model::gradle::GradleProjections {
                deps: vec![p1, p2, p3, p4],
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        let mut w = open_writer(&db, "/repo").unwrap();
        publish(
            &mut w,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [10u8; 32],
                root_project_name: Some("demo".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_app, f_mid, f_dbg],
                removed_files: Vec::new(),
                affected_domains: vec![
                    gradle_out,
                    empty_domain(DomainKind::Room, [32u8; 32]),
                    empty_domain(DomainKind::Manifest, [33u8; 32]),
                    empty_domain(DomainKind::Di, [34u8; 32]),
                ],
            },
            || Ok(()),
        )
        .unwrap();
        drop(w);

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();

        let unverified = qe
            .trace_dependency_path(&TracePathRequest {
                from: ":app".to_string(),
                to: ":lib".to_string(),
                to_kind: "module".to_string(),
                max_hops: 5,
                include_tests: false,
                include_unresolved: false,
            })
            .unwrap();
        assert!(
            unverified.found,
            "undifferentiated demo -> debug variant hints must be explored in Pass 2"
        );
        assert_eq!(unverified.completeness.analysis, "partial");
        assert_eq!(unverified.coverage, "partial");
        assert!(
            unverified
                .completeness
                .limitations
                .iter()
                .any(|l| l.code == "UNVERIFIED_DECLARATION_PATH")
        );

        let incompat = qe
            .trace_dependency_path(&TracePathRequest {
                from: ":app".to_string(),
                to: ":rel".to_string(),
                to_kind: "module".to_string(),
                max_hops: 5,
                include_tests: false,
                include_unresolved: false,
            })
            .unwrap();
        assert!(
            !incompat.found,
            "known buildType=debug vs buildType=release conflict must remain blocked"
        );
        assert_eq!(incompat.completeness.analysis, "complete");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gradle_target_request_changes_edge_identity_hash_and_snapshot_diff() {
        let dir = temp_dir("target-request-diff");
        let resolve_case = |dep_expr: &str, digest_byte: u8| {
            let settings_path = RepoPath::new_non_empty("settings.gradle.kts").unwrap();
            let app_path = RepoPath::new_non_empty("app/build.gradle.kts").unwrap();
            let lib_path = RepoPath::new_non_empty("lib/build.gradle.kts").unwrap();

            let settings_src = "include(\":app\", \":lib\")\n";
            let app_src = format!("dependencies {{\n    implementation({dep_expr})\n}}\n");
            let lib_src = "\n";

            let f_settings = analysis::dispatch::extract_intrinsic(
                analysis::source::SourceFile {
                    path: &settings_path,
                    bytes: settings_src.as_bytes(),
                },
                ParserKind::GradleKts,
            )
            .unwrap();
            let f_app = analysis::dispatch::extract_intrinsic(
                analysis::source::SourceFile {
                    path: &app_path,
                    bytes: app_src.as_bytes(),
                },
                ParserKind::GradleKts,
            )
            .unwrap();
            let f_lib = analysis::dispatch::extract_intrinsic(
                analysis::source::SourceFile {
                    path: &lib_path,
                    bytes: lib_src.as_bytes(),
                },
                ParserKind::GradleKts,
            )
            .unwrap();

            let files = [f_settings, f_app, f_lib];
            let pairs: Vec<(&IntrinsicFile, &analysis::model::gradle::GradleFileFacts)> = files
                .iter()
                .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
                .collect();
            let inv = analysis::source::RepoInventory {
                files: files
                    .iter()
                    .map(|f| analysis::source::DiscoveredFile {
                        path: f.path.clone(),
                        content_sha256: f.content_sha256,
                        byte_len: f.byte_len,
                        parser_kind: f.parser_kind,
                    })
                    .collect(),
                resolutions: Vec::new(),
                declared_resolutions: Vec::new(),
                room_schema_roots: Vec::new(),
                referenced_missing_paths: Vec::new(),
            };
            let (mut out, _) = analysis::gradle::resolve(
                [digest_byte; 32],
                &pairs,
                &inv,
                &analysis::contracts::ResolutionOptions::v1_default(),
            );
            out.input_digest = [digest_byte; 32];
            (files.to_vec(), out)
        };

        let (files_def, out_def) = resolve_case("project(\":lib\")", 1);
        let (files_tf, out_tf) = resolve_case("testFixtures(project(\":lib\"))", 2);
        let (_, out_plat) = resolve_case("platform(project(\":lib\"))", 3);

        fn dep_edge(out: &DomainOutput) -> &EdgeRecord {
            out.edges
                .iter()
                .find(|e| e.kind() == "dep")
                .expect("dep edge must exist")
        }
        let ed = dep_edge(&out_def);
        let et = dep_edge(&out_tf);
        let ep = dep_edge(&out_plat);

        assert_ne!(ed.id(), et.id(), "Default vs TestFixtures EdgeId must differ");
        assert_ne!(ed.id(), ep.id(), "Default vs Platform EdgeId must differ");
        assert_ne!(et.id(), ep.id(), "TestFixtures vs Platform EdgeId must differ");
        assert_ne!(ed.semantic_hash(), et.semantic_hash());
        assert_ne!(ed.semantic_hash(), ep.semantic_hash());

        let db_a = dir.join("base.db");
        let db_b = dir.join("head.db");
        for (db, files, gradle_out, manifest_b) in [
            (&db_a, files_def, out_def, 1u8),
            (&db_b, files_tf, out_tf, 2u8),
        ] {
            let mut w = open_writer(db, "/repo").unwrap();
            publish(
                &mut w,
                &PublicationPlan {
                    baseline: None,
                    canonical_analysis_root: "/repo".to_string(),
                    resolution_options_hash: [0u8; 32],
                    input_manifest_digest: [manifest_b; 32],
                    root_project_name: Some("demo".to_string()),
                    settings_path: Some(RepoPath::new_non_empty("settings.gradle.kts").unwrap()),
                    git_commit: None,
                    git_dirty: None,
                    upserted_files: files,
                    removed_files: Vec::new(),
                    affected_domains: vec![
                        gradle_out,
                        empty_domain(DomainKind::Room, [42u8; 32]),
                        empty_domain(DomainKind::Manifest, [43u8; 32]),
                        empty_domain(DomainKind::Di, [44u8; 32]),
                    ],
                },
                || Ok(()),
            )
            .unwrap();
        }

        let report = diff_snapshots(
            &db_a,
            &db_b,
            &SnapshotDiffOptions {
                allow_different_project: false,
            },
        )
        .unwrap();
        assert!(
            report
                .entries
                .iter()
                .any(|e| e.domain == Some(DomainKind::Gradle)
                    && e.item_class == "edge"
                    && e.kind == "dep"),
            "snapshot diff must report target_request transition: {report:#?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blast_radius_incompatible_guarded_edge_does_not_emit_limitation() {
        let dir = temp_dir("blast-incompat-no-limit");
        let db = dir.join("graph.db");
        let b = BuildId::root();

        let m_base = ModuleId::new(&b, ":base");
        let m_mid = ModuleId::new(&b, ":mid");
        let m_app = ModuleId::new(&b, ":app");

        let f_mid = mk_file("mid/build.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let f_app = mk_file("app/build.gradle.kts", 2, ParseStatus::Ok, Vec::new());

        let (e1, mut p1) = gradle_dep(
            &m_mid,
            &m_base,
            "releaseApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("buildType=release"),
            Knowledge::Declared,
            None,
            "mid/build.gradle.kts",
            1,
        );
        p1.applicability_json = r#"{"dimensions":{"buildType":"release"}}"#.to_string();

        let (e2, mut p2) = gradle_dep(
            &m_app,
            &m_mid,
            "debugApi",
            ComponentKind::Main,
            DepRole::Api,
            Some("buildType=debug"),
            Knowledge::Declared,
            None,
            "app/build.gradle.kts",
            1,
        );
        p2.applicability_json = r#"{"dimensions":{"buildType":"debug"}}"#.to_string();
        p2.guards.push(analysis::model::gradle::Guard {
            expr_span: Span::point(1, 1).unwrap(),
            branch: analysis::model::gradle::GuardBranch::Then,
            summary: "flag".to_string(),
        });

        let gradle_out = DomainOutput {
            domain: DomainKind::Gradle,
            input_digest: [51u8; 32],
            nodes: vec![
                gradle_node(&m_base, ":base", "mid/build.gradle.kts", 1),
                gradle_node(&m_mid, ":mid", "mid/build.gradle.kts", 2),
                gradle_node(&m_app, ":app", "app/build.gradle.kts", 1),
            ],
            edges: vec![e1, e2],
            diagnostics: Vec::new(),
            projections: DomainProjections::Gradle(analysis::model::gradle::GradleProjections {
                deps: vec![p1, p2],
                inclusions: Vec::new(),
                declarations: Vec::new(),
            }),
        };

        let mut w = open_writer(&db, "/repo").unwrap();
        publish(
            &mut w,
            &PublicationPlan {
                baseline: None,
                canonical_analysis_root: "/repo".to_string(),
                resolution_options_hash: [0u8; 32],
                input_manifest_digest: [51u8; 32],
                root_project_name: Some("demo".to_string()),
                settings_path: None,
                git_commit: None,
                git_dirty: None,
                upserted_files: vec![f_mid, f_app],
                removed_files: Vec::new(),
                affected_domains: vec![
                    gradle_out,
                    empty_domain(DomainKind::Room, [52u8; 32]),
                    empty_domain(DomainKind::Manifest, [53u8; 32]),
                    empty_domain(DomainKind::Di, [54u8; 32]),
                ],
            },
            || Ok(()),
        )
        .unwrap();
        drop(w);

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();
        let resp = qe
            .module_blast_radius(&BlastRadiusRequest {
                target: ":base".to_string(),
                target_kind: "module".to_string(),
                max_depth: Some(5),
                section: "compile_abi_impact".to_string(),
                include_tests: false,
                include_unresolved: false,
                limit: 50,
                cursor: None,
            })
            .unwrap();
        assert!(resp.page.items.iter().any(|k| k.item.module_id == m_mid.as_node_id().as_str()));
        assert!(!resp.page.items.iter().any(|k| k.item.module_id == m_app.as_node_id().as_str()));
        assert_eq!(resp.page.completeness.analysis, "complete");
        assert!(
            !resp.page.completeness.limitations.iter().any(|l| l.code == "UNKNOWN_APPLICABILITY"),
            "proven-incompatible guarded edge must not emit UNKNOWN_APPLICABILITY: {:?}",
            resp.page.completeness.limitations
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn boundary_hardening_sqlite_glob_checks_paths_and_corrupt_rows() {
        // 1. L4-03: unrelated sqliteX table must NOT be treated as an empty database.
        let mem_x = Connection::open_in_memory().unwrap();
        mem_x.execute_batch("CREATE TABLE sqliteX(v TEXT);").unwrap();
        assert!(matches!(
            inspect_db_state(&mem_x).unwrap(),
            DbState::Inconsistent(_)
        ));

        // 2. L4-11: diagnostics CHECK rejects domain='file' without file_id, allows global 'gradle'.
        let mem_diag = Connection::open_in_memory().unwrap();
        install_schema_atomic(&mem_diag).unwrap();
        let hash = [0u8; 32];
        assert!(
            mem_diag
                .execute(
                    "INSERT INTO diagnostics(id, domain, severity, reason_code, message_key, params_json, semantic_hash)
                     VALUES('d:file', 'file', 'warning', 'UNSUPPORTED_DSL', 'k', '{}', ?1)",
                    [hash.as_slice()],
                )
                .is_err()
        );
        mem_diag
            .execute(
                "INSERT INTO diagnostics(id, domain, severity, reason_code, message_key, params_json, semantic_hash)
                 VALUES('d:gradle', 'gradle', 'warning', 'UNSUPPORTED_DSL', 'k', '{}', ?1)",
                [hash.as_slice()],
            )
            .unwrap();

        // 3. L4-04: validate_plan rejects root-valued settings_path and IntrinsicFile.path.
        let dir = temp_dir("boundary_hardening");
        let db = dir.join("graph.db");
        let mut w = open_writer(&db, "/repo").unwrap();
        let f_ok = mk_file("settings.gradle.kts", 1, ParseStatus::Ok, Vec::new());
        let base_plan = PublicationPlan {
            baseline: None,
            canonical_analysis_root: "/repo".to_string(),
            resolution_options_hash: [0u8; 32],
            input_manifest_digest: [1u8; 32],
            root_project_name: Some("Demo".to_string()),
            settings_path: Some(RepoPath::new_non_empty("settings.gradle.kts").unwrap()),
            git_commit: None,
            git_dirty: None,
            upserted_files: vec![f_ok.clone()],
            removed_files: Vec::new(),
            affected_domains: vec![
                empty_domain(DomainKind::Gradle, [1u8; 32]),
                empty_domain(DomainKind::Room, [2u8; 32]),
                empty_domain(DomainKind::Manifest, [3u8; 32]),
                empty_domain(DomainKind::Di, [4u8; 32]),
            ],
        };
        let mut bad_settings = base_plan.clone();
        bad_settings.settings_path = Some(RepoPath::root());
        assert!(matches!(
            publish(&mut w, &bad_settings, || Ok(())),
            Err(StoreError::CorruptIndex(_))
        ));
        assert_eq!(read_plan_snapshot(&db, "/repo").unwrap(), None);

        let mut bad_file = base_plan.clone();
        bad_file.upserted_files[0].path = RepoPath::root();
        assert!(matches!(
            publish(&mut w, &bad_file, || Ok(())),
            Err(StoreError::CorruptIndex(_))
        ));
        assert_eq!(read_plan_snapshot(&db, "/repo").unwrap(), None);

        // Publish valid snapshot for corruption tests below.
        publish(&mut w, &base_plan, || Ok(())).unwrap();
        drop(w);

        // 4. L4-13: regular file as parent directory -> IndexInaccessible (not CorruptIndex).
        let file_parent = dir.join("not_a_dir");
        std::fs::write(&file_parent, b"x").unwrap();
        assert_eq!(
            QueryEngine::open(&file_parent.join("graph.db"), "/repo", false).err(),
            Some(QueryError::IndexInaccessible)
        );

        // 5. L4-08: invalid domain and parse_status in DB fail diff_snapshots with CorruptIndex.
        let db_bad_dom = dir.join("bad_dom.db");
        std::fs::copy(&db, &db_bad_dom).unwrap();
        {
            let c = Connection::open(&db_bad_dom).unwrap();
            c.execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 INSERT INTO nodes(id, domain, kind, label, knowledge, semantic_json, semantic_hash)
                 VALUES('n:bad', 'invalid', 'module', 'x', 'declared', '{}', X'0000000000000000000000000000000000000000000000000000000000000000');",
            )
            .unwrap();
        }
        assert!(matches!(
            diff_snapshots(&db, &db_bad_dom, &SnapshotDiffOptions::default()),
            Err(StoreError::CorruptIndex(_))
        ));

        let db_bad_ps = dir.join("bad_ps.db");
        std::fs::copy(&db, &db_bad_ps).unwrap();
        {
            let c = Connection::open(&db_bad_ps).unwrap();
            c.execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 UPDATE files SET parse_status = 'bogus';",
            )
            .unwrap();
        }
        assert!(matches!(
            diff_snapshots(&db, &db_bad_ps, &SnapshotDiffOptions::default()),
            Err(StoreError::CorruptIndex(_))
        ));

        // 6. L4-02 & L4-09: end_line overflow and non-contiguous Room pk_position fail loud.
        let db_room = dir.join("room_pk.db");
        let mut wr = open_writer(&db_room, "/repo").unwrap();
        let schema_json = r#"{
  "formatVersion": 1,
  "database": {
    "version": 1,
    "identityHash": "h1",
    "entities": [{
      "tableName": "Pair",
      "createSql": "CREATE TABLE IF NOT EXISTS `Pair` (`a` INTEGER NOT NULL, `b` INTEGER NOT NULL, PRIMARY KEY(`a`, `b`))",
      "fields": [
        {"fieldPath": "a", "columnName": "a", "affinity": "INTEGER", "notNull": true},
        {"fieldPath": "b", "columnName": "b", "affinity": "INTEGER", "notNull": true}
      ],
      "primaryKey": {"autoGenerate": false, "columnNames": ["a", "b"]},
      "indices": [],
      "foreignKeys": []
    }],
    "views": [],
    "setupQueries": []
  }
}"#;
        let rp_room = RepoPath::new_non_empty("app/schemas/com.example.Db/1.json").unwrap();
        let sf = analysis::source::SourceFile {
            path: &rp_room,
            bytes: schema_json.as_bytes(),
        };
        let intr = analysis::dispatch::extract_intrinsic(sf, ParserKind::Json).unwrap();
        let inv_empty = analysis::source::RepoInventory {
            files: vec![],
            resolutions: vec![],
            referenced_missing_paths: vec![],
            declared_resolutions: vec![],
            room_schema_roots: vec![],
        };
        let g_ctx = analysis::model::gradle::GradleContextFacts::empty();
        let r_facts = vec![(&intr, intr.facts.room.as_ref().unwrap())];
        let room_out = analysis::room::resolve(
            [2u8; 32],
            &r_facts,
            &inv_empty,
            &g_ctx,
            &analysis::contracts::ResolutionOptions::v1_default(),
        );
        let mut room_plan = base_plan.clone();
        room_plan.upserted_files.push(intr);
        room_plan.affected_domains[1] = room_out;
        publish(&mut wr, &room_plan, || Ok(())).unwrap();
        drop(wr);

        for bad_pos in [1i64, 3i64] {
            let db_bad_pk = dir.join(format!("room_pk_{bad_pos}.db"));
            std::fs::copy(&db_room, &db_bad_pk).unwrap();
            {
                let c = Connection::open(&db_bad_pk).unwrap();
                c.execute(
                    "UPDATE room_columns SET pk_position = ?1 WHERE column_name = 'b'",
                    [bad_pos],
                )
                .unwrap();
            }
            let qe = QueryEngine::open(&db_bad_pk, "/repo", false).unwrap();
            let err = qe
                .load_room_diff_inputs(&RoomDiffQueryRequest {
                    history_id: None,
                    export_root: None,
                    database_fqn: None,
                    from_version: None,
                    to_version: None,
                })
                .unwrap_err();
            assert!(
                matches!(err, QueryError::CorruptIndex(_)),
                "expected CorruptIndex for pk_position={bad_pos}, got {err:?}"
            );
        }

        // L4-02: overflowed end_line/end_col in node_evidence fails loud in manifest_entrypoints.
        let db_ev = dir.join("ev_overflow.db");
        let mut we = open_writer(&db_ev, "/repo").unwrap();
        let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application><activity android:name="com.example.Main" android:exported="true" /></application>
</manifest>"#;
        let rp_man = RepoPath::new_non_empty("app/src/main/AndroidManifest.xml").unwrap();
        let mf = analysis::source::SourceFile {
            path: &rp_man,
            bytes: xml.as_bytes(),
        };
        let mintr = analysis::dispatch::extract_intrinsic(mf, ParserKind::Xml).unwrap();
        let m_facts = vec![(&mintr, mintr.facts.manifest.as_ref().unwrap())];
        let mout = analysis::manifest::resolve(
            [3u8; 32],
            &m_facts,
            &inv_empty,
            &g_ctx,
            &analysis::contracts::ResolutionOptions::v1_default(),
        );
        let mut mplan = base_plan;
        mplan.upserted_files.push(mintr);
        mplan.affected_domains[2] = mout;
        publish(&mut we, &mplan, || Ok(())).unwrap();
        drop(we);
        {
            let c = Connection::open(&db_ev).unwrap();
            c.execute_batch(
                "UPDATE node_evidence SET end_line = 4294967296, end_col = 4294967296;",
            )
            .unwrap();
        }
        let qe = QueryEngine::open(&db_ev, "/repo", false).unwrap();
        let m_err = qe
            .manifest_entrypoints(&ManifestEntrypointsRequest {
                view: "components".to_string(),
                component_id: None,
                module: None,
                source_set: None,
                component_kind: None,
                exported_only: false,
                action: None,
                scheme: None,
                host: None,
                port: None,
                mime_type: None,
                path_prefix: None,
                permission: None,
                include_unresolved: true,
                limit: 50,
                cursor: None,
            })
            .unwrap_err();
        assert!(
            matches!(m_err, QueryError::CorruptIndex(_)),
            "expected CorruptIndex on end_line/end_col overflow, got {m_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b6_room_diff_rejects_non_positive_versions_and_allows_downgrade_direction() {
        let dir = temp_dir("b6-room-ver");
        let db = dir.join("graph.sqlite");
        let mut we = open_writer(&db, "/repo").unwrap();
        let plan = PublicationPlan {
            baseline: None,
            canonical_analysis_root: "/repo".to_string(),
            resolution_options_hash: [0u8; 32],
            input_manifest_digest: [1u8; 32],
            root_project_name: Some("Demo".to_string()),
            settings_path: None,
            git_commit: None,
            git_dirty: None,
            upserted_files: Vec::new(),
            removed_files: Vec::new(),
            affected_domains: vec![
                empty_domain(DomainKind::Gradle, [1u8; 32]),
                empty_domain(DomainKind::Room, [2u8; 32]),
                empty_domain(DomainKind::Manifest, [3u8; 32]),
                empty_domain(DomainKind::Di, [4u8; 32]),
            ],
        };
        publish(&mut we, &plan, || Ok(())).unwrap();
        drop(we);

        let qe = QueryEngine::open(&db, "/repo", false).unwrap();
        for (fv, tv) in [(0, 1), (1, 0), (-1, 2)] {
            let err = qe
                .load_room_diff_inputs(&RoomDiffQueryRequest {
                    history_id: None,
                    export_root: None,
                    database_fqn: None,
                    from_version: Some(fv),
                    to_version: Some(tv),
                })
                .unwrap_err();
            assert!(
                matches!(err, QueryError::InvalidInput(_)),
                "expected InvalidInput for ({fv}, {tv}), got {err:?}"
            );
        }
        // `from > to` remains a valid selector direction.
        let ok = qe
            .load_room_diff_inputs(&RoomDiffQueryRequest {
                history_id: None,
                export_root: None,
                database_fqn: None,
                from_version: Some(2),
                to_version: Some(1),
            })
            .unwrap();
        assert!(matches!(ok.selection, RoomSelection::NoExports));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
