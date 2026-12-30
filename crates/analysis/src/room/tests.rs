use std::collections::BTreeMap;

use crate::contracts::{DomainProjections, ParseStatus, ParserKind, ResolutionOptions};
use crate::dispatch::extract_intrinsic;
use crate::id::{BuildId, ModuleId, RoomDatabaseId, RoomHistoryId};
use crate::model::gradle::{GradleContextFacts, GradleModuleContext};
use crate::model::room::{
    AutoMigrationEvidence, AutoMigrationSpecKind, DefaultKind, DeferrableState, OrdersState,
    RoomAccessKind, RoomChangeSeverity, RoomColumn, RoomExportIssueKind, RoomIndex,
    RoomJsonCandidate, RoomSchemaSnapshot, RoomTable,
};
use crate::provenance::{Evidence, ReasonCode, Span};
use crate::room::ast::extract_room_ast;
use crate::room::dao_sql::analyze_sql;
use crate::room::diff::diff_snapshots;
use crate::room::resolve;
use crate::room::validate::validate_and_resolve_snapshot;
use crate::source::{RepoInventory, RepoPath, SourceFile};
use crate::syntax::{SyntaxGrammar, parse_source};

fn make_gradle_with_module(project_dir: &str, gradle_path: &str) -> (ModuleId, GradleContextFacts) {
    let build_id = BuildId::root();
    let module_id = ModuleId::new(&build_id, gradle_path);
    let mut modules = BTreeMap::new();
    modules.insert(
        module_id.clone(),
        GradleModuleContext {
            module_id: module_id.clone(),
            build_id,
            gradle_path: gradle_path.to_string(),
            project_dir: Some(RepoPath::new(project_dir).unwrap()),
            build_script: None,
            applied_plugins: Vec::new(),
        },
    );
    (
        module_id,
        GradleContextFacts {
            root_project_name: Some("demo".to_string()),
            settings_path: None,
            modules,
            dep_edges: Vec::new(),
            source_set_registrations: BTreeMap::new(),
            room_schema_dirs: vec![RepoPath::new("core/database/schemas").unwrap()],
            plugin_build_roots: Vec::new(),
        },
    )
}

fn parse_snapshot(path_str: &str, json: &str, db_id: Option<RoomDatabaseId>) -> RoomSchemaSnapshot {
    let path = RepoPath::new_non_empty(path_str).unwrap();
    let intr = extract_intrinsic(
        SourceFile {
            path: &path,
            bytes: json.as_bytes(),
        },
        ParserKind::Json,
    )
    .unwrap();
    let rf = intr.facts.room.as_ref().unwrap();
    let Some(RoomJsonCandidate::ParsedV1(raw)) = &rf.json_candidate else {
        panic!("expected ParsedV1, got {:?}", rf.json_candidate);
    };
    validate_and_resolve_snapshot(
        raw,
        RoomHistoryId::new("core/database/schemas", "com.example.AppDb"),
        RepoPath::new_non_empty("core/database/schemas").unwrap(),
        "com.example.AppDb".to_string(),
        db_id,
        &path,
    )
    .expect("snapshot validation failed")
}

fn empty_evidence(path: &str) -> Evidence {
    Evidence {
        path: RepoPath::new_non_empty(path).unwrap(),
        span: Span::point(1, 1).unwrap(),
        snippet_role: "auto_migration_spec".to_string(),
    }
}

#[test]
fn parses_fts4_empty_pk_empty_orders_and_unknown_field_digests() {
    let json = r#"{
      "formatVersion": 1,
      "database": {
        "version": 14,
        "identityHash": "hash14",
        "entities": [
          {
            "tableName": "topics",
            "createSql": "CREATE TABLE IF NOT EXISTS `${TABLE_NAME}` (`id` TEXT NOT NULL, `name` TEXT NOT NULL, `longDescription` TEXT NOT NULL DEFAULT '', PRIMARY KEY(`id`))",
            "fields": [
              {"fieldPath": "id", "columnName": "id", "affinity": "TEXT", "notNull": true},
              {"fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true},
              {"fieldPath": "longDescription", "columnName": "longDescription", "affinity": "TEXT", "notNull": true, "defaultValue": "''"}
            ],
            "primaryKey": {"autoGenerate": false, "columnNames": ["id"]},
            "indices": [
              {"name": "index_topics_name", "unique": false, "columnNames": ["name"], "orders": [], "createSql": "CREATE INDEX IF NOT EXISTS `index_topics_name` ON `${TABLE_NAME}` (`name`)"}
            ],
            "foreignKeys": []
          },
          {
            "ftsVersion": "FTS4",
            "ftsOptions": {
              "tokenizer": "simple",
              "tokenizerArgs": [],
              "contentTable": "",
              "languageIdColumnName": "",
              "matchInfo": "FTS4",
              "notIndexedColumns": [],
              "prefixSizes": [],
              "preferredOrder": "ASC",
              "futureOption": 1
            },
            "contentSyncTriggers": [],
            "tableName": "topicsFts",
            "createSql": "CREATE VIRTUAL TABLE IF NOT EXISTS `${TABLE_NAME}` USING FTS4(`topicId` TEXT NOT NULL, `name` TEXT NOT NULL)",
            "fields": [
              {"fieldPath": "topicId", "columnName": "topicId", "affinity": "TEXT", "notNull": true},
              {"fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true}
            ],
            "primaryKey": {"autoGenerate": false, "columnNames": []},
            "indices": [],
            "foreignKeys": []
          }
        ],
        "views": [],
        "setupQueries": [
          "CREATE TABLE IF NOT EXISTS room_master_table (id INTEGER PRIMARY KEY,identity_hash TEXT)",
          "INSERT OR REPLACE INTO room_master_table (id,identity_hash) VALUES(42, 'hash14')"
        ]
      }
    }"#;

    let snap = parse_snapshot("core/database/schemas/com.example.AppDb/14.json", json, None);
    assert_eq!(snap.tables.len(), 2);
    assert_eq!(snap.tables[0].indices[0].orders_state, OrdersState::Empty);
    assert_eq!(
        snap.tables[0].columns[2].default_kind,
        DefaultKind::Expr {
            value: "''".to_string()
        }
    );
    assert!(snap.tables[1].is_virtual);
    assert_eq!(snap.tables[1].fts_version.as_deref(), Some("FTS4"));
    assert!(snap.tables[1].primary_key_columns.is_empty());
    assert_eq!(
        snap.tables[1]
            .fts_options
            .as_ref()
            .and_then(|m| m.get("contentTable"))
            .map(String::as_str),
        Some("")
    );
    assert!(
        snap.unknown_fields
            .iter()
            .any(|u| u.key == "futureOption")
    );
    assert!(
        snap.unknown_fields
            .iter()
            .any(|u| u.key == "autoGenerate")
    );
    assert!(snap.validate().is_ok());

    // Changing unknown field value digest triggers coverage_incomplete in diff.
    let json2 = json.replace("\"futureOption\": 1", "\"futureOption\": 2");
    let snap2 = parse_snapshot("core/database/schemas/com.example.AppDb/14.json", &json2, None);
    let report = diff_snapshots(&snap, &snap2, &[]);
    assert!(report.coverage_incomplete);
    assert!(
        report
            .structural_changes
            .iter()
            .any(|c| c.change_code == "unknown_field_changed")
    );
}

#[test]
fn non_room_json_schema_draft_2020_12_emits_zero_diagnostics() {
    let draft = r#"{
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "$id": "https://example.org/schemas/changelog-index.schema.json",
      "title": "Changelog index",
      "type": "object",
      "properties": { "schemaVersion": { "type": "integer" } }
    }"#;
    let p = RepoPath::new_non_empty("schemas/changelog-index.schema.json").unwrap();
    let intr = extract_intrinsic(
        SourceFile {
            path: &p,
            bytes: draft.as_bytes(),
        },
        ParserKind::Json,
    )
    .unwrap();
    assert_eq!(intr.parse_status, ParseStatus::Ok);
    assert_eq!(
        intr.facts.room.as_ref().unwrap().json_candidate,
        Some(RoomJsonCandidate::NotRoom)
    );

    let (_, gradle) = make_gradle_with_module("core/database", ":core:database");
    let out = resolve(
        [0u8; 32],
        &[(&intr, intr.facts.room.as_ref().unwrap())],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    assert!(out.validate().is_ok());
    assert!(out.diagnostics.is_empty());
    let DomainProjections::Room(rp) = out.projections else {
        panic!("expected room projections");
    };
    assert!(rp.histories.is_empty());
    assert!(rp.snapshots.is_empty());
    assert!(rp.issues.is_empty());
}

#[test]
fn json_checks_format_version_first_and_rejects_dup_keys() {
    let p_v2 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/1.json").unwrap();
    let unsupported = extract_intrinsic(
        SourceFile {
            path: &p_v2,
            bytes: br#"{"formatVersion": 2, "database": {}}"#,
        },
        ParserKind::Json,
    )
    .unwrap();
    assert_eq!(
        unsupported.facts.room.as_ref().unwrap().json_candidate,
        Some(RoomJsonCandidate::UnsupportedFormatVersion { format_version: 2 })
    );

    let p_dup = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/2.json").unwrap();
    let dup = extract_intrinsic(
        SourceFile {
            path: &p_dup,
            bytes: br#"{"formatVersion": 1, "formatVersion": 1, "database": {}}"#,
        },
        ParserKind::Json,
    )
    .unwrap();
    assert_eq!(dup.parse_status, ParseStatus::Error);
    assert_eq!(
        dup.facts.room.as_ref().unwrap().json_candidate,
        Some(RoomJsonCandidate::Malformed {
            reason_key: "duplicate_json_key".to_string()
        })
    );
}

#[test]
fn validates_ascii_case_insensitive_fk_pk_and_index_references() {
    let json = r#"{
      "formatVersion": 1,
      "database": {
        "version": 1,
        "identityHash": "h1",
        "entities": [
          {
            "tableName": "Topics",
            "createSql": "CREATE TABLE Topics (Id TEXT NOT NULL, Name TEXT NOT NULL, PRIMARY KEY(Id))",
            "fields": [
              {"fieldPath": "id", "columnName": "Id", "affinity": "TEXT", "notNull": true},
              {"fieldPath": "name", "columnName": "Name", "affinity": "TEXT", "notNull": true}
            ],
            "primaryKey": {"columnNames": ["ID"]},
            "indices": [
              {"name": "idx_name", "unique": true, "columnNames": ["NAME"], "createSql": "CREATE UNIQUE INDEX idx_name ON Topics (NAME)"}
            ],
            "foreignKeys": []
          },
          {
            "tableName": "Posts",
            "createSql": "CREATE TABLE Posts (Id TEXT NOT NULL, TopicId TEXT NOT NULL, PRIMARY KEY(Id))",
            "fields": [
              {"fieldPath": "id", "columnName": "Id", "affinity": "TEXT", "notNull": true},
              {"fieldPath": "topicId", "columnName": "TopicId", "affinity": "TEXT", "notNull": true}
            ],
            "primaryKey": {"columnNames": ["id"]},
            "indices": [],
            "foreignKeys": [
              {"table": "TOPICS", "onDelete": "CASCADE", "onUpdate": "NO ACTION", "columns": ["topicid"], "referencedColumns": ["id"], "is_deferrable": true}
            ]
          }
        ],
        "views": [],
        "setupQueries": []
      }
    }"#;

    let snap = parse_snapshot("core/database/schemas/com.example.AppDb/1.json", json, None);
    assert_eq!(snap.tables[0].primary_key_columns, vec!["Id"]);
    assert_eq!(snap.tables[0].indices[0].columns, vec!["Name"]);
    assert_eq!(snap.tables[0].indices[0].orders_state, OrdersState::Omitted);
    let fk = &snap.tables[1].foreign_keys[0];
    assert_eq!(fk.to_table_name, "Topics");
    assert_eq!(fk.columns, vec!["TopicId"]);
    assert_eq!(fk.ref_columns, vec!["Id"]);
    assert_eq!(fk.is_deferrable, DeferrableState::True);
}

#[test]
fn resolve_detects_duplicate_014_json_conflict_and_missing_schema_export_false() {
    let valid_14 = r#"{
      "formatVersion": 1,
      "database": {
        "version": 14,
        "identityHash": "h14",
        "entities": [],
        "views": [],
        "setupQueries": []
      }
    }"#;
    let p14 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/14.json").unwrap();
    let p014 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/014.json").unwrap();
    let f14 = extract_intrinsic(
        SourceFile {
            path: &p14,
            bytes: valid_14.as_bytes(),
        },
        ParserKind::Json,
    )
    .unwrap();
    let f014 = extract_intrinsic(
        SourceFile {
            path: &p014,
            bytes: valid_14.as_bytes(),
        },
        ParserKind::Json,
    )
    .unwrap();

    let p_db = RepoPath::new_non_empty("core/database/src/main/kotlin/NoExportDb.kt").unwrap();
    let kt_src = br#"
        package com.example
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 3, exportSchema = false)
        abstract class NoExportDb : RoomDatabase()
    "#;
    let f_db = extract_intrinsic(
        SourceFile {
            path: &p_db,
            bytes: kt_src,
        },
        ParserKind::Kotlin,
    )
    .unwrap();

    let (_, gradle) = make_gradle_with_module("core/database", ":core:database");
    let out = resolve(
        [1u8; 32],
        &[
            (&f14, f14.facts.room.as_ref().unwrap()),
            (&f014, f014.facts.room.as_ref().unwrap()),
            (&f_db, f_db.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    assert!(out.validate().is_ok());

    let DomainProjections::Room(rp) = out.projections else {
        panic!("expected room projections");
    };
    assert!(rp.snapshots.is_empty(), "conflicting 14.json/014.json must be excluded");
    assert!(
        rp.issues
            .iter()
            .any(|i| i.kind == RoomExportIssueKind::DuplicateNumericVersion)
    );
    assert!(
        rp.issues
            .iter()
            .any(|i| i.kind == RoomExportIssueKind::LeadingZeroVersion)
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::ConflictingRoomExport)
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::MissingRoomSchema
                && d.message_key == "room_export_schema_disabled")
    );
}

#[test]
fn diff_v2_to_v3_rename_column_residual_risks_and_table_ddl_uniqueness() {
    let (module_id, _) = make_gradle_with_module("core/database", ":core:database");
    let db_id = RoomDatabaseId::new(&module_id, "core/database", "com.example.AppDb");

    let v2 = RoomSchemaSnapshot {
        history_id: RoomHistoryId::new("core/database/schemas", "com.example.AppDb"),
        export_root: RepoPath::new_non_empty("core/database/schemas").unwrap(),
        database_fqn: "com.example.AppDb".to_string(),
        version: 2,
        db_id: Some(db_id.clone()),
        identity_hash: "h2".to_string(),
        format_version: 1,
        tables: vec![RoomTable {
            table_name: "topics".to_string(),
            is_virtual: false,
            fts_version: None,
            fts_options: None,
            content_sync_triggers: Vec::new(),
            primary_key_columns: vec!["id".to_string()],
            columns: vec![
                RoomColumn {
                    column_name: "id".to_string(),
                    field_path: "id".to_string(),
                    affinity: "INTEGER".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                },
                RoomColumn {
                    column_name: "name".to_string(),
                    field_path: "name".to_string(),
                    affinity: "TEXT".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                },
                RoomColumn {
                    column_name: "description".to_string(),
                    field_path: "description".to_string(),
                    affinity: "TEXT".to_string(),
                    not_null: false,
                    default_kind: DefaultKind::Absent,
                },
            ],
            indices: vec![RoomIndex {
                index_name: "index_topics_name".to_string(),
                is_unique: true,
                columns: vec!["name".to_string()],
                orders_state: OrdersState::Empty,
                raw_create_sql: "CREATE UNIQUE INDEX `index_topics_name` ON `topics` (`name`)"
                    .to_string(),
            }],
            foreign_keys: Vec::new(),
            raw_create_sql: "CREATE TABLE topics (id INTEGER, name TEXT, description TEXT)".to_string(),
        }],
        views: Vec::new(),
        setup_queries: Vec::new(),
        unknown_fields: Vec::new(),
    };

    let mut v3 = v2.clone();
    v3.version = 3;
    v3.identity_hash = "h3".to_string();
    v3.tables[0].columns[2] = RoomColumn {
        column_name: "shortDescription".to_string(),
        field_path: "shortDescription".to_string(),
        affinity: "TEXT".to_string(),
        not_null: true, // tightened from nullable!
        default_kind: DefaultKind::Absent,
    };
    v3.tables[0].columns.push(RoomColumn {
        column_name: "longDescription".to_string(),
        field_path: "longDescription".to_string(),
        affinity: "TEXT".to_string(),
        not_null: true,
        default_kind: DefaultKind::Expr {
            value: "''".to_string(),
        },
    });
    v3.tables[0].raw_create_sql =
        "CREATE TABLE topics (id INTEGER, name TEXT, shortDescription TEXT NOT NULL, longDescription TEXT NOT NULL DEFAULT '')".to_string();

    let overlay = vec![AutoMigrationEvidence {
        db_id: Some(db_id),
        from_version: 2,
        to_version: 3,
        spec_class: Some("com.example.DatabaseMigrations.Schema2to3".to_string()),
        kind: AutoMigrationSpecKind::RenameColumn {
            table_name: "topics".to_string(),
            from_column_name: "description".to_string(),
            to_column_name: "shortDescription".to_string(),
        },
        evidence: empty_evidence("core/database/DatabaseMigrations.kt"),
    }];

    let report = diff_snapshots(&v2, &v3, &overlay);
    assert!(!report.is_downgrade);

    // Pure structural diff stays immutable (still records column_dropped & non_null_column_added).
    assert!(
        report
            .structural_changes
            .iter()
            .any(|c| c.change_code == "column_dropped")
    );
    assert!(
        report
            .structural_changes
            .iter()
            .any(|c| c.change_code == "non_null_column_added_without_usable_default")
    );

    // Interpreted findings supersede unmatched drop/add into info: column_renamed_via_spec,
    // retain residual column_nullability_tightened, retain uniqueness_preservation_unverified
    // on unchanged index_topics_name, and emit ZERO risks for defaultValue: "''" column!
    assert!(
        report
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "column_renamed_via_spec"
                && f.severity == RoomChangeSeverity::Info
                && f.declared_by_spec)
    );
    assert!(
        !report
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "column_dropped")
    );
    assert!(
        !report
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "non_null_column_added_without_usable_default")
    );
    assert!(
        report
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "column_nullability_tightened"
                && f.severity == RoomChangeSeverity::High)
    );
    assert!(
        report
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "uniqueness_preservation_unverified"
                && f.severity == RoomChangeSeverity::Warning)
    );
    assert!(
        report.interpreted_findings.iter().any(|f| {
            f.change_code == "column_added"
                && f.severity == RoomChangeSeverity::Info
                && f.detail.get("column").map(String::as_str) == Some("longDescription")
        }),
        "safe non-null column with DEFAULT '' must still emit Info column_added"
    );
    assert!(
        !report.interpreted_findings.iter().any(|f| {
            f.severity != RoomChangeSeverity::Info
                && f.detail.get("column").map(String::as_str) == Some("longDescription")
        }),
        "safe non-null column with DEFAULT '' must emit zero risks"
    );
}

#[test]
fn diff_v5_to_v6_unique_drop_v7_to_v8_affinity_and_v10_to_v11_delete_spec() {
    let base = RoomSchemaSnapshot {
        history_id: RoomHistoryId::new("schemas", "com.example.Db"),
        export_root: RepoPath::new_non_empty("schemas").unwrap(),
        database_fqn: "com.example.Db".to_string(),
        version: 5,
        db_id: None,
        identity_hash: "same".to_string(),
        format_version: 1,
        tables: vec![
            RoomTable {
                table_name: "authors".to_string(),
                is_virtual: false,
                fts_version: None,
                fts_options: None,
                content_sync_triggers: Vec::new(),
                primary_key_columns: vec!["id".to_string()],
                columns: vec![
                    RoomColumn {
                        column_name: "id".to_string(),
                        field_path: "id".to_string(),
                        affinity: "INTEGER".to_string(),
                        not_null: true,
                        default_kind: DefaultKind::Absent,
                    },
                    RoomColumn {
                        column_name: "name".to_string(),
                        field_path: "name".to_string(),
                        affinity: "TEXT".to_string(),
                        not_null: true,
                        default_kind: DefaultKind::Absent,
                    },
                ],
                indices: vec![RoomIndex {
                    index_name: "index_authors_name".to_string(),
                    is_unique: true,
                    columns: vec!["name".to_string()],
                    orders_state: OrdersState::Empty,
                    raw_create_sql: "CREATE UNIQUE INDEX index_authors_name ON authors (name)"
                        .to_string(),
                }],
                foreign_keys: Vec::new(),
                raw_create_sql: "CREATE TABLE authors (id INTEGER, name TEXT)".to_string(),
            },
            RoomTable {
                table_name: "episodes".to_string(),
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
                indices: Vec::new(),
                foreign_keys: Vec::new(),
                raw_create_sql: "CREATE TABLE episodes (id INTEGER)".to_string(),
            },
        ],
        views: Vec::new(),
        setup_queries: Vec::new(),
        unknown_fields: Vec::new(),
    };

    // v5 -> v6: unique index dropped even when identity_hash matches!
    let mut v6 = base.clone();
    v6.version = 6;
    v6.tables[0].indices.clear();
    let r56 = diff_snapshots(&base, &v6, &[]);
    assert!(
        r56.interpreted_findings
            .iter()
            .any(|f| f.change_code == "uniqueness_removed"
                && f.severity == RoomChangeSeverity::High)
    );

    // Downgrade direction flag.
    let r65 = diff_snapshots(&v6, &base, &[]);
    assert!(r65.is_downgrade);

    // v7 -> v8: affinity change INTEGER -> TEXT.
    let mut v8 = base.clone();
    v8.version = 8;
    v8.tables[0].columns[0].affinity = "TEXT".to_string();
    let r78 = diff_snapshots(&base, &v8, &[]);
    assert!(
        r78.interpreted_findings
            .iter()
            .any(|f| f.change_code == "column_type_changed"
                && f.severity == RoomChangeSeverity::High)
    );

    // v10 -> v11: @DeleteTable / @DeleteColumn NEVER suppress destructive findings.
    // Bind matching Some(db_id) so overlay applies strictly per exact-DB contract.
    let (mid, _) = make_gradle_with_module("core/database", ":core:database");
    let db_id = RoomDatabaseId::new(&mid, "core/database", "com.example.Db");
    let mut v10 = base.clone();
    v10.version = 10;
    v10.db_id = Some(db_id.clone());
    let mut v11 = base.clone();
    v11.version = 11;
    v11.db_id = Some(db_id.clone());
    v11.tables.pop(); // drop episodes
    v11.tables[0].columns.pop(); // drop authors.name
    let delete_overlay = vec![
        AutoMigrationEvidence {
            db_id: Some(db_id.clone()),
            from_version: 10,
            to_version: 11,
            spec_class: Some("com.example.Schema10to11".to_string()),
            kind: AutoMigrationSpecKind::DeleteTable {
                table_name: "episodes".to_string(),
            },
            evidence: empty_evidence("DatabaseMigrations.kt"),
        },
        AutoMigrationEvidence {
            db_id: Some(db_id),
            from_version: 10,
            to_version: 11,
            spec_class: Some("com.example.Schema10to11".to_string()),
            kind: AutoMigrationSpecKind::DeleteColumn {
                table_name: "authors".to_string(),
                column_name: "name".to_string(),
            },
            evidence: empty_evidence("DatabaseMigrations.kt"),
        },
    ];
    let r1011 = diff_snapshots(&v10, &v11, &delete_overlay);
    assert!(r1011.potential_data_loss);
    assert!(
        r1011
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "table_dropped"
                && f.severity == RoomChangeSeverity::Destructive
                && f.declared_by_spec)
    );
    assert!(
        r1011
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "column_dropped"
                && f.severity == RoomChangeSeverity::Destructive
                && f.declared_by_spec)
    );
}

#[test]
fn diff_superkey_subset_and_pk_uniqueness_preservation() {
    let from = RoomSchemaSnapshot {
        history_id: RoomHistoryId::new("schemas", "com.example.Db"),
        export_root: RepoPath::new_non_empty("schemas").unwrap(),
        database_fqn: "com.example.Db".to_string(),
        version: 1,
        db_id: None,
        identity_hash: "a".to_string(),
        format_version: 1,
        tables: vec![RoomTable {
            table_name: "items".to_string(),
            is_virtual: false,
            fts_version: None,
            fts_options: None,
            content_sync_triggers: Vec::new(),
            primary_key_columns: vec!["id".to_string()],
            columns: vec![
                RoomColumn {
                    column_name: "id".to_string(),
                    field_path: "id".to_string(),
                    affinity: "INTEGER".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                },
                RoomColumn {
                    column_name: "code".to_string(),
                    field_path: "code".to_string(),
                    affinity: "TEXT".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                },
            ],
            indices: vec![RoomIndex {
                index_name: "idx_id_code".to_string(),
                is_unique: true,
                columns: vec!["id".to_string(), "code".to_string()],
                orders_state: OrdersState::Omitted,
                raw_create_sql: "CREATE UNIQUE INDEX idx_id_code ON items (id, code)".to_string(),
            }],
            foreign_keys: Vec::new(),
            raw_create_sql: "CREATE TABLE items (id INTEGER PRIMARY KEY, code TEXT)".to_string(),
        }],
        views: Vec::new(),
        setup_queries: Vec::new(),
        unknown_fields: Vec::new(),
    };

    // Case 1: PK (`id`) is a proper subset of removed unique (`id`, `code`) -> unverified warning.
    let mut to_pk = from.clone();
    to_pk.version = 2;
    to_pk.tables[0].indices.clear();
    let r_pk = diff_snapshots(&from, &to_pk, &[]);
    assert!(
        r_pk.interpreted_findings
            .iter()
            .any(|f| f.change_code == "uniqueness_preservation_unverified")
    );

    // Case 2: Replacement unique index permutes columns (`code`, `id`) DESC with unchanged table DDL -> preserved!
    let mut to_perm = from.clone();
    to_perm.version = 2;
    to_perm.tables[0].indices = vec![RoomIndex {
        index_name: "idx_code_id".to_string(),
        is_unique: true,
        columns: vec!["code".to_string(), "id".to_string()],
        orders_state: OrdersState::Explicit {
            orders: vec!["DESC".to_string(), "ASC".to_string()],
        },
        raw_create_sql: "CREATE UNIQUE INDEX idx_code_id ON items (code DESC, id ASC)".to_string(),
    }];
    let r_perm = diff_snapshots(&from, &to_perm, &[]);
    assert!(
        !r_perm
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "uniqueness_removed"
                || f.change_code == "uniqueness_preservation_unverified")
    );
}

#[test]
fn dao_sql_handles_cte_shadowing_union_quotes_bind_params_and_non_main_schema() {
    // Non-recursive circular self-reference (`WITH topics AS (SELECT id FROM topics)`) is rejected
    // by SQLite as circular reference -> incomplete_coverage, NO fabricated physical read.
    let non_rec = analyze_sql("WITH topics AS (SELECT id FROM topics) SELECT id FROM topics");
    assert!(non_rec.incomplete_coverage);
    assert!(non_rec.accesses.is_empty());

    // SQLite forward CTE reference without RECURSIVE keyword: `t` refers to the second CTE,
    // NOT a physical table `t`!
    let forward = analyze_sql("WITH a AS (SELECT * FROM t), t AS (SELECT 9) SELECT * FROM a");
    assert!(!forward.incomplete_coverage);
    assert!(forward.accesses.is_empty());

    // Explicit `main.t` BYPASSES CTE shadowing and reads the physical table `t`!
    let main_shadow = analyze_sql("WITH t AS (SELECT 9) SELECT * FROM main.t");
    assert!(!main_shadow.incomplete_coverage);
    assert_eq!(main_shadow.accesses, vec![(RoomAccessKind::SqlRead, "t".to_string())]);

    // Window frame bound bind parameter is captured.
    let win = analyze_sql(
        "SELECT sum(amount) OVER (ORDER BY id ROWS BETWEEN :n PRECEDING AND CURRENT ROW) FROM payments",
    );
    assert!(!win.incomplete_coverage);
    assert!(win.bind_params.contains(&":n".to_string()));
    assert_eq!(win.accesses, vec![(RoomAccessKind::SqlRead, "payments".to_string())]);

    // CTE shadowing an unrelated name `cte_items` never emits `cte_items`.
    let shadowed = analyze_sql(
        "WITH cte_items AS (SELECT id FROM [news_resources] WHERE id IN (:filterNewsIds))
         SELECT id FROM cte_items
         UNION
         SELECT topicId FROM `topicsFts` WHERE topicsFts MATCH :query",
    );
    assert!(!shadowed.incomplete_coverage);
    assert!(shadowed.accesses.contains(&(RoomAccessKind::SqlRead, "news_resources".to_string())));
    assert!(shadowed.accesses.contains(&(RoomAccessKind::SqlRead, "topicsFts".to_string())));
    assert!(!shadowed.accesses.iter().any(|(_, t)| t == "cte_items"));
    assert!(shadowed.bind_params.contains(&":filterNewsIds".to_string()));
    assert!(shadowed.bind_params.contains(&":query".to_string()));

    // Non-main schema qualifier marks incomplete and never links `attached.users` to local `users`.
    let attached = analyze_sql("SELECT id FROM attached.users");
    assert!(attached.incomplete_coverage);
    assert!(attached.accesses.is_empty());

    // `main.users` resolves locally.
    let main_qualified = analyze_sql("SELECT id FROM main.users");
    assert!(!main_qualified.incomplete_coverage);
    assert_eq!(main_qualified.accesses, vec![(RoomAccessKind::SqlRead, "users".to_string())]);

    // Table-valued function marks incomplete_coverage.
    let tvf = analyze_sql("SELECT value FROM json_each(:json)");
    assert!(tvf.incomplete_coverage);
    assert!(tvf.accesses.is_empty());

    // UPDATE with subquery records write + read separately.
    let upd = analyze_sql("UPDATE news_resources SET title = 'x' WHERE id IN (SELECT news_resource_id FROM news_resources_topics)");
    assert!(!upd.incomplete_coverage);
    assert!(upd.accesses.contains(&(RoomAccessKind::SqlWrite, "news_resources".to_string())));
    assert!(upd.accesses.contains(&(RoomAccessKind::SqlRead, "news_resources_topics".to_string())));

    // Foreign key / delete.
    let del = analyze_sql("DELETE FROM news_resources WHERE id IN (:ids)");
    assert!(!del.incomplete_coverage);
    assert_eq!(del.accesses, vec![(RoomAccessKind::SqlWrite, "news_resources".to_string())]);
}

#[test]
fn ast_extracts_dao_relation_junction_and_automigration_spec() {
    let kt = r#"
        package com.example.db
        import androidx.room.AutoMigration
        import androidx.room.Dao
        import androidx.room.Database
        import androidx.room.DeleteColumn
        import androidx.room.DeleteTable
        import androidx.room.Embedded
        import androidx.room.Entity
        import androidx.room.Junction
        import androidx.room.Query
        import androidx.room.RawQuery
        import androidx.room.Relation
        import androidx.room.RenameColumn
        import androidx.room.RoomDatabase
        import androidx.room.Transaction
        import androidx.room.Upsert
        import androidx.room.migration.AutoMigrationSpec
        import kotlinx.coroutines.flow.Flow

        @Entity(tableName = "news_resources")
        data class NewsResourceEntity(val id: String)

        @Entity(tableName = "topics")
        data class TopicEntity(val id: String)

        @Entity(tableName = "news_resources_topics")
        data class NewsResourceTopicCrossRef(val news_resource_id: String, val topic_id: String)

        data class PopulatedNewsResource(
            @Embedded val entity: NewsResourceEntity,
            @Relation(
                parentColumn = "id",
                entityColumn = "id",
                associateBy = Junction(
                    value = NewsResourceTopicCrossRef::class,
                    parentColumn = "news_resource_id",
                    entityColumn = "topic_id",
                ),
            )
            val topics: List<TopicEntity>,
        )

        @Dao
        interface NewsResourceDao {
            @Transaction
            @Query("SELECT * FROM news_resources WHERE id IN (:ids)")
            fun getNewsResources(ids: Set<String>): Flow<List<PopulatedNewsResource>>

            @Query("SELECT id FROM news_resources WHERE id IN (:ids)")
            fun getNewsResourceIds(ids: Set<String>): Flow<List<String>>

            @Query("SELECT * FROM news_resources WHERE id = $dynamicId")
            fun getDynamic(dynamicId: String): NewsResourceEntity

            @Upsert
            suspend fun upsertAll(items: List<NewsResourceEntity>)

            @RawQuery(observedEntities = [TopicEntity::class])
            fun raw(query: Any): List<TopicEntity>

            @Transaction
            fun helperTxn() {}
        }

        object DatabaseMigrations {
            @RenameColumn(tableName = "topics", fromColumnName = "description", toColumnName = "shortDescription")
            class Schema2to3 : AutoMigrationSpec

            @DeleteColumn(tableName = "news_resources", columnName = "episode_id")
            @DeleteTable.Entries(
                DeleteTable(tableName = "episodes_authors"),
                DeleteTable(tableName = "episodes"),
            )
            class Schema10to11 : AutoMigrationSpec
        }

        @Database(
            entities = [NewsResourceEntity::class, TopicEntity::class, NewsResourceTopicCrossRef::class],
            version = 14,
            exportSchema = true,
            autoMigrations = [
                AutoMigration(from = 2, to = 3, spec = DatabaseMigrations.Schema2to3::class),
                AutoMigration(from = 10, to = 11, spec = DatabaseMigrations.Schema10to11::class),
            ],
        )
        abstract class AppDb : RoomDatabase()
    "#;

    let parsed = parse_source(kt, SyntaxGrammar::Kotlin).unwrap();
    let bundle = extract_room_ast(kt, &parsed);
    assert_eq!(bundle.facts.databases.len(), 1);
    assert_eq!(bundle.facts.databases[0].version, Some(14));
    assert_eq!(bundle.facts.databases[0].auto_migrations.len(), 2);
    assert_eq!(bundle.facts.auto_migration_specs.len(), 2);
    assert_eq!(bundle.facts.auto_migration_specs[1].operations.len(), 3);

    let dao = &bundle.facts.daos[0];
    let get_res = dao.methods.iter().find(|m| m.method_name == "getNewsResources").unwrap();
    assert!(get_res.accesses.contains(&(RoomAccessKind::SqlRead, "news_resources".to_string())));
    assert!(get_res.accesses.contains(&(RoomAccessKind::JunctionRead, "news_resources_topics".to_string())));
    assert!(get_res.accesses.contains(&(RoomAccessKind::RelationRead, "topics".to_string())));

    let get_ids = dao.methods.iter().find(|m| m.method_name == "getNewsResourceIds").unwrap();
    assert_eq!(get_ids.accesses, vec![(RoomAccessKind::SqlRead, "news_resources".to_string())]);

    let get_dyn = dao.methods.iter().find(|m| m.method_name == "getDynamic").unwrap();
    assert!(get_dyn.incomplete_coverage);

    let upsert = dao.methods.iter().find(|m| m.method_name == "upsertAll").unwrap();
    assert!(upsert.accesses.contains(&(RoomAccessKind::SqlWrite, "com.example.db.NewsResourceEntity".to_string())));

    let raw_m = dao.methods.iter().find(|m| m.method_name == "raw").unwrap();
    assert!(raw_m.incomplete_coverage);
    assert!(raw_m.accesses.contains(&(RoomAccessKind::InvalidationDependency, "com.example.db.TopicEntity".to_string())));

    let txn = dao.methods.iter().find(|m| m.method_name == "helperTxn").unwrap();
    assert!(txn.incomplete_coverage);

    // Recursive DTO cycle detection sets incomplete_coverage without infinite recursion.
    let cyclic_kt = r#"
        package com.example.cycle
        import androidx.room.Dao
        import androidx.room.Query
        import androidx.room.Relation
        data class NodeDto(@Relation(parentColumn = "id", entityColumn = "parentId") val children: List<NodeDto>)
        @Dao
        interface NodeDao {
            @Query("SELECT * FROM nodes")
            fun load(): List<NodeDto>
        }
    "#;
    let cp = parse_source(cyclic_kt, SyntaxGrammar::Kotlin).unwrap();
    let cb = extract_room_ast(cyclic_kt, &cp);
    assert!(cb.facts.daos[0].methods[0].incomplete_coverage);
}

#[test]
fn regression_unicode_annotation_no_panic_and_shadowed_wildcard_and_fqn_and_java_varargs() {
    // 1. Unicode identifier inside nested annotation must NOT panic (C1).
    let unicode_kt = r#"
        package com.example.u
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(
            entities = [Приклад::class],
            version = 1,
            autoMigrations = [AutoMigration(from = 1, to = 2, spec = ПрикладSpec::class)],
        )
        abstract class UnicodeDb : RoomDatabase()
    "#;
    let p_uni = parse_source(unicode_kt, SyntaxGrammar::Kotlin).unwrap();
    let _ = extract_room_ast(unicode_kt, &p_uni);

    // 2. Shadowed wildcard @Query annotation must NOT capture unrelated SQL (A1).
    let shadowed_kt = r#"
        package com.example.s
        import androidx.room.*
        annotation class Query(val value: String)
        @Dao
        interface ShadowDao {
            @Query("SELECT * FROM private_data")
            fun get(): List<String>
        }
    "#;
    let p_sh = parse_source(shadowed_kt, SyntaxGrammar::Kotlin).unwrap();
    let b_sh = extract_room_ast(shadowed_kt, &p_sh);
    assert!(
        b_sh.facts.daos.iter().all(|d| d.methods.is_empty()),
        "shadowed local @Query must not be treated as Room @Query"
    );

    // 3. Fully qualified entity `com.app.model.User` must NOT be prefixed with current pkg (A2),
    // and non-literal @Entity(tableName = TABLE_USERS) must stay None (A3).
    let fqn_kt = r#"
        package com.app.dao
        import androidx.room.Dao
        import androidx.room.Entity
        import androidx.room.Insert
        import androidx.room.Relation
        const val TABLE_USERS = "users"
        @Entity(tableName = TABLE_USERS)
        class ConstEntity
        @Dao
        interface FqnDao {
            @Insert
            fun insert(user: com.app.model.User)
        }
        data class UserWithRoles(val id: String)
        data class WrapperDto(
            @Relation(entity = com.app.model.User::class, parentColumn = "userId", entityColumn = "id")
            val user: UserWithRoles
        )
    "#;
    let p_fqn = parse_source(fqn_kt, SyntaxGrammar::Kotlin).unwrap();
    let b_fqn = extract_room_ast(fqn_kt, &p_fqn);
    assert_eq!(b_fqn.facts.entities[0].table_name.as_deref(), Some("users"));
    let ins_access = &b_fqn.facts.daos[0].methods[0].accesses;
    assert_eq!(
        ins_access,
        &vec![(RoomAccessKind::SqlWrite, "com.app.model.User".to_string())]
    );
    // Explicit entity vs projected property type kept distinct (A7).
    let rel = &b_fqn.dtos[0].relations[0];
    assert_eq!(rel.entity_type_fqn, "com.app.model.User");
    assert_eq!(rel.property_type_fqn, "com.app.dao.UserWithRoles");

    // 4. Java varargs spread_parameter captures write target (A4).
    let java_src = r#"
        package com.example.j;
        import androidx.room.Dao;
        import androidx.room.Insert;
        @Dao
        public interface UserDao {
            @Insert
            void insert(User... users);
        }
    "#;
    let p_java = parse_source(java_src, SyntaxGrammar::Java).unwrap();
    let b_java = extract_room_ast(java_src, &p_java);
    let m = &b_java.facts.daos[0].methods[0];
    assert!(!m.incomplete_coverage);
    assert_eq!(
        m.accesses,
        vec![(RoomAccessKind::SqlWrite, "com.example.j.User".to_string())]
    );

    // 5. Generic / inherited bodyless @Dao preserved with incomplete_coverage (A5).
    let gen_kt = r#"
        package com.example.g
        import androidx.room.Dao
        interface BaseDao<T>
        @Dao
        interface UserDao : BaseDao<String>
    "#;
    let p_gen = parse_source(gen_kt, SyntaxGrammar::Kotlin).unwrap();
    let b_gen = extract_room_ast(gen_kt, &p_gen);
    assert_eq!(b_gen.facts.daos.len(), 1);
    assert!(b_gen.facts.daos[0].methods[0].incomplete_coverage);
}

#[test]
fn regression_evidence_integrity_cross_history_and_ambiguous_spec() {
    let (mid, _) = make_gradle_with_module("core/database", ":core:database");
    let db_id = RoomDatabaseId::new(&mid, "core/database", "com.example.Db");

    let mk_snap = |dir: &str, ver: i32, db: Option<RoomDatabaseId>, tbl: &str| RoomSchemaSnapshot {
        history_id: RoomHistoryId::new(dir, "com.example.Db"),
        export_root: RepoPath::new_non_empty(dir).unwrap(),
        database_fqn: "com.example.Db".to_string(),
        version: ver,
        db_id: db,
        identity_hash: format!("h{ver}"),
        format_version: 1,
        tables: vec![RoomTable {
            table_name: tbl.to_string(),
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
            indices: Vec::new(),
            foreign_keys: Vec::new(),
            raw_create_sql: format!("CREATE TABLE {tbl} (id INTEGER PRIMARY KEY)"),
        }],
        views: Vec::new(),
        setup_queries: Vec::new(),
        unknown_fields: Vec::new(),
    };

    // C4: Cross-history comparison rejected by try_diff_snapshots and flagged incomplete by diff_snapshots.
    let h_dbg = mk_snap("schemas/debug", 1, None, "old_t");
    let h_rel = mk_snap("schemas/release", 2, None, "new_t");
    assert!(crate::room::diff::try_diff_snapshots(&h_dbg, &h_rel, &[]).is_err());
    let cross_rep = diff_snapshots(&h_dbg, &h_rel, &[]);
    assert!(cross_rep.coverage_incomplete);
    assert!(cross_rep.structural_changes.is_empty());
    assert!(
        cross_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "cross_history_mismatch")
    );

    // C2: Unbound (None, None, None) rename evidence MUST NOT suppress table_dropped!
    let u1 = mk_snap("schemas", 1, None, "old_t");
    let u2 = mk_snap("schemas", 2, None, "new_t");
    let unbound_ev = vec![AutoMigrationEvidence {
        db_id: None,
        from_version: 1,
        to_version: 2,
        spec_class: Some("com.example.Spec".to_string()),
        kind: AutoMigrationSpecKind::RenameTable {
            from_table_name: "old_t".to_string(),
            to_table_name: "new_t".to_string(),
        },
        evidence: empty_evidence("Spec.kt"),
    }];
    let u_rep = diff_snapshots(&u1, &u2, &unbound_ev);
    assert!(u_rep.potential_data_loss);
    assert!(
        u_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "table_dropped"
                && f.severity == RoomChangeSeverity::Destructive)
    );

    // C3: Duplicate spec_class entries declaring the same rename MUST NOT suppress table_dropped!
    let b1 = mk_snap("schemas", 1, Some(db_id.clone()), "old_t");
    let b2 = mk_snap("schemas", 2, Some(db_id.clone()), "new_t");
    let ambig_ev = vec![
        AutoMigrationEvidence {
            db_id: Some(db_id.clone()),
            from_version: 1,
            to_version: 2,
            spec_class: Some("com.example.SpecA".to_string()),
            kind: AutoMigrationSpecKind::RenameTable {
                from_table_name: "old_t".to_string(),
                to_table_name: "new_t".to_string(),
            },
            evidence: empty_evidence("SpecA.kt"),
        },
        AutoMigrationEvidence {
            db_id: Some(db_id),
            from_version: 1,
            to_version: 2,
            spec_class: Some("com.example.SpecB".to_string()),
            kind: AutoMigrationSpecKind::RenameTable {
                from_table_name: "old_t".to_string(),
                to_table_name: "new_t".to_string(),
            },
            evidence: empty_evidence("SpecB.kt"),
        },
    ];
    let ambig_rep = diff_snapshots(&b1, &b2, &ambig_ev);
    assert!(ambig_rep.potential_data_loss);
    assert!(
        ambig_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "table_dropped"
                && f.severity == RoomChangeSeverity::Destructive)
    );
}

#[test]
fn regression_diff_safe_add_unique_replace_perm_fk_mult_rename_pk_null_parens_and_master_sql() {
    let (mid, _) = make_gradle_with_module("core/database", ":core:database");
    let db_id = RoomDatabaseId::new(&mid, "core/database", "com.example.Db");

    let base = RoomSchemaSnapshot {
        history_id: RoomHistoryId::new("schemas", "com.example.Db"),
        export_root: RepoPath::new_non_empty("schemas").unwrap(),
        database_fqn: "com.example.Db".to_string(),
        version: 1,
        db_id: Some(db_id.clone()),
        identity_hash: "h1".to_string(),
        format_version: 1,
        tables: vec![RoomTable {
            table_name: "users".to_string(),
            is_virtual: false,
            fts_version: None,
            fts_options: None,
            content_sync_triggers: Vec::new(),
            primary_key_columns: vec!["id".to_string()],
            columns: vec![
                RoomColumn {
                    column_name: "id".to_string(),
                    field_path: "id".to_string(),
                    affinity: "INTEGER".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                },
                RoomColumn {
                    column_name: "email".to_string(),
                    field_path: "email".to_string(),
                    affinity: "TEXT".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                },
                RoomColumn {
                    column_name: "username".to_string(),
                    field_path: "username".to_string(),
                    affinity: "TEXT".to_string(),
                    not_null: true,
                    default_kind: DefaultKind::Absent,
                },
            ],
            indices: vec![
                RoomIndex {
                    index_name: "idx_unique".to_string(),
                    is_unique: true,
                    columns: vec!["email".to_string()],
                    orders_state: OrdersState::Omitted,
                    raw_create_sql: "CREATE UNIQUE INDEX idx_unique ON users (email)".to_string(),
                },
                RoomIndex {
                    index_name: "idx_pair".to_string(),
                    is_unique: true,
                    columns: vec!["email".to_string(), "username".to_string()],
                    orders_state: OrdersState::Explicit {
                        orders: vec!["ASC".to_string(), "DESC".to_string()],
                    },
                    raw_create_sql:
                        "CREATE UNIQUE INDEX idx_pair ON users (email ASC, username DESC)"
                            .to_string(),
                },
            ],
            foreign_keys: vec![
                crate::model::room::RoomForeignKey {
                    to_table_name: "users".to_string(),
                    columns: vec!["id".to_string()],
                    ref_columns: vec!["id".to_string()],
                    on_delete: "CASCADE".to_string(),
                    on_update: "NO ACTION".to_string(),
                    is_deferrable: DeferrableState::False,
                },
                crate::model::room::RoomForeignKey {
                    to_table_name: "users".to_string(),
                    columns: vec!["id".to_string()],
                    ref_columns: vec!["id".to_string()],
                    on_delete: "CASCADE".to_string(),
                    on_update: "NO ACTION".to_string(),
                    is_deferrable: DeferrableState::False,
                },
            ],
            raw_create_sql: "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, username TEXT)"
                .to_string(),
        }],
        views: Vec::new(),
        setup_queries: vec![
            "INSERT INTO audit(message) VALUES ('room_master_table')".to_string(),
        ],
        unknown_fields: Vec::new(),
    };

    let mut next = base.clone();
    next.version = 2;
    // D1: safe non-null addition with DEFAULT 0 emits column_added.
    next.tables[0].columns.push(RoomColumn {
        column_name: "enabled".to_string(),
        field_path: "enabled".to_string(),
        affinity: "INTEGER".to_string(),
        not_null: true,
        default_kind: DefaultKind::Expr {
            value: "0".to_string(),
        },
    });
    // D8: parenthesized ((NULL)) classified as non_null_column_added_without_usable_default.
    next.tables[0].columns.push(RoomColumn {
        column_name: "bad_null".to_string(),
        field_path: "bad_null".to_string(),
        affinity: "TEXT".to_string(),
        not_null: true,
        default_kind: DefaultKind::Expr {
            value: "((NULL))".to_string(),
        },
    });
    // D2: unique(email) replaced by unique(username).
    next.tables[0].indices[0].columns = vec!["username".to_string()];
    next.tables[0].indices[0].raw_create_sql =
        "CREATE UNIQUE INDEX idx_unique ON users (username)".to_string();
    // D4: same-name unique index permutation with unchanged table DDL emits NO unverified warning.
    next.tables[0].indices[1].columns = vec!["username".to_string(), "email".to_string()];
    next.tables[0].indices[1].orders_state = OrdersState::Explicit {
        orders: vec!["DESC".to_string(), "ASC".to_string()],
    };
    next.tables[0].indices[1].raw_create_sql =
        "CREATE UNIQUE INDEX idx_pair ON users (username DESC, email ASC)".to_string();
    // D6: remove BOTH duplicate FKs.
    next.tables[0].foreign_keys.clear();
    // D9: application setup query mentioning 'room_master_table' is NOT bookkeeping!
    next.setup_queries.clear();

    let rep = diff_snapshots(&base, &next, &[]);
    assert!(
        rep.structural_changes
            .iter()
            .any(|c| c.change_code == "column_added"
                && c.detail.get("column").map(String::as_str) == Some("enabled"))
    );
    assert!(
        rep.structural_changes
            .iter()
            .any(|c| c.change_code == "non_null_column_added_without_usable_default"
                && c.detail.get("column").map(String::as_str) == Some("bad_null"))
    );
    assert!(
        rep.structural_changes
            .iter()
            .any(|c| c.change_code == "uniqueness_removed"
                && c.detail.get("index").map(String::as_str) == Some("idx_unique"))
    );
    assert!(
        rep.structural_changes
            .iter()
            .any(|c| c.change_code == "unique_constraint_added"
                && c.detail.get("index").map(String::as_str) == Some("idx_unique"))
    );
    assert!(
        !rep.structural_changes
            .iter()
            .any(|c| c.change_code == "uniqueness_preservation_unverified"
                && c.detail.get("index").map(String::as_str) == Some("idx_pair"))
    );
    let fk_rem_count = rep
        .structural_changes
        .iter()
        .filter(|c| c.change_code == "foreign_key_removed")
        .count();
    assert_eq!(fk_rem_count, 2, "must preserve multiplicity of removed FKs");
    assert!(
        rep.structural_changes
            .iter()
            .any(|c| c.change_code == "other_setup_queries_changed")
    );

    // D5: Rename indexed PK column `id` -> `user_id` avoids false PK / uniqueness findings in interpreted output.
    let mut r_from = base.clone();
    r_from.tables[0].indices = vec![RoomIndex {
        index_name: "idx_id".to_string(),
        is_unique: true,
        columns: vec!["id".to_string()],
        orders_state: OrdersState::Omitted,
        raw_create_sql: "CREATE UNIQUE INDEX idx_id ON users (id)".to_string(),
    }];
    r_from.tables[0].foreign_keys.clear();
    let mut r_to = r_from.clone();
    r_to.version = 2;
    r_to.tables[0].columns[0].column_name = "user_id".to_string();
    r_to.tables[0].primary_key_columns = vec!["user_id".to_string()];
    r_to.tables[0].indices[0].columns = vec!["user_id".to_string()];
    r_to.tables[0].indices[0].raw_create_sql =
        "CREATE UNIQUE INDEX idx_id ON users (user_id)".to_string();
    let rename_ev = vec![AutoMigrationEvidence {
        db_id: Some(db_id),
        from_version: 1,
        to_version: 2,
        spec_class: Some("com.example.RenameSpec".to_string()),
        kind: AutoMigrationSpecKind::RenameColumn {
            table_name: "users".to_string(),
            from_column_name: "id".to_string(),
            to_column_name: "user_id".to_string(),
        },
        evidence: empty_evidence("RenameSpec.kt"),
    }];
    let ren_rep = diff_snapshots(&r_from, &r_to, &rename_ev);
    assert!(
        ren_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "column_renamed_via_spec")
    );
    assert!(
        !ren_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "primary_key_changed"
                || f.change_code == "uniqueness_removed"
                || f.change_code == "unique_constraint_added")
    );
}

#[test]
fn regression_validate_rejects_index_table_collision_undeclared_fts_rowid_and_bad_orders() {
    // J2: Index name colliding with table name rejected.
    let idx_collide = r#"{
      "formatVersion": 1,
      "database": {
        "version": 1,
        "identityHash": "h",
        "entities": [{
          "tableName": "users",
          "createSql": "CREATE TABLE users (id TEXT)",
          "fields": [{"fieldPath": "id", "columnName": "id", "affinity": "TEXT", "notNull": true}],
          "primaryKey": {"columnNames": ["id"]},
          "indices": [{"name": "USERS", "unique": false, "columnNames": ["id"], "createSql": "CREATE INDEX USERS ON users (id)"}],
          "foreignKeys": []
        }]
      }
    }"#;
    let p = RepoPath::new_non_empty("schemas/com.example.Db/1.json").unwrap();
    let intr = extract_intrinsic(SourceFile { path: &p, bytes: idx_collide.as_bytes() }, ParserKind::Json).unwrap();
    let Some(RoomJsonCandidate::ParsedV1(raw)) = &intr.facts.room.as_ref().unwrap().json_candidate else {
        panic!("expected ParsedV1");
    };
    assert!(validate_and_resolve_snapshot(
        raw,
        RoomHistoryId::new("schemas", "com.example.Db"),
        RepoPath::new_non_empty("schemas").unwrap(),
        "com.example.Db".to_string(),
        None,
        &p,
    ).is_err());

    // J1: Undeclared FTS rowid PK rejected with specific diagnostic.
    let bad_fts = r#"{
      "formatVersion": 1,
      "database": {
        "version": 1,
        "identityHash": "h",
        "entities": [{
          "ftsVersion": "FTS4",
          "tableName": "notes_fts",
          "createSql": "CREATE VIRTUAL TABLE notes_fts USING FTS4(title TEXT)",
          "fields": [{"fieldPath": "title", "columnName": "title", "affinity": "TEXT", "notNull": true}],
          "primaryKey": {"columnNames": ["rowid"]},
          "indices": [],
          "foreignKeys": []
        }]
      }
    }"#;
    let intr2 = extract_intrinsic(SourceFile { path: &p, bytes: bad_fts.as_bytes() }, ParserKind::Json).unwrap();
    let Some(RoomJsonCandidate::ParsedV1(raw2)) = &intr2.facts.room.as_ref().unwrap().json_candidate else {
        panic!("expected ParsedV1");
    };
    let errs = validate_and_resolve_snapshot(
        raw2,
        RoomHistoryId::new("schemas", "com.example.Db"),
        RepoPath::new_non_empty("schemas").unwrap(),
        "com.example.Db".to_string(),
        None,
        &p,
    ).unwrap_err();
    assert_eq!(errs[0].message_key, "unsupported_fts_primary_key_shape");

    // J5: Invalid explicit index order direction rejected at Phase A.
    let bad_order = r#"{
      "formatVersion": 1,
      "database": {
        "version": 1,
        "identityHash": "h",
        "entities": [{
          "tableName": "users",
          "createSql": "CREATE TABLE users (id TEXT)",
          "fields": [{"fieldPath": "id", "columnName": "id", "affinity": "TEXT", "notNull": true}],
          "primaryKey": {"columnNames": ["id"]},
          "indices": [{"name": "idx_id", "unique": false, "columnNames": ["id"], "orders": ["SIDEWAYS"], "createSql": "CREATE INDEX idx_id ON users (id)"}],
          "foreignKeys": []
        }]
      }
    }"#;
    let intr3 = extract_intrinsic(SourceFile { path: &p, bytes: bad_order.as_bytes() }, ParserKind::Json).unwrap();
    assert_eq!(
        intr3.facts.room.as_ref().unwrap().json_candidate,
        Some(RoomJsonCandidate::Malformed {
            reason_key: "invalid_index_order_direction".to_string()
        })
    );
}

#[test]
fn regression_malformed_latest_version_and_duplicate_db_sources_order_independent() {
    let valid_13 = r#"{"formatVersion":1,"database":{"version":13,"identityHash":"h13","entities":[]}}"#;
    let p13 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/13.json").unwrap();
    let p14 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/14.json").unwrap();
    let p_db = RepoPath::new_non_empty("core/database/src/main/kotlin/AppDb.kt").unwrap();
    let kt_db = br#"
        package com.example
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 14, exportSchema = true)
        abstract class AppDb : RoomDatabase()
    "#;
    let f13 = extract_intrinsic(SourceFile { path: &p13, bytes: valid_13.as_bytes() }, ParserKind::Json).unwrap();
    let f14 = extract_intrinsic(SourceFile { path: &p14, bytes: b"{corrupt" }, ParserKind::Json).unwrap();
    let fdb = extract_intrinsic(SourceFile { path: &p_db, bytes: kt_db }, ParserKind::Kotlin).unwrap();
    let (_, gradle) = make_gradle_with_module("core/database", ":core:database");

    let out = resolve(
        [2u8; 32],
        &[
            (&f13, f13.facts.room.as_ref().unwrap()),
            (&f14, f14.facts.room.as_ref().unwrap()),
            (&fdb, fdb.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    let DomainProjections::Room(rp) = out.projections else {
        panic!("expected room projections");
    };
    assert_eq!(rp.histories[0].latest_seen_version, Some(14));
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.message_key == "room_current_snapshot_invalid")
    );

    // R1: Duplicate @Database FQNs across source sets stay unbound and order-independent.
    let p_dbg = RepoPath::new_non_empty("core/database/src/debug/kotlin/AppDb.kt").unwrap();
    let fdbg = extract_intrinsic(SourceFile { path: &p_dbg, bytes: kt_db }, ParserKind::Kotlin).unwrap();
    let out_fwd = resolve(
        [3u8; 32],
        &[(&fdb, fdb.facts.room.as_ref().unwrap()), (&fdbg, fdbg.facts.room.as_ref().unwrap())],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    let out_rev = resolve(
        [3u8; 32],
        &[(&fdbg, fdbg.facts.room.as_ref().unwrap()), (&fdb, fdb.facts.room.as_ref().unwrap())],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    assert_eq!(out_fwd.diagnostics, out_rev.diagnostics);
    assert_eq!(out_fwd.nodes, out_rev.nodes);
    assert!(
        out_fwd
            .diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::AmbiguousBinding
                && d.message_key == "ambiguous_room_database_declaration")
    );
}

#[test]
fn regression_turn2_currency_dao_isolation_and_quoted_sql_target() {
    // 1. H1: Source 14, valid exports 13 & 15 -> room_exact_version_unavailable.
    // AND Source 13, valid export 14 -> room_source_export_disagreement!
    let v13 = r#"{"formatVersion":1,"database":{"version":13,"identityHash":"h13","entities":[]}}"#;
    let v14 = r#"{"formatVersion":1,"database":{"version":14,"identityHash":"h14","entities":[]}}"#;
    let v15 = r#"{"formatVersion":1,"database":{"version":15,"identityHash":"h15","entities":[]}}"#;
    let p13 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/13.json").unwrap();
    let p14_ok = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/14.json").unwrap();
    let p15 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/15.json").unwrap();
    let p_db = RepoPath::new_non_empty("core/database/src/main/kotlin/AppDb.kt").unwrap();
    let kt_db14 = br#"
        package com.example
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 14, exportSchema = true)
        abstract class AppDb : RoomDatabase()
    "#;
    let kt_db13 = br#"
        package com.example
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 13, exportSchema = true)
        abstract class AppDb : RoomDatabase()
    "#;
    let f13 = extract_intrinsic(SourceFile { path: &p13, bytes: v13.as_bytes() }, ParserKind::Json).unwrap();
    let f14_ok = extract_intrinsic(SourceFile { path: &p14_ok, bytes: v14.as_bytes() }, ParserKind::Json).unwrap();
    let f15 = extract_intrinsic(SourceFile { path: &p15, bytes: v15.as_bytes() }, ParserKind::Json).unwrap();
    let fdb14 = extract_intrinsic(SourceFile { path: &p_db, bytes: kt_db14 }, ParserKind::Kotlin).unwrap();
    let fdb13 = extract_intrinsic(SourceFile { path: &p_db, bytes: kt_db13 }, ParserKind::Kotlin).unwrap();
    let (_, gradle) = make_gradle_with_module("core/database", ":core:database");
    let out_gap = resolve(
        [4u8; 32],
        &[
            (&f13, f13.facts.room.as_ref().unwrap()),
            (&f15, f15.facts.room.as_ref().unwrap()),
            (&fdb14, fdb14.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    assert!(
        out_gap
            .diagnostics
            .iter()
            .any(|d| d.message_key == "room_exact_version_unavailable")
    );
    let out_older = resolve(
        [4u8; 32],
        &[
            (&f14_ok, f14_ok.facts.room.as_ref().unwrap()),
            (&fdb13, fdb13.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    assert!(
        out_older.diagnostics.iter().any(|d| {
            d.reason_code == ReasonCode::ConflictingRoomExport
                && d.message_key == "room_source_export_disagreement"
        }),
        "source 13 with only valid export 14 must emit room_source_export_disagreement"
    );

    // 2. H2 + H4: Malformed 14.json next to valid 13.json containing Users -> DAO MUST NOT
    // fall back to v13! And quoted SQL identifier `"com.example.User"` MUST NOT rewrite to `users`.
    let v13_users = r#"{
      "formatVersion": 1,
      "database": {
        "version": 13,
        "identityHash": "h13",
        "entities": [{
          "tableName": "users",
          "createSql": "CREATE TABLE users (id TEXT)",
          "fields": [{"fieldPath":"id","columnName":"id","affinity":"TEXT","notNull":true}],
          "primaryKey": {"columnNames":["id"]},
          "indices": [],
          "foreignKeys": []
        }]
      }
    }"#;
    let p14 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/14.json").unwrap();
    let p_dao = RepoPath::new_non_empty("core/database/src/main/kotlin/UserDao.kt").unwrap();
    let kt_dao = br#"
        package com.example
        import androidx.room.Dao
        import androidx.room.Entity
        import androidx.room.Query
        @Entity(tableName = "users")
        data class User(val id: String)
        @Dao
        interface UserDao {
            @Query("SELECT id FROM \"com.example.User\"")
            fun quoted(): String
            @Query("SELECT id FROM USERS")
            fun upperUsers(): String
        }
    "#;
    let f13u = extract_intrinsic(SourceFile { path: &p13, bytes: v13_users.as_bytes() }, ParserKind::Json).unwrap();
    let f14bad = extract_intrinsic(SourceFile { path: &p14, bytes: b"{bad" }, ParserKind::Json).unwrap();
    let fdao = extract_intrinsic(SourceFile { path: &p_dao, bytes: kt_dao }, ParserKind::Kotlin).unwrap();
    let out_no_fallback = resolve(
        [5u8; 32],
        &[
            (&f13u, f13u.facts.room.as_ref().unwrap()),
            (&f14bad, f14bad.facts.room.as_ref().unwrap()),
            (&fdb14, fdb14.facts.room.as_ref().unwrap()),
            (&fdao, fdao.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    let DomainProjections::Room(rp) = out_no_fallback.projections else {
        panic!("expected room projections");
    };
    let m_quoted = rp.daos[0].1.methods.iter().find(|m| m.method_name == "quoted").unwrap();
    assert!(m_quoted.incomplete_coverage);
    assert!(
        m_quoted
            .accesses
            .contains(&(RoomAccessKind::SqlRead, "com.example.User".to_string())),
        "quoted SQL table name must NOT be rewritten through entity FQN map: {:?}",
        m_quoted.accesses
    );
    // Isolated fallback proof: `USERS` exists in v13 as `users` — malformed v14 MUST NOT
    // fall back to v13 and canonicalize `USERS` to `users`!
    let m_upper = rp.daos[0].1.methods.iter().find(|m| m.method_name == "upperUsers").unwrap();
    assert!(m_upper.incomplete_coverage);
    assert!(
        m_upper
            .accesses
            .contains(&(RoomAccessKind::SqlRead, "USERS".to_string())),
        "must not canonicalize USERS via stale v13 when v14 is malformed: {:?}",
        m_upper.accesses
    );

    // 3. M4: Root-module src/main vs src/debug actually extract DISTINCT RoomDatabaseIds!
    let (root_mod_id, root_gradle) = make_gradle_with_module("", ":");
    let p_rm = RepoPath::new_non_empty("src/main/kotlin/RootDb.kt").unwrap();
    let p_rd = RepoPath::new_non_empty("src/debug/kotlin/RootDb.kt").unwrap();
    let expected_main = RoomDatabaseId::new(&root_mod_id, "src/main", "com.example.RootDb");
    let expected_debug = RoomDatabaseId::new(&root_mod_id, "src/debug", "com.example.RootDb");
    let kt_root = br#"
        package com.example
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 1, exportSchema = false)
        abstract class RootDb : RoomDatabase()
    "#;
    let f_rm = extract_intrinsic(SourceFile { path: &p_rm, bytes: kt_root }, ParserKind::Kotlin).unwrap();
    let f_rd = extract_intrinsic(SourceFile { path: &p_rd, bytes: kt_root }, ParserKind::Kotlin).unwrap();
    // Resolve independently and assert ACTUAL emitted node IDs match extracted source roots!
    let out_main_only = resolve(
        [6u8; 32],
        &[(&f_rm, f_rm.facts.room.as_ref().unwrap())],
        &RepoInventory::empty(),
        &root_gradle,
        &ResolutionOptions::v1_default(),
    );
    let out_debug_only = resolve(
        [6u8; 32],
        &[(&f_rd, f_rd.facts.room.as_ref().unwrap())],
        &RepoInventory::empty(),
        &root_gradle,
        &ResolutionOptions::v1_default(),
    );
    assert_eq!(out_main_only.nodes[0].id().as_str(), expected_main.as_str());
    assert_eq!(out_debug_only.nodes[0].id().as_str(), expected_debug.as_str());
    assert_ne!(out_main_only.nodes[0].id(), out_debug_only.nodes[0].id());

    let out_root = resolve(
        [6u8; 32],
        &[(&f_rm, f_rm.facts.room.as_ref().unwrap()), (&f_rd, f_rd.facts.room.as_ref().unwrap())],
        &RepoInventory::empty(),
        &root_gradle,
        &ResolutionOptions::v1_default(),
    );
    assert!(
        out_root
            .diagnostics
            .iter()
            .any(|d| d.message_key == "ambiguous_room_database_declaration"),
        "root-module src/main and src/debug must trigger ambiguity"
    );

    // 4. H2 (Turn 3): Module with 2 DBs (AppDb valid 14 + CacheDb malformed 8) MUST NOT bind
    // CacheDao to AppDb's canonical snapshot!
    let p_cache_db = RepoPath::new_non_empty("core/database/src/main/kotlin/CacheDb.kt").unwrap();
    let kt_cache_db = br#"
        package com.example
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 8, exportSchema = true)
        abstract class CacheDb : RoomDatabase()
    "#;
    let p_app14 = RepoPath::new_non_empty("core/database/schemas/com.example.AppDb/14.json").unwrap();
    let f_app14 = extract_intrinsic(SourceFile { path: &p_app14, bytes: v13_users.replace("\"version\": 13", "\"version\": 14").as_bytes() }, ParserKind::Json).unwrap();
    let f_cache_db = extract_intrinsic(SourceFile { path: &p_cache_db, bytes: kt_cache_db }, ParserKind::Kotlin).unwrap();
    let out_two_db = resolve(
        [7u8; 32],
        &[
            (&f_app14, f_app14.facts.room.as_ref().unwrap()),
            (&fdb14, fdb14.facts.room.as_ref().unwrap()),
            (&f_cache_db, f_cache_db.facts.room.as_ref().unwrap()),
            (&fdao, fdao.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    let DomainProjections::Room(rp2) = out_two_db.projections else {
        panic!("expected room projections");
    };
    let mu = rp2.daos[0].1.methods.iter().find(|m| m.method_name == "upperUsers").unwrap();
    assert!(mu.incomplete_coverage, "second DB in same module must prevent false canonicalization");
    assert!(mu.accesses.contains(&(RoomAccessKind::SqlRead, "USERS".to_string())));

    // Turn 4 M1: test-only DB in same module must NOT bind production src/main DAO!
    let p_test_db = RepoPath::new_non_empty("core/database/src/test/kotlin/TestDb.kt").unwrap();
    let kt_test_db = br#"
        package com.example
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 1, exportSchema = true)
        abstract class TestDb : RoomDatabase()
    "#;
    let p_tdb1 = RepoPath::new_non_empty("core/database/schemas/com.example.TestDb/1.json").unwrap();
    let f_tdb1 = extract_intrinsic(SourceFile { path: &p_tdb1, bytes: v13_users.replace("\"version\": 13", "\"version\": 1").as_bytes() }, ParserKind::Json).unwrap();
    let f_test_db = extract_intrinsic(SourceFile { path: &p_test_db, bytes: kt_test_db }, ParserKind::Kotlin).unwrap();
    let out_src_iso = resolve(
        [9u8; 32],
        &[
            (&f_tdb1, f_tdb1.facts.room.as_ref().unwrap()),
            (&f_test_db, f_test_db.facts.room.as_ref().unwrap()),
            (&fdao, fdao.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    let DomainProjections::Room(rp_iso) = out_src_iso.projections else {
        panic!("expected room projections");
    };
    let mi = rp_iso.daos[0].1.methods.iter().find(|m| m.method_name == "upperUsers").unwrap();
    assert!(mi.incomplete_coverage, "main DAO must not bind to test-only DB");
    assert!(mi.accesses.contains(&(RoomAccessKind::SqlRead, "USERS".to_string())));

    // 5. H3 (Turn 3): Unrelated module / test-source-set AutoMigrationSpec MUST be withheld!
    let p_spec_test = RepoPath::new_non_empty("core/database/src/test/kotlin/TestSpec.kt").unwrap();
    let kt_spec_test = br#"
        package com.example
        import androidx.room.RenameTable
        import androidx.room.migration.AutoMigrationSpec
        @RenameTable(fromTableName = "a", toTableName = "b")
        class V2Spec : AutoMigrationSpec
    "#;
    let kt_db_with_spec = br#"
        package com.example
        import androidx.room.AutoMigration
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 2, exportSchema = true, autoMigrations = [AutoMigration(from = 1, to = 2, spec = V2Spec::class)])
        abstract class AppDb : RoomDatabase()
    "#;
    let f_spec_test = extract_intrinsic(SourceFile { path: &p_spec_test, bytes: kt_spec_test }, ParserKind::Kotlin).unwrap();
    let f_db_spec = extract_intrinsic(SourceFile { path: &p_db, bytes: kt_db_with_spec }, ParserKind::Kotlin).unwrap();
    let out_spec = resolve(
        [8u8; 32],
        &[
            (&f_db_spec, f_db_spec.facts.room.as_ref().unwrap()),
            (&f_spec_test, f_spec_test.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    let DomainProjections::Room(rp_spec) = out_spec.projections else {
        panic!("expected room projections");
    };
    assert!(
        rp_spec.auto_migration_evidence.is_empty(),
        "test-source-set AutoMigrationSpec must NOT be bound to main AppDb"
    );
    assert!(
        out_spec
            .diagnostics
            .iter()
            .any(|d| d.message_key == "unresolved_auto_migration_spec_scope")
    );
}

#[test]
fn regression_turn2_diff_fk_parent_rename_conflict_spec_and_autogenerate_rename() {
    let (mid, _) = make_gradle_with_module("core/database", ":core:database");
    let db_id = RoomDatabaseId::new(&mid, "core/database", "com.example.Db");

    // H5: Parent PK rename `Users.id -> Users.user_id` with child FK `Posts.userId -> Users.id`.
    let from = RoomSchemaSnapshot {
        history_id: RoomHistoryId::new("schemas", "com.example.Db"),
        export_root: RepoPath::new_non_empty("schemas").unwrap(),
        database_fqn: "com.example.Db".to_string(),
        version: 1,
        db_id: Some(db_id.clone()),
        identity_hash: "h1".to_string(),
        format_version: 1,
        tables: vec![
            RoomTable {
                table_name: "Users".to_string(),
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
                indices: Vec::new(),
                foreign_keys: Vec::new(),
                raw_create_sql: "CREATE TABLE Users (id INTEGER PRIMARY KEY)".to_string(),
            },
            RoomTable {
                table_name: "Posts".to_string(),
                is_virtual: false,
                fts_version: None,
                fts_options: None,
                content_sync_triggers: Vec::new(),
                primary_key_columns: vec!["id".to_string()],
                columns: vec![
                    RoomColumn {
                        column_name: "id".to_string(),
                        field_path: "id".to_string(),
                        affinity: "INTEGER".to_string(),
                        not_null: true,
                        default_kind: DefaultKind::Absent,
                    },
                    RoomColumn {
                        column_name: "userId".to_string(),
                        field_path: "userId".to_string(),
                        affinity: "INTEGER".to_string(),
                        not_null: true,
                        default_kind: DefaultKind::Absent,
                    },
                ],
                indices: Vec::new(),
                foreign_keys: vec![crate::model::room::RoomForeignKey {
                    to_table_name: "Users".to_string(),
                    columns: vec!["userId".to_string()],
                    ref_columns: vec!["id".to_string()],
                    on_delete: "CASCADE".to_string(),
                    on_update: "NO ACTION".to_string(),
                    is_deferrable: DeferrableState::False,
                }],
                raw_create_sql: "CREATE TABLE Posts (id INTEGER PRIMARY KEY, userId INTEGER)".to_string(),
            },
        ],
        views: Vec::new(),
        setup_queries: Vec::new(),
        unknown_fields: Vec::new(),
    };
    let mut to = from.clone();
    to.version = 2;
    to.tables[0].columns[0].column_name = "user_id".to_string();
    to.tables[0].primary_key_columns = vec!["user_id".to_string()];
    to.tables[1].foreign_keys[0].ref_columns = vec!["user_id".to_string()];

    let ev = vec![AutoMigrationEvidence {
        db_id: Some(db_id.clone()),
        from_version: 1,
        to_version: 2,
        spec_class: Some("com.example.Spec".to_string()),
        kind: AutoMigrationSpecKind::RenameColumn {
            table_name: "Users".to_string(),
            from_column_name: "id".to_string(),
            to_column_name: "user_id".to_string(),
        },
        evidence: empty_evidence("Spec.kt"),
    }];
    let rep = diff_snapshots(&from, &to, &ev);
    assert!(
        !rep.interpreted_findings
            .iter()
            .any(|f| f.change_code == "foreign_key_removed"
                || f.change_code == "foreign_key_added"),
        "child FK referencing renamed parent PK must not emit spurious FK drop/add: {:?}",
        rep.interpreted_findings
    );

    // H6: Same-spec contradictory RenameTable(old -> new) + DeleteTable(old) preserves Destructive drop!
    let mut from_t = from.clone();
    from_t.tables.truncate(1);
    from_t.tables[0].table_name = "old_t".to_string();
    let mut to_t = from_t.clone();
    to_t.version = 2;
    to_t.tables[0].table_name = "new_t".to_string();
    let conflict_ev = vec![
        AutoMigrationEvidence {
            db_id: Some(db_id.clone()),
            from_version: 1,
            to_version: 2,
            spec_class: Some("com.example.Spec".to_string()),
            kind: AutoMigrationSpecKind::RenameTable {
                from_table_name: "old_t".to_string(),
                to_table_name: "new_t".to_string(),
            },
            evidence: empty_evidence("Spec.kt"),
        },
        AutoMigrationEvidence {
            db_id: Some(db_id.clone()),
            from_version: 1,
            to_version: 2,
            spec_class: Some("com.example.Spec".to_string()),
            kind: AutoMigrationSpecKind::DeleteTable {
                table_name: "old_t".to_string(),
            },
            evidence: empty_evidence("Spec.kt"),
        },
    ];
    let conf_rep = diff_snapshots(&from_t, &to_t, &conflict_ev);
    assert!(conf_rep.potential_data_loss);
    assert!(conf_rep.coverage_incomplete);
    assert!(
        conf_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "table_dropped"
                && f.severity == RoomChangeSeverity::Destructive)
    );
    assert!(
        conf_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "conflicting_spec_declaration")
    );

    // M6: RenameTable with identical autoGenerate:false emits NO unknown_field_changed and complete coverage!
    let j_old = r#"{"formatVersion":1,"database":{"version":1,"identityHash":"h1","entities":[{"tableName":"old_t","createSql":"CREATE TABLE old_t (id INTEGER)","fields":[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],"primaryKey":{"autoGenerate":false,"columnNames":["id"]},"indices":[],"foreignKeys":[]}]}}"#;
    let j_new = r#"{"formatVersion":1,"database":{"version":2,"identityHash":"h2","entities":[{"tableName":"new_t","createSql":"CREATE TABLE new_t (id INTEGER)","fields":[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],"primaryKey":{"autoGenerate":false,"columnNames":["id"]},"indices":[],"foreignKeys":[]}]}}"#;
    let s_old = parse_snapshot("core/database/schemas/com.example.AppDb/1.json", j_old, Some(db_id.clone()));
    let s_new = parse_snapshot("core/database/schemas/com.example.AppDb/2.json", j_new, Some(db_id.clone()));
    let ren_ev = vec![AutoMigrationEvidence {
        db_id: Some(db_id),
        from_version: 1,
        to_version: 2,
        spec_class: Some("com.example.Spec".to_string()),
        kind: AutoMigrationSpecKind::RenameTable {
            from_table_name: "old_t".to_string(),
            to_table_name: "new_t".to_string(),
        },
        evidence: empty_evidence("Spec.kt"),
    }];
    let ag_rep = diff_snapshots(&s_old, &s_new, &ren_ev);
    assert!(!ag_rep.coverage_incomplete);
    assert!(
        !ag_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "unknown_field_changed"
                || f.change_code == "primary_key_auto_generate_changed")
    );

    // M1 (Turn 3): autoGenerate absent -> true MUST emit primary_key_auto_generate_changed!
    let j_abs = r#"{"formatVersion":1,"database":{"version":1,"identityHash":"h","entities":[{"tableName":"t","createSql":"CREATE TABLE t (id INTEGER)","fields":[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],"primaryKey":{"columnNames":["id"]},"indices":[],"foreignKeys":[]}]}}"#;
    let j_tru = r#"{"formatVersion":1,"database":{"version":2,"identityHash":"h","entities":[{"tableName":"t","createSql":"CREATE TABLE t (id INTEGER)","fields":[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],"primaryKey":{"autoGenerate":true,"columnNames":["id"]},"indices":[],"foreignKeys":[]}]}}"#;
    let s_abs = parse_snapshot("core/database/schemas/com.example.AppDb/1.json", j_abs, None);
    let s_tru = parse_snapshot("core/database/schemas/com.example.AppDb/2.json", j_tru, None);
    let ag_pres_rep = diff_snapshots(&s_abs, &s_tru, &[]);
    assert!(
        ag_pres_rep
            .interpreted_findings
            .iter()
            .any(|f| f.change_code == "primary_key_auto_generate_changed"),
        "autoGenerate absent -> true must emit primary_key_auto_generate_changed"
    );

    // M1: Reordered duplicate FKs with unknown extensions emit NO unknown_field_changed!
    let fk_ord_1 = r#"{"formatVersion":1,"database":{"version":1,"identityHash":"h","entities":[{"tableName":"t","createSql":"CREATE TABLE t (id INTEGER)","fields":[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],"primaryKey":{"columnNames":["id"]},"indices":[],"foreignKeys":[{"table":"t","onDelete":"CASCADE","onUpdate":"NO ACTION","columns":["id"],"referencedColumns":["id"],"ext":"a"},{"table":"t","onDelete":"RESTRICT","onUpdate":"NO ACTION","columns":["id"],"referencedColumns":["id"],"ext":"b"}]}]}}"#;
    let fk_ord_2 = r#"{"formatVersion":1,"database":{"version":2,"identityHash":"h","entities":[{"tableName":"t","createSql":"CREATE TABLE t (id INTEGER)","fields":[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],"primaryKey":{"columnNames":["id"]},"indices":[],"foreignKeys":[{"table":"t","onDelete":"RESTRICT","onUpdate":"NO ACTION","columns":["id"],"referencedColumns":["id"],"ext":"b"},{"table":"t","onDelete":"CASCADE","onUpdate":"NO ACTION","columns":["id"],"referencedColumns":["id"],"ext":"a"}]}]}}"#;
    let sf1 = parse_snapshot("core/database/schemas/com.example.AppDb/1.json", fk_ord_1, None);
    let sf2 = parse_snapshot("core/database/schemas/com.example.AppDb/2.json", fk_ord_2, None);
    let fk_rep = diff_snapshots(&sf1, &sf2, &[]);
    assert!(!fk_rep.coverage_incomplete);
    assert!(fk_rep.structural_changes.is_empty());
}

#[test]
fn regression_turn2_sql_ctes_and_ast_dto_wrappers_and_wildcards() {
    // H9: SQLite valid recursive CTE WITHOUT `RECURSIVE` keyword.
    let rec_no_kw = analyze_sql(
        "WITH t(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM t WHERE x < 3) SELECT * FROM t",
    );
    assert!(!rec_no_kw.incomplete_coverage);
    assert!(rec_no_kw.accesses.is_empty());

    // H9: Circular CTE inside scalar projection subquery -> incomplete_coverage!
    let circ_proj = analyze_sql("WITH t AS (SELECT (SELECT COUNT(*) FROM t)) SELECT * FROM t");
    assert!(circ_proj.incomplete_coverage);

    // H9 (Turn 3): nested CTE outer circular reference + shadowed inner CTE + invalid recursive UNION shapes.
    let nested_circ = analyze_sql("WITH t AS (WITH u AS (SELECT * FROM t) SELECT * FROM u) SELECT * FROM t");
    assert!(nested_circ.incomplete_coverage, "outer cycle through nested CTE must be incomplete");

    let nested_shadow = analyze_sql("WITH t AS (WITH t AS (SELECT 4) SELECT * FROM t) SELECT * FROM t");
    assert!(!nested_shadow.incomplete_coverage, "shadowed inner CTE must not cause false outer cycle");
    assert!(nested_shadow.accesses.is_empty());

    let rec_init = analyze_sql("WITH t(x) AS (SELECT x FROM t UNION ALL SELECT 1) SELECT * FROM t");
    assert!(rec_init.incomplete_coverage, "recursive reference in initial term must be incomplete");

    let rec_scalar = analyze_sql("WITH t(x) AS (SELECT 1 UNION ALL SELECT (SELECT x FROM t)) SELECT * FROM t");
    assert!(rec_scalar.incomplete_coverage, "recursive reference in scalar subquery must be incomplete");

    // Turn 4 H1 & H2: multiple recursive FROM/JOIN references AND recursive reference inside IS NULL!
    let rec_multi = analyze_sql(
        "WITH t(x) AS (SELECT 1 UNION ALL SELECT a.x + b.x FROM t a JOIN t b ON a.x = b.x) SELECT * FROM t",
    );
    assert!(rec_multi.incomplete_coverage, "multiple recursive FROM/JOIN references must be incomplete");

    let rec_isnull = analyze_sql(
        "WITH t(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM t WHERE (SELECT x FROM t) IS NULL) SELECT * FROM t",
    );
    assert!(rec_isnull.incomplete_coverage, "recursive reference inside IS NULL subquery must be incomplete");

    // Turn 4 H3: 25-level diamond DTO hierarchy must finish in linear time (no 2^25 blowup!).
    let mut diamond_kt = String::from(
        "package com.example.dia\nimport androidx.room.Dao\nimport androidx.room.Embedded\nimport androidx.room.Query\ndata class Leaf(val id: Long)\n",
    );
    for i in 1..=25 {
        let prev = if i == 1 { "Leaf".to_string() } else { format!("D{}", i - 1) };
        diamond_kt.push_str(&format!(
            "data class D{i}(@Embedded val a: {prev}, @Embedded val b: {prev})\n"
        ));
    }
    diamond_kt.push_str(
        "@Dao\ninterface DiaDao { @Query(\"SELECT * FROM t\") fun load(): D25 }\n",
    );
    let pd = parse_source(&diamond_kt, SyntaxGrammar::Kotlin).unwrap();
    let bd = extract_room_ast(&diamond_kt, &pd);
    assert!(bd.facts.daos[0].methods[0].incomplete_coverage);

    // Turn 4 M2: unresolved @ColumnInfo(name = CONST) and @Embedded(prefix = CONST) -> incomplete!
    let unres_kt = r#"
        package com.example.unres
        import androidx.room.ColumnInfo
        import androidx.room.Dao
        import androidx.room.Embedded
        import androidx.room.Query
        data class Addr(@ColumnInfo(name = CITY_COL) val city: String, val country: String)
        data class Wrap(@Embedded(prefix = PFX) val addr: Addr)
        @Dao
        interface UnresDao {
            @Query("SELECT * FROM t")
            fun a(): Addr
            @Query("SELECT * FROM t")
            fun w(): Wrap
        }
    "#;
    let pun = parse_source(unres_kt, SyntaxGrammar::Kotlin).unwrap();
    let bun = extract_room_ast(unres_kt, &pun);
    assert!(bun.facts.daos[0].methods[0].incomplete_coverage);
    assert!(bun.facts.daos[0].methods[1].incomplete_coverage);

    // Turn 4 M3: ambiguous @Dao with explicit @Query("DELETE FROM ...") must clear BOTH sql_literals AND accesses!
    let amb_dao_kt = r#"
        package com.example.ambdao
        import androidx.room.*
        import androidx.room.Query
        import kotlinx.coroutines.flow.*
        @Dao
        interface ExampleDao {
            @Query("DELETE FROM \"com.example.User\"")
            fun clear()
        }
    "#;
    let pamb = parse_source(amb_dao_kt, SyntaxGrammar::Kotlin).unwrap();
    let bamb = extract_room_ast(amb_dao_kt, &pamb);
    let cm = &bamb.facts.daos[0].methods[0];
    assert!(cm.incomplete_coverage);
    assert!(cm.sql_literals.is_empty());
    assert!(cm.accesses.is_empty());

    // Turn 5 #1: Distinct-prefix diamond DTO `a_`/`b_` through D25 must stay bounded!
    let mut pref_diamond_kt = String::from(
        "package com.example.pdia\nimport androidx.room.Dao\nimport androidx.room.Embedded\nimport androidx.room.Query\ndata class Leaf(val id: Long)\n",
    );
    for i in 1..=25 {
        let prev = if i == 1 { "Leaf".to_string() } else { format!("D{}", i - 1) };
        pref_diamond_kt.push_str(&format!(
            "data class D{i}(@Embedded(prefix = \"a_\") val a: {prev}, @Embedded(prefix = \"b_\") val b: {prev})\n"
        ));
    }
    pref_diamond_kt.push_str(
        "@Dao\ninterface PDiaDao { @Query(\"SELECT * FROM t\") fun load(): D25 }\n",
    );
    let ppd = parse_source(&pref_diamond_kt, SyntaxGrammar::Kotlin).unwrap();
    let bpd = extract_room_ast(&pref_diamond_kt, &ppd);
    assert!(bpd.facts.daos[0].methods[0].incomplete_coverage);

    // Turn 5 #2: Nested WITH concealing a second recursive reference -> incomplete_coverage!
    let nested_rec = analyze_sql(
        "WITH t(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM t WHERE EXISTS (WITH u AS (SELECT x FROM t) SELECT * FROM u)) SELECT * FROM t LIMIT 3",
    );
    assert!(nested_rec.incomplete_coverage, "nested WITH referencing outer recursive CTE must be incomplete");

    // Turn 5 #3: Leaf POJO relation projection with unresolved @ColumnInfo(name = CONST) -> incomplete!
    let rel_unres_kt = r#"
        package com.example.ru
        import androidx.room.ColumnInfo
        import androidx.room.Dao
        import androidx.room.Entity
        import androidx.room.Query
        import androidx.room.Relation
        @Entity(tableName = "users")
        data class User(val id: Long)
        data class ProjectedUser(@ColumnInfo(name = USER_ID_COL) val userId: Long, val name: String)
        data class ResultDto(
            @Relation(entity = User::class, parentColumn = "userId", entityColumn = "id")
            val user: ProjectedUser
        )
        @Dao
        interface RuDao {
            @Query("SELECT * FROM users")
            fun load(): ResultDto
        }
    "#;
    let pru = parse_source(rel_unres_kt, SyntaxGrammar::Kotlin).unwrap();
    let bru = extract_room_ast(rel_unres_kt, &pru);
    assert!(bru.facts.daos[0].methods[0].incomplete_coverage);

    // Turn 5 #4: Ambiguous @Dao returning a local DTO with explicit @Relation/@Junction must NOT
    // repopulate accesses after clearing!
    let amb_dto_kt = r#"
        package com.example.ambdto
        import androidx.room.*
        import androidx.room.Entity
        import androidx.room.Junction
        import androidx.room.Query
        import androidx.room.Relation
        import kotlinx.coroutines.flow.*
        @Entity(tableName = "topics")
        data class Topic(val id: String)
        @Entity(tableName = "x_ref")
        data class XRef(val a: String, val b: String)
        data class PopDto(
            @Relation(parentColumn = "id", entityColumn = "id", associateBy = Junction(XRef::class))
            val topics: List<Topic>
        )
        @Dao
        interface AmbDtoDao {
            @Query("SELECT * FROM items")
            fun load(): PopDto
        }
    "#;
    let pad = parse_source(amb_dto_kt, SyntaxGrammar::Kotlin).unwrap();
    let bad = extract_room_ast(amb_dto_kt, &pad);
    let adm = &bad.facts.daos[0].methods[0];
    assert!(adm.incomplete_coverage);
    assert!(adm.sql_literals.is_empty());
    assert!(adm.accesses.is_empty(), "ambiguous @Dao must not repopulate DTO accesses: {:?}", adm.accesses);

    // Turn 6 #1: Cyclic DTO diamond D1..D25 with self-referential Leaf must finish in O(V+E)!
    let mut cyc_diamond_kt = String::from(
        "package com.example.cdia\nimport androidx.room.Dao\nimport androidx.room.Embedded\nimport androidx.room.Query\nimport androidx.room.Relation\ndata class Leaf(@Relation(parentColumn = \"id\", entityColumn = \"parentId\") val children: List<Leaf>)\n",
    );
    for i in 1..=25 {
        let prev = if i == 1 { "Leaf".to_string() } else { format!("D{}", i - 1) };
        cyc_diamond_kt.push_str(&format!(
            "data class D{i}(@Embedded val a: {prev}, @Embedded val b: {prev})\n"
        ));
    }
    cyc_diamond_kt.push_str(
        "@Dao\ninterface CDiaDao { @Query(\"SELECT * FROM t\") fun load(): D25 }\n",
    );
    let pcd = parse_source(&cyc_diamond_kt, SyntaxGrammar::Kotlin).unwrap();
    let bcd = extract_room_ast(&cyc_diamond_kt, &pcd);
    assert!(bcd.facts.daos[0].methods[0].incomplete_coverage);

    // Turn 6 #2: Exact @Dao with ambiguous @Query returning local DTO must NOT attach DTO accesses!
    let amb_q_kt = r#"
        package com.example.ambq
        import androidx.room.*
        import androidx.room.Dao
        import androidx.room.Entity
        import androidx.room.Relation
        import kotlinx.coroutines.flow.*
        @Entity(tableName = "topics")
        data class Topic(val id: String)
        data class PopDto(
            @Relation(parentColumn = "id", entityColumn = "id")
            val topics: List<Topic>
        )
        @Dao
        interface ExactDaoAmbQuery {
            @Query("SELECT * FROM items")
            fun load(): PopDto
        }
    "#;
    let paq = parse_source(amb_q_kt, SyntaxGrammar::Kotlin).unwrap();
    let baq = extract_room_ast(amb_q_kt, &paq);
    let aqm = &baq.facts.daos[0].methods[0];
    assert!(aqm.incomplete_coverage);
    assert!(aqm.sql_literals.is_empty());
    assert!(aqm.accesses.is_empty(), "ambiguous @Query must not receive DTO accesses: {:?}", aqm.accesses);

    // H7 + H8 + M2 + M3 + M4 (Turn 3) isolated with EXPLICIT imports!
    let kt_explicit = r#"
        package com.example.t3
        import androidx.room.ColumnInfo
        import androidx.room.Dao
        import androidx.room.Embedded
        import androidx.room.Entity
        import androidx.room.Query
        import androidx.room.Relation

        @Entity(tableName = "users")
        data class User(val id: Long)

        data class Address(val city: String)
        data class UserAddress(@Embedded val address: Address)

        data class ColA(@ColumnInfo(name = "id") val userId: Long)
        data class ColB(@ColumnInfo(name = "id") val accountId: Long)
        data class CollidingDto(@Embedded val a: ColA, @Embedded val b: ColB)
        data class ExternalWrap(@Embedded val ext: ExternalType)
        data class ExtRelWrap(
            @Relation(entity = User::class, parentColumn = "id", entityColumn = "id")
            val user: ExternalUserWithRoles,
        )

        interface BaseDao<T>

        @Dao
        interface ExplicitDao : BaseDao<User> {
            @Query("SELECT * FROM users")
            fun mapQuery(): Map<String, List<String>>

            @Query("SELECT * FROM users")
            fun count(): Int

            @Query("SELECT * FROM users")
            fun okAddress(): UserAddress

            @Query("SELECT * FROM users")
            fun colliding(): CollidingDto

            @Query("SELECT * FROM users")
            fun extWrap(): ExternalWrap

            @Query("SELECT * FROM users")
            fun extRel(): ExtRelWrap
        }
    "#;
    let p_exp = parse_source(kt_explicit, SyntaxGrammar::Kotlin).unwrap();
    let b_exp = extract_room_ast(kt_explicit, &p_exp);
    let dao = &b_exp.facts.daos[0];
    assert!(dao.methods.iter().any(|m| m.method_name == "<inherited>" && m.incomplete_coverage));
    assert!(
        !dao.methods.iter().find(|m| m.method_name == "okAddress").unwrap().incomplete_coverage,
        "local leaf POJO @Embedded must stay complete (M2 control)"
    );
    assert!(
        !dao.methods.iter().find(|m| m.method_name == "count").unwrap().incomplete_coverage,
        "explicit import local count() must stay complete"
    );
    for name in ["mapQuery", "colliding", "extWrap", "extRel"] {
        let m = dao.methods.iter().find(|m| m.method_name == name).unwrap();
        assert!(m.incomplete_coverage, "method {name} must report incomplete_coverage");
    }

    // H6 (Turn 3): competing wildcards must NOT persist raw @Query SQL literals!
    let kt_wild = r#"
        package com.example.wc
        import androidx.room.*
        import kotlinx.coroutines.flow.*
        @Dao
        interface WildDao {
            @Query("SELECT * FROM secret_table")
            fun load(): Int
        }
    "#;
    let p_w = parse_source(kt_wild, SyntaxGrammar::Kotlin).unwrap();
    let b_w = extract_room_ast(kt_wild, &p_w);
    let wm = &b_w.facts.daos[0].methods[0];
    assert!(wm.incomplete_coverage);
    assert!(wm.sql_literals.is_empty(), "ambiguous @Query must not persist raw SQL literals");

    // Unicode callee directly outside balanced call body (true C1 reproducer).
    let uni_callee = r#"
        package com.example.uc
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(entities = [], version = 1, autoMigrations = [Приклад(a = 1)])
        abstract class UDb : RoomDatabase()
    "#;
    let pu = parse_source(uni_callee, SyntaxGrammar::Kotlin).unwrap();
    let _ = extract_room_ast(uni_callee, &pu);
}

#[test]
fn same_package_cross_file_nested_auto_migration_spec_resolves_and_enforces_module_scope() {
    let (_mod_a, mut gradle) = make_gradle_with_module("db-a", ":db-a");
    let (_mod_b, gradle_b) = make_gradle_with_module("db-b", ":db-b");
    gradle.modules.extend(gradle_b.modules);

    let db_src = r#"
        package com.example.db
        import androidx.room.AutoMigration
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(
            entities = [],
            version = 2,
            exportSchema = false,
            autoMigrations = [
                AutoMigration(from = 1, to = 2, spec = DatabaseMigrations.Schema1to2::class),
                AutoMigration(from = 2, to = 3, spec = OtherModMigrations.Schema2to3::class),
            ]
        )
        abstract class AppDb : RoomDatabase()
    "#;
    let spec_a_src = r#"
        package com.example.db
        import androidx.room.RenameColumn
        import androidx.room.migration.AutoMigrationSpec
        object DatabaseMigrations {
            @RenameColumn(tableName = "items", fromColumnName = "old", toColumnName = "new")
            class Schema1to2 : AutoMigrationSpec
        }
    "#;
    let spec_b_src = r#"
        package com.example.db
        import androidx.room.DeleteTable
        import androidx.room.migration.AutoMigrationSpec
        object OtherModMigrations {
            @DeleteTable(tableName = "forbidden")
            class Schema2to3 : AutoMigrationSpec
        }
    "#;

    let db_path = RepoPath::new_non_empty("db-a/src/main/kotlin/AppDb.kt").unwrap();
    let spec_a_path =
        RepoPath::new_non_empty("db-a/src/main/kotlin/DatabaseMigrations.kt").unwrap();
    let spec_b_path =
        RepoPath::new_non_empty("db-b/src/main/kotlin/OtherModMigrations.kt").unwrap();
    let db_file = extract_intrinsic(
        SourceFile {
            path: &db_path,
            bytes: db_src.as_bytes(),
        },
        ParserKind::Kotlin,
    )
    .unwrap();
    let spec_a_file = extract_intrinsic(
        SourceFile {
            path: &spec_a_path,
            bytes: spec_a_src.as_bytes(),
        },
        ParserKind::Kotlin,
    )
    .unwrap();
    let spec_b_file = extract_intrinsic(
        SourceFile {
            path: &spec_b_path,
            bytes: spec_b_src.as_bytes(),
        },
        ParserKind::Kotlin,
    )
    .unwrap();
    let out = resolve(
        [0u8; 32],
        &[
            (&db_file, db_file.facts.room.as_ref().unwrap()),
            (&spec_a_file, spec_a_file.facts.room.as_ref().unwrap()),
            (&spec_b_file, spec_b_file.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::default(),
    );
    let DomainProjections::Room(proj) = out.projections else {
        panic!("expected room projections");
    };
    assert_eq!(proj.auto_migration_evidence.len(), 1);
    let ev = &proj.auto_migration_evidence[0];
    assert_eq!(
        ev.spec_class.as_deref(),
        Some("com.example.db.DatabaseMigrations.Schema1to2")
    );
    assert_eq!(
        ev.evidence.path.as_str(),
        "db-a/src/main/kotlin/DatabaseMigrations.kt"
    );
    assert!(out.diagnostics.iter().any(|d| {
        d.reason_code == ReasonCode::UnresolvedSymbol
            && d.message_key == "unresolved_auto_migration_spec_scope"
    }));
}

#[test]
fn room_auto_migration_spec_origin_prevents_decoy_and_default_pkg_masking() {
    let (_mod_a, mut gradle) = make_gradle_with_module("db-a", ":db-a");
    let (_mod_b, gradle_b) = make_gradle_with_module("db-b", ":db-b");
    gradle.modules.extend(gradle_b.modules);

    // 1. Missing explicit import `import external.Migrations` must NOT rebind to package-prefixed
    //    decoy `app.db.external.Migrations.V1to2`!
    // 2. Unimported `LocalMigrations.V2to3` in `:db-a` (`app.db`) must NOT be masked by an
    //    incompatible default-package `LocalMigrations.V2to3` in `:db-b`!
    // 3. Unimported missing `Missing.V3to4` must emit `unresolved_auto_migration_spec`.
    let db_src = r#"
        package app.db
        import androidx.room.AutoMigration
        import androidx.room.Database
        import androidx.room.RoomDatabase
        import external.Migrations
        @Database(
            entities = [],
            version = 4,
            exportSchema = false,
            autoMigrations = [
                AutoMigration(from = 1, to = 2, spec = Migrations.V1to2::class),
                AutoMigration(from = 2, to = 3, spec = LocalMigrations.V2to3::class),
                AutoMigration(from = 3, to = 4, spec = Missing.V3to4::class),
            ]
        )
        abstract class AppDb : RoomDatabase()
    "#;
    let decoy_src = r#"
        package app.db.external
        import androidx.room.DeleteTable
        import androidx.room.migration.AutoMigrationSpec
        object Migrations {
            @DeleteTable(tableName = "decoy_must_not_bind")
            class V1to2 : AutoMigrationSpec
        }
    "#;
    let local_spec_src = r#"
        package app.db
        import androidx.room.RenameColumn
        import androidx.room.migration.AutoMigrationSpec
        object LocalMigrations {
            @RenameColumn(tableName = "items", fromColumnName = "a", toColumnName = "b")
            class V2to3 : AutoMigrationSpec
        }
    "#;
    let default_pkg_other_src = r#"
        import androidx.room.DeleteTable
        import androidx.room.migration.AutoMigrationSpec
        object LocalMigrations {
            @DeleteTable(tableName = "other_module_default_pkg")
            class V2to3 : AutoMigrationSpec
        }
    "#;

    let p_db = RepoPath::new_non_empty("db-a/src/main/kotlin/AppDb.kt").unwrap();
    let p_decoy = RepoPath::new_non_empty("db-a/src/main/kotlin/Decoy.kt").unwrap();
    let p_local = RepoPath::new_non_empty("db-a/src/main/kotlin/LocalMigrations.kt").unwrap();
    let p_other = RepoPath::new_non_empty("db-b/src/main/kotlin/DefaultLocal.kt").unwrap();

    let f_db = extract_intrinsic(SourceFile { path: &p_db, bytes: db_src.as_bytes() }, ParserKind::Kotlin).unwrap();
    let f_decoy = extract_intrinsic(SourceFile { path: &p_decoy, bytes: decoy_src.as_bytes() }, ParserKind::Kotlin).unwrap();
    let f_local = extract_intrinsic(SourceFile { path: &p_local, bytes: local_spec_src.as_bytes() }, ParserKind::Kotlin).unwrap();
    let f_other = extract_intrinsic(SourceFile { path: &p_other, bytes: default_pkg_other_src.as_bytes() }, ParserKind::Kotlin).unwrap();

    let out = resolve(
        [0u8; 32],
        &[
            (&f_db, f_db.facts.room.as_ref().unwrap()),
            (&f_decoy, f_decoy.facts.room.as_ref().unwrap()),
            (&f_local, f_local.facts.room.as_ref().unwrap()),
            (&f_other, f_other.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::default(),
    );
    let DomainProjections::Room(proj) = out.projections else {
        panic!("expected room projections");
    };
    assert_eq!(proj.auto_migration_evidence.len(), 1, "{:?}", proj.auto_migration_evidence);
    assert_eq!(
        proj.auto_migration_evidence[0].spec_class.as_deref(),
        Some("app.db.LocalMigrations.V2to3")
    );
    assert_eq!(
        proj.auto_migration_evidence[0].evidence.path.as_str(),
        "db-a/src/main/kotlin/LocalMigrations.kt"
    );
    let unresolved_count = out
        .diagnostics
        .iter()
        .filter(|d| {
            d.reason_code == ReasonCode::UnresolvedSymbol
                && d.message_key == "unresolved_auto_migration_spec"
        })
        .count();
    assert_eq!(unresolved_count, 2, "expected diagnostics for missing explicit import and missing unimported spec");
}

#[test]
fn operation_free_auto_migration_spec_retained_and_participates_in_ambiguity() {
    let (_mod_a, gradle) = make_gradle_with_module("db-a", ":db-a");
    let db_src = r#"
        package app.db
        import androidx.room.AutoMigration
        import androidx.room.Database
        import androidx.room.RoomDatabase
        @Database(
            entities = [],
            version = 3,
            exportSchema = false,
            autoMigrations = [
                AutoMigration(from = 1, to = 2, spec = CallbackOnlySpec::class),
                AutoMigration(from = 2, to = 3, spec = DupSpec::class),
            ]
        )
        abstract class AppDb : RoomDatabase()
    "#;
    let callback_spec = r#"
        package app.db
        import androidx.room.migration.AutoMigrationSpec
        class CallbackOnlySpec : AutoMigrationSpec {
            override fun onPostMigrate(db: Any) {}
        }
    "#;
    let dup_empty = r#"
        package app.db
        import androidx.room.migration.AutoMigrationSpec
        class DupSpec : AutoMigrationSpec
    "#;
    let dup_with_op = r#"
        package app.db
        import androidx.room.DeleteTable
        import androidx.room.migration.AutoMigrationSpec
        @DeleteTable(tableName = "old_tbl")
        class DupSpec : AutoMigrationSpec
    "#;

    let p_db = RepoPath::new_non_empty("db-a/src/main/kotlin/AppDb.kt").unwrap();
    let p_cb = RepoPath::new_non_empty("db-a/src/main/kotlin/CallbackOnlySpec.kt").unwrap();
    let p_d1 = RepoPath::new_non_empty("db-a/src/main/kotlin/Dup1.kt").unwrap();
    let p_d2 = RepoPath::new_non_empty("db-a/src/main/kotlin/Dup2.kt").unwrap();

    let f_db = extract_intrinsic(SourceFile { path: &p_db, bytes: db_src.as_bytes() }, ParserKind::Kotlin).unwrap();
    let f_cb = extract_intrinsic(SourceFile { path: &p_cb, bytes: callback_spec.as_bytes() }, ParserKind::Kotlin).unwrap();
    let f_d1 = extract_intrinsic(SourceFile { path: &p_d1, bytes: dup_empty.as_bytes() }, ParserKind::Kotlin).unwrap();
    let f_d2 = extract_intrinsic(SourceFile { path: &p_d2, bytes: dup_with_op.as_bytes() }, ParserKind::Kotlin).unwrap();

    let out = resolve(
        [0u8; 32],
        &[
            (&f_db, f_db.facts.room.as_ref().unwrap()),
            (&f_cb, f_cb.facts.room.as_ref().unwrap()),
            (&f_d1, f_d1.facts.room.as_ref().unwrap()),
            (&f_d2, f_d2.facts.room.as_ref().unwrap()),
        ],
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::default(),
    );
    let DomainProjections::Room(proj) = out.projections else {
        panic!("expected room projections");
    };
    assert!(
        proj.auto_migration_evidence.is_empty(),
        "DupSpec must be ambiguous and CallbackOnlySpec has 0 declarative ops: {:?}",
        proj.auto_migration_evidence
    );
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| d.message_key == "unresolved_auto_migration_spec"),
        "CallbackOnlySpec must NOT be falsely reported unresolved: {:?}",
        out.diagnostics
    );
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::AmbiguousBinding
                && d.message_key == "ambiguous_auto_migration_spec"),
        "zero-op DupSpec must participate in ambiguity check: {:?}",
        out.diagnostics
    );
}

#[test]
fn accepts_omitted_default_not_null_and_unique_booleans_and_rejects_non_booleans() {
    let p = RepoPath::new_non_empty("schemas/com.example.AppDb/1.json").unwrap();

    // Room 2.7+ (kotlinx.serialization encodeDefaults=false) omits `"notNull": false` and `"unique": false`.
    let omitted_defaults = r#"{
      "formatVersion": 1,
      "database": {
        "version": 1,
        "identityHash": "abc123",
        "entities": [{
          "tableName": "items",
          "createSql": "CREATE TABLE IF NOT EXISTS `${TABLE_NAME}` (`id` INTEGER NOT NULL, `note` TEXT, PRIMARY KEY(`id`))",
          "fields": [
            {"fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true},
            {"fieldPath": "note", "columnName": "note", "affinity": "TEXT"}
          ],
          "primaryKey": {"autoGenerate": false, "columnNames": ["id"]},
          "indices": [
            {"name": "index_items_note", "columnNames": ["note"], "createSql": "CREATE INDEX IF NOT EXISTS `index_items_note` ON `${TABLE_NAME}` (`note`)"}
          ],
          "foreignKeys": []
        }],
        "views": [],
        "setupQueries": []
      }
    }"#;
    let intr = extract_intrinsic(
        SourceFile {
            path: &p,
            bytes: omitted_defaults.as_bytes(),
        },
        ParserKind::Json,
    )
    .unwrap();
    let Some(RoomJsonCandidate::ParsedV1(raw)) = &intr.facts.room.as_ref().unwrap().json_candidate
    else {
        panic!("expected ParsedV1 for omitted default booleans");
    };
    let snap = validate_and_resolve_snapshot(
        raw,
        RoomHistoryId::new("schemas", "com.example.AppDb"),
        RepoPath::new_non_empty("schemas").unwrap(),
        "com.example.AppDb".to_string(),
        None,
        &p,
    )
    .expect("snapshot with omitted defaults should validate");
    let cols = &snap.tables[0].columns;
    assert!(cols.iter().find(|c| c.column_name == "id").unwrap().not_null);
    assert!(!cols.iter().find(|c| c.column_name == "note").unwrap().not_null);
    assert!(!snap.tables[0].indices[0].is_unique);

    // Non-boolean values must still fail loudly.
    let bad_not_null = r#"{
      "formatVersion": 1,
      "database": {
        "version": 1,
        "identityHash": "abc123",
        "entities": [{
          "tableName": "items",
          "createSql": "CREATE TABLE items (note TEXT)",
          "fields": [{"fieldPath": "note", "columnName": "note", "affinity": "TEXT", "notNull": "true"}],
          "primaryKey": {"columnNames": []},
          "indices": [],
          "foreignKeys": []
        }]
      }
    }"#;
    let intr_bad_nn = extract_intrinsic(
        SourceFile {
            path: &p,
            bytes: bad_not_null.as_bytes(),
        },
        ParserKind::Json,
    )
    .unwrap();
    assert_eq!(
        intr_bad_nn.facts.room.as_ref().unwrap().json_candidate,
        Some(RoomJsonCandidate::Malformed {
            reason_key: "missing_or_invalid_field_not_null".to_string()
        })
    );

    let bad_unique = r#"{
      "formatVersion": 1,
      "database": {
        "version": 1,
        "identityHash": "abc123",
        "entities": [{
          "tableName": "items",
          "createSql": "CREATE TABLE items (note TEXT)",
          "fields": [{"fieldPath": "note", "columnName": "note", "affinity": "TEXT"}],
          "primaryKey": {"columnNames": []},
          "indices": [{"name": "idx_note", "unique": 1, "columnNames": ["note"], "createSql": "CREATE INDEX idx_note ON items (note)"}],
          "foreignKeys": []
        }]
      }
    }"#;
    let intr_bad_u = extract_intrinsic(
        SourceFile {
            path: &p,
            bytes: bad_unique.as_bytes(),
        },
        ParserKind::Json,
    )
    .unwrap();
    assert_eq!(
        intr_bad_u.facts.room.as_ref().unwrap().json_candidate,
        Some(RoomJsonCandidate::Malformed {
            reason_key: "missing_or_invalid_index_unique".to_string()
        })
    );
}

#[test]
fn b6_conventional_dir_fk_validation_endpoint_and_auto_migration_diag() {
    use crate::model::room::UnknownFieldScope;
    use crate::provenance::{DiagnosticScope, ReasonCode};

    assert!(super::is_conventional_room_history_dir(&RepoPath::new("app/schemas/com.example.AppDb").unwrap()));
    assert!(super::is_conventional_room_history_dir(&RepoPath::new("schemas/com.example.Outer$Inner").unwrap()));
    assert!(!super::is_conventional_room_history_dir(&RepoPath::new("app/schemas/notes").unwrap()));
    assert!(!super::is_conventional_room_history_dir(&RepoPath::new("app/other/com.example.AppDb").unwrap()));

    let inv = RepoInventory::empty();
    let parse_json = |path: &str, bytes: &[u8]| {
        let p = RepoPath::new(path).unwrap();
        extract_intrinsic(SourceFile { path: &p, bytes }, ParserKind::Json).unwrap()
    };

    // Corrupt numeric JSON inside conventional `schemas/<db.fqn>/` fails without `room_schema_roots`.
    let bad_intr = parse_json("app/schemas/com.example.AppDb/1.json", b"{ not json");
    let out = resolve([0u8; 32], &[(&bad_intr, bad_intr.facts.room.as_ref().unwrap())], &inv, &GradleContextFacts::empty(), &ResolutionOptions::v1_default());
    let DomainProjections::Room(rp) = out.projections else { panic!("expected room projections") };
    assert!(rp.issues.iter().any(|i| i.kind == RoomExportIssueKind::MalformedJson));

    // Invalid FK action rejected; comma-bearing FK column names produce distinct endpoint scopes.
    let fk_doc = |on_del: &str, cols: &str| {
        format!(
            r#"{{"formatVersion":1,"database":{{"version":1,"identityHash":"abc","entities":[{{"tableName":"c","createSql":"CREATE TABLE c (id INTEGER)","fields":[{{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}}],"primaryKey":{{"columnNames":["id"]}},"indices":[],"foreignKeys":[{{"table":"p","onDelete":"{on_del}","onUpdate":"no action","columns":{cols},"referencedColumns":["id"],"xExtra":true}}]}}]}}}}"#
        )
    };
    let fk_bad = parse_json("app/schemas/com.example.Fk/1.json", fk_doc("DROP", r#"["id"]"#).as_bytes());
    assert_eq!(
        fk_bad.facts.room.as_ref().unwrap().json_candidate,
        Some(RoomJsonCandidate::Malformed { reason_key: "missing_or_invalid_fk_on_delete".to_string() })
    );
    let ep = |cols: &str| {
        let intr = parse_json("app/schemas/com.example.Fk/1.json", fk_doc("cascade", cols).as_bytes());
        let Some(RoomJsonCandidate::ParsedV1(r)) = intr.facts.room.as_ref().unwrap().json_candidate.as_ref() else { panic!("expected ParsedV1") };
        match &r.unknown_fields[0].scope { UnknownFieldScope::ForeignKey { endpoint, .. } => endpoint.clone(), other => panic!("{other:?}") }
    };
    assert_ne!(ep(r#"["a,b"]"#), ep(r#"["a","b"]"#));

    // Unsupported @AutoMigration args emit file-scoped warnings.
    let kt_path = RepoPath::new("app/src/main/java/com/example/AppDb.kt").unwrap();
    let kt_src = "package com.example\nimport androidx.room.AutoMigration\nimport androidx.room.Database\n@Database(entities=[],version=2,autoMigrations=[AutoMigration(from=CONST_FROM,to=2),AutoMigration(from=1,to=2,spec=badSpec())])\nabstract class AppDb\n";
    let kt_intr = extract_intrinsic(SourceFile { path: &kt_path, bytes: kt_src.as_bytes() }, ParserKind::Kotlin).unwrap();
    let am_diags: Vec<_> = kt_intr.file_diagnostics.iter().filter(|d| d.message_key == "room_unsupported_auto_migration_arg").collect();
    assert_eq!(am_diags.len(), 2, "got {:?}", kt_intr.file_diagnostics);
    for d in am_diags {
        assert_eq!(d.domain, DiagnosticScope::File);
        assert!(d.id.as_str().starts_with("diag.file:"));
        assert_eq!(d.reason_code, ReasonCode::UnsupportedExpression);
    }

    // Single history with `db_id == None` must not claim unbound `auto_migration_evidence`.
    let hist_intr = parse_json("app/schemas/com.example.UnboundDb/1.json", br#"{"formatVersion":1,"database":{"version":1,"identityHash":"h1","entities":[]}}"#);
    let out_unbound = resolve([0u8; 32], &[(&hist_intr, hist_intr.facts.room.as_ref().unwrap())], &inv, &GradleContextFacts::empty(), &ResolutionOptions::v1_default());
    let sem: serde_json::Value = serde_json::from_str(out_unbound.nodes.iter().find(|n| n.kind() == "room_history").unwrap().semantic_json()).unwrap();
    assert_eq!(sem["auto_migration_evidence"], serde_json::json!([]));
}

#[test]
fn hostile_room_deep_cte_and_recursive_union_sql_no_stack_overflow_or_hang() {
    let mut cte_sql = String::from(
        "WITH RECURSIVE c0(x) AS (SELECT id FROM seed_table UNION ALL SELECT x + 1 FROM c0 WHERE x < 5)",
    );
    for i in 1..=50 {
        cte_sql.push_str(&format!(", c{i}(x) AS (SELECT x FROM c{})", i - 1));
    }
    cte_sql.push_str(" SELECT x FROM c50");

    let res_cte = analyze_sql(&cte_sql);
    assert_eq!(
        res_cte.accesses,
        vec![(RoomAccessKind::SqlRead, "seed_table".to_string())],
        "expected exact physical read of seed_table with no synthetic CTE reads"
    );

    let cyclic_sql = "WITH a AS (SELECT * FROM b), b AS (SELECT * FROM a) SELECT * FROM a";
    let res_cyc = analyze_sql(cyclic_sql);
    assert!(
        res_cyc.incomplete_coverage,
        "cyclic CTE must mark incomplete_coverage"
    );

    // Shallow control succeeds with exact physical read; deep nesting either finds real_tbl or sets incomplete_coverage.
    let shallow_sql = format!(
        "{}SELECT id FROM real_tbl{}",
        "SELECT * FROM (".repeat(5),
        ")".repeat(5)
    );
    let res_shallow = analyze_sql(&shallow_sql);
    assert_eq!(
        res_shallow.accesses,
        vec![(RoomAccessKind::SqlRead, "real_tbl".to_string())]
    );
    assert!(!res_shallow.incomplete_coverage);

    let deep_sql = format!(
        "{}SELECT id FROM real_tbl{}",
        "SELECT * FROM (".repeat(60),
        ")".repeat(60)
    );
    let res_deep = analyze_sql(&deep_sql);
    assert!(
        res_deep.accesses == vec![(RoomAccessKind::SqlRead, "real_tbl".to_string())]
            || (res_deep.accesses.is_empty() && res_deep.incomplete_coverage),
        "deep nested SQL produced unexpected accesses: {res_deep:?}"
    );
}

#[test]
fn sql_cte_shadowing_preserves_qualified_physical_reads() {
    let sql = "WITH t AS (SELECT id FROM seed_table) SELECT t.id FROM t JOIN main.t AS physical ON physical.id = t.id";
    let res = analyze_sql(sql);
    let reads: std::collections::BTreeSet<&str> = res
        .accesses
        .iter()
        .filter(|(k, _)| *k == RoomAccessKind::SqlRead)
        .map(|(_, t)| t.as_str())
        .collect();
    assert_eq!(
        reads,
        std::collections::BTreeSet::from(["seed_table", "t"]),
        "res={res:?}"
    );
    assert!(!res.incomplete_coverage);
}

#[test]
fn sql_multistatement_preserves_accesses_and_marks_incomplete() {
    let sql = "SELECT id FROM users WHERE name = :u; DELETE FROM audit_log WHERE id = :id";
    let res = analyze_sql(sql);
    assert!(res.incomplete_coverage);
    assert!(
        res.accesses
            .contains(&(RoomAccessKind::SqlRead, "users".to_string()))
    );
    assert!(
        res.accesses
            .contains(&(RoomAccessKind::SqlWrite, "audit_log".to_string()))
    );
    assert!(res.bind_params.iter().any(|p| p.contains('u')));
    assert!(res.bind_params.iter().any(|p| p.contains("id")));
}

#[test]
fn database_version_resolves_same_file_const_val_and_rejects_ambiguous_or_computed() {
    let parse_db_ver = |src: &str| {
        let syn = crate::syntax::parse_source(src, crate::syntax::SyntaxGrammar::Kotlin).unwrap();
        let bundle = crate::room::ast::extract_room_ast(src, &syn);
        assert_eq!(bundle.facts.databases.len(), 1, "src={src}");
        bundle.facts.databases[0].version
    };

    // Top-level const val with underscores.
    assert_eq!(
        parse_db_ver(
            "package p\nimport androidx.room.Database\ninternal const val DB_VER = 19_400\n@Database(version = DB_VER)\nabstract class AppDb\n"
        ),
        Some(19_400)
    );
    // Companion object const val.
    assert_eq!(
        parse_db_ver(
            "package p\nimport androidx.room.Database\n@Database(version = AppDb.VER)\nabstract class AppDb {\n    companion object {\n        const val VER = 7\n    }\n}\n"
        ),
        Some(7)
    );
    // Direct literal with underscores.
    assert_eq!(
        parse_db_ver(
            "package p\nimport androidx.room.Database\n@Database(version = 1_002)\nabstract class AppDb\n"
        ),
        Some(1_002)
    );
    // Ambiguous duplicate simple names -> None.
    assert_eq!(
        parse_db_ver(
            "package p\nimport androidx.room.Database\nobject A {\n    const val V = 1\n}\nobject B {\n    const val V = 2\n}\n@Database(version = V)\nabstract class AppDb\n"
        ),
        None
    );
    // Computed expression -> None.
    assert_eq!(
        parse_db_ver(
            "package p\nimport androidx.room.Database\nconst val V = 1 + 2\n@Database(version = V)\nabstract class AppDb\n"
        ),
        None
    );
}

#[test]
fn opts_room_schema_dirs_discovers_history_without_gradle_block() {
    let schema_json = r#"{"formatVersion":1,"database":{"version":1,"identityHash":"abc","entities":[{"tableName":"users","createSql":"CREATE TABLE IF NOT EXISTS `users` (`id` INTEGER NOT NULL, PRIMARY KEY(`id`))","fields":[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],"primaryKey":{"columnNames":["id"],"autoGenerate":false},"indices":[],"foreignKeys":[]}],"views":[],"setupQueries":[]}}"#;
    let p_json = RepoPath::new_non_empty("custom/schemas/com.example.AppDb/1.json").unwrap();
    let f_json = extract_intrinsic(
        SourceFile {
            path: &p_json,
            bytes: schema_json.as_bytes(),
        },
        ParserKind::Json,
    )
    .unwrap();
    let mut opts = ResolutionOptions::v1_default();
    opts.room.schema_dirs.insert("custom/schemas".to_string());
    let gradle = GradleContextFacts::empty();
    let out = resolve(
        [0u8; 32],
        &[(&f_json, f_json.facts.room.as_ref().unwrap())],
        &RepoInventory::empty(),
        &gradle,
        &opts,
    );
    let DomainProjections::Room(rp) = out.projections else {
        panic!("expected RoomProjections");
    };
    assert_eq!(rp.histories.len(), 1);
    assert_eq!(rp.histories[0].export_root.as_str(), "custom/schemas");
}

#[test]
fn slice4_room_scoped_consts_automigrations_replace_sql_variance_and_defaults() {
    use crate::syntax::{SyntaxGrammar, parse_source};

    // 1. Named companion const val, positional @AutoMigration(1, 2), arrayOf(...),
    //    @Entity(tableName = ""), @Entity(tableName = CONST), @field: use-site target.
    let kt_src = r#"
package com.example.db
import androidx.room.*

const val TABLE_NAME = "items"

@Entity(tableName = TABLE_NAME)
data class ItemEntity(@PrimaryKey @field:ColumnInfo(name = "id") val id: Int)

@Entity(tableName = "")
data class EmptyNameEntity(@PrimaryKey val id: Int)

@Dao
interface ItemDao {
    @Query("SELECT * FROM items")
    fun paged(): androidx.paging.PagingSource<Int, out ItemEntity>

    @Query("REPLACE INTO items(id) VALUES(:id)")
    fun replaceItem(id: Int)
}

@Database(
    entities = arrayOf(ItemEntity::class),
    version = AppDb.DB_VERSION,
    autoMigrations = [AutoMigration(1, 2)],
)
abstract class AppDb : RoomDatabase() {
    companion object Meta {
        const val DB_VERSION = 2
    }
}
"#;
    let parsed_kt = parse_source(kt_src, SyntaxGrammar::Kotlin).unwrap();
    let bundle_kt = crate::room::ast::extract_room_ast(kt_src, &parsed_kt);
    assert_eq!(bundle_kt.facts.databases.len(), 1);
    assert_eq!(bundle_kt.facts.databases[0].version, Some(2));
    assert_eq!(bundle_kt.facts.databases[0].entity_refs.len(), 1);
    assert_eq!(bundle_kt.facts.databases[0].auto_migrations.len(), 1);
    assert_eq!(bundle_kt.facts.databases[0].auto_migrations[0].0, 1);
    assert_eq!(bundle_kt.facts.databases[0].auto_migrations[0].1, 2);
    assert_eq!(
        bundle_kt
            .facts
            .entities
            .iter()
            .find(|e| e.class_fqn.ends_with("ItemEntity"))
            .unwrap()
            .table_name
            .as_deref(),
        Some("items")
    );
    assert_eq!(
        bundle_kt
            .facts
            .entities
            .iter()
            .find(|e| e.class_fqn.ends_with("EmptyNameEntity"))
            .unwrap()
            .table_name,
        None,
        "empty @Entity(tableName = \"\") must not be Some(\"\")"
    );

    // 2. Java hex/octal static final int constants and `$` inside Java @Query string.
    let java_src = r#"
package com.example.db;
import androidx.room.*;

@Dao
interface LegacyDao {
    @Query("SELECT * FROM tbl$1")
    int count();
}

@Database(entities = {}, version = LegacyDb.VER)
abstract class LegacyDb extends RoomDatabase {
    static final int VER = 0x10;
}
"#;
    let parsed_j = parse_source(java_src, SyntaxGrammar::Java).unwrap();
    let bundle_j = crate::room::ast::extract_room_ast(java_src, &parsed_j);
    assert_eq!(bundle_j.facts.databases[0].version, Some(16));
    let legacy_dao = &bundle_j.facts.daos[0];
    assert!(
        legacy_dao.methods[0].accesses.iter().any(|(_, t)| t == "tbl$1"),
        "Java @Query string with `$` must be preserved: {:?}",
        legacy_dao.methods[0].accesses
    );

    // 3. REPLACE INTO parses cleanly in dao_sql.
    let rep = crate::room::dao_sql::analyze_sql("REPLACE INTO items(id) VALUES(:id)");
    assert!(!rep.incomplete_coverage, "REPLACE INTO should not be incomplete: {rep:?}");
    assert!(rep.accesses.iter().any(|(_, t)| t == "items"), "{rep:?}");

    // 4. CURRENT_TIMESTAMP is NOT treated as a safe non-null static literal in room/diff.rs.
    let from = parse_schema(1, "CREATE TABLE `t` (`id` INTEGER NOT NULL, PRIMARY KEY(`id`))", "h1", r#"[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}]"#);
    let to = parse_schema(2, "CREATE TABLE `t` (`id` INTEGER NOT NULL, `ts` TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(`id`))", "h2", r#"[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true},{"fieldPath":"ts","columnName":"ts","affinity":"TEXT","notNull":true,"defaultValue":"CURRENT_TIMESTAMP"}]"#);
    let report = diff_snapshots(&from, &to, &[]);
    assert!(
        report.interpreted_findings.iter().any(|f| {
            f.change_code == "default_usability_unverified"
                && f.severity == crate::model::room::RoomChangeSeverity::Warning
        }),
        "CURRENT_TIMESTAMP must NOT be treated as safe static default: {:?}",
        report.interpreted_findings
    );
}

fn parse_schema(ver: i32, create_sql: &str, hash: &str, fields_json: &str) -> crate::model::room::RoomSchemaSnapshot {
    let raw = format!(
        r#"{{"formatVersion":1,"database":{{"version":{ver},"identityHash":"{hash}","entities":[{{"tableName":"t","createSql":"{create_sql}","fields":{fields_json},"primaryKey":{{"columnNames":["id"],"autoGenerate":false}},"indices":[],"foreignKeys":[]}}],"views":[],"setupQueries":[]}}}}"#
    );
    let val: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let cand = crate::room::schema_json::classify_json_value(&val);
    let crate::model::room::RoomJsonCandidate::ParsedV1(parsed) = cand else {
        panic!("expected ParsedV1: {cand:?}");
    };
    let root = RepoPath::new_non_empty("schemas").unwrap();
    let hist = crate::id::RoomHistoryId::new(root.as_str(), "com.example.Db");
    crate::room::validate::validate_and_resolve_snapshot(
        &parsed,
        hist,
        root,
        "com.example.Db".to_string(),
        None,
        &RepoPath::new_non_empty(&format!("schemas/com.example.Db/{ver}.json")).unwrap(),
    )
    .unwrap()
}
