use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use analysis::contracts::PROJECTIONS_CONTRACT_VERSION;
use analysis::model::room::{
    DefaultKind, DeferrableState, OrdersState, RoomColumn, RoomForeignKey, RoomIndex, RoomTable,
};
use analysis::source::RepoPath;
use serde_json::{Value, json};

use crate::projections::di;
use crate::projections::gradle;
use crate::projections::manifest;
use crate::projections::protocol::{
    Completeness, ExtractorRequest, MAX_FAILURE_REPORT_BYTES, MAX_WARNINGS, ProjectionsContext,
    PROTOCOL_VERSION, Presence, RequestResultTarget, WireDiagnostic, WireEntity, WireExtraction,
    WireFailure, cap_warnings, format_result_too_large, publish_extraction, publish_failure,
    write_atomic_0644,
};
use crate::projections::room;
use crate::types::{ExtractorKind, ExtractorView, ProjectionsEmitOptions};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-proj-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write temp file");
        full
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn default_opts(extractor: ExtractorKind) -> ProjectionsEmitOptions {
    ProjectionsEmitOptions {
        extractor,
        view: None,
        contract: PROJECTIONS_CONTRACT_VERSION,
        completeness: None,
        projections_stdin: true,
        repo_root: None,
        out_path: None,
        gradle_settings: Default::default(),
    }
}

fn make_request(
    repo_root: &Path,
    files_json: &Path,
    project: &str,
    scope: Option<Vec<&str>>,
    declared_scope: Option<Vec<&str>>,
    inputs: Value,
    result_file: Option<(&Path, usize)>,
) -> ExtractorRequest {
    let mut def = json!({
        "id": "test-proj",
        "extractor": {
            "command": ["android-graph", "projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
            "access": "files"
        },
        "renderer": "graph"
    });
    if !inputs.is_null() {
        def.as_object_mut()
            .unwrap()
            .insert("inputs".to_string(), inputs);
    }
    let mut req = json!({
        "protocolVersion": 0,
        "projection": {
            "id": "test-proj",
            "definition": def
        },
        "repository": {
            "mode": "materialized",
            "root": repo_root.to_string_lossy(),
            "revision": {
                "kind": "commit",
                "ref": "HEAD",
                "commit": "0123456789abcdef0123456789abcdef01234567",
                "dirty": false
            },
            "project": project,
            "files": {
                "file": files_json.to_string_lossy()
            }
        },
        "capabilities": {
            "trusted": true,
            "network": false
        }
    });
    let repo_obj = req.get_mut("repository").unwrap().as_object_mut().unwrap();
    if let Some(s) = scope {
        repo_obj.insert("scope".to_string(), json!(s));
    }
    if let Some(ds) = declared_scope {
        repo_obj.insert("declaredScope".to_string(), json!(ds));
    }
    if let Some((rf, max_bytes)) = result_file {
        req.as_object_mut().unwrap().insert(
            "result".to_string(),
            json!({
                "file": rf.to_string_lossy(),
                "maxBytes": max_bytes
            }),
        );
    }
    serde_json::from_value(req).expect("valid ExtractorRequest")
}

fn write_files_list(dir: &TempDir, name: &str, files: &[&str]) -> PathBuf {
    let json_text = serde_json::to_string(files).expect("serialize files list");
    dir.write(name, &json_text)
}

#[test]
fn protocol_rejects_bad_version_contract_and_git_objects() {
    let tmp = TempDir::new("proto-reject");
    let files_json = write_files_list(&tmp, "_files.json", &[]);

    // Wrong protocolVersion (1 != 0)
    let mut bad_ver = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    bad_ver.protocol_version = json!(1);
    let err = ProjectionsContext::from_request(bad_ver, &default_opts(ExtractorKind::Modules))
        .expect_err("must reject protocolVersion 1");
    assert!(err.summary.contains("protocolVersion"));

    // String "0" rejected (no coercion)
    let mut str_ver = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    str_ver.protocol_version = json!("0");
    assert!(ProjectionsContext::from_request(str_ver, &default_opts(ExtractorKind::Modules)).is_err());

    // Unsupported --contract version
    let mut bad_contract_opts = default_opts(ExtractorKind::Modules);
    bad_contract_opts.contract = 99;
    let ok_req = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    let err = ProjectionsContext::from_request(ok_req, &bad_contract_opts)
        .expect_err("must reject contract 99");
    assert!(err.summary.contains("--contract 99"));

    // Unknown repository.mode rejected
    let mut bad_mode = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    bad_mode.repository.mode = "mystery-mode".to_string();
    assert!(ProjectionsContext::from_request(bad_mode, &default_opts(ExtractorKind::Modules)).is_err());

    // Missing repository.files rejected (never silently treated as empty inventory)
    let mut no_files = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    no_files.repository.files = None;
    assert!(ProjectionsContext::from_request(no_files, &default_opts(ExtractorKind::Modules)).is_err());

    // Invalid result.maxBytes (0 and > 128 MiB) rejected
    let rf = tmp.path().join("out.json");
    let zero_max = make_request(tmp.path(), &files_json, "", None, None, Value::Null, Some((&rf, 0)));
    assert!(ProjectionsContext::from_request(zero_max, &default_opts(ExtractorKind::Modules)).is_err());
    let huge_max = make_request(tmp.path(), &files_json, "", None, None, Value::Null, Some((&rf, 200_000_000)));
    assert!(ProjectionsContext::from_request(huge_max, &default_opts(ExtractorKind::Modules)).is_err());

    // Relative repository.root rejected
    let mut rel_root = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    rel_root.repository.root = Some("relative/dir".to_string());
    assert!(ProjectionsContext::from_request(rel_root, &default_opts(ExtractorKind::Modules)).is_err());

    // git-objects mode rejected cleanly and published to result.file when supplied
    let mut git_req = make_request(tmp.path(), &files_json, "", None, None, Value::Null, Some((&rf, 65536)));
    git_req.repository.mode = "git-objects".to_string();
    git_req.repository.root = None;
    let err = ProjectionsContext::from_request(git_req, &default_opts(ExtractorKind::Modules))
        .expect_err("must reject git-objects");
    assert!(err.summary.contains("git-objects"));
    let report = err.to_json_bytes();
    assert!(report.len() <= MAX_FAILURE_REPORT_BYTES);
    let parsed: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(parsed["protocolVersion"], 0);
    assert!(parsed["failure"]["summary"].is_string());

    // Verify failure publication writes to result.file (never drops it to stdout).
    let target = RequestResultTarget {
        file: rf.to_string_lossy().to_string(),
        max_bytes: 65536,
    };
    let rc = publish_failure(&err, Some(&target), None).unwrap();
    assert_eq!(rc, 1);
    let disk_report: Value = serde_json::from_slice(&fs::read(&rf).unwrap()).unwrap();
    assert_eq!(disk_report["protocolVersion"], 0);
    assert!(disk_report["failure"]["summary"].as_str().unwrap().contains("git-objects"));
}

#[test]
fn atomic_result_file_0644_and_result_too_large_exact_wording() {
    let tmp = TempDir::new("atomic-result");
    let target = tmp.path().join("result.json");
    let ext = WireExtraction {
        protocol_version: PROTOCOL_VERSION,
        schema: "graph/v0",
        vocabularies: Vec::new(),
        entities: vec![WireEntity {
            id: "module:a".to_string(),
            kind: "module".to_string(),
            label: ":a".to_string(),
            label_format: Some("code"),
            data: serde_json::Map::new(),
            evidence: Vec::new(),
            confidence: Some("authoritative"),
        }],
        relationships: Vec::new(),
        missing_inputs: Vec::new(),
        presence: Presence::Present,
        metadata: serde_json::Map::new(),
    };

    let target_cfg = RequestResultTarget {
        file: target.to_string_lossy().to_string(),
        max_bytes: 65536,
    };
    let rc = publish_extraction(&ext, Some(&target_cfg), None).expect("publish ok");
    assert_eq!(rc, 0);
    assert!(target.exists());
    // Ensure sibling temp file cleaned up after rename.
    let entries: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries, vec!["result.json"]);

    // Pre-existing temp file must NOT be deleted (create_new ownership guarantee).
    let pre_tmp = tmp.path().join("owned.json.tmp");
    fs::write(&pre_tmp, b"keep-me").unwrap();
    assert!(write_atomic_0644(&tmp.path().join("owned.json"), b"{}").is_err());
    assert_eq!(fs::read(&pre_tmp).unwrap(), b"keep-me");
    fs::remove_file(&pre_tmp).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    // Enforce result.maxBytes with exact upstream SDK resultTooLarge wording.
    let small_target = tmp.path().join("too-large.json");
    let small_cfg = RequestResultTarget {
        file: small_target.to_string_lossy().to_string(),
        max_bytes: 16,
    };
    let rc2 = publish_extraction(&ext, Some(&small_cfg), None).expect("publish failure");
    assert_eq!(rc2, 1);
    let parsed: Value = serde_json::from_slice(&fs::read(&small_target).unwrap()).unwrap();
    let summary = parsed["failure"]["summary"].as_str().unwrap();
    let full_len = ext.to_escaped_json_bytes().unwrap().len();
    assert_eq!(summary, format_result_too_large(full_len, 16));
}

#[test]
fn exact_number_escaping_and_warning_cap() {
    // Warning cap strictly enforces <= 20 entries.
    let many: Vec<_> = (0..50).map(|i| WireDiagnostic::message(format!("w{i}"))).collect();
    assert_eq!(cap_warnings(many).len(), MAX_WARNINGS);

    // exactNumber escaping for reserved single-key objects & big ints.
    let mut data = serde_json::Map::new();
    data.insert("big".to_string(), json!(i64::MAX));
    data.insert("reserved".to_string(), json!({"exactNumber": "42"}));
    data.insert("escaped".to_string(), json!({"~exactNumber": "99"}));
    let ext = WireExtraction {
        protocol_version: PROTOCOL_VERSION,
        schema: "graph/v0",
        vocabularies: Vec::new(),
        entities: vec![WireEntity {
            id: "e:1".to_string(),
            kind: "item".to_string(),
            label: "item".to_string(),
            label_format: Some("code"),
            data,
            evidence: Vec::new(),
            confidence: None,
        }],
        relationships: Vec::new(),
        missing_inputs: Vec::new(),
        presence: Presence::Present,
        metadata: serde_json::Map::new(),
    };
    let bytes = ext.to_escaped_json_bytes().unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed["entities"][0]["data"]["big"]["exactNumber"], i64::MAX.to_string());
    assert_eq!(parsed["entities"][0]["data"]["reserved"]["~exactNumber"], "42");
    assert_eq!(parsed["entities"][0]["data"]["escaped"]["~~exactNumber"], "99");

    // WireFailure caps report <= 256 KiB even with huge summary/warnings.
    let big_fail = WireFailure::summary_only("x".repeat(500_000));
    assert!(big_fail.to_json_bytes().len() <= MAX_FAILURE_REPORT_BYTES);
}

#[test]
fn gradle_strict_vs_exploration_and_duplicate_edge_merge() {
    let tmp = TempDir::new("gradle-merge");
    tmp.write(
        "settings.gradle.kts",
        r#"
rootProject.name = "sample"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")
include(":app", ":core:model")
"#,
    );
    tmp.write(
        "app/build.gradle.kts",
        r#"
plugins {
    id("com.android.application")
}
dependencies {
    implementation(project(":core:model"))
    implementation(projects.core.model)
}
"#,
    );
    tmp.write(
        "core/model/build.gradle.kts",
        r#"
plugins {
    id("com.android.library")
}
"#,
    );
    let files_json = write_files_list(
        &tmp,
        "_files.json",
        &[
            "settings.gradle.kts",
            "app/build.gradle.kts",
            "core/model/build.gradle.kts",
        ],
    );

    let req = make_request(
        tmp.path(),
        &files_json,
        "",
        None,
        None,
        json!({"completeness": "strict"}),
        None,
    );
    let ctx = ProjectionsContext::from_request(req, &default_opts(ExtractorKind::Modules)).unwrap();
    assert_eq!(ctx.completeness, Completeness::Strict);
    let repo = ctx.extract_repository().unwrap();
    let ext = gradle::emit(&ctx, &repo).expect("strict extraction succeeds for pure literals");
    assert_eq!(ext.schema, "graph/v0");
    assert_eq!(ext.presence, Presence::Present);
    let labels: Vec<&str> = ext.entities.iter().map(|e| e.label.as_str()).collect();
    assert_eq!(labels, vec![":", ":app", ":core:model"]);
    // Duplicate declarations merged into a single `depends-on` edge with 2 sorted evidence locations!
    assert_eq!(ext.relationships.len(), 1);
    assert_eq!(ext.relationships[0].kind, "depends-on");
    assert_eq!(ext.relationships[0].evidence.len(), 2);
    assert_eq!(ext.relationships[0].data["scope"], "implementation");
    assert_eq!(ext.metadata["coverage"], "complete-static");

    // Dynamic dependency expression fails `strict` mode, succeeds in `exploration`.
    let dyn_tmp = TempDir::new("gradle-dyn");
    dyn_tmp.write(
        "settings.gradle.kts",
        r#"
rootProject.name = "dyn"
include(":app", ":core:model")
"#,
    );
    dyn_tmp.write(
        "app/build.gradle.kts",
        r#"
plugins { id("com.android.application") }
dependencies {
    val shared = ":core:model"
    implementation(project(shared))
}
"#,
    );
    dyn_tmp.write("core/model/build.gradle.kts", "");
    let dyn_files = write_files_list(
        &dyn_tmp,
        "_files.json",
        &[
            "settings.gradle.kts",
            "app/build.gradle.kts",
            "core/model/build.gradle.kts",
        ],
    );
    let strict_req = make_request(
        dyn_tmp.path(),
        &dyn_files,
        "",
        None,
        None,
        json!({"completeness": "strict"}),
        None,
    );
    let strict_ctx =
        ProjectionsContext::from_request(strict_req, &default_opts(ExtractorKind::Modules)).unwrap();
    let strict_repo = strict_ctx.extract_repository().unwrap();
    assert!(
        gradle::emit(&strict_ctx, &strict_repo).is_err(),
        "strict mode must reject dynamic project() expression"
    );

    let expl_req = make_request(
        dyn_tmp.path(),
        &dyn_files,
        "",
        None,
        None,
        json!({"completeness": "exploration"}),
        None,
    );
    let expl_ctx =
        ProjectionsContext::from_request(expl_req, &default_opts(ExtractorKind::Modules)).unwrap();
    let expl_repo = expl_ctx.extract_repository().unwrap();
    let expl_ext = gradle::emit(&expl_ctx, &expl_repo).expect("exploration succeeds");
    assert_eq!(expl_ext.presence, Presence::Present);
    assert_eq!(expl_ext.metadata["coverage"], "partial");
}

#[test]
fn gradle_absent_when_no_settings_file_in_scope() {
    let tmp = TempDir::new("gradle-absent");
    tmp.write("README.md", "# empty\n");
    let files_json = write_files_list(&tmp, "_files.json", &["README.md"]);
    let req = make_request(
        tmp.path(),
        &files_json,
        "",
        None,
        Some(vec!["settings.gradle", "settings.gradle.kts"]),
        json!({"completeness": "strict"}),
        None,
    );
    let ctx = ProjectionsContext::from_request(req, &default_opts(ExtractorKind::Modules)).unwrap();
    let repo = ctx.extract_repository().unwrap();
    let ext = gradle::emit(&ctx, &repo).unwrap();
    assert_eq!(ext.presence, Presence::Absent);
    assert!(ext.entities.is_empty());
    assert!(ext.relationships.is_empty());
    assert_eq!(
        ext.missing_inputs,
        vec!["settings.gradle", "settings.gradle.kts"]
    );
}

#[test]
fn room_schema_fts4_orders_empty_fk_ids_and_supporting_index_truth_table() {
    // 1. Unit truth table for ordered-prefix `hasSupportingIndex`.
    let make_tbl = |pk: &[&str], indices: &[&[&str]]| RoomTable {
        table_name: "child".to_string(),
        is_virtual: false,
        fts_version: None,
        fts_options: None,
        content_sync_triggers: Vec::new(),
        primary_key_columns: pk.iter().map(|s| s.to_string()).collect(),
        columns: vec![
            RoomColumn {
                column_name: "a".to_string(),
                field_path: "a".to_string(),
                affinity: "INTEGER".to_string(),
                not_null: true,
                default_kind: DefaultKind::Absent,
            },
            RoomColumn {
                column_name: "b".to_string(),
                field_path: "b".to_string(),
                affinity: "INTEGER".to_string(),
                not_null: true,
                default_kind: DefaultKind::Absent,
            },
        ],
        indices: indices
            .iter()
            .enumerate()
            .map(|(i, cols)| RoomIndex {
                index_name: format!("idx_{i}"),
                is_unique: false,
                columns: cols.iter().map(|s| s.to_string()).collect(),
                orders_state: OrdersState::Empty,
                raw_create_sql: String::new(),
            })
            .collect(),
        foreign_keys: vec![RoomForeignKey {
            to_table_name: "parent".to_string(),
            columns: vec!["a".to_string()],
            ref_columns: vec!["id".to_string()],
            on_delete: "NO ACTION".to_string(),
            on_update: "NO ACTION".to_string(),
            is_deferrable: DeferrableState::False,
        }],
        raw_create_sql: String::new(),
    };
    assert!(room::table_has_supporting_index(&make_tbl(&[], &[&["a"]]), &["a".into()]));
    assert!(room::table_has_supporting_index(
        &make_tbl(&[], &[&["a", "b", "c"]]),
        &["a".into(), "b".into()]
    ));
    assert!(!room::table_has_supporting_index(
        &make_tbl(&[], &[&["a"]]),
        &["a".into(), "b".into()]
    ));
    assert!(!room::table_has_supporting_index(
        &make_tbl(&[], &[&["a"], &["b"]]),
        &["a".into(), "b".into()]
    ));
    assert!(room::table_has_supporting_index(
        &make_tbl(&["a", "b"], &[]),
        &["a".into(), "b".into()]
    ));

    // 2. End-to-end emission with FTS4 virtual table, `orders: []`, and action-free FK ID.
    let tmp = TempDir::new("room-fts4");
    let schema_json = |on_delete: &str| {
        json!({
            "formatVersion": 1,
            "database": {
                "version": 1,
                "identityHash": "abc123",
                "entities": [
                    {
                        "tableName": "topics",
                        "createSql": "CREATE TABLE IF NOT EXISTS `topics` (`id` INTEGER NOT NULL, `name` TEXT NOT NULL, PRIMARY KEY(`id`))",
                        "fields": [
                            {"fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true},
                            {"fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true}
                        ],
                        "primaryKey": {"autoGenerate": false, "columnNames": ["id"]},
                        "indices": [
                            {"name": "index_topics_name", "unique": true, "columnNames": ["name"], "orders": [], "createSql": "CREATE UNIQUE INDEX `index_topics_name` ON `topics` (`name`)"}
                        ],
                        "foreignKeys": []
                    },
                    {
                        "tableName": "items",
                        "createSql": "CREATE TABLE IF NOT EXISTS `items` (`id` INTEGER NOT NULL, `topicId` INTEGER NOT NULL, PRIMARY KEY(`id`))",
                        "fields": [
                            {"fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true},
                            {"fieldPath": "topicId", "columnName": "topicId", "affinity": "INTEGER", "notNull": true}
                        ],
                        "primaryKey": {"autoGenerate": false, "columnNames": ["id"]},
                        "indices": [],
                        "foreignKeys": [
                            {
                                "table": "topics",
                                "onDelete": on_delete,
                                "onUpdate": "NO ACTION",
                                "columns": ["topicId"],
                                "referencedColumns": ["id"]
                            }
                        ]
                    },
                    {
                        "tableName": "topicsFts",
                        "createSql": "CREATE VIRTUAL TABLE IF NOT EXISTS `topicsFts` USING FTS4(`topicId` TEXT NOT NULL, `name` TEXT NOT NULL)",
                        "fields": [
                            {"fieldPath": "topicId", "columnName": "topicId", "affinity": "TEXT", "notNull": true},
                            {"fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true}
                        ],
                        "primaryKey": {"autoGenerate": false, "columnNames": []},
                        "ftsVersion": "FTS4",
                        "ftsOptions": {
                            "tokenizer": "simple",
                            "tokenizerArgs": [],
                            "contentTable": "",
                            "languageIdColumnName": "",
                            "matchInfo": "FTS4",
                            "notIndexedColumns": [],
                            "prefixSizes": [],
                            "preferredOrder": "ASC"
                        }
                    }
                ],
                "views": [],
                "setupQueries": []
            }
        })
        .to_string()
    };

    tmp.write("schemas/com.example.AppDb/1.json", &schema_json("NO ACTION"));
    let files_json = write_files_list(&tmp, "_files.json", &["schemas/com.example.AppDb/1.json"]);
    let req = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    let ctx = ProjectionsContext::from_request(req, &default_opts(ExtractorKind::RoomSchema)).unwrap();
    let repo = ctx.extract_repository().unwrap();
    let ext_no_action = room::emit(&ctx, &repo).expect("room emit succeeds");
    assert_eq!(ext_no_action.schema, "database/v0");
    ext_no_action.validate_envelope().unwrap();

    // No duplicate `primary-key` entity kind (exclusively `constraint`).
    assert!(ext_no_action.entities.iter().all(|e| e.kind != "primary-key"));
    // FTS4 table keeps `virtual: true` and `ftsOptions`, omits physical SQLite `nullable` on columns.
    let fts_tbl = ext_no_action
        .entities
        .iter()
        .find(|e| e.kind == "table" && e.label == "topicsFts")
        .unwrap();
    assert_eq!(fts_tbl.data["virtual"], true);
    assert_eq!(fts_tbl.data["ftsVersion"], "FTS4");
    assert!(fts_tbl.data.get("version").is_none());
    let fts_col = ext_no_action
        .entities
        .iter()
        .find(|e| e.kind == "column" && e.data["table"] == fts_tbl.id)
        .unwrap();
    assert_eq!(fts_col.data["type"], "TEXT");
    assert!(fts_col.data.get("nullable").is_none());
    assert!(fts_col.data.get("fieldPath").is_none());

    // FK constraint reports `hasSupportingIndex: false` (no index on `items.topicId`).
    let fk_a = ext_no_action
        .entities
        .iter()
        .find(|e| e.kind == "constraint" && e.data["type"] == "foreign-key")
        .unwrap();
    assert_eq!(fk_a.data["hasSupportingIndex"], false);
    assert_eq!(fk_a.data["onDelete"], "NO ACTION");

    // Mutating `NO ACTION` -> `CASCADE` MUST keep the exact same FK entity ID!
    let tmp2 = TempDir::new("room-fk-cascade");
    tmp2.write("schemas/com.example.AppDb/1.json", &schema_json("CASCADE"));
    let files2 = write_files_list(&tmp2, "_files.json", &["schemas/com.example.AppDb/1.json"]);
    let req2 = make_request(tmp2.path(), &files2, "", None, None, Value::Null, None);
    let ctx2 = ProjectionsContext::from_request(req2, &default_opts(ExtractorKind::RoomSchema)).unwrap();
    let repo2 = ctx2.extract_repository().unwrap();
    let ext_cascade = room::emit(&ctx2, &repo2).unwrap();
    let fk_b = ext_cascade
        .entities
        .iter()
        .find(|e| e.kind == "constraint" && e.data["type"] == "foreign-key")
        .unwrap();
    assert_eq!(fk_a.id, fk_b.id, "FK ID must exclude mutable onDelete/onUpdate");
    assert_eq!(fk_b.data["onDelete"], "CASCADE");

    // Leading-zero version `014.json` fails loudly.
    let tmp_bad = TempDir::new("room-leading-zero");
    tmp_bad.write("schemas/com.example.AppDb/014.json", &schema_json("NO ACTION"));
    let files_bad = write_files_list(&tmp_bad, "_files.json", &["schemas/com.example.AppDb/014.json"]);
    let req_bad = make_request(tmp_bad.path(), &files_bad, "", None, None, Value::Null, None);
    let ctx_bad =
        ProjectionsContext::from_request(req_bad, &default_opts(ExtractorKind::RoomSchema)).unwrap();
    let repo_bad = ctx_bad.extract_repository().unwrap();
    assert!(room::emit(&ctx_bad, &repo_bad).is_err(), "014.json must fail loudly");
}

#[test]
fn manifest_launcher_only_mixed_filter_authorities_and_permission_owners() {
    let tmp = TempDir::new("manifest");
    tmp.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <permission android:name="com.example.PERM_ADMIN" android:protectionLevel="signature" />
    <application android:name=".App" android:permission="com.example.APP_PERM">
        <meta-data android:name="secret_key" android:value="SUPER_SECRET_TOKEN_VALUE" />
        <activity android:name=".PureLauncher" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name=".MixedFilterActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.LAUNCHER" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" android:host="example.com" android:port="8443" android:pathPrefix="/open" />
            </intent-filter>
        </activity>
        <activity android:name=".MultiFilterActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.BROWSABLE" />
            </intent-filter>
        </activity>
        <activity-alias android:name=".LauncherAlias" android:targetActivity=".PureLauncher" android:exported="true" />
        <receiver android:name=".MissingExported">
            <intent-filter>
                <action android:name="com.example.PING" />
            </intent-filter>
        </receiver>
    </application>
</manifest>"#,
    );
    let files_json = write_files_list(&tmp, "_files.json", &["app/src/main/AndroidManifest.xml"]);
    let req = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    let ctx = ProjectionsContext::from_request(req, &default_opts(ExtractorKind::Manifest)).unwrap();
    let repo = ctx.extract_repository().unwrap();
    let ext = manifest::emit(&ctx, &repo).unwrap();
    ext.validate_envelope().unwrap();

    // Clean-room hygiene: `<meta-data android:value>` MUST NOT appear anywhere!
    let json_str = String::from_utf8(ext.to_escaped_json_bytes().unwrap()).unwrap();
    assert!(!json_str.contains("SUPER_SECRET_TOKEN_VALUE"));

    let find_comp = |name: &str| {
        ext.entities
            .iter()
            .find(|e| e.kind == "android-component" && e.label == name)
            .unwrap()
    };
    assert_eq!(find_comp(".PureLauncher").data["isLauncherOnly"], true);
    assert_eq!(find_comp(".MixedFilterActivity").data["isLauncherOnly"], false);
    assert_eq!(find_comp(".MultiFilterActivity").data["isLauncherOnly"], false);
    assert_eq!(find_comp(".MissingExported").data["exported"], Value::Null);
    assert_eq!(
        find_comp(".MissingExported").data["exportedResolution"],
        "missing-required-api31"
    );

    // Paired authority preserved on intent-filter entity.
    let mixed_if = ext
        .entities
        .iter()
        .find(|e| e.kind == "intent-filter" && e.label.starts_with(".MixedFilterActivity"))
        .unwrap();
    assert_eq!(
        mixed_if.data["authorities"],
        json!([{"host": "example.com", "port": "8443"}])
    );

    // Permission owner preserves `declared: true` (and honestly records missing `protectionLevel` limitation
    // until `analysis::manifest::xml` exposes it); application owner preserves `permission`.
    let perm_owner = ext
        .entities
        .iter()
        .find(|e| e.kind == "android-permission" && e.label == "com.example.PERM_ADMIN")
        .unwrap();
    assert_eq!(perm_owner.data["declared"], true);
    assert!(
        ext.metadata
            .get("limitations")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty()),
        "missing protectionLevel must be surfaced honestly in metadata.limitations"
    );
    let app_owner = ext
        .entities
        .iter()
        .find(|e| e.kind == "android-application")
        .unwrap();
    assert_eq!(app_owner.data["permission"], "com.example.APP_PERM");

    // `aliases-activity` edge emitted.
    assert!(ext.relationships.iter().any(|r| r.kind == "aliases-activity"));
}

#[test]
fn di_strict_view_valid_dagger_and_fail_loud_on_koin_multi_exposure() {
    // 1. Valid Hilt/Dagger subset: @Provides (factory impl node), @Binds (aliases), @Reusable (omits lifetime).
    let tmp = TempDir::new("di-valid");
    tmp.write(
        "app/src/main/kotlin/com/example/AppModule.kt",
        r#"
package com.example
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.Reusable
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

interface Repo
interface Helper
class RealRepo : Repo
class RealHelper : Helper
class Cache(val helper: Helper)

@Module
@InstallIn(SingletonComponent::class)
object AppModule {
    @Provides
    @Singleton
    fun provideHelper(): Helper = RealHelper()

    @Provides
    @Reusable
    fun provideCache(helper: Helper): Cache = Cache(helper)
}

@Module
@InstallIn(SingletonComponent::class)
abstract class BindModule {
    @Binds
    abstract fun bindRepo(impl: RealRepo): Repo
}
"#,
    );
    let files_json = write_files_list(&tmp, "_files.json", &["app/src/main/kotlin/com/example/AppModule.kt"]);
    let req = make_request(tmp.path(), &files_json, "", None, None, Value::Null, None);
    let ctx = ProjectionsContext::from_request(req, &default_opts(ExtractorKind::Di)).unwrap();
    let repo = ctx.extract_repository().unwrap();
    let ext = di::emit(&ctx, &repo, ExtractorView::Di).expect("valid Dagger subset passes");
    ext.validate_envelope().unwrap();
    assert_eq!(ext.schema, "architecture/v0");
    assert_eq!(ext.vocabularies, vec!["dependency-injection/v0"]);

    // `@Binds` emits `aliases` edge from registration -> service.
    assert!(ext.relationships.iter().any(|r| r.kind == "aliases"));
    // `@Provides` emits `registrationKind: "factory"` + `factory` field (NOT `"type"`!)
    let provides_reg = ext
        .entities
        .iter()
        .find(|e| e.kind == "registration" && e.data.get("scope").and_then(Value::as_str) == Some("Reusable"))
        .expect("@Reusable registration present");
    assert_eq!(provides_reg.data["registrationKind"], "factory");
    assert!(provides_reg.data.get("factory").is_some());
    assert!(provides_reg.data.get("lifetime").is_none());
    assert_eq!(provides_reg.data["component"], "SingletonComponent");
    // `@Provides` parameter dependency attaches strictly to `implementation`, NEVER `registration`,
    // and `implementation.data.type` is NOT fabricated as `"provider_method"`.
    let dep_edges: Vec<_> = ext
        .relationships
        .iter()
        .filter(|r| r.kind == "dependsOn")
        .collect();
    assert!(!dep_edges.is_empty());
    for edge in dep_edges {
        let from_ent = ext.entities.iter().find(|e| e.id == edge.from).unwrap();
        assert_eq!(from_ent.kind, "implementation");
        assert!(from_ent.data.get("type").is_none());
    }

    // 2. Koin multi-service exposure (`bind`/`binds`) MUST FAIL LOUDLY in BOTH strict AND exploration!
    let tmp_koin = TempDir::new("di-koin");
    tmp_koin.write(
        "app/src/main/kotlin/com/example/KoinMod.kt",
        r#"
package com.example
import org.koin.dsl.binds
import org.koin.dsl.module

interface Logger
interface Control
class ToggleLogger : Logger, Control

val koinMod = module {
    single { ToggleLogger() }.binds(arrayOf(Logger::class, Control::class))
}
"#,
    );
    let koin_files = write_files_list(&tmp_koin, "_files.json", &["app/src/main/kotlin/com/example/KoinMod.kt"]);
    for mode in ["strict", "exploration"] {
        let req_k = make_request(
            tmp_koin.path(),
            &koin_files,
            "",
            None,
            None,
            json!({"completeness": mode}),
            None,
        );
        let ctx_k = ProjectionsContext::from_request(req_k, &default_opts(ExtractorKind::Di)).unwrap();
        let repo_k = ctx_k.extract_repository().unwrap();
        let err = di::emit(&ctx_k, &repo_k, ExtractorView::Di)
            .expect_err("Koin multi-exposure must fail loudly in both modes");
        assert!(err.summary.contains("multi-service exposure"));
        assert_eq!(
            err.first.as_deref().and_then(|d| d.code.as_deref()),
            Some("MULTI_SERVICE_EXPOSURE")
        );
    }

    // 2b. Remaining Koin single / factory (`koin_factory`) bindings MUST fail loudly with
    //     `UNSUPPORTED_DI_FAMILY` under `ExtractorView::Di` (closing the `koin_factory` loophole).
    for (name, body) in [
        ("KoinSingle", "single { ToggleLogger() }"),
        ("KoinFactory", "factory { ToggleLogger() }"),
    ] {
        let tmp_kf = TempDir::new(&format!("di-koin-{name}"));
        tmp_kf.write(
            "app/src/main/kotlin/com/example/KoinOnly.kt",
            &format!(
                r#"
package com.example
import org.koin.dsl.module

class ToggleLogger

val koinOnly = module {{
    {body}
}}
"#
            ),
        );
        let kf_files =
            write_files_list(&tmp_kf, "_files.json", &["app/src/main/kotlin/com/example/KoinOnly.kt"]);
        for mode in ["strict", "exploration"] {
            let req_kf = make_request(
                tmp_kf.path(),
                &kf_files,
                "",
                None,
                None,
                json!({"completeness": mode}),
                None,
            );
            let ctx_kf =
                ProjectionsContext::from_request(req_kf, &default_opts(ExtractorKind::Di)).unwrap();
            let repo_kf = ctx_kf.extract_repository().unwrap();
            let err = di::emit(&ctx_kf, &repo_kf, ExtractorView::Di)
                .expect_err("Koin single/factory must be rejected by strict android-di");
            assert_eq!(
                err.first.as_deref().and_then(|d| d.code.as_deref()),
                Some("UNSUPPORTED_DI_FAMILY"),
                "expected UNSUPPORTED_DI_FAMILY for {name} ({mode}), got: {}",
                err.summary
            );
        }
    }

    // 3. `--view graph` emits lossless unified graph for Koin multi-exposure!
    let req_g = make_request(
        tmp_koin.path(),
        &koin_files,
        "",
        None,
        None,
        json!({"completeness": "exploration"}),
        None,
    );
    let ctx_g = ProjectionsContext::from_request(req_g, &default_opts(ExtractorKind::Di)).unwrap();
    let repo_g = ctx_g.extract_repository().unwrap();
    let graph_ext = di::emit(&ctx_g, &repo_g, ExtractorView::Graph).expect("graph view succeeds");
    graph_ext.validate_envelope().unwrap();
    assert_eq!(graph_ext.schema, "graph/v0");
    assert!(!graph_ext.entities.is_empty());
    assert!(graph_ext.relationships.iter().filter(|r| r.kind == "exposes").count() >= 3);
    // Discovery graph preserves internal `knowledge` on entities.
    assert!(graph_ext.entities.iter().all(|e| e.data.contains_key("knowledge")));
}

#[test]
fn codex_turn1_nested_project_and_invalid_utf8_manifest_fail_loudly() {
    // 1. Nested project `mobile` must analyze `mobile/settings.gradle.kts`, NOT root!
    let tmp = TempDir::new("nested-project");
    tmp.write("settings.gradle.kts", "rootProject.name = \"wrong\"\ninclude(\":wrong\")\n");
    tmp.write("wrong/build.gradle.kts", "");
    tmp.write("mobile/settings.gradle.kts", "rootProject.name = \"right\"\ninclude(\":app\")\n");
    tmp.write("mobile/app/build.gradle.kts", "plugins { id(\"application\") }\n");
    let files_json = write_files_list(
        &tmp,
        "_files.json",
        &[
            "settings.gradle.kts",
            "wrong/build.gradle.kts",
            "mobile/settings.gradle.kts",
            "mobile/app/build.gradle.kts",
        ],
    );
    let req = make_request(
        tmp.path(),
        &files_json,
        "mobile",
        None,
        None,
        json!({"completeness": "strict"}),
        None,
    );
    let ctx = ProjectionsContext::from_request(req, &default_opts(ExtractorKind::Modules)).unwrap();
    let repo = ctx.extract_repository().unwrap();
    let ext = gradle::emit(&ctx, &repo).unwrap();
    let labels: Vec<&str> = ext.entities.iter().map(|e| e.label.as_str()).collect();
    assert_eq!(labels, vec![":", ":app"]);
    // JVM `application` plugin must NOT be misclassified as `android-app`.
    let app = ext.entities.iter().find(|e| e.label == ":app").unwrap();
    assert_eq!(app.data["pluginKind"], "jvm-library");
    assert_eq!(app.data["path"], "app");

    // 2. Invalid UTF-8 AndroidManifest.xml fails loudly instead of returning false absence!
    let bad_tmp = TempDir::new("bad-utf8-manifest");
    let bad_path = bad_tmp.path().join("app/src/main/AndroidManifest.xml");
    fs::create_dir_all(bad_path.parent().unwrap()).unwrap();
    fs::write(&bad_path, [0xFF, 0xFE, 0x80]).unwrap();
    let bad_files = write_files_list(&bad_tmp, "_files.json", &["app/src/main/AndroidManifest.xml"]);
    let bad_req = make_request(bad_tmp.path(), &bad_files, "", None, None, Value::Null, None);
    let bad_ctx =
        ProjectionsContext::from_request(bad_req, &default_opts(ExtractorKind::Manifest)).unwrap();
    let bad_repo = bad_ctx.extract_repository().unwrap();
    assert!(
        manifest::emit(&bad_ctx, &bad_repo).is_err(),
        "invalid UTF-8 manifest must fail loudly, not emit empty/absent"
    );
}

#[test]
fn codex_turn1_scope_brackets_and_covering_glob() {
    let tmp = TempDir::new("scope-literals");
    tmp.write("dir[a]/settings.gradle.kts", "include(\":app\")\n");
    tmp.write("dir[a]/app/build.gradle.kts", "");
    tmp.write("dira/settings.gradle.kts", "include(\":wrong\")\n");
    tmp.write("dira/wrong/build.gradle.kts", "");
    let files_json = write_files_list(
        &tmp,
        "_files.json",
        &[
            "dir[a]/settings.gradle.kts",
            "dir[a]/app/build.gradle.kts",
            "dira/settings.gradle.kts",
            "dira/wrong/build.gradle.kts",
        ],
    );
    let req = make_request(
        tmp.path(),
        &files_json,
        "",
        Some(vec!["dir[a]"]),
        Some(vec!["schemas/**"]),
        json!({"completeness": "strict"}),
        None,
    );
    let ctx = ProjectionsContext::from_request(req, &default_opts(ExtractorKind::Modules)).unwrap();
    // `schemas/**` covers directory anchor `schemas`.
    assert!(ctx.is_within_scope_or_declared(&RepoPath::new_non_empty("schemas").unwrap()));
    // Literal `dir[a]` matches `dir[a]/...` and MUST NOT match `dira/...` as a character class!
    let repo = ctx.extract_repository().unwrap();
    assert!(repo.intrinsics.iter().any(|f| f.path.as_str() == "dir[a]/settings.gradle.kts"));
    assert!(repo.intrinsics.iter().all(|f| !f.path.as_str().starts_with("dira/")));
}

#[test]
fn codex_turn1_room_fk_tuple_encoding_aliases_and_deferrable() {
    // Bijective tuple encoding: `["a,b","c"]` != `["a","b,c"]`.
    assert_ne!(
        room::encode_column_tuple(&["a,b".into(), "c".into()]),
        room::encode_column_tuple(&["a".into(), "b,c".into()])
    );

    // Non-boolean `multiHistory: "true"` must fail loudly.
    let tmp = TempDir::new("room-bad-cfg");
    let schema = json!({
        "formatVersion": 1,
        "database": {
            "version": 1,
            "identityHash": "h1",
            "entities": [
                {
                    "tableName": "t",
                    "createSql": "CREATE TABLE `t` (`a` INTEGER NOT NULL, PRIMARY KEY(`a`))",
                    "fields": [{"fieldPath": "a", "columnName": "a", "affinity": "INTEGER", "notNull": true}],
                    "primaryKey": {"autoGenerate": false, "columnNames": ["a"]},
                    "indices": [{"name": "idx_rep", "unique": false, "columnNames": ["a", "a"], "orders": [], "createSql": "CREATE INDEX `idx_rep` ON `t` (`a`, `a`)"}],
                    "foreignKeys": [{"table": "t", "onDelete": "CASCADE", "onUpdate": "NO ACTION", "columns": ["a"], "referencedColumns": ["a"]}]
                }
            ],
            "views": [],
            "setupQueries": []
        }
    })
    .to_string();
    tmp.write("schemas/com.example.Db/1.json", &schema);
    tmp.write("other/com.example.Db/1.json", &schema);
    let files = write_files_list(
        &tmp,
        "_files.json",
        &["schemas/com.example.Db/1.json", "other/com.example.Db/1.json"],
    );

    let bad_multi = make_request(
        tmp.path(),
        &files,
        "",
        None,
        None,
        json!({"multiHistory": "true"}),
        None,
    );
    let ctx_bm =
        ProjectionsContext::from_request(bad_multi, &default_opts(ExtractorKind::RoomSchema)).unwrap();
    let repo_bm = ctx_bm.extract_repository().unwrap();
    assert!(room::emit(&ctx_bm, &repo_bm).is_err());

    // Ambiguous FQN-only alias across two histories sharing `com.example.Db` must fail loudly.
    let amb_alias = make_request(
        tmp.path(),
        &files,
        "",
        None,
        None,
        json!({"historyAliases": {"com.example.Db": "main"}}),
        None,
    );
    let ctx_aa =
        ProjectionsContext::from_request(amb_alias, &default_opts(ExtractorKind::RoomSchema)).unwrap();
    let repo_aa = ctx_aa.extract_repository().unwrap();
    let err = room::emit(&ctx_aa, &repo_aa).expect_err("ambiguous FQN-only alias must fail");
    assert!(err.summary.contains("duplicate resolved Room history label prefix"));

    // Valid distinct aliases succeed, deduplicate repeated index `constrains` edges, and emit `deferrable`.
    let good_alias = make_request(
        tmp.path(),
        &files,
        "",
        None,
        None,
        json!({"historyAliases": {"schemas/com.example.Db": "primary", "other/com.example.Db": "secondary"}}),
        None,
    );
    let ctx_ga =
        ProjectionsContext::from_request(good_alias, &default_opts(ExtractorKind::RoomSchema)).unwrap();
    let repo_ga = ctx_ga.extract_repository().unwrap();
    let ext = room::emit(&ctx_ga, &repo_ga).expect("distinct aliases succeed");
    ext.validate_envelope().unwrap();
    let fk = ext
        .entities
        .iter()
        .find(|e| e.kind == "constraint" && e.data["type"] == "foreign-key")
        .unwrap();
    assert!(fk.data.contains_key("deferrable"));
}

#[test]
fn codex_turn1_manifest_multi_uses_permission_and_di_multi_component_reject() {
    // 1. `<uses-permission>` + `<uses-permission-sdk-23>` must NOT overwrite each other, and
    //    symbolic permissions must be tagged `symbolic: true` + `confidence: "inferred"`.
    let tmp = TempDir::new("manifest-perms");
    tmp.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission-sdk-23 android:name="android.permission.CAMERA" android:maxSdkVersion="30" />
    <application>
        <service android:name=".SymSvc" android:exported="true" android:permission="${applicationId}.PERM" />
    </application>
</manifest>"#,
    );
    let files = write_files_list(&tmp, "_files.json", &["app/src/main/AndroidManifest.xml"]);
    let req = make_request(tmp.path(), &files, "", None, None, Value::Null, None);
    let ctx = ProjectionsContext::from_request(req, &default_opts(ExtractorKind::Manifest)).unwrap();
    let repo = ctx.extract_repository().unwrap();
    let ext = manifest::emit(&ctx, &repo).unwrap();
    ext.validate_envelope().unwrap();
    assert_eq!(
        ext.relationships.iter().filter(|r| r.kind == "uses-permission").count(),
        2
    );
    let sym_perm = ext
        .entities
        .iter()
        .find(|e| e.kind == "android-permission" && e.label.contains("${applicationId}"))
        .unwrap();
    assert_eq!(sym_perm.data["symbolic"], true);
    assert_eq!(sym_perm.confidence, Some("inferred"));

    // 2. Multi-component `@InstallIn(A::class, B::class)` must fail loudly in `--view di`.
    let di_tmp = TempDir::new("di-multi-comp");
    di_tmp.write(
        "app/src/main/kotlin/com/example/Multi.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import dagger.hilt.android.components.ActivityRetainedComponent

interface Foo
class RealFoo : Foo

@Module
@InstallIn(SingletonComponent::class, ActivityRetainedComponent::class)
object MultiMod {
    @Provides fun provideFoo(): Foo = RealFoo()
}
"#,
    );
    let di_files = write_files_list(&di_tmp, "_files.json", &["app/src/main/kotlin/com/example/Multi.kt"]);
    let di_req = make_request(di_tmp.path(), &di_files, "", None, None, Value::Null, None);
    let di_ctx = ProjectionsContext::from_request(di_req, &default_opts(ExtractorKind::Di)).unwrap();
    let di_repo = di_ctx.extract_repository().unwrap();
    let err = di::emit(&di_ctx, &di_repo, ExtractorView::Di)
        .expect_err("multi-component module must fail loudly");
    assert!(err.summary.contains("multi-component"));

    // 3. Unresolved `@Provides` parameter dependency must fail loudly in `--view di` with exact code.
    let unres_tmp = TempDir::new("di-unres-req");
    unres_tmp.write(
        "app/src/main/kotlin/com/example/Unres.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

interface Bar
class RealBar : Bar

@Module
@InstallIn(SingletonComponent::class)
object UnresMod {
    @Provides fun provideBar(unknown: TotallyMissingType): Bar = RealBar()
}
"#,
    );
    let unres_files =
        write_files_list(&unres_tmp, "_files.json", &["app/src/main/kotlin/com/example/Unres.kt"]);
    let unres_req = make_request(unres_tmp.path(), &unres_files, "", None, None, Value::Null, None);
    let unres_ctx =
        ProjectionsContext::from_request(unres_req, &default_opts(ExtractorKind::Di)).unwrap();
    let unres_repo = unres_ctx.extract_repository().unwrap();
    assert!(!unres_repo.intrinsics.is_empty());
    let err = di::emit(&unres_ctx, &unres_repo, ExtractorView::Di)
        .expect_err("unresolved dependency must fail loudly");
    assert_eq!(
        err.first.as_deref().and_then(|d| d.code.as_deref()),
        Some("UNRESOLVED_REQUEST"),
        "unexpected failure: {}",
        err.summary
    );

    // 4. Undeclared exposed return type (`Cache` not declared/imported) MUST fail loudly in `--view di`.
    let unres_svc_tmp = TempDir::new("di-unres-svc");
    unres_svc_tmp.write(
        "app/src/main/kotlin/com/example/UnresSvc.kt",
        r#"
package com.example
import dagger.Module
import dagger.Provides
import dagger.Reusable
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@Module
@InstallIn(SingletonComponent::class)
object UnresSvcMod {
    @Provides @Reusable fun provideCache(): Cache = Cache()
}
"#,
    );
    let unres_svc_files = write_files_list(
        &unres_svc_tmp,
        "_files.json",
        &["app/src/main/kotlin/com/example/UnresSvc.kt"],
    );
    let unres_svc_req =
        make_request(unres_svc_tmp.path(), &unres_svc_files, "", None, None, Value::Null, None);
    let unres_svc_ctx =
        ProjectionsContext::from_request(unres_svc_req, &default_opts(ExtractorKind::Di)).unwrap();
    let unres_svc_repo = unres_svc_ctx.extract_repository().unwrap();
    let svc_err = di::emit(&unres_svc_ctx, &unres_svc_repo, ExtractorView::Di)
        .expect_err("undeclared exposed return type must fail loudly");
    assert_eq!(
        svc_err.first.as_deref().and_then(|d| d.code.as_deref()),
        Some("UNRESOLVED_EXPOSED_SERVICE"),
        "unexpected failure: {}",
        svc_err.summary
    );
}

#[test]
fn codex_turn2_partial_syntax_errors_room_existing_empty_dir_and_manifest_symbolics() {
    // 1. Recoverable tree-sitter syntax error in Gradle fails strict & marks exploration partial.
    let g_tmp = TempDir::new("gradle-partial");
    g_tmp.write("settings.gradle.kts", "include(\":app\")\n");
    g_tmp.write("app/build.gradle.kts", "dependencies {\n    implementation(\n}\n");
    let g_files = write_files_list(
        &g_tmp,
        "_files.json",
        &["settings.gradle.kts", "app/build.gradle.kts"],
    );
    let g_strict = ProjectionsContext::from_request(
        make_request(g_tmp.path(), &g_files, "", None, None, json!({"completeness": "strict"}), None),
        &default_opts(ExtractorKind::Modules),
    )
    .unwrap();
    let g_repo = g_strict.extract_repository().unwrap();
    let g_strict_err = gradle::emit(&g_strict, &g_repo)
        .expect_err("partial syntax error must fail strict");
    let first_msg = g_strict_err
        .first
        .as_deref()
        .map(|d| d.message.as_str())
        .unwrap_or("");
    assert!(
        matches!(first_msg, "syntax_error_node" | "syntax_missing_node"),
        "expected tree-sitter syntax diagnostic, got: {first_msg} (summary: {})",
        g_strict_err.summary
    );

    let g_expl = ProjectionsContext::from_request(
        make_request(g_tmp.path(), &g_files, "", None, None, json!({"completeness": "exploration"}), None),
        &default_opts(ExtractorKind::Modules),
    )
    .unwrap();
    let g_expl_ext = gradle::emit(&g_expl, &g_repo).unwrap();
    assert_eq!(g_expl_ext.metadata["coverage"], "partial");
    assert!(
        g_expl_ext.metadata["unresolved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| matches!(
                u.get("reason").and_then(Value::as_str),
                Some("syntax_error_node" | "syntax_missing_node")
            )),
        "exploration metadata.unresolved must preserve syntax diagnostic"
    );

    // 2. Existing empty Room schema directory must be `present` (NOT `absent` with missingInputs!).
    //    Non-numeric malformed `notes.json` inside schema dir must NOT become fatal error.
    let r_tmp = TempDir::new("room-existing-empty");
    r_tmp.write("settings.gradle.kts", "include(\":app\")\n");
    r_tmp.write(
        "app/build.gradle.kts",
        "room {\n    schemaDirectory(\"$projectDir/schemas\")\n}\n",
    );
    r_tmp.write("app/schemas/com.example.Db/notes.json", "{not valid json");
    let r_files = write_files_list(
        &r_tmp,
        "_files.json",
        &[
            "settings.gradle.kts",
            "app/build.gradle.kts",
            "app/schemas/com.example.Db/notes.json",
        ],
    );
    let r_ctx = ProjectionsContext::from_request(
        make_request(r_tmp.path(), &r_files, "", None, None, Value::Null, None),
        &default_opts(ExtractorKind::RoomSchema),
    )
    .unwrap();
    let r_repo = r_ctx.extract_repository().unwrap();
    let r_ext = room::emit(&r_ctx, &r_repo).expect("non-numeric notes.json must not fail Room");
    assert_eq!(r_ext.presence, Presence::Present);
    assert!(r_ext.missing_inputs.is_empty());
    assert!(
        r_ext.metadata["unresolved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u.get("code").and_then(Value::as_str) == Some("NON_NUMERIC_IN_HISTORY_DIR")),
        "Room must preserve NON_NUMERIC_IN_HISTORY_DIR when zero valid snapshots exist"
    );

    // 3. Literal scope `dir[a]` with NO `declaredScope` must NOT compile as glob or match `dira`.
    let s_tmp = TempDir::new("scope-no-declared");
    s_tmp.write("dir[a]/settings.gradle.kts", "include(\":ok\")\n");
    s_tmp.write("dira/settings.gradle.kts", "include(\":bad\")\n");
    let s_files = write_files_list(
        &s_tmp,
        "_files.json",
        &["dir[a]/settings.gradle.kts", "dira/settings.gradle.kts"],
    );
    let s_ctx = ProjectionsContext::from_request(
        make_request(s_tmp.path(), &s_files, "", Some(vec!["dir[a]"]), None, Value::Null, None),
        &default_opts(ExtractorKind::Modules),
    )
    .unwrap();
    assert!(!s_ctx.is_within_scope_or_declared(&RepoPath::new_non_empty("dira/settings.gradle.kts").unwrap()));
    assert!(s_ctx.is_within_scope_or_declared(&RepoPath::new_non_empty("dir[a]/settings.gradle.kts").unwrap()));

    // 4. Covering globs `*/schemas/**` cover `app/schemas`, and `schemas/*` covers `schemas`.
    let c_ctx = ProjectionsContext::from_request(
        make_request(
            s_tmp.path(),
            &s_files,
            "",
            None,
            Some(vec!["*/schemas/**", "alt/*"]),
            Value::Null,
            None,
        ),
        &default_opts(ExtractorKind::RoomSchema),
    )
    .unwrap();
    assert!(c_ctx.is_within_scope_or_declared(&RepoPath::new_non_empty("app/schemas").unwrap()));
    assert!(c_ctx.is_within_scope_or_declared(&RepoPath::new_non_empty("alt").unwrap()));

    // 5. Malformed non-object `inputs` must fail loudly (never default silently).
    let bad_inputs = make_request(
        s_tmp.path(),
        &s_files,
        "",
        None,
        None,
        json!("not-an-object"),
        None,
    );
    assert!(ProjectionsContext::from_request(bad_inputs, &default_opts(ExtractorKind::Modules)).is_err());

    // 6. Manifest `?attr/permission` is symbolic (`inferred`) and `uses-permission` ID is stable
    //    across unrelated insertions.
    let m1 = TempDir::new("manifest-sym-1");
    m1.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <application>
        <service android:name=".S" android:exported="true" android:permission="?attr/myPerm" />
    </application>
</manifest>"#,
    );
    let m1_files = write_files_list(&m1, "_files.json", &["app/src/main/AndroidManifest.xml"]);
    let m1_ctx = ProjectionsContext::from_request(
        make_request(m1.path(), &m1_files, "", None, None, Value::Null, None),
        &default_opts(ExtractorKind::Manifest),
    )
    .unwrap();
    let m1_ext = manifest::emit(&m1_ctx, &m1_ctx.extract_repository().unwrap()).unwrap();
    let attr_perm = m1_ext
        .entities
        .iter()
        .find(|e| e.kind == "android-permission" && e.label == "?attr/myPerm")
        .unwrap();
    assert_eq!(attr_perm.data["symbolic"], true);
    assert_eq!(attr_perm.confidence, Some("inferred"));
    let inet_id_1 = m1_ext
        .relationships
        .iter()
        .find(|r| r.kind == "uses-permission")
        .unwrap()
        .id
        .clone();

    let m2 = TempDir::new("manifest-sym-2");
    m2.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application>
        <service android:name=".S" android:exported="true" android:permission="?attr/myPerm" />
    </application>
</manifest>"#,
    );
    let m2_files = write_files_list(&m2, "_files.json", &["app/src/main/AndroidManifest.xml"]);
    let m2_ctx = ProjectionsContext::from_request(
        make_request(m2.path(), &m2_files, "", None, None, Value::Null, None),
        &default_opts(ExtractorKind::Manifest),
    )
    .unwrap();
    let m2_ext = manifest::emit(&m2_ctx, &m2_ctx.extract_repository().unwrap()).unwrap();
    let inet_id_2 = m2_ext
        .relationships
        .iter()
        .find(|r| r.kind == "uses-permission" && r.to.contains("INTERNET"))
        .unwrap()
        .id
        .clone();
    assert_eq!(inet_id_1, inet_id_2, "uses-permission ID must stay stable when unrelated perm is inserted");
}

#[test]
fn codex_turn3_gradle_unresolved_build_script_and_koin_structured_scope() {
    // 1. Explicit `.dcl` buildFileName override (`build_script_state: "unresolved"`) must FAIL
    //    `strict` mode with `UNRESOLVED_BUILD_SCRIPT` and mark `exploration` coverage partial!
    let dcl_tmp = TempDir::new("gradle-dcl");
    dcl_tmp.write(
        "settings.gradle.kts",
        r#"
include(":core", ":feature")
project(":core").buildFileName = "build.gradle.dcl"
"#,
    );
    dcl_tmp.write("core/build.gradle.dcl", "");
    dcl_tmp.write("feature/build.gradle.kts", "");
    let dcl_files = write_files_list(
        &dcl_tmp,
        "_files.json",
        &[
            "settings.gradle.kts",
            "core/build.gradle.dcl",
            "feature/build.gradle.kts",
        ],
    );
    let dcl_strict = ProjectionsContext::from_request(
        make_request(
            dcl_tmp.path(),
            &dcl_files,
            "",
            None,
            None,
            json!({"completeness": "strict"}),
            None,
        ),
        &default_opts(ExtractorKind::Modules),
    )
    .unwrap();
    let dcl_repo = dcl_strict.extract_repository().unwrap();
    let dcl_err = gradle::emit(&dcl_strict, &dcl_repo)
        .expect_err("unresolved build_script_state must fail strict Gradle extraction");
    assert_eq!(
        dcl_err.first.as_deref().and_then(|d| d.code.as_deref()),
        Some("UNRESOLVED_BUILD_SCRIPT"),
        "unexpected error: {}",
        dcl_err.summary
    );

    let dcl_expl = ProjectionsContext::from_request(
        make_request(
            dcl_tmp.path(),
            &dcl_files,
            "",
            None,
            None,
            json!({"completeness": "exploration"}),
            None,
        ),
        &default_opts(ExtractorKind::Modules),
    )
    .unwrap();
    let dcl_expl_ext = gradle::emit(&dcl_expl, &dcl_repo).unwrap();
    assert_eq!(dcl_expl_ext.metadata["coverage"], "partial");

    // 2. Koin discovery graph must preserve structured `KoinScope::Qualified { qualifier }`
    //    (distinguishing `account` vs `session`) and structured `KoinRegistryKey` components!
    let k_tmp = TempDir::new("koin-structured-scope");
    k_tmp.write(
        "app/src/main/kotlin/com/example/Scopes.kt",
        r#"
package com.example
import org.koin.core.qualifier.named
import org.koin.dsl.module

class Foo

val scopedMod = module {
    scope(named("account")) {
        scoped { Foo() }
    }
    scope(named("session")) {
        scoped { Foo() }
    }
}
"#,
    );
    let k_files = write_files_list(
        &k_tmp,
        "_files.json",
        &["app/src/main/kotlin/com/example/Scopes.kt"],
    );
    let k_ctx = ProjectionsContext::from_request(
        make_request(
            k_tmp.path(),
            &k_files,
            "",
            None,
            None,
            json!({"completeness": "exploration"}),
            None,
        ),
        &default_opts(ExtractorKind::Di),
    )
    .unwrap();
    let k_repo = k_ctx.extract_repository().unwrap();
    let k_ext = di::emit(&k_ctx, &k_repo, ExtractorView::Graph).unwrap();
    k_ext.validate_envelope().unwrap();

    let reg_scopes: Vec<String> = k_ext
        .entities
        .iter()
        .filter(|e| e.kind == "di_registration")
        .filter_map(|e| e.data.get("koinScope").map(|v| v.to_string()))
        .collect();
    assert_eq!(reg_scopes.len(), 2, "expected 2 scoped registrations: {reg_scopes:?}");
    assert_ne!(
        reg_scopes[0], reg_scopes[1],
        "distinct named scopes (account vs session) must not collapse to identical string 'qualified'"
    );
    assert!(reg_scopes.iter().any(|s| s.contains("account")));
    assert!(reg_scopes.iter().any(|s| s.contains("session")));
}

#[test]
fn gradle_strict_rejects_intrinsic_warnings_and_computed_includes() {
    let tmp = TempDir::new("gradle-intrinsic-strict");
    tmp.write("settings.gradle.kts", "include(\":app\", \":core\")\nlistOf(\":extra\").forEach { include(it) }\n");
    tmp.write("app/build.gradle.kts", "dependencies { implementation(project(\":core\")) }\n");
    tmp.write("core/build.gradle.kts", "");
    let files = write_files_list(&tmp, "_files.json", &["settings.gradle.kts", "app/build.gradle.kts", "core/build.gradle.kts"]);
    let ctx_for = |mode| ProjectionsContext::from_request(make_request(tmp.path(), &files, "", None, None, json!({"completeness": mode}), None), &default_opts(ExtractorKind::Modules)).unwrap();
    let strict_ctx = ctx_for("strict");
    let repo = strict_ctx.extract_repository().unwrap();
    assert!(gradle::emit(&strict_ctx, &repo).is_err());
    assert_eq!(gradle::emit(&ctx_for("exploration"), &repo).unwrap().metadata["coverage"], "partial");
}

#[test]
fn b6_room_pinned_empty_fails_conventional_dir_corrupt_fails_and_missing_diag_forwarded() {
    let tmp = TempDir::new("b6-room-proj");
    tmp.write("settings.gradle.kts", "include(\":app\")\n");
    tmp.write("app/build.gradle.kts", "");
    tmp.write("app/src/main/java/com/example/AppDb.kt", "package com.example\nimport androidx.room.Database\n@Database(entities=[],version=1,exportSchema=true)\nabstract class AppDb\n");
    let files = write_files_list(&tmp, "_files.json", &["settings.gradle.kts", "app/build.gradle.kts", "app/src/main/java/com/example/AppDb.kt"]);
    let ctx_for = |f: &std::path::Path, inputs| ProjectionsContext::from_request(make_request(tmp.path(), f, "", None, None, inputs, None), &default_opts(ExtractorKind::RoomSchema)).unwrap();
    let unpinned_ctx = ctx_for(&files, json!({}));
    let repo = unpinned_ctx.extract_repository().unwrap();
    let unpinned = room::emit(&unpinned_ctx, &repo).unwrap();
    assert_eq!(unpinned.presence, Presence::Present);
    assert!(unpinned.entities.is_empty());
    assert!(unpinned.metadata["unresolved"].as_array().unwrap().iter().any(|u| u["code"] == "MISSING_ROOM_SCHEMA"));
    assert!(room::emit(&ctx_for(&files, json!({"version": 1})), &repo).is_err());

    tmp.write("app/schemas/com.example.AppDb/1.json", "{ broken");
    let files_c = write_files_list(&tmp, "_files_c.json", &["settings.gradle.kts", "app/build.gradle.kts", "app/schemas/com.example.AppDb/1.json"]);
    let corrupt_ctx = ctx_for(&files_c, json!({}));
    assert!(room::emit(&corrupt_ctx, &corrupt_ctx.extract_repository().unwrap()).is_err());
}

#[test]
fn b8_manifest_duplicate_app_fails_and_source_set_uncertainty_forwarded() {
    let tmp_dup = TempDir::new("b8-dup-app");
    tmp_dup.write(
        "app/src/main/AndroidManifest.xml",
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">\
         <application><activity android:name=\".A\" android:exported=\"true\" /></application>\
         <application><receiver android:name=\".B\" android:exported=\"true\" /></application>\
         </manifest>",
    );
    let files_dup = write_files_list(&tmp_dup, "_files.json", &["app/src/main/AndroidManifest.xml"]);
    let dup_ctx = ProjectionsContext::from_request(
        make_request(tmp_dup.path(), &files_dup, "", None, None, json!({}), None),
        &default_opts(ExtractorKind::Manifest),
    )
    .unwrap();
    let repo_dup = dup_ctx.extract_repository().unwrap();
    assert!(manifest::emit(&dup_ctx, &repo_dup).is_err());

    let tmp_ss = TempDir::new("b8-ss");
    tmp_ss.write("settings.gradle.kts", "include(\":app\")\n");
    tmp_ss.write(
        "app/build.gradle.kts",
        "android { sourceSets { getByName(\"main\") { manifest.srcFile(dynPath()) } } }\n",
    );
    tmp_ss.write(
        "app/src/main/AndroidManifest.xml",
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">\
         <application><activity android:name=\".Main\" android:exported=\"true\" /></application>\
         </manifest>",
    );
    let files_ss = write_files_list(
        &tmp_ss,
        "_files.json",
        &["settings.gradle.kts", "app/build.gradle.kts", "app/src/main/AndroidManifest.xml"],
    );
    let ss_ctx = ProjectionsContext::from_request(
        make_request(tmp_ss.path(), &files_ss, "", None, None, json!({}), None),
        &default_opts(ExtractorKind::Manifest),
    )
    .unwrap();
    let repo_ss = ss_ctx.extract_repository().unwrap();
    let ext = manifest::emit(&ss_ctx, &repo_ss).unwrap();
    let unres = ext.metadata["unresolved"].as_array().unwrap();
    assert!(
        unres.iter().any(|u| u["code"] == "UNRESOLVED_SOURCE_SET_CONFIG"),
        "expected UNRESOLVED_SOURCE_SET_CONFIG in {unres:?}"
    );
}

#[test]
fn strict_gradle_rejects_unindexed_custom_settings_and_succeeds_when_configured() {
    let tmp = TempDir::new("custom-settings-strict");
    tmp.write(
        "settings.gradle.kts",
        "plugins { id(\"demo.settings\") }\ndemoSettings { includeModules(\"app\", \"core\") }\n",
    );
    tmp.write(
        "app/build.gradle.kts",
        "dependencies { implementation(project(\":core\")) }\n",
    );
    tmp.write("core/build.gradle.kts", "");
    let files = write_files_list(
        &tmp,
        "_files.json",
        &["settings.gradle.kts", "app/build.gradle.kts", "core/build.gradle.kts"],
    );

    // Unconfigured strict must fail loud on unindexed_build_scripts.
    let unconf_ctx = ProjectionsContext::from_request(
        make_request(
            tmp.path(),
            &files,
            "",
            None,
            None,
            json!({"completeness": "strict"}),
            None,
        ),
        &default_opts(ExtractorKind::Modules),
    )
    .unwrap();
    let repo_unconf = unconf_ctx.extract_repository().unwrap();
    assert!(
        gradle::emit(&unconf_ctx, &repo_unconf).is_err(),
        "strict projections must fail on unindexed_build_scripts"
    );

    // Configured via inputs.settingsIncludeCalls must pass strict and emit both modules.
    let conf_ctx = ProjectionsContext::from_request(
        make_request(
            tmp.path(),
            &files,
            "",
            None,
            None,
            json!({
                "completeness": "strict",
                "settingsIncludeCalls": ["includeModules"]
            }),
            None,
        ),
        &default_opts(ExtractorKind::Modules),
    )
    .unwrap();
    let repo_conf = conf_ctx.extract_repository().unwrap();
    let ext = gradle::emit(&conf_ctx, &repo_conf).unwrap();
    let labels: Vec<&str> = ext
        .entities
        .iter()
        .filter(|e| e.kind == "module")
        .map(|e| e.label.as_str())
        .collect();
    assert!(labels.contains(&":app") && labels.contains(&":core"), "got {labels:?}");
}

#[test]
fn android_graph_toml_change_triggers_rebuild_via_resolution_options_hash() {
    let tmp = TempDir::new("config-invalidation");
    tmp.write(
        "settings.gradle.kts",
        "plugins { id(\"demo.settings\") }\ndemoSettings { includeModules(\"app\", \"core\") }\n",
    );
    tmp.write("app/build.gradle.kts", "");
    tmp.write("core/build.gradle.kts", "");
    let db = tmp.path().join("idx.db");

    let s1 = crate::indexer::run_index(&crate::types::IndexOptions {
        repo_root: tmp.path().to_path_buf(),
        db_path: Some(db.clone()),
        full: false,
        gradle_settings: Default::default(),
    })
    .unwrap();
    assert!(!s1.was_noop);
    let mods1 = s1
        .node_counts_by_domain
        .get(&analysis::contracts::DomainKind::Gradle)
        .copied()
        .unwrap_or(0);

    // Adding .android-graph.toml changes resolution_options_hash and discovers both modules.
    tmp.write(
        ".android-graph.toml",
        "[gradle.settings]\ninclude_calls = [\"includeModules\"]\n",
    );
    let s2 = crate::indexer::run_index(&crate::types::IndexOptions {
        repo_root: tmp.path().to_path_buf(),
        db_path: Some(db),
        full: false,
        gradle_settings: Default::default(),
    })
    .unwrap();
    assert!(!s2.was_noop, "config change must invalidate snapshot");
    let mods2 = s2
        .node_counts_by_domain
        .get(&analysis::contracts::DomainKind::Gradle)
        .copied()
        .unwrap_or(0);
    assert!(mods2 > mods1, "expected more gradle nodes after config: {mods2} vs {mods1}");
}

#[test]
fn projections_loads_repo_config_in_standalone_and_stdin_modes_and_surfaces_assumptions() {
    let tmp = TempDir::new("proj-repo-config");
    tmp.write(
        ".android-graph.toml",
        r#"
[gradle.dependencies]
external_helpers = ["extLib"]

[manifest]
placeholders = { applicationId = "com.example.app" }
"#,
    );
    tmp.write("settings.gradle.kts", "include(\":app\")\n");
    tmp.write(
        "app/build.gradle.kts",
        "dependencies { implementation(extLib(\"junit\")) }\n",
    );
    tmp.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application>
    <provider android:name="androidx.core.content.FileProvider"
      android:authorities="${applicationId}.provider"
      android:exported="false" />
  </application>
</manifest>"#,
    );

    // 1. Standalone strict Gradle modules passes with Tier-B external_helpers and surfaces assumptions.
    let g_opts = crate::types::ProjectionsEmitOptions {
        extractor: crate::types::ExtractorKind::Modules,
        view: None,
        contract: 1,
        completeness: Some("strict".to_string()),
        projections_stdin: false,
        repo_root: Some(tmp.path().to_path_buf()),
        out_path: None,
        gradle_settings: Default::default(),
    };
    let g_ctx = ProjectionsContext::from_standalone_repo(&g_opts).unwrap();
    let g_repo = g_ctx.extract_repository().unwrap();
    let g_out = crate::projections::gradle::emit(&g_ctx, &g_repo).unwrap();
    assert!(
        g_out.metadata.get("unresolved").is_none(),
        "expected strict gradle clean with external_helpers: {:?}",
        g_out.metadata
    );
    let assumptions = g_out
        .metadata
        .get("config_assumptions")
        .and_then(Value::as_array)
        .expect("config_assumptions must be present");
    assert_eq!(assumptions.len(), 2);

    // 2. Stdin mode auto-loads .android-graph.toml and resolves manifest placeholder cleanly.
    let file_list = tmp.path().join("files.json");
    std::fs::write(
        &file_list,
        serde_json::to_string(&vec![
            ".android-graph.toml",
            "settings.gradle.kts",
            "app/build.gradle.kts",
            "app/src/main/AndroidManifest.xml",
        ])
        .unwrap(),
    )
    .unwrap();
    let req_json = json!({
        "protocolVersion": 0,
        "projection": { "id": "android-manifest", "definition": {} },
        "repository": {
            "mode": "in-place",
            "root": tmp.path().to_str().unwrap(),
            "revision": "HEAD",
            "files": { "file": file_list.to_str().unwrap() }
        },
        "capabilities": { "trusted": true, "network": false }
    });
    let req: super::protocol::ExtractorRequest = serde_json::from_value(req_json).unwrap();
    let m_opts = crate::types::ProjectionsEmitOptions {
        extractor: crate::types::ExtractorKind::Manifest,
        view: None,
        contract: 1,
        completeness: None,
        projections_stdin: true,
        repo_root: None,
        out_path: None,
        gradle_settings: Default::default(),
    };
    let m_ctx = ProjectionsContext::from_request(req, &m_opts).unwrap();
    let m_repo = m_ctx.extract_repository().unwrap();
    let m_out = crate::projections::manifest::emit(&m_ctx, &m_repo).unwrap();
    assert_eq!(
        m_out.metadata.get("unresolved").and_then(Value::as_array).map(Vec::len),
        Some(0),
        "expected manifest placeholder resolved via .android-graph.toml: {:?}",
        m_out.metadata
    );
    assert!(m_out.metadata.get("config_assumptions").is_some());

    // 3. Invalid .android-graph.toml fails loud in stdin mode.
    tmp.write(".android-graph.toml", "[unknown]\nflag = true\n");
    let bad_req_json = json!({
        "protocolVersion": 0,
        "projection": { "id": "android-manifest", "definition": {} },
        "repository": {
            "mode": "in-place",
            "root": tmp.path().to_str().unwrap(),
            "revision": "HEAD",
            "files": { "file": file_list.to_str().unwrap() }
        },
        "capabilities": { "trusted": true, "network": false }
    });
    let bad_req: super::protocol::ExtractorRequest = serde_json::from_value(bad_req_json).unwrap();
    assert!(ProjectionsContext::from_request(bad_req, &m_opts).is_err());
}

#[test]
fn slice4_strict_completeness_and_absent_config_assumptions() {
    let tmp = TempDir::new("slice4_strict");
    tmp.write(
        ".android-graph.toml",
        "[manifest.placeholders]\nAPP_HOST = \"example.com\"\n",
    );
    tmp.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android">
<application>
  <activity android:name=".MainActivity" android:exported="${UNRESOLVED_FLAG}" />
</application>
</manifest>"#,
    );
    let file_list = tmp.path().join("files.json");
    std::fs::write(
        &file_list,
        serde_json::to_string(&vec![
            ".android-graph.toml",
            "app/src/main/AndroidManifest.xml",
        ])
        .unwrap(),
    )
    .unwrap();

    // 1. Manifest defaults to Exploration (succeeds with unresolved), but rejects Strict.
    let exp_opts = ProjectionsEmitOptions {
        extractor: ExtractorKind::Manifest,
        view: None,
        contract: 1,
        completeness: None,
        projections_stdin: true,
        repo_root: None,
        out_path: None,
        gradle_settings: Default::default(),
    };
    let req_json = json!({
        "protocolVersion": 0,
        "projection": { "id": "android-manifest", "definition": {} },
        "repository": {
            "mode": "in-place",
            "root": tmp.path().to_str().unwrap(),
            "revision": "HEAD",
            "files": { "file": file_list.to_str().unwrap() }
        },
        "capabilities": { "trusted": true, "network": false }
    });
    let req: super::protocol::ExtractorRequest = serde_json::from_value(req_json.clone()).unwrap();
    let ctx = ProjectionsContext::from_request(req, &exp_opts).unwrap();
    let repo = ctx.extract_repository().unwrap();
    assert_eq!(ctx.completeness, Completeness::Exploration);
    let ok = crate::projections::manifest::emit(&ctx, &repo).unwrap();
    assert!(!ok.metadata["unresolved"].as_array().unwrap().is_empty());

    let strict_opts = ProjectionsEmitOptions {
        completeness: Some("strict".to_string()),
        ..exp_opts
    };
    let req2: super::protocol::ExtractorRequest = serde_json::from_value(req_json).unwrap();
    let ctx2 = ProjectionsContext::from_request(req2, &strict_opts).unwrap();
    let repo2 = ctx2.extract_repository().unwrap();
    assert!(
        crate::projections::manifest::emit(&ctx2, &repo2).is_err(),
        "manifest with unresolved diagnostics must reject completeness=strict"
    );

    // 2. Absent Gradle extraction preserves metadata.config_assumptions.
    let abs_tmp = TempDir::new("slice4_absent");
    abs_tmp.write(
        ".android-graph.toml",
        "[discovery]\nexclude_paths = [\"generated\"]\n",
    );
    let abs_list = abs_tmp.path().join("files.json");
    std::fs::write(&abs_list, serde_json::to_string(&vec![".android-graph.toml"]).unwrap()).unwrap();
    let g_opts = ProjectionsEmitOptions {
        extractor: ExtractorKind::Modules,
        view: None,
        contract: 1,
        completeness: None,
        projections_stdin: true,
        repo_root: None,
        out_path: None,
        gradle_settings: Default::default(),
    };
    let g_req: super::protocol::ExtractorRequest = serde_json::from_value(json!({
        "protocolVersion": 0,
        "projection": { "id": "android-gradle-modules", "definition": {} },
        "repository": {
            "mode": "in-place",
            "root": abs_tmp.path().to_str().unwrap(),
            "revision": "HEAD",
            "files": { "file": abs_list.to_str().unwrap() }
        },
        "capabilities": { "trusted": true, "network": false }
    }))
    .unwrap();
    let g_ctx = ProjectionsContext::from_request(g_req, &g_opts).unwrap();
    let g_repo = g_ctx.extract_repository().unwrap();
    let abs_out = crate::projections::gradle::emit(&g_ctx, &g_repo).unwrap();
    assert_eq!(abs_out.presence, super::protocol::Presence::Absent);
    assert!(
        abs_out.metadata.get("config_assumptions").is_some(),
        "absent Gradle extraction must retain config_assumptions: {:?}",
        abs_out.metadata
    );

    // 3. DI --view graph defaults to Exploration (not Strict).
    let di_opts = ProjectionsEmitOptions {
        extractor: ExtractorKind::Di,
        view: Some(crate::types::ExtractorView::Graph),
        contract: 1,
        completeness: None,
        projections_stdin: true,
        repo_root: None,
        out_path: None,
        gradle_settings: Default::default(),
    };
    let di_req: super::protocol::ExtractorRequest = serde_json::from_value(json!({
        "protocolVersion": 0,
        "projection": { "id": "android-di-discovery", "definition": {} },
        "repository": {
            "mode": "in-place",
            "root": abs_tmp.path().to_str().unwrap(),
            "revision": "HEAD",
            "files": { "file": abs_list.to_str().unwrap() }
        },
        "capabilities": { "trusted": true, "network": false }
    }))
    .unwrap();
    let di_ctx = ProjectionsContext::from_request(di_req, &di_opts).unwrap();
    assert_eq!(di_ctx.completeness, Completeness::Exploration);
}

#[test]
fn gradle_projections_emit_relation_edges_and_extended_plugin_kinds() {
    let tmp = TempDir::new("gradle_rels_and_kinds");
    tmp.write(
        "settings.gradle.kts",
        "include(\":app\", \":bench\", \":build-plugin\")\n",
    );
    tmp.write(
        "app/build.gradle.kts",
        "plugins {\n  id(\"com.android.application\")\n}\nbaselineProfile(project(\":bench\"))\n",
    );
    tmp.write(
        "bench/build.gradle.kts",
        "plugins {\n  id(\"com.android.test\")\n}\nextensions.configure<TestExtension> {\n  targetProjectPath = \":app\"\n}\n",
    );
    tmp.write(
        "build-plugin/build.gradle.kts",
        "plugins {\n  id(\"java-gradle-plugin\")\n}\n",
    );
    let file_list = tmp.path().join("files.json");
    std::fs::write(
        &file_list,
        serde_json::to_string(&vec![
            "settings.gradle.kts",
            "app/build.gradle.kts",
            "bench/build.gradle.kts",
            "build-plugin/build.gradle.kts",
        ])
        .unwrap(),
    )
    .unwrap();
    let req: super::protocol::ExtractorRequest = serde_json::from_value(json!({
        "protocolVersion": 0,
        "projection": { "id": "android-gradle-modules-exploration", "definition": {} },
        "repository": {
            "mode": "in-place",
            "root": tmp.path().to_str().unwrap(),
            "revision": "HEAD",
            "files": { "file": file_list.to_str().unwrap() }
        },
        "capabilities": { "trusted": true, "network": false }
    }))
    .unwrap();
    let opts = ProjectionsEmitOptions {
        extractor: ExtractorKind::Modules,
        view: None,
        contract: 1,
        completeness: Some("exploration".to_string()),
        projections_stdin: true,
        repo_root: None,
        out_path: None,
        gradle_settings: Default::default(),
    };
    let ctx = ProjectionsContext::from_request(req, &opts).unwrap();
    let repo = ctx.extract_repository().unwrap();
    let out = crate::projections::gradle::emit(&ctx, &repo).unwrap();

    let kind_of = |label: &str| {
        out.entities
            .iter()
            .find(|e| e.label == label)
            .and_then(|e| e.data.get("pluginKind"))
            .and_then(Value::as_str)
    };
    assert_eq!(kind_of(":app"), Some("android-app"));
    assert_eq!(kind_of(":bench"), Some("android-test"));
    assert_eq!(kind_of(":build-plugin"), Some("gradle-plugin"));

    let rels: std::collections::BTreeSet<(&str, &str, &str)> = out
        .relationships
        .iter()
        .map(|r| {
            let from_l = out.entities.iter().find(|e| e.id == r.from).unwrap().label.as_str();
            let to_l = out.entities.iter().find(|e| e.id == r.to).unwrap().label.as_str();
            (r.kind.as_str(), from_l, to_l)
        })
        .collect();
    assert!(
        rels.contains(&("tests-target", ":bench", ":app")),
        "missing tests-target edge: {rels:?}"
    );
    assert!(
        rels.contains(&("produces-profile", ":app", ":bench")),
        "missing produces-profile edge: {rels:?}"
    );
}

#[test]
fn metro_projections_strict_and_discovery_and_rejections() {
    let tmp = TempDir::new("metro_proj");
    tmp.write("settings.gradle.kts", "include(\":app\")\n");
    tmp.write(
        "app/build.gradle.kts",
        "plugins { id(\"com.android.application\") }\n",
    );
    tmp.write(
        "app/src/main/kotlin/com/example/Metro.kt",
        r#"
package com.example

import dev.zacsweers.metro.AppScope
import dev.zacsweers.metro.BindingContainer
import dev.zacsweers.metro.ContributesBinding
import dev.zacsweers.metro.ContributesTo
import dev.zacsweers.metro.DependencyGraph
import dev.zacsweers.metro.Inject
import dev.zacsweers.metro.Provides
import dev.zacsweers.metro.SingleIn

interface Api
interface Repo

@BindingContainer
@ContributesTo(AppScope::class)
interface NetBindings {
    @Provides @SingleIn(AppScope::class) fun provideApi(): Api = error("stub")
}

@DependencyGraph(AppScope::class)
interface AppGraph {
    val repo: Repo
}

@Inject
@ContributesBinding(AppScope::class)
class RealRepo(val api: Api) : Repo
"#,
    );
    let file_list = tmp.path().join("files.json");
    std::fs::write(
        &file_list,
        serde_json::to_string(&vec![
            "settings.gradle.kts",
            "app/build.gradle.kts",
            "app/src/main/kotlin/com/example/Metro.kt",
        ])
        .unwrap(),
    )
    .unwrap();
    let make_ctx = |view: ExtractorView, id: &str| {
        let req: super::protocol::ExtractorRequest = serde_json::from_value(json!({
            "protocolVersion": 0,
            "projection": { "id": id, "definition": {} },
            "repository": {
                "mode": "in-place",
                "root": tmp.path().to_str().unwrap(),
                "revision": "HEAD",
                "files": { "file": file_list.to_str().unwrap() }
            },
            "capabilities": { "trusted": true, "network": false }
        }))
        .unwrap();
        let opts = ProjectionsEmitOptions {
            extractor: ExtractorKind::Di,
            view: Some(view),
            contract: 1,
            completeness: Some("exploration".to_string()),
            projections_stdin: true,
            repo_root: None,
            out_path: None,
            gradle_settings: Default::default(),
        };
        ProjectionsContext::from_request(req, &opts).unwrap()
    };

    let ctx_di = make_ctx(ExtractorView::Di, "android-di");
    let repo_di = ctx_di.extract_repository().unwrap();
    let strict_out = crate::projections::di::emit(&ctx_di, &repo_di, ExtractorView::Di)
        .expect("strict android-di should accept fully wired Metro graph");
    assert_eq!(strict_out.schema, "architecture/v0");
    assert!(strict_out.entities.iter().any(|e| e.kind == "registration"));

    let ctx_g = make_ctx(ExtractorView::Graph, "android-di-discovery");
    let repo_g = ctx_g.extract_repository().unwrap();
    let graph_out = crate::projections::di::emit(&ctx_g, &repo_g, ExtractorView::Graph).unwrap();
    assert_eq!(graph_out.schema, "graph/v0");
    assert!(graph_out.relationships.iter().any(|r| r.kind == "contributes_to"));

    // Unattached Metro @BindingContainer must fail strict `android-di`.
    tmp.write(
        "app/src/main/kotlin/com/example/Orphan.kt",
        r#"
package com.example

import dev.zacsweers.metro.BindingContainer
import dev.zacsweers.metro.Provides

interface Orphan

@BindingContainer
interface OrphanBindings {
    @Provides fun provideOrphan(): Orphan = error("stub")
}
"#,
    );
    std::fs::write(
        &file_list,
        serde_json::to_string(&vec![
            "settings.gradle.kts",
            "app/build.gradle.kts",
            "app/src/main/kotlin/com/example/Metro.kt",
            "app/src/main/kotlin/com/example/Orphan.kt",
        ])
        .unwrap(),
    )
    .unwrap();
    let ctx_bad = make_ctx(ExtractorView::Di, "android-di");
    let repo_bad = ctx_bad.extract_repository().unwrap();
    let err = crate::projections::di::emit(&ctx_bad, &repo_bad, ExtractorView::Di).unwrap_err();
    assert!(
        err.summary.contains("uninstalled Metro @BindingContainer"),
        "unexpected error: {}",
        err.summary
    );
}

#[test]
fn strict_failure_from_unresolved_populates_first_and_warnings() {
    let unresolved = vec![serde_json::json!({
        "code": "PLACEHOLDER_UNRESOLVED",
        "reason": "manifest_placeholder_unresolved",
        "source": "app/src/main/AndroidManifest.xml",
        "line": 12,
        "column": 9
    })];
    let fail = crate::projections::protocol::WireFailure::from_unresolved_or_summary(
        "strict manifest failed",
        &unresolved,
    );
    let first = fail.first.expect("failure.first must be populated");
    assert_eq!(first.code.as_deref(), Some("PLACEHOLDER_UNRESOLVED"));
    assert_eq!(first.message, "manifest_placeholder_unresolved");
    assert_eq!(first.path.as_deref(), Some("app/src/main/AndroidManifest.xml"));
    assert_eq!(first.line, Some(12));
    assert_eq!(first.column, Some(9));
    assert_eq!(fail.warnings.len(), 1);
}
