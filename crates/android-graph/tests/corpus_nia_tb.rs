//! Live corpus verification & ground-truth spot-checks for `nowinandroid` and `thunderbird-android`.
//!
//! Reads the corpus base directory from `ANDROID_GRAPH_CORPUS_DIR`. Ordinary tests skip gracefully
//! when unset (unless `ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E=1`) so `cargo test` passes in clean
//! environments without external clones.
//!
//! Never hardcodes local developer paths; temporary SQLite snapshots live under `std::env::temp_dir()`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use analysis::contracts::{DomainProjections, ParseStatus, ParserKind, ResolutionOptions};
use analysis::dispatch::extract_intrinsic;
use analysis::id::{BuildId, ModuleId};
use analysis::model::gradle::{GradleContextFacts, GradleModuleContext};
use analysis::model::room::{RoomAccessKind, RoomJsonCandidate};
use analysis::provenance::{DiagnosticLocation, ReasonCode};
use analysis::source::{RepoInventory, RepoPath, SourceFile};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_android-graph");

const PINNED_NIA_COMMIT: &str = "2982e63cb691ad49cd009aab43dc206fee6699c2";
const PINNED_TB_COMMIT: &str = "fb74f0127de26d34b8ce0ea5897ed500ec32c389";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDbDir {
    path: PathBuf,
}

impl TempDbDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agm-corpus-{prefix}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp db dir");
        Self { path: dir }
    }

    fn db(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn corpus_repo(name: &str) -> Option<PathBuf> {
    let base = match std::env::var("ANDROID_GRAPH_CORPUS_DIR") {
        Ok(val) if !val.trim().is_empty() => PathBuf::from(val),
        _ => {
            eprintln!("SKIP: ANDROID_GRAPH_CORPUS_DIR not set");
            return None;
        }
    };
    let repo = base.join(name);
    if !repo.is_dir() {
        panic!(
            "ANDROID_GRAPH_CORPUS_DIR is set, but expected repo directory does not exist: {}",
            repo.display()
        );
    }
    Some(repo)
}

fn assert_repo_git_revision(repo: &Path, expected_commit: &str) {
    let head = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .expect("git rev-parse HEAD");
    assert!(
        head.status.success(),
        "git rev-parse HEAD failed in {}: {}",
        repo.display(),
        String::from_utf8_lossy(&head.stderr)
    );
    let actual_head = String::from_utf8_lossy(&head.stdout).trim().to_string();
    assert_eq!(
        actual_head, expected_commit,
        "corpus HEAD mismatch in {}; expected {expected_commit}",
        repo.display()
    );
    let dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(repo)
        .output()
        .expect("git status --porcelain");
    assert!(dirty.status.success(), "git status --porcelain failed");
    assert!(
        String::from_utf8_lossy(&dirty.stdout).trim().is_empty(),
        "corpus fixture {} must be clean (git status --porcelain non-empty)",
        repo.display()
    );
}

fn corpus_repo_pinned(name: &str, expected_commit: &str) -> Option<PathBuf> {
    let base = match std::env::var("ANDROID_GRAPH_CORPUS_DIR") {
        Ok(val) if !val.trim().is_empty() => PathBuf::from(val),
        _ => {
            if std::env::var("ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E").as_deref() == Ok("1") {
                panic!("ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E=1 requires ANDROID_GRAPH_CORPUS_DIR");
            }
            eprintln!("SKIP: ANDROID_GRAPH_CORPUS_DIR not set");
            return None;
        }
    };
    let repo = base.join(name);
    assert!(
        repo.is_dir(),
        "expected corpus repo directory does not exist: {}",
        repo.display()
    );
    assert_repo_git_revision(&repo, expected_commit);
    Some(repo)
}

fn run_json(args: &[&str]) -> Value {
    let output = Command::new(BIN)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to execute {BIN} {:?}: {e}", args));
    assert!(
        output.status.success(),
        "command failed (exit {:?}): {BIN} {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON output for {BIN} {:?}: {e}\nstdout: {}",
            args,
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn run_allow_failure_json(args: &[&str]) -> (i32, Value, String) {
    let output = Command::new(BIN)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to execute {BIN} {:?}: {e}", args));
    let code = output.status.code().unwrap_or(-1);
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout for {BIN} {:?} (exit {code}): {e}\nstdout: {}\nstderr: {stderr}",
            args,
            String::from_utf8_lossy(&output.stdout)
        )
    });
    (code, json, stderr)
}

fn require_non_null<'a>(root: &'a Value, field: &str, ctx: &str) -> &'a Value {
    root.get(field)
        .filter(|v| !v.is_null())
        .unwrap_or_else(|| panic!("missing or null {ctx}.{field}: {root}"))
}

fn index_full_and_assert_noop(repo: &Path, db: &Path) -> (Value, Value) {
    let repo_s = repo.to_str().expect("utf-8 repo path");
    let db_s = db.to_str().expect("utf-8 db path");

    let full = run_json(&[
        "index", "--repo", repo_s, "--db", db_s, "--full", "--format", "json",
    ]);
    assert_eq!(full["was_noop"], Value::Bool(false), "full index must not be no-op");
    assert_eq!(
        require_non_null(&full, "reparsed_files", "full"),
        require_non_null(&full, "total_files", "full"),
        "full index must parse all discovered files"
    );
    assert_eq!(full["removed_files"], 0);
    let full_id = require_non_null(&full, "identity", "full");
    assert_eq!(require_non_null(full_id, "write_generation", "full.identity"), 1);

    let full_digest = require_non_null(full_id, "canonical_digest", "full.identity")
        .as_array()
        .expect("canonical_digest byte array");
    assert_eq!(full_digest.len(), 32, "canonical_digest must be 32 bytes");
    assert!(
        full_digest.iter().all(|b| b.as_u64().is_some_and(|n| n <= 255)),
        "canonical_digest entries must be bytes"
    );
    let full_instance = require_non_null(full_id, "db_instance_id", "full.identity")
        .as_str()
        .expect("db_instance_id string");
    assert!(!full_instance.is_empty(), "db_instance_id must be non-empty");

    let incr = run_json(&["index", "--repo", repo_s, "--db", db_s, "--format", "json"]);
    assert_eq!(incr["was_noop"], Value::Bool(true), "immediate re-index must be no-op");
    assert_eq!(incr["reparsed_files"], 0, "no-op re-index must reparse 0 files");
    assert_eq!(incr["removed_files"], 0);
    let incr_id = require_non_null(&incr, "identity", "incr");
    for field in ["write_generation", "canonical_digest", "db_instance_id"] {
        let before = require_non_null(full_id, field, "full.identity");
        let after = require_non_null(incr_id, field, "incr.identity");
        assert_eq!(before, after, "no-op re-index changed identity.{field}");
    }
    assert_eq!(incr["domains_recomputed"], serde_json::json!([]));
    (full, incr)
}

fn query_json(repo: &Path, db: &Path, sub_args: &[&str]) -> Value {
    let repo_s = repo.to_str().expect("utf-8 repo path");
    let db_s = db.to_str().expect("utf-8 db path");
    let mut args = vec!["query", "--repo", repo_s, "--db", db_s, "--format", "json"];
    args.extend_from_slice(sub_args);
    run_json(&args)
}

fn assert_pinned_revision(status: &Value, expected_commit: &str) {
    let meta = require_non_null(status, "meta", "status");
    let commit = require_non_null(meta, "git_commit", "status.meta")
        .as_str()
        .expect("git_commit string");
    assert_eq!(
        commit, expected_commit,
        "corpus HEAD mismatch; ground-truth assertions are pinned to {expected_commit}"
    );
    assert_eq!(
        require_non_null(meta, "git_dirty", "status.meta"),
        &Value::Bool(false),
        "corpus fixture must be clean (git_dirty == false)"
    );
}

fn assert_freshness_honest(status: &Value, repo_label: &str) {
    let freshness = require_non_null(status, "freshness", "status");
    assert_eq!(
        require_non_null(freshness, "check", "status.freshness"),
        "full_inventory_digest"
    );
    match freshness.get("state").and_then(Value::as_str) {
        Some("fresh") => {
            assert!(
                freshness.get("reason").is_none_or(Value::is_null),
                "{repo_label}: fresh state should not carry a failure reason: {freshness}"
            );
        }
        Some("unknown") => {
            assert_eq!(
                freshness.get("reason").and_then(Value::as_str),
                Some("freshness_check_timed_out"),
                "{repo_label}: unexpected unknown freshness reason on clean repo: {freshness}"
            );
            eprintln!(
                "NOTE: {repo_label} status --verify hit default 250ms timeout (freshness=unknown/freshness_check_timed_out); completed freshness verification remains unverified under default CLI deadline"
            );
        }
        other => panic!("{repo_label}: unexpected freshness state {other:?}: {freshness}"),
    }
}

fn collect_all_blast_items(
    repo: &Path,
    db: &Path,
    target: &str,
    section: &str,
    include_tests: bool,
    limit: &str,
) -> (Value, Vec<Value>, usize) {
    let mut all = Vec::new();
    let mut seen_cursors = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut first_summary: Option<Value> = None;
    let mut first_identity: Option<Value> = None;
    let mut pages = 0usize;

    loop {
        assert!(pages < 50, "pagination exceeded safety cap without exhaustion for {target}/{section}");
        let mut args = vec!["blast-radius", target, "--section", section, "--limit", limit];
        if include_tests {
            args.push("--include-tests");
        }
        let cursor_owned;
        if let Some(ref c) = cursor {
            cursor_owned = c.clone();
            args.push("--cursor");
            args.push(&cursor_owned);
        }
        let resp = query_json(repo, db, &args);
        pages += 1;

        let identity = require_non_null(require_non_null(&resp, "meta", "blast"), "identity", "blast.meta");
        match &first_identity {
            None => first_identity = Some(identity.clone()),
            Some(prev) => assert_eq!(prev, identity, "snapshot identity drifted across pages"),
        }

        let summary = require_non_null(&resp, "summary", "blast");
        match &first_summary {
            None => first_summary = Some(summary.clone()),
            Some(prev) => assert_eq!(prev, summary, "blast summary drifted across pages"),
        }

        let items = resp["items"].as_array().expect("items array");
        for it in items {
            let key = (
                it["module_id"].as_str().unwrap_or("").to_string(),
                it["component_kind"].as_str().unwrap_or("").to_string(),
                it["variant_scope"].as_str().unwrap_or("").to_string(),
                it["bucket"].as_str().unwrap_or("").to_string(),
            );
            assert!(!key.0.is_empty(), "blast item missing module_id: {it}");
            assert!(
                seen_keys.insert(key.clone()),
                "duplicate blast item across pages: {key:?}"
            );
            all.push(it.clone());
        }

        match resp.get("next_cursor") {
            None | Some(Value::Null) => {
                assert_eq!(
                    resp["completeness"]["delivery"], "complete",
                    "exhausted blast page must report delivery=complete: {resp}"
                );
                break;
            }
            Some(Value::String(next)) => {
                assert!(!next.is_empty(), "next_cursor must never be empty string");
                assert!(
                    seen_cursors.insert(next.clone()),
                    "repeated next_cursor detected in blast pagination: {next}"
                );
                cursor = Some(next.clone());
            }
            Some(other) => panic!("malformed next_cursor value: {other}"),
        }
    }

    (first_summary.expect("at least one page"), all, pages)
}

fn collect_all_manifest_items(repo: &Path, db: &Path, view: &str) -> (Vec<Value>, usize) {
    let mut all = Vec::new();
    let mut seen_cursors = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut first_identity: Option<Value> = None;
    let mut pages = 0usize;

    loop {
        assert!(pages < 50, "manifest pagination exceeded safety cap without exhaustion");
        let mut args = vec!["manifest", "--view", view, "--limit", "50"];
        let cursor_owned;
        if let Some(ref c) = cursor {
            cursor_owned = c.clone();
            args.push("--cursor");
            args.push(&cursor_owned);
        }
        let resp = query_json(repo, db, &args);
        pages += 1;

        let identity = require_non_null(
            require_non_null(&resp, "meta", "manifest"),
            "identity",
            "manifest.meta",
        );
        match &first_identity {
            None => first_identity = Some(identity.clone()),
            Some(prev) => assert_eq!(prev, identity, "manifest snapshot identity drifted across pages"),
        }

        let items = resp["items"].as_array().expect("manifest items array");
        for it in items {
            let id_field = if view == "intent-filters" {
                "filter_id"
            } else {
                "component_id"
            };
            let id = require_non_null(it, id_field, "manifest item")
                .as_str()
                .expect("id string");
            assert!(
                seen_ids.insert(id.to_string()),
                "duplicate manifest item ID across pages: {id}"
            );
            all.push(it.clone());
        }

        match resp.get("next_cursor") {
            None | Some(Value::Null) => {
                assert_eq!(
                    resp["completeness"]["delivery"], "complete",
                    "exhausted manifest page must report delivery=complete: {resp}"
                );
                break;
            }
            Some(Value::String(next)) => {
                assert!(!next.is_empty(), "manifest next_cursor must never be empty string");
                assert!(
                    seen_cursors.insert(next.clone()),
                    "repeated manifest next_cursor detected: {next}"
                );
                cursor = Some(next.clone());
            }
            Some(other) => panic!("malformed manifest next_cursor: {other}"),
        }
    }

    (all, pages)
}

fn reason_count(arr: &Value, code: &str) -> u64 {
    arr.as_array()
        .into_iter()
        .flatten()
        .find(|entry| entry["code"] == code)
        .and_then(|entry| entry["count"].as_u64())
        .unwrap_or(0)
}

fn assert_no_duplicate_entity_ids(entities: &[Value], ctx: &str) {
    let mut ids = BTreeSet::new();
    for e in entities {
        let id = require_non_null(e, "id", ctx).as_str().expect("entity id string");
        assert!(ids.insert(id), "duplicate entity id in {ctx}: {id}");
    }
}

fn verify_nia_room_daos_phase_b(repo: &Path) {
    let rel_files = [
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/NiaDatabase.kt",
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/dao/NewsResourceDao.kt",
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/dao/NewsResourceFtsDao.kt",
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/dao/RecentSearchQueryDao.kt",
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/dao/TopicDao.kt",
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/dao/TopicFtsDao.kt",
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/model/NewsResourceEntity.kt",
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/model/NewsResourceTopicCrossRef.kt",
        "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/model/TopicEntity.kt",
        "core/database/schemas/com.google.samples.apps.nowinandroid.core.database.NiaDatabase/14.json",
    ];
    let mut intrinsics = Vec::new();
    for rel in rel_files {
        let full = repo.join(rel);
        let bytes = std::fs::read(&full)
            .unwrap_or_else(|e| panic!("read {}: {e}", full.display()));
        let kind = if rel.ends_with(".json") {
            ParserKind::Json
        } else {
            ParserKind::Kotlin
        };
        let repo_path = RepoPath::new(rel).expect("valid repo path");
        let sf = SourceFile {
            path: &repo_path,
            bytes: &bytes,
        };
        let intrinsic = extract_intrinsic(sf, kind)
            .unwrap_or_else(|e| panic!("extract_intrinsic failed for {rel}: {e}"));
        assert_eq!(intrinsic.parse_status, ParseStatus::Ok, "parse_status for {rel}");
        intrinsics.push(intrinsic);
    }

    let facts: Vec<_> = intrinsics
        .iter()
        .map(|f| (f, f.facts.room.as_ref().expect("room facts present")))
        .collect();
    let root_build = BuildId::from_raw("gradle.build:%3A").expect("root build id");
    let db_mod = ModuleId::new(&root_build, ":core:database");
    let mut gradle = GradleContextFacts::empty();
    gradle.modules.insert(
        db_mod.clone(),
        GradleModuleContext {
            module_id: db_mod.clone(),
            build_id: root_build,
            gradle_path: ":core:database".to_string(),
            project_dir: Some(RepoPath::new("core/database").unwrap()),
            build_script: Some(RepoPath::new("core/database/build.gradle.kts").unwrap()),
            applied_plugins: Vec::new(),
        },
    );
    gradle
        .room_schema_dirs
        .push(RepoPath::new("core/database/schemas").unwrap());

    let out = analysis::room::resolve(
        [0u8; 32],
        &facts,
        &RepoInventory::empty(),
        &gradle,
        &ResolutionOptions::v1_default(),
    );
    let DomainProjections::Room(proj) = out.projections else {
        panic!("expected Room projections");
    };

    // Exact 5 distinct DAOs (no silent overwrite of duplicate FQNs).
    let expected_fqns = BTreeSet::from([
        "com.google.samples.apps.nowinandroid.core.database.dao.NewsResourceDao",
        "com.google.samples.apps.nowinandroid.core.database.dao.NewsResourceFtsDao",
        "com.google.samples.apps.nowinandroid.core.database.dao.RecentSearchQueryDao",
        "com.google.samples.apps.nowinandroid.core.database.dao.TopicDao",
        "com.google.samples.apps.nowinandroid.core.database.dao.TopicFtsDao",
    ]);
    assert_eq!(proj.daos.len(), 5, "expected exactly 5 resolved Room DAOs");
    let mut resolved_daos = BTreeMap::new();
    for (_id, dao) in &proj.daos {
        assert!(
            resolved_daos.insert(dao.class_fqn.as_str(), dao).is_none(),
            "duplicate resolved DAO FQN: {}",
            dao.class_fqn
        );
    }
    let actual_fqns: BTreeSet<&str> = resolved_daos.keys().copied().collect();
    assert_eq!(actual_fqns, expected_fqns);

    let topic_dao = resolved_daos["com.google.samples.apps.nowinandroid.core.database.dao.TopicDao"];
    for method_name in ["getTopicEntities", "getOneOffTopicEntities"] {
        let matching: Vec<_> = topic_dao
            .methods
            .iter()
            .filter(|m| m.method_name == method_name)
            .collect();
        assert!(!matching.is_empty(), "missing TopicDao.{method_name}");
        assert!(
            matching.iter().all(|m| {
                m.accesses
                    .iter()
                    .any(|(kind, tbl)| *kind == RoomAccessKind::SqlRead && tbl == "topics")
            }),
            "TopicDao.{method_name} must resolve SqlRead(topics): {matching:?}"
        );
    }
    // Discriminating Phase B entity-to-table resolution: @Upsert upsertTopics(List<TopicEntity>) -> SqlWrite("topics").
    let upsert_topics = topic_dao
        .methods
        .iter()
        .find(|m| m.method_name == "upsertTopics")
        .expect("TopicDao.upsertTopics");
    assert!(
        upsert_topics
            .accesses
            .iter()
            .any(|(kind, tbl)| *kind == RoomAccessKind::SqlWrite && tbl == "topics"),
        "Phase B must resolve TopicEntity -> SqlWrite(topics) for upsertTopics: {upsert_topics:?}"
    );
    let delete_topics = topic_dao
        .methods
        .iter()
        .find(|m| m.method_name == "deleteTopics")
        .expect("TopicDao.deleteTopics");
    assert!(
        delete_topics
            .accesses
            .iter()
            .any(|(kind, tbl)| *kind == RoomAccessKind::SqlWrite && tbl == "topics"),
        "TopicDao.deleteTopics must resolve SqlWrite(topics): {delete_topics:?}"
    );

    let news_dao =
        resolved_daos["com.google.samples.apps.nowinandroid.core.database.dao.NewsResourceDao"];
    let get_news = news_dao
        .methods
        .iter()
        .find(|m| m.method_name == "getNewsResources")
        .expect("NewsResourceDao.getNewsResources");
    for tbl in ["news_resources", "news_resources_topics"] {
        assert!(
            get_news
                .accesses
                .iter()
                .any(|(kind, t)| *kind == RoomAccessKind::SqlRead && t == tbl),
            "NewsResourceDao.getNewsResources must resolve SqlRead({tbl}): {get_news:?}"
        );
    }
    let upsert_news = news_dao
        .methods
        .iter()
        .find(|m| m.method_name == "upsertNewsResources")
        .expect("NewsResourceDao.upsertNewsResources");
    assert!(
        upsert_news
            .accesses
            .iter()
            .any(|(kind, t)| *kind == RoomAccessKind::SqlWrite && t == "news_resources"),
        "Phase B must resolve NewsResourceEntity -> SqlWrite(news_resources): {upsert_news:?}"
    );
    let del_news = news_dao
        .methods
        .iter()
        .find(|m| m.method_name == "deleteNewsResources")
        .expect("NewsResourceDao.deleteNewsResources");
    assert!(
        del_news
            .accesses
            .iter()
            .any(|(kind, t)| *kind == RoomAccessKind::SqlWrite && t == "news_resources"),
        "NewsResourceDao.deleteNewsResources must resolve SqlWrite(news_resources): {del_news:?}"
    );
}

#[test]
fn nowinandroid_full_ground_truth_verification() {
    let Some(repo) = corpus_repo("nowinandroid") else {
        return;
    };
    let tmp = TempDbDir::new("nia");
    let db = tmp.db("nia.db");

    // 1. Clean index + incremental no-op identity preservation (non-null wire-shape checked).
    let (full, _incr) = index_full_and_assert_noop(&repo, &db);
    let node_counts = require_non_null(&full, "node_counts_by_domain", "full");
    assert_eq!(node_counts["gradle"], 263);
    assert_eq!(node_counts["room"], 533);
    assert_eq!(node_counts["manifest"], 48);
    // +3 real DI nodes recovered after routing annotated_expression `interface` declarations
    // through process_class_decl: HiltWorkerFactoryEntryPoint + its HiltWorkerFactory request/service
    // (sync/work/.../DelegatingWorker.kt:34).
    assert_eq!(node_counts["di"], 396);

    // 2. Pinned revision, freshness attempt contract, and build-logic accounting.
    let status = query_json(&repo, &db, &["status", "--verify", "--unresolved-limit", "20"]);
    assert_eq!(status["status"], "ok");
    assert_pinned_revision(&status, PINNED_NIA_COMMIT);
    assert_freshness_honest(&status, "nowinandroid");
    assert_eq!(status["stored_file_count"], 392);
    assert!(
        reason_count(&status["top_unresolved_reasons"], "CONVENTION_PLUGIN_PARTIAL") > 0,
        "NIA build-logic convention plugins must surface CONVENTION_PLUGIN_PARTIAL: {}",
        status["top_unresolved_reasons"]
    );

    // 3. Gradle: exact 36 root-build modules (no label fallback, no duplicate IDs).
    let repo_s = repo.to_str().unwrap();
    let nia_modules = run_json(&[
        "projections-emit",
        "--extractor",
        "modules",
        "--completeness",
        "exploration",
        "--repo",
        repo_s,
    ]);
    assert_eq!(nia_modules["schema"], "graph/v0");
    let entities = nia_modules["entities"].as_array().expect("entities");
    assert_no_duplicate_entity_ids(entities, "nia modules exploration");
    let expected_nia_modules: BTreeSet<&str> = BTreeSet::from([
        ":",
        ":app",
        ":app-nia-catalog",
        ":benchmarks",
        ":core:analytics",
        ":core:common",
        ":core:data",
        ":core:data-test",
        ":core:database",
        ":core:datastore",
        ":core:datastore-proto",
        ":core:datastore-test",
        ":core:designsystem",
        ":core:domain",
        ":core:model",
        ":core:navigation",
        ":core:network",
        ":core:notifications",
        ":core:screenshot-testing",
        ":core:testing",
        ":core:ui",
        ":feature:bookmarks:api",
        ":feature:bookmarks:impl",
        ":feature:foryou:api",
        ":feature:foryou:impl",
        ":feature:interests:api",
        ":feature:interests:impl",
        ":feature:search:api",
        ":feature:search:impl",
        ":feature:settings:impl",
        ":feature:topic:api",
        ":feature:topic:impl",
        ":lint",
        ":sync:sync-test",
        ":sync:work",
        ":ui-test-hilt-manifest",
    ]);
    let actual_nia_modules: BTreeSet<&str> = entities
        .iter()
        .map(|e| {
            assert_eq!(e["kind"], "module", "unexpected non-module entity: {e}");
            assert_eq!(e["data"]["buildId"], "gradle.build:%3A");
            require_non_null(&e["data"], "gradlePath", "module.data")
                .as_str()
                .expect("gradlePath string")
        })
        .collect();
    assert_eq!(actual_nia_modules, expected_nia_modules);

    // Verify all 7 direct `api(projects.core.model)` edges in the exploration projection.
    let direct_api_model_raw: Vec<&str> = nia_modules["relationships"]
        .as_array()
        .expect("relationships")
        .iter()
        .filter(|r| {
            r["kind"] == "depends-on"
                && r["to"] == "module:gradle.build%3A%253A/%3Acore%3Amodel"
                && r["data"]["configuration"] == "api"
        })
        .map(|r| r["from"].as_str().expect("from"))
        .collect();
    assert_eq!(direct_api_model_raw.len(), 7, "duplicate direct api(projects.core.model) edges");
    let direct_api_model: BTreeSet<&str> = direct_api_model_raw.into_iter().collect();
    assert_eq!(
        direct_api_model,
        BTreeSet::from([
            "module:gradle.build%3A%253A/%3Acore%3Adatabase",
            "module:gradle.build%3A%253A/%3Acore%3Adatastore",
            "module:gradle.build%3A%253A/%3Acore%3Adomain",
            "module:gradle.build%3A%253A/%3Acore%3Anetwork",
            "module:gradle.build%3A%253A/%3Acore%3Anotifications",
            "module:gradle.build%3A%253A/%3Acore%3Atesting",
            "module:gradle.build%3A%253A/%3Acore%3Aui",
        ])
    );

    // Strict Gradle mode honestly rejects NIA due to build-logic convention plugins.
    let (strict_code, strict_json, _strict_err) =
        run_allow_failure_json(&["projections-emit", "--extractor", "modules", "--repo", repo_s]);
    assert_ne!(strict_code, 0, "strict modules mode must fail on convention plugins");
    assert_eq!(strict_json["failure"]["first"]["code"], "UNSUPPORTED_EXPRESSION");
    assert!(
        strict_json["failure"]["first"]["path"]
            .as_str()
            .unwrap_or("")
            .contains("build-logic/"),
        "expected build-logic path in strict failure: {strict_json}"
    );

    // Blast-radius :core:model with limit=10 to actively exercise multi-page pagination (3 pages for 22 items).
    let (summary, compile_items, blast_pages) =
        collect_all_blast_items(&repo, &db, ":core:model", "compile-abi", false, "10");
    assert_eq!(blast_pages, 3, "22 items at limit=10 must span 3 pages");
    assert_eq!(compile_items.len(), 22);
    assert_eq!(summary["truth_boundary"], "static_declarations_only");
    assert_eq!(summary["count_is_lower_bound"], Value::Bool(false));
    assert_eq!(
        summary["channels"]["export_compile"], 9,
        "7 direct api() dependents + 2 transitive api() re-exporters (:core:data, :core:data-test): {summary}"
    );
    assert_eq!(summary["compile_abi_impact"], 22);
    assert_eq!(summary["runtime_impact"], 22);
    assert!(
        reason_count(&summary["unresolved_cone"]["reasons"], "UNSUPPORTED_EXPRESSION") > 0,
        "unresolved_cone must expose UNSUPPORTED_EXPRESSION reason breakdown: {summary}"
    );
    let blast_summary = query_json(&repo, &db, &["blast-radius", ":core:model", "--section", "summary"]);
    assert_eq!(blast_summary["completeness"]["analysis"], "partial");

    let depth_by_suffix = |suffix: &str| -> Option<u64> {
        compile_items
            .iter()
            .find(|it| it["module_id"].as_str().is_some_and(|m| m.ends_with(suffix)))
            .and_then(|it| it["depth"].as_u64())
    };
    assert_eq!(depth_by_suffix("%3Aapp"), Some(1));
    assert_eq!(depth_by_suffix("%3Acore%3Adatabase"), Some(1));
    assert_eq!(depth_by_suffix("%3Acore%3Adata"), Some(2));
    assert_eq!(depth_by_suffix("%3Acore%3Adata-test"), Some(3));

    let blast_tests = query_json(
        &repo,
        &db,
        &["blast-radius", ":core:model", "--include-tests", "--section", "summary"],
    );
    assert_eq!(blast_tests["summary"]["test_codegen_impact"]["unit_test"], 10);
    assert_eq!(blast_tests["summary"]["test_codegen_impact"]["android_test"], 8);

    // 4. Room: v1..v14 continuity, FTS4 virtual semantics, FK relationships, multi-version diffs, and DAO AST/SQL.
    let room_proj = run_json(&["projections-emit", "--extractor", "room-schema", "--repo", repo_s]);
    assert_eq!(room_proj["schema"], "database/v0");
    let dbs = room_proj["metadata"]["databases"].as_array().expect("databases");
    assert_eq!(dbs.len(), 1);
    assert_eq!(
        dbs[0]["name"],
        "com.google.samples.apps.nowinandroid.core.database.NiaDatabase"
    );
    assert_eq!(dbs[0]["version"], 14);

    let room_entities = room_proj["entities"].as_array().expect("room entities");
    assert_no_duplicate_entity_ids(room_entities, "nia room-schema");
    for fts_name in ["newsResourcesFts", "topicsFts"] {
        let fts = room_entities
            .iter()
            .find(|e| e["kind"] == "table" && e["label"] == fts_name)
            .unwrap_or_else(|| panic!("missing FTS4 table {fts_name}"));
        assert_eq!(fts["data"]["virtual"], Value::Bool(true));
        assert_eq!(fts["data"]["ftsVersion"], "FTS4");
        assert_eq!(fts["data"]["ftsOptions"]["tokenizer"], "simple");
    }

    let fk_edges_raw: Vec<(&str, &str)> = room_proj["relationships"]
        .as_array()
        .expect("room relationships")
        .iter()
        .filter(|r| r["kind"] == "foreign-key")
        .map(|r| {
            let from = r["from"].as_str().expect("fk from");
            let to = r["to"].as_str().expect("fk to");
            (from, to)
        })
        .collect();
    assert_eq!(fk_edges_raw.len(), 2, "duplicate or missing v14 foreign-key edges");
    let fk_edges: BTreeSet<(&str, &str)> = fk_edges_raw.into_iter().collect();
    assert_eq!(fk_edges.len(), 2, "v14 NiaDatabase has 2 foreign keys on news_resources_topics");
    assert!(fk_edges.iter().any(|(f, t)| f.ends_with("news_resources_topics/news_resource_id") && t.ends_with("news_resources/id")));
    assert!(fk_edges.iter().any(|(f, t)| f.ends_with("news_resources_topics/topic_id") && t.ends_with("topics/id")));

    // Continuous v1..v14 version discovery.
    let d1_14 = query_json(&repo, &db, &["room-diff", "--from-version", "1", "--to-version", "14"]);
    assert_eq!(d1_14["report"]["from_version"], 1);
    assert_eq!(d1_14["report"]["to_version"], 14);
    assert_eq!(d1_14["absent_version_ranges"], serde_json::json!([]));
    assert_eq!(d1_14["skipped_versions_total"], 12);
    assert_eq!(
        d1_14["skipped_versions_preview"],
        serde_json::json!([2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13])
    );

    // v13 -> v14: added recentSearchQueries.
    let d13_14 = query_json(&repo, &db, &["room-diff", "--from-version", "13", "--to-version", "14"]);
    assert_eq!(d13_14["mode"], "comparison");
    let c13_14 = d13_14["report"]["structural_changes"].as_array().expect("changes");
    assert!(c13_14.iter().any(|c| c["change_code"] == "table_added" && c["table_name"] == "recentSearchQueries"));
    assert_eq!(d13_14["report"]["potential_data_loss"], Value::Bool(false));

    // v5 -> v6: dropped unique index index_authors_name.
    let d5_6 = query_json(&repo, &db, &["room-diff", "--from-version", "5", "--to-version", "6"]);
    let c5_6 = d5_6["report"]["structural_changes"].as_array().expect("changes");
    assert!(c5_6.iter().any(|c| {
        c["change_code"] == "uniqueness_removed"
            && c["table_name"] == "authors"
            && c["object_key"] == "index:authors.index_authors_name"
    }));

    // v7 -> v8: column affinity INTEGER -> TEXT on both authors.id and episodes.id.
    let d7_8 = query_json(&repo, &db, &["room-diff", "--from-version", "7", "--to-version", "8"]);
    let c7_8 = d7_8["report"]["structural_changes"].as_array().expect("changes");
    for col in ["column:authors.id", "column:episodes.id"] {
        assert!(
            c7_8.iter().any(|c| {
                c["change_code"] == "column_type_changed"
                    && c["object_key"] == col
                    && c["detail"]["from_affinity"] == "INTEGER"
                    && c["detail"]["to_affinity"] == "TEXT"
            }),
            "v7->v8 must report {col} INTEGER->TEXT affinity change: {c7_8:?}"
        );
    }

    // v10 -> v11: destructive risk flags MUST remain surfaced even without AutoMigrationSpec linking.
    let d10_11 = query_json(&repo, &db, &["room-diff", "--from-version", "10", "--to-version", "11"]);
    assert_eq!(d10_11["report"]["potential_data_loss"], Value::Bool(true));
    let c10_11 = d10_11["report"]["structural_changes"].as_array().expect("changes");
    assert!(c10_11.iter().any(|c| {
        c["change_code"] == "column_dropped"
            && c["severity"] == "destructive"
            && c["object_key"] == "column:news_resources.episode_id"
    }));
    for dropped in ["table:episodes", "table:episodes_authors"] {
        assert!(c10_11.iter().any(|c| {
            c["change_code"] == "table_dropped"
                && c["severity"] == "destructive"
                && c["object_key"] == dropped
        }));
    }

    // Room DAO extraction & Phase B entity-to-table / SQL access linking.
    verify_nia_room_daos_phase_b(&repo);

    // 5. Manifest: all 6 named components + intent-filter actions/data across 26 manifests.
    let (components, _comp_pages) = collect_all_manifest_items(&repo, &db, "components");
    let comp_summary_raw: Vec<(&str, &str, &str, bool, u64)> = components
        .iter()
        .map(|c| {
            (
                c["manifest_path"].as_str().expect("manifest_path"),
                c["declared_name"].as_str().expect("declared_name"),
                c["exported_state"].as_str().expect("exported_state"),
                c["launcher_only"].as_bool().expect("launcher_only"),
                c["intent_filter_count"].as_u64().expect("intent_filter_count"),
            )
        })
        .collect();
    assert_eq!(comp_summary_raw.len(), 6);
    let comp_summary: BTreeSet<(&str, &str, &str, bool, u64)> = comp_summary_raw.into_iter().collect();
    assert_eq!(
        comp_summary,
        BTreeSet::from([
            ("app/src/main/AndroidManifest.xml", ".MainActivity", "true", false, 2),
            (
                "app-nia-catalog/src/main/AndroidManifest.xml",
                "com.google.samples.apps.niacatalog.NiaCatalogActivity",
                "true",
                true,
                1,
            ),
            (
                "sync/work/src/prod/AndroidManifest.xml",
                ".services.SyncNotificationsService",
                "false",
                false,
                1,
            ),
            (
                "feature/settings/impl/src/main/AndroidManifest.xml",
                "com.google.android.gms.oss.licenses.OssLicensesActivity",
                "absent_internal_default",
                false,
                0,
            ),
            (
                "feature/settings/impl/src/main/AndroidManifest.xml",
                "com.google.android.gms.oss.licenses.OssLicensesMenuActivity",
                "absent_internal_default",
                false,
                0,
            ),
            (
                "ui-test-hilt-manifest/src/main/AndroidManifest.xml",
                ".HiltComponentActivity",
                "absent_internal_default",
                false,
                0,
            ),
        ])
    );

    let (filters, _filter_pages) = collect_all_manifest_items(&repo, &db, "intent-filters");
    assert_eq!(filters.len(), 4);
    assert!(filters.iter().any(|f| {
        f["manifest_path"] == "app/src/main/AndroidManifest.xml"
            && f["filter"]["actions"] == serde_json::json!(["android.intent.action.VIEW"])
            && f["filter"]["data"].as_array().is_some_and(|data| {
                data.iter().any(|d| d["scheme"] == "https")
                    && data.iter().any(|d| d["host"] == "www.nowinandroid.apps.samples.google.com")
            })
    }));
    assert!(filters.iter().any(|f| {
        f["manifest_path"] == "sync/work/src/prod/AndroidManifest.xml"
            && f["filter"]["actions"] == serde_json::json!(["com.google.firebase.MESSAGING_EVENT"])
    }));

    // 6. Hilt/Dagger DI:
    // AnalyticsHelper: verify demo -> StubAnalyticsHelper and prod -> FirebaseAnalyticsHelper.
    let analytics = query_json(&repo, &db, &["di", "AnalyticsHelper"]);
    assert_eq!(analytics["lookup_outcome"], "multiple");
    assert_eq!(analytics["distinct_match_count"], 2);
    let analytics_pairs_raw: Vec<(&str, bool, bool)> = analytics["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|it| {
            let reg_id = it["reg_id"].as_str().expect("reg_id");
            (
                it["source_set"].as_str().expect("source_set"),
                reg_id.contains("StubAnalyticsHelper"),
                reg_id.contains("FirebaseAnalyticsHelper"),
            )
        })
        .collect();
    assert_eq!(analytics_pairs_raw.len(), 2);
    let analytics_pairs: BTreeSet<(&str, bool, bool)> = analytics_pairs_raw.into_iter().collect();
    assert_eq!(
        analytics_pairs,
        BTreeSet::from([("demo", true, false), ("prod", false, true)])
    );

    // Direct lookup of FirebaseAnalyticsHelper (no `import dagger.`, only `javax.inject.Inject`).
    let fb_helper = query_json(&repo, &db, &["di", "FirebaseAnalyticsHelper"]);
    assert_eq!(fb_helper["lookup_outcome"], "unique");
    assert_eq!(fb_helper["items"][0]["binding_kind"], "constructor");
    assert_eq!(fb_helper["items"][0]["source_set"], "prod");

    // Custom @Dispatcher qualifier bindings on CoroutineDispatcher.
    let dispatchers = query_json(&repo, &db, &["di", "CoroutineDispatcher"]);
    assert_eq!(dispatchers["distinct_match_count"], 2);
    assert_eq!(dispatchers["excluded_test_count"], 2);
    let quals_raw: Vec<&str> = dispatchers["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|it| require_non_null(it, "qualifier_key", "dispatcher item").as_str().expect("qualifier_key"))
        .collect();
    assert_eq!(quals_raw.len(), 2);
    let quals: BTreeSet<&str> = quals_raw.into_iter().collect();
    assert_eq!(
        quals,
        BTreeSet::from([
            "known:com.google.samples.apps.nowinandroid.core.common.network.Dispatcher:1:com.google.samples.apps.nowinandroid.core.common.network.NiaDispatchers.Default",
            "known:com.google.samples.apps.nowinandroid.core.common.network.Dispatcher:1:com.google.samples.apps.nowinandroid.core.common.network.NiaDispatchers.IO",
        ])
    );

    // @TestInstallIn excluded by default and included with exact replacement partition when --include-tests.
    for (ty, prod_count, test_count, expected_test_file) in [
        ("SyncManager", 2usize, 1usize, "TestSyncModule.kt"),
        ("TopicsRepository", 1usize, 1usize, "TestDataModule.kt"),
        ("NewsRepository", 1usize, 1usize, "TestDataModule.kt"),
        ("CoroutineDispatcher", 2usize, 2usize, "TestDispatchersModule.kt"),
    ] {
        let default_q = query_json(&repo, &db, &["di", ty]);
        let default_items = default_q["items"].as_array().expect("items");
        assert_eq!(default_items.len(), prod_count, "default items len mismatch for {ty}");
        assert_eq!(default_q["distinct_match_count"], prod_count);
        assert_eq!(default_q["excluded_test_count"], test_count);
        assert!(default_items.iter().all(|it| it["purpose"] == "production"));

        let with_tests = query_json(&repo, &db, &["di", ty, "--include-tests"]);
        let all_items = with_tests["items"].as_array().expect("items");
        assert_eq!(all_items.len(), prod_count + test_count);
        assert_eq!(with_tests["excluded_test_count"], 0);
        let prod_seen = all_items.iter().filter(|it| it["purpose"] == "production").count();
        let test_items: Vec<_> = all_items
            .iter()
            .filter(|it| it["purpose"] == "test_replacement")
            .collect();
        assert_eq!(prod_seen, prod_count);
        assert_eq!(test_items.len(), test_count);
        assert!(
            test_items
                .iter()
                .all(|it| it["path"].as_str().is_some_and(|p| p.ends_with(expected_test_file))),
            "unexpected replacement module path for {ty}: {test_items:?}"
        );
    }

    // Strict DI single-card renderer intentionally rejects duplicate/unrepresentable combinations,
    // while `--view graph` preserves all alternatives and emits `@HiltViewModel` as `di_framework_target`.
    let (di_strict_code, di_strict_json, _) =
        run_allow_failure_json(&["projections-emit", "--extractor", "di", "--repo", repo_s]);
    assert_ne!(di_strict_code, 0, "strict DI renderer must reject ambiguous duplicate bindings");
    assert_eq!(di_strict_json["failure"]["first"]["code"], "AMBIGUOUS_BINDING");

    let nia_di_graph = run_json(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "graph",
        "--repo",
        repo_s,
    ]);
    let fw_labels: BTreeSet<&str> = nia_di_graph["entities"]
        .as_array()
        .expect("di entities")
        .iter()
        .filter(|e| e["kind"] == "di_framework_target")
        .filter_map(|e| e["label"].as_str())
        .collect();
    for vm_fqn in [
        "com.google.samples.apps.nowinandroid.MainActivityViewModel",
        "com.google.samples.apps.nowinandroid.feature.bookmarks.impl.BookmarksViewModel",
        "com.google.samples.apps.nowinandroid.feature.search.impl.SearchViewModel",
        "com.google.samples.apps.nowinandroid.feature.settings.impl.SettingsViewModel",
        "com.google.samples.apps.nowinandroid.feature.interests.impl.InterestsViewModel",
        "com.google.samples.apps.nowinandroid.feature.foryou.impl.ForYouViewModel",
        "com.google.samples.apps.nowinandroid.feature.topic.impl.TopicViewModel",
    ] {
        // Positive control: extracted as di_framework_target.
        assert!(
            fw_labels.contains(vm_fqn),
            "@HiltViewModel {vm_fqn} missing from di_framework_target entities"
        );
        // Negative invariant: NOT exposed as an ordinary DI producer.
        let simple = vm_fqn.rsplit('.').next().unwrap();
        let vm_q = query_json(&repo, &db, &["di", simple]);
        assert_eq!(vm_q["lookup_outcome"], "missing", "@HiltViewModel {simple} leaked as producer");
        assert_eq!(vm_q["distinct_match_count"], 0);
    }
}

#[test]
fn thunderbird_full_ground_truth_verification() {
    let Some(repo) = corpus_repo("thunderbird-android") else {
        return;
    };
    let tmp = TempDbDir::new("tb");
    let db = tmp.db("tb.db");

    // 1. Clean index across all 4,075 files (excluding 15 src/test/resources *.fixture.kt files) + incremental no-op identity preservation.
    let (full, _incr) = index_full_and_assert_noop(&repo, &db);
    let node_counts = require_non_null(&full, "node_counts_by_domain", "full")
        .as_object()
        .expect("node_counts_by_domain object");
    assert_eq!(node_counts.get("gradle").and_then(Value::as_u64), Some(341));
    assert_eq!(node_counts.get("manifest").and_then(Value::as_u64), Some(127));
    assert_eq!(node_counts.get("di").and_then(Value::as_u64), Some(3117));
    assert_eq!(
        node_counts.get("room"),
        None,
        "thunderbird-android must emit zero Room nodes"
    );
    let edge_counts = require_non_null(&full, "edge_counts_by_domain", "full")
        .as_object()
        .expect("edge_counts_by_domain object");
    assert!(edge_counts.get("gradle").and_then(Value::as_u64).unwrap_or(0) > 0);
    assert!(edge_counts.get("manifest").and_then(Value::as_u64).unwrap_or(0) > 0);
    assert!(edge_counts.get("di").and_then(Value::as_u64).unwrap_or(0) > 0);
    assert_eq!(edge_counts.get("room"), None);

    // Pinned revision + freshness attempt contract + file count oracle.
    let status = query_json(&repo, &db, &["status", "--verify", "--unresolved-limit", "20"]);
    assert_eq!(status["status"], "ok");
    assert_pinned_revision(&status, PINNED_TB_COMMIT);
    assert_freshness_honest(&status, "thunderbird-android");
    assert_eq!(status["stored_file_count"], 4075);
    assert!(reason_count(&status["top_unresolved_reasons"], "CONVENTION_PLUGIN_PARTIAL") > 0);
    assert!(reason_count(&status["top_unresolved_reasons"], "PLACEHOLDER_UNRESOLVED") > 0);

    // 2. Positively verify both non-Room JSON Schema changelog files classify as NotRoom with 0 diagnostics.
    for schema_rel in [
        "schemas/changelog-index.schema.json",
        "schemas/changelog-release.schema.json",
    ] {
        let full_path = repo.join(schema_rel);
        let bytes = std::fs::read(&full_path)
            .unwrap_or_else(|e| panic!("expected TB fixture file {schema_rel}: {e}"));
        let repo_path = RepoPath::new(schema_rel).expect("valid schema repo path");
        let intrinsic = extract_intrinsic(
            SourceFile {
                path: &repo_path,
                bytes: &bytes,
            },
            ParserKind::Json,
        )
        .unwrap_or_else(|e| panic!("extract_intrinsic failed for {schema_rel}: {e}"));
        assert_eq!(intrinsic.parse_status, ParseStatus::Ok, "{schema_rel} must parse ok");
        assert!(
            intrinsic.file_diagnostics.is_empty(),
            "{schema_rel} must produce 0 file diagnostics: {:?}",
            intrinsic.file_diagnostics
        );
        let room_facts = intrinsic.facts.room.expect("room facts present for JSON");
        assert_eq!(
            room_facts.json_candidate,
            Some(RoomJsonCandidate::NotRoom),
            "{schema_rel} must positively classify as RoomJsonCandidate::NotRoom"
        );
    }
    let room_diff = query_json(&repo, &db, &["room-diff"]);
    assert_eq!(room_diff["mode"], "no_exports");
    assert_eq!(room_diff["issues"], serde_json::json!([]));
    assert!(room_diff["history_id"].is_null());

    let repo_s = repo.to_str().unwrap();
    let room_proj = run_json(&["projections-emit", "--extractor", "room-schema", "--repo", repo_s]);
    assert_eq!(room_proj["schema"], "database/v0");
    assert_eq!(room_proj["entities"], serde_json::json!([]));
    assert_eq!(room_proj["relationships"], serde_json::json!([]));
    assert_eq!(room_proj["metadata"]["databases"], serde_json::json!([]));
    assert_eq!(room_proj["metadata"]["unresolved"], serde_json::json!([]));

    // 3. Gradle: composite build / `build-plugin` dedup + KMP `sourceSets` + blast-radius :core:featureflag.
    let tb_modules = run_json(&[
        "projections-emit",
        "--extractor",
        "modules",
        "--completeness",
        "exploration",
        "--repo",
        repo_s,
    ]);
    let included_builds: Vec<&str> = tb_modules["metadata"]["includedBuilds"]
        .as_array()
        .expect("includedBuilds")
        .iter()
        .map(|b| require_non_null(b, "buildId", "includedBuild").as_str().expect("buildId"))
        .collect();
    assert_eq!(
        included_builds,
        vec!["gradle.build:build-plugin", "gradle.build:components"],
        "build-plugin included by both root and components must deduplicate to 2 unique includedBuilds"
    );

    // KMP sourceSets ground-truth spot-check on feature/notification/api/build.gradle.kts.
    let notif_api_deps_raw: Vec<(&str, &str, &str, u64)> = tb_modules["relationships"]
        .as_array()
        .expect("tb relationships")
        .iter()
        .filter(|r| {
            r["kind"] == "depends-on"
                && r["from"] == "module:gradle.build%3A%253A/%3Afeature%3Anotification%3Aapi"
        })
        .map(|r| {
            let ev = &r["evidence"][0];
            assert_eq!(ev["source"], "feature/notification/api/build.gradle.kts");
            (
                r["to"].as_str().expect("to"),
                r["data"]["configuration"].as_str().expect("configuration"),
                r["data"]["scope"].as_str().expect("scope"),
                ev["location"]["line"].as_u64().expect("line"),
            )
        })
        .collect();
    assert_eq!(notif_api_deps_raw.len(), 5, "duplicate or missing KMP depends-on edges");
    let notif_api_deps: BTreeSet<(&str, &str, &str, u64)> = notif_api_deps_raw.into_iter().collect();
    assert_eq!(
        notif_api_deps,
        BTreeSet::from([
            ("module:gradle.build%3A%253A/%3Afeature%3Aaccount%3Aapi", "api", "api", 12),
            ("module:gradle.build%3A%253A/%3Acore%3Acommon", "implementation", "implementation", 14),
            ("module:gradle.build%3A%253A/%3Acore%3Afeatureflag", "implementation", "implementation", 15),
            ("module:gradle.build%3A%253A/%3Afeature%3Anotification%3Atesting", "implementation", "test", 18),
            ("module:gradle.build%3A%253A/%3Acore%3Aui%3Acompose%3Acommon", "implementation", "implementation", 21),
        ])
    );

    let (blast_summary, compile_items, _) =
        collect_all_blast_items(&repo, &db, ":core:featureflag", "compile-abi", false, "10");
    assert_eq!(blast_summary["truth_boundary"], "static_declarations_only");
    assert_eq!(blast_summary["count_is_lower_bound"], Value::Bool(false));
    assert_eq!(blast_summary["channels"]["export_compile"], 0);
    assert_eq!(blast_summary["compile_abi_impact"], 18);
    assert_eq!(compile_items.len(), 18);
    assert_eq!(blast_summary["runtime_impact"], 45);
    assert!(
        compile_items
            .iter()
            .any(|it| it["module_id"] == "gradle.module:gradle.build%3A%253A/%3Afeature%3Anotification%3Aapi"
                && it["depth"] == 1),
        "KMP commonMain consumer :feature:notification:api missing from compile_abi"
    );
    assert!(
        !compile_items
            .iter()
            .any(|it| it["module_id"] == "gradle.module:gradle.build%3A%253A/%3Afeature%3Aaccount%3Asetup"),
        "testImplementation-only consumer :feature:account:setup must not enter production compile_abi"
    );
    assert!(
        reason_count(&blast_summary["unresolved_cone"]["reasons"], "CONDITIONAL_SUBSTITUTION") > 0,
        "conditional substitution uncertainty for included build components must stay visible: {blast_summary}"
    );
    let blast_meta = query_json(&repo, &db, &["blast-radius", ":core:featureflag", "--section", "summary"]);
    assert_eq!(blast_meta["completeness"]["analysis"], "partial");

    let blast_tests = query_json(
        &repo,
        &db,
        &["blast-radius", ":core:featureflag", "--include-tests", "--section", "summary"],
    );
    assert_eq!(blast_tests["summary"]["test_codegen_impact"]["unit_test"], 13);

    // 4. Koin DI: exact 5 CatalogFeatureFlagProvider registrations + coverage honesty.
    let catalog_ff = query_json(&repo, &db, &["di", "CatalogFeatureFlagProvider"]);
    assert_eq!(catalog_ff["lookup_outcome"], "multiple");
    assert_eq!(catalog_ff["distinct_match_count"], 5);
    assert_eq!(
        catalog_ff["coverage"]["java_consumers"], "unsupported_known_gaps",
        "must honestly report java_consumers coverage gap: {}",
        catalog_ff["coverage"]
    );
    let ff_tuples_raw: Vec<(&str, &str, &str, &str)> = catalog_ff["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|it| {
            assert_eq!(it["family"], "koin");
            (
                it["source_set"].as_str().expect("source_set"),
                it["path"].as_str().expect("path"),
                it["qualifier_key"].as_str().expect("qualifier_key"),
                it["purpose"].as_str().expect("purpose"),
            )
        })
        .collect();
    assert_eq!(ff_tuples_raw.len(), 5);
    let ff_tuples: BTreeSet<(&str, &str, &str, &str)> = ff_tuples_raw.into_iter().collect();
    assert_eq!(
        ff_tuples,
        BTreeSet::from([
            (
                "commonMain",
                "core/featureflag/src/commonMain/kotlin/net/thunderbird/core/featureflag/CoreFeatureFlagDiModule.kt",
                "known:net.thunderbird.core.featureflag.inject.qualifier.InjectQualifier:1:Local",
                "production",
            ),
            (
                "commonMain",
                "core/featureflag/src/commonMain/kotlin/net/thunderbird/core/featureflag/CoreFeatureFlagDiModule.kt",
                "known:net.thunderbird.core.featureflag.inject.qualifier.InjectQualifier:1:Remote",
                "production",
            ),
            (
                "daily",
                "app-thunderbird/src/daily/kotlin/net/thunderbird/android/dev/DailyConfig.kt",
                "known:net.thunderbird.core.featureflag.inject.qualifier.InjectQualifier:1:InMemory",
                "unknown",
            ),
            (
                "debug",
                "app-k9mail/src/debug/kotlin/app/k9mail/dev/DebugConfig.kt",
                "known:net.thunderbird.core.featureflag.inject.qualifier.InjectQualifier:1:InMemory",
                "unknown",
            ),
            (
                "debug",
                "app-thunderbird/src/debug/kotlin/net/thunderbird/android/dev/DebugConfig.kt",
                "known:net.thunderbird.core.featureflag.inject.qualifier.InjectQualifier:1:InMemory",
                "unknown",
            ),
        ])
    );

    // Multi-service `binds arrayOf(...)` and `.binds(arrayOf(...))` must share the SAME reg_id per impl.
    let reg_ids_for = |ty: &str| -> BTreeSet<String> {
        query_json(&repo, &db, &["di", ty])["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|it| it["reg_id"].as_str().expect("reg_id").to_string())
            .collect()
    };
    let app_regs = reg_ids_for("AppNameProvider");
    assert_eq!(app_regs.len(), 2);
    assert_eq!(reg_ids_for("BrandNameProvider"), app_regs);
    assert_eq!(reg_ids_for("FilePrefixProvider"), app_regs);

    let acct_regs = reg_ids_for("AccountStateRepository");
    assert_eq!(acct_regs.len(), 1);
    assert_eq!(reg_ids_for("AuthStateStorage"), acct_regs);

    // Koin discovery graph: parameter retrieval lines vs ordinary get() lines, expect/actual endpoints,
    // and Kotlin MALFORMED_INPUT baseline accounting.
    let di_graph = run_json(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "graph",
        "--repo",
        repo_s,
    ]);
    assert_eq!(di_graph["schema"], "graph/v0");
    let di_entities = di_graph["entities"].as_array().expect("di entities");
    let side_effect_path = "feature/mail/message/list/internal/src/main/kotlin/net/thunderbird/feature/mail/message/list/internal/ui/state/sideeffect/MessageListSideEffectsDiModule.kt";
    // Slice 1 collapses untyped Koin `get()` requests out of floating `di_request` nodes into
    // `untypedRequestCount` + evidence on the owning `di_framework_target` entity, while
    // `parameters.get<Args>()` lines must never be recorded as DI requests.
    let floating_request_lines: BTreeSet<u64> = di_entities
        .iter()
        .filter(|e| e["kind"] == "di_request")
        .flat_map(|e| e["evidence"].as_array().expect("request evidence"))
        .filter(|ev| ev["source"] == side_effect_path)
        .map(|ev| ev["location"]["line"].as_u64().expect("line"))
        .collect();
    assert!(
        floating_request_lines.is_empty(),
        "untyped Koin get() calls must not emit floating di_request nodes; got {floating_request_lines:?}"
    );
    let side_effect_target = di_entities
        .iter()
        .find(|e| {
            e["kind"] == "di_framework_target"
                && e["evidence"]
                    .as_array()
                    .is_some_and(|evs| evs.iter().any(|ev| ev["source"] == side_effect_path))
        })
        .expect("missing di_framework_target for MessageListSideEffectsDiModule");
    assert_eq!(
        side_effect_target["data"]["untypedRequestCount"].as_u64(),
        Some(17),
        "expected 17 untyped get() requests collapsed onto di_framework_target: {side_effect_target}"
    );
    let request_lines: BTreeSet<u64> = side_effect_target["evidence"]
        .as_array()
        .expect("target evidence")
        .iter()
        .filter(|ev| ev["source"] == side_effect_path)
        .map(|ev| ev["location"]["line"].as_u64().expect("line"))
        .collect();
    for forbidden in [37u64, 51, 63] {
        assert!(
            !request_lines.contains(&forbidden),
            "parameters.get<Args>() incorrectly recorded as DI request at {side_effect_path}:{forbidden}"
        );
    }
    for required in [26u64, 27, 32, 33, 40, 41, 46, 47, 55, 56, 57, 58, 61, 64, 66, 67, 68] {
        assert!(
            request_lines.contains(&required),
            "ordinary Koin get() request missing at {side_effect_path}:{required}; got {request_lines:?}"
        );
    }

    // Exact 4 expect/actual Koin module relationship endpoint pairs (no duplicates).
    let expect_pairs_raw: Vec<(&str, &str)> = di_graph["relationships"]
        .as_array()
        .expect("di relationships")
        .iter()
        .filter(|r| r["kind"] == "implements_expect")
        .map(|r| (r["from"].as_str().expect("from"), r["to"].as_str().expect("to")))
        .collect();
    assert_eq!(expect_pairs_raw.len(), 4, "duplicate or missing implements_expect relationships");
    let expect_pairs: BTreeSet<(&str, &str)> = expect_pairs_raw.into_iter().collect();
    assert_eq!(
        expect_pairs,
        BTreeSet::from([
            (
                "di.module:koin/gradle.build%3A%253A/gradle.module%3Agradle.build%253A%25253A%2F%253Acore%253Afeatureflag/androidMain/net.thunderbird.core.featureflag.platformFeatureFlagDiModule/0",
                "di.module:koin/gradle.build%3A%253A/gradle.module%3Agradle.build%253A%25253A%2F%253Acore%253Afeatureflag/commonMain/net.thunderbird.core.featureflag.platformFeatureFlagDiModule/0",
            ),
            (
                "di.module:koin/gradle.build%3A%253A/gradle.module%3Agradle.build%253A%25253A%2F%253Acore%253Afeatureflag/jvmMain/net.thunderbird.core.featureflag.platformFeatureFlagDiModule/0",
                "di.module:koin/gradle.build%3A%253A/gradle.module%3Agradle.build%253A%25253A%2F%253Acore%253Afeatureflag/commonMain/net.thunderbird.core.featureflag.platformFeatureFlagDiModule/0",
            ),
            (
                "di.module:koin/gradle.build%3A%253A/gradle.module%3Agradle.build%253A%25253A%2F%253Afeature%253Anotification%253Aimpl/androidMain/net.thunderbird.feature.notification.impl.platformFeatureNotificationDiModule/0",
                "di.module:koin/gradle.build%3A%253A/gradle.module%3Agradle.build%253A%25253A%2F%253Afeature%253Anotification%253Aimpl/commonMain/net.thunderbird.feature.notification.impl.platformFeatureNotificationDiModule/0",
            ),
            (
                "di.module:koin/gradle.build%3A%253A/gradle.module%3Agradle.build%253A%25253A%2F%253Afeature%253Anotification%253Aimpl/jvmMain/net.thunderbird.feature.notification.impl.platformFeatureNotificationDiModule/0",
                "di.module:koin/gradle.build%3A%253A/gradle.module%3Agradle.build%253A%25253A%2F%253Afeature%253Anotification%253Aimpl/commonMain/net.thunderbird.feature.notification.impl.platformFeatureNotificationDiModule/0",
            ),
        ])
    );

    // Positive + regression verification for tree-sitter-kotlin-ng MALFORMED_INPUT delivery:
    // directly re-parse representative affected files (covering both error_spans and missing_spans)
    // AND every file reported by projection metadata.unresolved, asserting exact (source, reason, line, column)
    // parity so silently dropping diagnostics, losing spans, or swapping reasons fails immediately.
    let malformed_reported: Vec<(&str, &str, u64, u64)> = di_graph["metadata"]["unresolved"]
        .as_array()
        .expect("di metadata.unresolved")
        .iter()
        .filter(|u| u["code"] == "MALFORMED_INPUT")
        .map(|u| {
            (
                require_non_null(u, "source", "unresolved").as_str().expect("source"),
                require_non_null(u, "reason", "unresolved").as_str().expect("reason"),
                require_non_null(u, "line", "unresolved").as_u64().expect("line"),
                require_non_null(u, "column", "unresolved").as_u64().expect("column"),
            )
        })
        .collect();
    let baseline_files: BTreeSet<&str> = BTreeSet::from([
        "app-common/src/main/kotlin/net/thunderbird/app/common/feature/mail/message/mapper/DomainToLegacyMessageMapper.kt",
        "build-plugin/plugin/src/test/kotlin/net/thunderbird/gradle/plugin/featureflag/fake/FakeData.kt",
        "components/ui/bolt/src/commonMain/kotlin/net/thunderbird/components/ui/bolt/PreviewWithThemeLightDark.kt",
        "components/ui/bolt/src/commonMain/kotlin/net/thunderbird/components/ui/bolt/molecule/swipe/SwipeableRow.kt",
        "components/ui/bolt/src/commonMain/kotlin/net/thunderbird/components/ui/bolt/molecule/swipe/SwipeableRowState.kt",
        "components/ui/bolt/src/commonMain/kotlin/net/thunderbird/components/ui/bolt/molecule/tab/TabRowPrimary.kt",
        "components/ui/bolt/src/commonMain/kotlin/net/thunderbird/components/ui/bolt/organism/SubtitleTopAppBar.kt",
        "components/ui/bolt/src/commonMain/kotlin/net/thunderbird/components/ui/bolt/organism/TopAppBar.kt",
        "components/ui/bolt/src/commonMain/kotlin/net/thunderbird/components/ui/bolt/template/pager/PrimaryHorizontalTabPagerScope.kt",
        "components/ui/bolt/src/commonMain/kotlin/net/thunderbird/components/ui/bolt/template/pager/SecondaryHorizontalTabPagerScope.kt",
        "components/ui/testing/src/jvmMain/kotlin/net/thunderbird/components/ui/testing/JvmComposeUiTestScope.kt",
        "core/common/src/commonMain/kotlin/net/thunderbird/core/common/state/debug/ValueFormatter.kt",
        "core/common/src/commonTest/kotlin/net/thunderbird/core/common/state/debug/CommonStatePrettyPrinterTest.kt",
        "core/featureflag/src/commonMain/kotlin/net/thunderbird/core/featureflag/domain/usecase/DefaultFetchEnabledFeatureFlags.kt",
        "core/featureflag/src/commonMain/kotlin/net/thunderbird/core/featureflag/model/FlagRegistryOverride.kt",
        "core/featureflag/src/commonMain/kotlin/net/thunderbird/core/featureflag/provider/CatalogFeatureFlagProvider.kt",
        "core/featureflag/src/commonTest/kotlin/net/thunderbird/core/featureflag/serialization/DefaultFeatureFlagCatalogJsonParserTest.kt",
        "feature/account/settings/impl/src/test/kotlin/net/thunderbird/feature/account/settings/impl/ui/general/FakeSettingViewProvider.kt",
        "feature/account/settings/impl/src/test/kotlin/net/thunderbird/feature/account/settings/impl/ui/sendingMail/SendingMailSettingsViewModelTest.kt",
        "feature/debug-settings/src/main/kotlin/net/thunderbird/feature/debug/settings/ui/featureflag/DebugFeatureFlagSection.kt",
        "feature/launcher/src/main/kotlin/app/k9mail/feature/launcher/navigation/FeatureLauncherNavHost.kt",
        "feature/mail/message/list/api/src/main/kotlin/net/thunderbird/feature/mail/message/list/ui/component/molecule/AdaptiveMessageItemHeaderRow.kt",
        "feature/mail/message/list/api/src/main/kotlin/net/thunderbird/feature/mail/message/list/ui/component/organism/NewMessageItem.kt",
        "feature/mail/message/list/api/src/main/kotlin/net/thunderbird/feature/mail/message/list/ui/component/organism/ReadMessageItem.kt",
        "feature/mail/message/list/api/src/main/kotlin/net/thunderbird/feature/mail/message/list/ui/component/organism/UnreadMessageItem.kt",
        "feature/mail/message/list/internal/src/test/kotlin/net/thunderbird/feature/mail/message/list/internal/domain/usecase/CreateArchiveFolderTest.kt",
        "feature/mail/message/list/internal/src/test/kotlin/net/thunderbird/feature/mail/message/list/internal/ui/MessageListScreenRendererTest.kt",
        "feature/mail/message/reader/api/src/androidMain/kotlin/net/thunderbird/feature/mail/message/reader/api/ui/component/organism/AttachmentCard.kt",
        "feature/notification/api/src/androidMain/kotlin/net/thunderbird/feature/notification/api/ui/layout/InAppNotificationHostLayout.kt",
        "feature/notification/api/src/commonMain/kotlin/net/thunderbird/feature/notification/api/ui/host/visual/InAppNotificationVisual.kt",
        "feature/notification/impl/src/androidMain/kotlin/net/thunderbird/feature/notification/impl/intent/action/NotificationActionIntentCreator.kt",
        "legacy/ui/legacy/src/main/java/com/fsck/k9/ui/messagelist/MessageListAdapter.kt",
        "legacy/ui/legacy/src/main/java/com/fsck/k9/ui/messagelist/MessageListLoader.kt",
        "legacy/ui/legacy/src/main/java/com/fsck/k9/ui/messageview/AttachmentListModalBottomSheet.kt",
        "legacy/ui/legacy/src/main/java/com/fsck/k9/ui/settings/general/LanguagePreference.kt",
        "legacy/ui/legacy/src/test/java/com/fsck/k9/ui/messagelist/MessageListAdapterTest.kt",
        "library/pii-safe/compiler-plugin/src/main/kotlin/net/thunderbird/piisafe/compiler/fir/checkers/HasPiiPropagationChecker.kt",
        "library/pii-safe/compiler-plugin/src/main/kotlin/net/thunderbird/piisafe/compiler/fir/checkers/HasPiiRequiresAnnotatedPropertyChecker.kt",
        "library/pii-safe/compiler-plugin/src/main/kotlin/net/thunderbird/piisafe/compiler/ir/builder/IrCallBuilder.kt",
        "library/pii-safe/compiler-plugin/src/main/kotlin/net/thunderbird/piisafe/compiler/ir/transformer/ToStringOverridePiiSafeTransformer.kt",
        "mail/protocols/imap/src/main/java/com/fsck/k9/mail/store/imap/ImapUtility.kt",
        "mail/protocols/imap/src/main/java/com/fsck/k9/mail/store/imap/RealImapConnection.kt",
        "mail/protocols/imap/src/test/java/com/fsck/k9/mail/store/imap/RealImapStoreTest.kt",
        "mail/protocols/pop3/src/test/java/com/fsck/k9/mail/store/pop3/Pop3FolderTest.kt",
        "mail/protocols/smtp/src/main/java/com/fsck/k9/mail/transport/smtp/SmtpTransport.kt",
    ]);
    assert_eq!(baseline_files.len(), 45);
    let reported_files: BTreeSet<&str> = malformed_reported.iter().map(|t| t.0).collect();
    assert!(
        reported_files.is_subset(&baseline_files),
        "new Kotlin parser regressions outside pinned baseline: {:?}",
        reported_files.difference(&baseline_files).collect::<Vec<_>>()
    );
    assert!(
        malformed_reported.len() <= 106,
        "MALFORMED_INPUT regressed above pinned baseline (106): got {}",
        malformed_reported.len()
    );
    let mut expected_from_parser: Vec<(String, String, u64, u64)> = Vec::new();
    for rel in &baseline_files {
        let full = repo.join(rel);
        let bytes = std::fs::read(&full)
            .unwrap_or_else(|e| panic!("MALFORMED_INPUT file missing {rel}: {e}"));
        let rp = RepoPath::new_non_empty(*rel).expect("valid repo path");
        let intrinsic = extract_intrinsic(SourceFile { path: &rp, bytes: &bytes }, ParserKind::Kotlin)
            .unwrap_or_else(|e| panic!("extract_intrinsic failed on {rel}: {e}"));
        for diag in intrinsic.file_diagnostics {
            if diag.reason_code != ReasonCode::MalformedInput {
                continue;
            }
            if let DiagnosticLocation::Source { span, .. } = diag.location {
                expected_from_parser.push((
                    (*rel).to_string(),
                    diag.message_key,
                    u64::from(span.line()),
                    u64::from(span.col()),
                ));
            }
        }
    }
    expected_from_parser.sort();
    let mut actual_sorted: Vec<(String, String, u64, u64)> = malformed_reported
        .into_iter()
        .map(|(s, r, l, c)| (s.to_string(), r.to_string(), l, c))
        .collect();
    actual_sorted.sort();
    assert_eq!(
        actual_sorted, expected_from_parser,
        "projection MALFORMED_INPUT diagnostics must match direct tree-sitter-kotlin-ng error/missing spans exactly"
    );

    // 5. Manifest: multi-page pagination (55 components across 2 pages) + exact structural authority tuples.
    let (components, manifest_pages) = collect_all_manifest_items(&repo, &db, "components");
    assert_eq!(manifest_pages, 2, "55 TB components at limit=50 must span 2 pages");
    assert_eq!(components.len(), 55);
    let catalog_act = components
        .iter()
        .find(|c| c["declared_name"] == ".CatalogActivity")
        .expect("CatalogActivity");
    assert_eq!(catalog_act["exported_state"], "true");
    assert_eq!(catalog_act["launcher_only"], Value::Bool(true));

    let manifest_proj = run_json(&["projections-emit", "--extractor", "manifest", "--repo", repo_s]);
    let provider_authorities_raw: Vec<(&str, &str, Vec<&str>)> = manifest_proj["entities"]
        .as_array()
        .expect("manifest entities")
        .iter()
        .filter(|e| e["kind"] == "android-component" && e["data"]["authorities"].is_array())
        .map(|e| {
            let src = e["evidence"][0]["source"].as_str().expect("source");
            let label = e["label"].as_str().expect("label");
            let auths: Vec<&str> = e["data"]["authorities"]
                .as_array()
                .expect("authorities")
                .iter()
                .map(|a| a.as_str().expect("authority string"))
                .collect();
            (src, label, auths)
        })
        .collect();
    assert_eq!(provider_authorities_raw.len(), 9, "duplicate or missing provider authorities");
    let provider_authorities: BTreeSet<(&str, &str, Vec<&str>)> =
        provider_authorities_raw.into_iter().collect();
    assert_eq!(
        provider_authorities,
        BTreeSet::from([
            (
                "app-k9mail/src/main/AndroidManifest.xml",
                "androidx.startup.InitializationProvider",
                vec!["${applicationId}.androidx-startup"],
            ),
            (
                "app-thunderbird/src/main/AndroidManifest.xml",
                "androidx.startup.InitializationProvider",
                vec!["${applicationId}.androidx-startup"],
            ),
            (
                "core/android/common/src/main/AndroidManifest.xml",
                ".camera.provider.CaptureImageFileProvider",
                vec!["${applicationId}.activity"],
            ),
            (
                "feature/migration/provider/src/main/AndroidManifest.xml",
                "app.k9mail.feature.migration.provider.SettingsProvider",
                vec!["${applicationId}.settings"],
            ),
            (
                "feature/migration/qrcode/src/main/AndroidManifest.xml",
                ".settings.QrCodeSettingsFileProvider",
                vec!["${applicationId}.qrcode.settings"],
            ),
            (
                "legacy/common/src/main/AndroidManifest.xml",
                "com.fsck.k9.provider.AttachmentProvider",
                vec!["${applicationId}.attachmentprovider"],
            ),
            (
                "legacy/common/src/main/AndroidManifest.xml",
                "com.fsck.k9.provider.AttachmentTempFileProvider",
                vec!["${applicationId}.tempfileprovider"],
            ),
            (
                "legacy/common/src/main/AndroidManifest.xml",
                "com.fsck.k9.provider.DecryptedFileProvider",
                vec!["${applicationId}.decryptedfileprovider"],
            ),
            (
                "legacy/common/src/main/AndroidManifest.xml",
                "com.fsck.k9.provider.RawMessageProvider",
                vec!["${applicationId}.rawmessageprovider"],
            ),
        ])
    );

    // Also verify RedirectUriReceiverActivity intent-filter keeps `${applicationId}` host intact.
    assert!(manifest_proj["entities"].as_array().unwrap().iter().any(|e| {
        e["kind"] == "intent-filter"
            && e["label"] == "net.openid.appauth.RedirectUriReceiverActivity:intent-filter#0"
            && e["evidence"][0]["source"] == "legacy/common/src/main/AndroidManifest.xml"
            && e["data"]["actions"] == serde_json::json!(["android.intent.action.VIEW"])
            && e["data"]["schemes"] == serde_json::json!(["msauth"])
            && e["data"]["authorities"].as_array().is_some_and(|auths| {
                auths.iter().any(|a| a["host"] == "${applicationId}")
            })
    }));
}

/// Regression test: `gradle::resolve` emits `"dep"` edges and `is_allowed_trace_edge_kind`
/// must include `"dep"` so `query trace` finds `:app -> :core:model`.
#[test]
fn nowinandroid_trace_app_to_core_model() {
    let Some(repo) = corpus_repo_pinned("nowinandroid", PINNED_NIA_COMMIT) else {
        return;
    };
    let tmp = TempDbDir::new("nia-trace");
    let db = tmp.db("nia.db");
    index_full_and_assert_noop(&repo, &db);

    // Independently confirm direct dependency edge exists via blast-radius.
    let (_summary, compile_items, _) =
        collect_all_blast_items(&repo, &db, ":core:model", "compile-abi", false, "50");
    assert!(compile_items.iter().any(|it| {
        it["module_id"] == "gradle.module:gradle.build%3A%253A/%3Aapp" && it["depth"] == 1
    }));

    let trace = query_json(&repo, &db, &["trace", ":app", ":core:model"]);
    assert_eq!(trace["found"], Value::Bool(true), "expected direct 1-hop path: {trace}");
    assert_eq!(trace["shortest_length"], 1);
    assert_eq!(trace["stop_reason"], "FOUND");
    assert_eq!(trace["truncated"], Value::Bool(false));
    let hops = trace["hops"].as_array().expect("trace hops");
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0]["from_id"], "gradle.module:gradle.build%3A%253A/%3Aapp");
    assert_eq!(hops[0]["to_id"], "gradle.module:gradle.build%3A%253A/%3Acore%3Amodel");
    assert_eq!(hops[0]["kind"], "dep");
    assert_eq!(hops[0]["knowledge"], "derived");
}

/// Same `is_allowed_trace_edge_kind` regression test on `thunderbird-android`.
#[test]
fn thunderbird_trace_app_to_featureflag() {
    let Some(repo) = corpus_repo_pinned("thunderbird-android", PINNED_TB_COMMIT) else {
        return;
    };
    let tmp = TempDbDir::new("tb-trace");
    let db = tmp.db("tb.db");
    index_full_and_assert_noop(&repo, &db);

    // Independently confirm direct dependency edge exists via blast-radius.
    let (_summary, compile_items, _) =
        collect_all_blast_items(&repo, &db, ":core:featureflag", "compile-abi", false, "50");
    assert!(compile_items.iter().any(|it| {
        it["module_id"] == "gradle.module:gradle.build%3A%253A/%3Aapp-thunderbird"
            && it["depth"] == 1
    }));

    let trace = query_json(&repo, &db, &["trace", ":app-thunderbird", ":core:featureflag"]);
    assert_eq!(trace["found"], Value::Bool(true), "expected direct 1-hop path: {trace}");
    assert_eq!(trace["shortest_length"], 1);
    assert_eq!(trace["stop_reason"], "FOUND");
    assert_eq!(trace["truncated"], Value::Bool(false));
    let hops = trace["hops"].as_array().expect("trace hops");
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0]["from_id"], "gradle.module:gradle.build%3A%253A/%3Aapp-thunderbird");
    assert_eq!(hops[0]["to_id"], "gradle.module:gradle.build%3A%253A/%3Acore%3Afeatureflag");
    assert_eq!(hops[0]["kind"], "dep");
    assert_eq!(hops[0]["knowledge"], "derived");
}

/// Regression test: same-package cross-file nested `AutoMigrationSpec` references
/// (`DatabaseMigrations.Schema2to3/10to11/11to12` in `NiaDatabase.kt`) must bind to
/// declarations in `DatabaseMigrations.kt` with full `AutoMigrationEvidence`.
#[test]
fn nowinandroid_room_automigration_declaration_evidence() {
    let Some(repo) = corpus_repo_pinned("nowinandroid", PINNED_NIA_COMMIT) else {
        return;
    };
    let tmp = TempDbDir::new("nia-room-spec");
    let db = tmp.db("nia.db");
    index_full_and_assert_noop(&repo, &db);

    let spec_file = "core/database/src/main/kotlin/com/google/samples/apps/nowinandroid/core/database/DatabaseMigrations.kt";
    let pkg = "com.google.samples.apps.nowinandroid.core.database.DatabaseMigrations";

    // v2 -> v3: @RenameColumn(topics.description -> shortDescription)
    let d2_3 = query_json(&repo, &db, &["room-diff", "--from-version", "2", "--to-version", "3"]);
    let e2_3 = d2_3["report"]["declaration_evidence"].as_array().expect("v2->v3 evidence");
    assert_eq!(e2_3.len(), 1, "expected 1 RenameColumn declaration in v2->v3: {e2_3:?}");
    assert_eq!(e2_3[0]["from_version"], 2);
    assert_eq!(e2_3[0]["to_version"], 3);
    assert_eq!(e2_3[0]["spec_class"], format!("{pkg}.Schema2to3"));
    assert_eq!(e2_3[0]["evidence"]["path"], spec_file);
    assert_eq!(e2_3[0]["evidence"]["snippet_role"], "auto_migration_spec");
    assert_eq!(
        e2_3[0]["kind"],
        serde_json::json!({
            "kind": "rename_column",
            "table_name": "topics",
            "from_column_name": "description",
            "to_column_name": "shortDescription"
        })
    );
    assert!(
        d2_3["report"]["interpreted_findings"]
            .as_array()
            .expect("interpreted_findings")
            .iter()
            .any(|f| {
                f["change_code"] == "column_renamed_via_spec"
                    && f["object_key"] == "column:topics.description->shortDescription"
                    && f["declared_by_spec"] == Value::Bool(true)
                    && f["detail"]["from_column"] == "description"
                    && f["detail"]["to_column"] == "shortDescription"
            }),
        "expected column_renamed_via_spec interpreted finding for topics.description->shortDescription"
    );

    // v10 -> v11: @DeleteColumn(news_resources.episode_id) + @DeleteTable.Entries(episodes_authors, episodes)
    let d10_11 = query_json(&repo, &db, &["room-diff", "--from-version", "10", "--to-version", "11"]);
    assert_eq!(d10_11["report"]["potential_data_loss"], Value::Bool(true));
    let e10_11 = d10_11["report"]["declaration_evidence"].as_array().expect("v10->v11 evidence");
    assert_eq!(e10_11.len(), 3, "expected 3 declaration ops in v10->v11: {e10_11:?}");
    assert!(e10_11.iter().all(|e| {
        e["from_version"] == 10
            && e["to_version"] == 11
            && e["spec_class"] == format!("{pkg}.Schema10to11")
            && e["evidence"]["path"] == spec_file
            && e["evidence"]["snippet_role"] == "auto_migration_spec"
    }));
    let ops_10_11: BTreeSet<String> = e10_11
        .iter()
        .map(|e| serde_json::to_string(&e["kind"]).unwrap())
        .collect();
    assert_eq!(
        ops_10_11,
        BTreeSet::from([
            serde_json::to_string(&serde_json::json!({
                "kind": "delete_column",
                "table_name": "news_resources",
                "column_name": "episode_id"
            }))
            .unwrap(),
            serde_json::to_string(&serde_json::json!({
                "kind": "delete_table",
                "table_name": "episodes_authors"
            }))
            .unwrap(),
            serde_json::to_string(&serde_json::json!({
                "kind": "delete_table",
                "table_name": "episodes"
            }))
            .unwrap(),
        ])
    );
    for obj in [
        "column:news_resources.episode_id",
        "table:episodes",
        "table:episodes_authors",
    ] {
        assert!(
            d10_11["report"]["interpreted_findings"]
                .as_array()
                .expect("interpreted_findings")
                .iter()
                .any(|f| f["object_key"] == obj
                    && f["severity"] == "destructive"
                    && f["declared_by_spec"] == Value::Bool(true)),
            "expected destructive + declared_by_spec=true for {obj} in v10->v11"
        );
    }

    // v11 -> v12: @DeleteTable.Entries(news_resources_authors, authors)
    let d11_12 = query_json(&repo, &db, &["room-diff", "--from-version", "11", "--to-version", "12"]);
    assert_eq!(d11_12["report"]["potential_data_loss"], Value::Bool(true));
    let e11_12 = d11_12["report"]["declaration_evidence"].as_array().expect("v11->v12 evidence");
    assert_eq!(e11_12.len(), 2, "expected 2 DeleteTable ops in v11->v12: {e11_12:?}");
    assert!(e11_12.iter().all(|e| {
        e["from_version"] == 11
            && e["to_version"] == 12
            && e["spec_class"] == format!("{pkg}.Schema11to12")
            && e["evidence"]["path"] == spec_file
            && e["evidence"]["snippet_role"] == "auto_migration_spec"
    }));
    let ops_11_12: BTreeSet<String> = e11_12
        .iter()
        .map(|e| serde_json::to_string(&e["kind"]).unwrap())
        .collect();
    assert_eq!(
        ops_11_12,
        BTreeSet::from([
            serde_json::to_string(&serde_json::json!({
                "kind": "delete_table",
                "table_name": "news_resources_authors"
            }))
            .unwrap(),
            serde_json::to_string(&serde_json::json!({
                "kind": "delete_table",
                "table_name": "authors"
            }))
            .unwrap(),
        ])
    );
    for obj in ["table:news_resources_authors", "table:authors"] {
        assert!(
            d11_12["report"]["interpreted_findings"]
                .as_array()
                .expect("interpreted_findings")
                .iter()
                .any(|f| f["object_key"] == obj
                    && f["severity"] == "destructive"
                    && f["declared_by_spec"] == Value::Bool(true)),
            "expected destructive + declared_by_spec=true for {obj} in v11->v12"
        );
    }
}

/// Regression test: hashing `CACHE_NAME = "ContactCache"` into `"sha256:..."` must NOT trigger
/// a spurious `AMBIGUOUS_BINDING / koin_registry_delimiter_collision` diagnostic on
/// `ContactDiModule.kt:12` when the original plaintext contains no colon.
#[test]
fn thunderbird_koin_const_named_qualifier_no_spurious_collision() {
    let Some(repo) = corpus_repo_pinned("thunderbird-android", PINNED_TB_COMMIT) else {
        return;
    };
    let repo_s = repo.to_str().unwrap();
    let di_graph = run_json(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "graph",
        "--repo",
        repo_s,
    ]);
    let target_src = "core/android/common/src/main/kotlin/net/thunderbird/core/android/common/contact/ContactDiModule.kt";

    // Positive control: the qualified Cache exposure at ContactDiModule.kt:12 MUST still be emitted.
    let cache_exposure = di_graph["relationships"]
        .as_array()
        .expect("di relationships")
        .iter()
        .find(|r| {
            r["kind"] == "exposes"
                && r["data"]["registryKey"]["classifier_name"] == "net.thunderbird.core.common.cache.Cache"
                && r["evidence"].as_array().is_some_and(|evs| {
                    evs.iter().any(|ev| ev["source"] == target_src && ev["location"]["line"] == 12)
                })
        })
        .expect("expected Cache exposure at ContactDiModule.kt:12");
    assert_eq!(cache_exposure["data"]["is_primary"], Value::Bool(true));
    let qualifier = cache_exposure["data"]["registryKey"]["qualifier_value"]
        .as_str()
        .expect("qualified Cache registration");
    assert!(
        !qualifier.is_empty(),
        "Cache exposure must remain qualified (cannot fix collision by stripping qualifier): {cache_exposure}"
    );
    assert_ne!(
        cache_exposure["data"]["registryKeyDelimiterCollision"],
        Value::Bool(true),
        "ContactCache has no ':'; synthetic sha256: prefix must not trigger delimiter collision: {cache_exposure}"
    );

    let spurious_diag = di_graph["metadata"]["unresolved"]
        .as_array()
        .expect("metadata.unresolved")
        .iter()
        .any(|u| {
            u["source"] == target_src
                && u["line"] == 12
                && u["code"] == "AMBIGUOUS_BINDING"
                && u["reason"] == "koin_registry_delimiter_collision"
        });
    assert!(
        !spurious_diag,
        "ContactDiModule.kt:12 must not emit koin_registry_delimiter_collision"
    );
}
