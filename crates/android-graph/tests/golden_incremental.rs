//! Golden fixture & strict incremental-vs-clean equivalence integration tests.
//!
//! Drives the real compiled `android-graph` binary (`CARGO_BIN_EXE_android-graph`)
//! alongside `store` and `analysis` public APIs across all four extractors (Gradle, Room,
//! Manifest, DI), CLI queries, snapshot diffs, doctor checks, isolated single-domain edits,
//! Git metadata-only publications, and a hardened incremental mutation matrix.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use analysis::contracts::{DomainKind, IntrinsicFile, ParseStatus, ResolutionOptions};
use analysis::dispatch::extract_intrinsic;
use analysis::id::{RoomHistoryId, RoomSchemaVersionId};
use analysis::model::gradle::GradleContextFacts;
use analysis::source::{DiscoveredFile, RepoInventory, RepoPath, SourceFile};
use analysis::{di, gradle, manifest};
use serde_json::Value;
use sha2::{Digest, Sha256};
use store::diff::{SnapshotDiffKind, SnapshotDiffOptions, diff_snapshots};
use store::index::{export_static_snapshot, read_plan_snapshot};
use store::query::{GraphStatusRequest, QueryEngine};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory under `std::env::temp_dir()` (cleaned up on drop).
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "agm-golden-inc-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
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

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_android-graph")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("execute android-graph binary")
}

fn run_cli_json(args: &[&str]) -> Value {
    let out = run_cli(args);
    assert!(
        out.status.success(),
        "command failed ({:?}):\nargs: {:?}\nstdout: {}\nstderr: {}",
        out.status,
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from {:?}: {e}\nstdout: {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_cli_text(args: &[&str]) -> String {
    let out = run_cli(args);
    assert!(
        out.status.success(),
        "command failed ({:?}):\nargs: {:?}\nstdout: {}\nstderr: {}",
        out.status,
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("UTF-8 stdout")
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(&path, content).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

fn remove_file(root: &Path, rel: &str) {
    let path = root.join(rel);
    fs::remove_file(&path).unwrap_or_else(|e| panic!("remove {}: {e}", path.display()));
}

#[cfg(unix)]
fn create_symlink(link_path: &Path, target: &Path) {
    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent).expect("create symlink parent");
    }
    let _ = fs::remove_file(link_path);
    std::os::unix::fs::symlink(target, link_path)
        .unwrap_or_else(|e| panic!("symlink {} -> {}: {e}", link_path.display(), target.display()));
}

fn canonical_root_str(repo: &Path) -> String {
    fs::canonicalize(repo)
        .expect("canonicalize repo")
        .to_str()
        .expect("UTF-8 repo root")
        .to_string()
}

/// Normalizes ONLY known volatile metadata fields at their exact JSON locations.
fn normalize_query_volatile(value: &mut Value) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    if let Some(meta) = obj.get_mut("meta").and_then(Value::as_object_mut) {
        if let Some(ident) = meta.get_mut("identity").and_then(Value::as_object_mut) {
            if ident.contains_key("db_instance_id") {
                ident.insert("db_instance_id".to_string(), Value::String("<DB_ID>".into()));
            }
            if ident.contains_key("write_generation") {
                ident.insert("write_generation".to_string(), Value::String("<GEN>".into()));
            }
        }
        if meta.contains_key("indexed_at") {
            meta.insert("indexed_at".to_string(), Value::String("<INDEXED_AT>".into()));
        }
    }
    if obj.contains_key("db_path") {
        obj.insert("db_path".to_string(), Value::String("<DB_PATH>".into()));
    }
    if let Some(fresh) = obj.get_mut("freshness").and_then(Value::as_object_mut) {
        if fresh.contains_key("checked_started_at") {
            fresh.insert(
                "checked_started_at".to_string(),
                Value::String("<TS>".into()),
            );
        }
        if fresh.contains_key("checked_finished_at") {
            fresh.insert(
                "checked_finished_at".to_string(),
                Value::String("<TS>".into()),
            );
        }
    }
}

fn digest_hex(summary_json: &Value) -> String {
    let arr = summary_json["identity"]["canonical_digest"]
        .as_array()
        .expect("canonical_digest byte array");
    let mut s = String::with_capacity(64);
    for b in arr {
        let byte = b.as_u64().expect("digest byte") as u8;
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

fn assert_complete_delivery(label: &str, json: &Value) {
    let comp = json
        .get("completeness")
        .unwrap_or_else(|| panic!("[{label}] missing completeness field: {json}"));
    assert_eq!(
        comp["delivery"],
        Value::String("complete".to_string()),
        "[{label}] truncated delivery in response: {comp}"
    );
    if let Some(cur) = json.get("next_cursor") {
        assert!(
            cur.is_null(),
            "[{label}] expected full unpaginated result (next_cursor=null), got {cur}"
        );
    }
    if let Some(trunc) = json.get("truncated") {
        assert_eq!(
            trunc,
            &Value::Bool(false),
            "[{label}] response was truncated: {json}"
        );
    }
}

/// Checks an `index --format json` receipt strictly against expected incremental counters.
#[allow(clippy::too_many_arguments)]
fn assert_receipt(
    step: &str,
    receipt: &Value,
    expected_db_id: &str,
    expected_gen: u64,
    expected_noop: bool,
    expected_reparsed: u64,
    expected_removed: u64,
    expected_domains: &[&str],
) {
    assert_eq!(
        receipt["identity"]["db_instance_id"].as_str(),
        Some(expected_db_id),
        "[{step}] db_instance_id changed unexpectedly: {receipt}"
    );
    assert_eq!(
        receipt["identity"]["write_generation"].as_u64(),
        Some(expected_gen),
        "[{step}] unexpected write_generation: {receipt}"
    );
    assert_eq!(
        receipt["was_noop"].as_bool(),
        Some(expected_noop),
        "[{step}] unexpected was_noop: {receipt}"
    );
    assert_eq!(
        receipt["reparsed_files"].as_u64(),
        Some(expected_reparsed),
        "[{step}] unexpected reparsed_files: {receipt}"
    );
    assert_eq!(
        receipt["removed_files"].as_u64(),
        Some(expected_removed),
        "[{step}] unexpected removed_files: {receipt}"
    );
    let mut actual_doms: Vec<&str> = receipt["domains_recomputed"]
        .as_array()
        .expect("domains_recomputed array")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    actual_doms.sort();
    let mut exp_doms: Vec<&str> = expected_domains.to_vec();
    exp_doms.sort();
    assert_eq!(
        actual_doms, exp_doms,
        "[{step}] unexpected domains_recomputed: {receipt}"
    );
}

// ============================================================================
// Pure in-memory analysis helper (for projection fields omitted from CLI DTOs)
// ============================================================================

/// Pure in-memory extraction + Phase B resolution helper with synthetic empty symlink/declared
/// resolution tables (targeted at projection fields omitted from CLI DTOs; NOT a substitute for
/// full binary discovery/TOCTOU tests).
fn extract_and_resolve_repo_in_memory(
    repo: &Path,
    files_rel: &[(&str, analysis::contracts::ParserKind)],
) -> (
    RepoInventory,
    Vec<IntrinsicFile>,
    analysis::contracts::DomainOutput,
    GradleContextFacts,
    analysis::contracts::DomainOutput,
    analysis::contracts::DomainOutput,
) {
    let mut discovered = Vec::new();
    let mut intrinsic_files = Vec::new();
    for &(rel, pk) in files_rel {
        let bytes = fs::read(repo.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let sha: [u8; 32] = Sha256::digest(&bytes).into();
        let rp = RepoPath::new_non_empty(rel).unwrap();
        let intr = extract_intrinsic(
            SourceFile {
                path: &rp,
                bytes: &bytes,
            },
            pk,
        )
        .unwrap_or_else(|e| panic!("extract {rel}: {e}"));
        discovered.push(DiscoveredFile {
            path: rp,
            parser_kind: pk,
            content_sha256: sha,
            byte_len: bytes.len() as u64,
        });
        intrinsic_files.push(intr);
    }
    let inv = RepoInventory {
        files: discovered,
        resolutions: Vec::new(),
        declared_resolutions: Vec::new(),
        room_schema_roots: Vec::new(),
        referenced_missing_paths: Vec::new(),
    };
    let opts = ResolutionOptions::v1_default();
    let gradle_pairs: Vec<_> = intrinsic_files
        .iter()
        .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
        .collect();
    let (gradle_out, gradle_ctx) = gradle::resolve([1u8; 32], &gradle_pairs, &inv, &opts);
    gradle_out.validate().expect("gradle output valid");

    let manifest_pairs: Vec<_> = intrinsic_files
        .iter()
        .filter_map(|f| f.facts.manifest.as_ref().map(|m| (f, m)))
        .collect();
    let manifest_out = manifest::resolve([2u8; 32], &manifest_pairs, &inv, &gradle_ctx, &opts);
    manifest_out.validate().expect("manifest output valid");

    let di_pairs: Vec<_> = intrinsic_files
        .iter()
        .filter_map(|f| f.facts.di.as_ref().map(|d| (f, d)))
        .collect();
    let di_out = di::resolve([3u8; 32], &di_pairs, &inv, &gradle_ctx, &opts);
    di_out.validate().expect("di output valid");

    (inv, intrinsic_files, gradle_out, gradle_ctx, manifest_out, di_out)
}

// ============================================================================
// Rich Synthetic Android Monorepo Fixture (all 4 extractors)
// ============================================================================

const GOLDEN_SETTINGS_KTS: &str = r#"rootProject.name = "GoldenShop"
enableFeaturePreview("TYPESAFE_PROJECT_ACCESSORS")

pluginManagement {
    repositories {
        google()
        mavenCentral()
    }
}

include(":app")
include(":core:model")
include(":core:data")
include(":feature:cart")
include(":feature:fixtures-consumer")
include(":feature:runtime-consumer")
include(":feature:compile-consumer")
include(":legacy:groovy")

project(":legacy:groovy").projectDir = file("modules/legacy-groovy")

includeBuild("composite-kit") {
    dependencySubstitution {
        substitute(module("com.golden:kit-logger")).using(project(":kit-logger"))
    }
}
"#;

const GOLDEN_VERSION_CATALOG: &str = r#"[versions]
coroutines = "1.9.0"
junit = "4.13.2"
room = "2.6.1"

[libraries]
kotlinx-coroutines-core = { module = "org.jetbrains.kotlinx:kotlinx-coroutines-core", version.ref = "coroutines" }
junit = { group = "junit", name = "junit", version.ref = "junit" }
androidx-room-compiler = { module = "androidx.room:room-compiler", version.ref = "room" }
slf4j-api = { module = "org.slf4j:slf4j-api" }
kit-logger-ext = { module = "com.golden:kit-logger", version = "1.0.0" }

[bundles]
async-core = ["kotlinx-coroutines-core", "slf4j-api"]
"#;

const GOLDEN_COMPOSITE_SETTINGS: &str = r#"rootProject.name = "composite-kit"
include(":kit-logger")
"#;

const GOLDEN_COMPOSITE_LOGGER_BUILD: &str = r#"plugins {
    id("java-library")
}
"#;

const GOLDEN_CORE_MODEL_BUILD: &str = r#"plugins {
    id("com.android.library")
    id("java-test-fixtures")
}
dependencies {
    api(libs.bundles.async.core)
    compileOnly("androidx.annotation:annotation:1.8.2")
}
"#;

const GOLDEN_CORE_DATA_BUILD: &str = r#"plugins {
    id("com.android.library")
    id("com.google.devtools.ksp")
}
dependencies {
    api(projects.core.model)
    implementation(libs.kit.logger.ext)
    runtimeOnly("com.google.code.gson:gson:2.11.0")
    ksp(libs.androidx.room.compiler)
    testImplementation(libs.junit)
    implementation("com.golden.dynamic:${dynamicVersion}:1.0.0")
}
"#;

const GOLDEN_FIXTURES_CONSUMER_BUILD: &str = r#"plugins {
    id("com.android.library")
    id("java-test-fixtures")
}
dependencies {
    testFixturesApi(testFixtures(projects.core.model))
}
"#;

const GOLDEN_RUNTIME_CONSUMER_BUILD: &str = r#"plugins {
    id("com.android.library")
}
dependencies {
    runtimeOnly(projects.core.model)
}
"#;

const GOLDEN_COMPILE_CONSUMER_BUILD: &str = r#"plugins {
    id("com.android.library")
}
dependencies {
    compileOnly(projects.core.model)
}
"#;

const GOLDEN_FEATURE_CART_BUILD: &str = r#"plugins {
    id("com.android.library")
}
dependencies {
    implementation(project(":core:data"))
    implementation(project(":legacy:groovy"))
}
"#;

const GOLDEN_LEGACY_GROOVY_BUILD: &str = r#"plugins {
    id 'com.android.library'
}
dependencies {
    api project(':core:model')
    implementation 'com.squareup.okio:okio:3.9.0'
}
"#;

const GOLDEN_APP_BUILD: &str = r#"plugins {
    id("com.android.application")
}
dependencies {
    implementation(project(":feature:cart"))
    implementation(project(":core:data"))
    testImplementation(libs.junit)
}
"#;

const GOLDEN_ROOM_V1: &str = r#"{
  "formatVersion": 1,
  "database": {
    "version": 1,
    "identityHash": "golden_h1",
    "entities": [
      {
        "tableName": "users",
        "createSql": "CREATE TABLE IF NOT EXISTS `users` (`id` INTEGER NOT NULL, `name` TEXT NOT NULL, `email` TEXT NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true },
          { "fieldPath": "email", "columnName": "email", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [
          {
            "name": "index_users_email",
            "unique": true,
            "columnNames": ["email"],
            "orders": [],
            "createSql": "CREATE UNIQUE INDEX IF NOT EXISTS `index_users_email` ON `users` (`email`)"
          }
        ],
        "foreignKeys": []
      },
      {
        "tableName": "orders",
        "createSql": "CREATE TABLE IF NOT EXISTS `orders` (`id` INTEGER NOT NULL, `userId` INTEGER NOT NULL, `amount` INTEGER NOT NULL, PRIMARY KEY(`id`), FOREIGN KEY(`userId`) REFERENCES `users`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE)",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "userId", "columnName": "userId", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "amount", "columnName": "amount", "affinity": "INTEGER", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": [
          {
            "table": "users",
            "onDelete": "CASCADE",
            "onUpdate": "NO ACTION",
            "columns": ["userId"],
            "referencedColumns": ["id"]
          }
        ]
      },
      {
        "tableName": "legacy_cache",
        "createSql": "CREATE TABLE IF NOT EXISTS `legacy_cache` (`key` TEXT NOT NULL, `payload` TEXT NOT NULL, PRIMARY KEY(`key`))",
        "fields": [
          { "fieldPath": "key", "columnName": "key", "affinity": "TEXT", "notNull": true },
          { "fieldPath": "payload", "columnName": "payload", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["key"] },
        "indices": [],
        "foreignKeys": []
      }
    ],
    "views": [],
    "setupQueries": [
      "CREATE TABLE IF NOT EXISTS room_master_table (id INTEGER PRIMARY KEY,identity_hash TEXT)",
      "INSERT OR REPLACE INTO room_master_table (id,identity_hash) VALUES(42, 'golden_h1')"
    ]
  }
}"#;

const GOLDEN_ROOM_V2: &str = r#"{
  "formatVersion": 1,
  "database": {
    "version": 2,
    "identityHash": "golden_h2",
    "entities": [
      {
        "tableName": "users",
        "createSql": "CREATE TABLE IF NOT EXISTS `users` (`id` INTEGER NOT NULL, `name` TEXT NOT NULL, `email` TEXT NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true },
          { "fieldPath": "email", "columnName": "email", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": []
      },
      {
        "tableName": "orders",
        "createSql": "CREATE TABLE IF NOT EXISTS `orders` (`id` INTEGER NOT NULL, `userId` INTEGER NOT NULL, `amount` TEXT NOT NULL, PRIMARY KEY(`id`), FOREIGN KEY(`userId`) REFERENCES `users`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE)",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "userId", "columnName": "userId", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "amount", "columnName": "amount", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": [
          {
            "table": "users",
            "onDelete": "CASCADE",
            "onUpdate": "NO ACTION",
            "columns": ["userId"],
            "referencedColumns": ["id"]
          }
        ]
      },
      {
        "tableName": "users_fts",
        "ftsVersion": "FTS4",
        "ftsOptions": {
          "tokenizer": "simple",
          "tokenizerArgs": [],
          "contentTable": "users",
          "languageIdColumnName": "",
          "matchInfo": "FTS4",
          "notIndexedColumns": [],
          "prefixSizes": [],
          "preferredOrder": "ASC"
        },
        "contentSyncTriggers": [],
        "createSql": "CREATE VIRTUAL TABLE IF NOT EXISTS `users_fts` USING FTS4(`name` TEXT NOT NULL, content=`users`)",
        "fields": [
          { "fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": [] },
        "indices": [],
        "foreignKeys": []
      }
    ],
    "views": [],
    "setupQueries": [
      "CREATE TABLE IF NOT EXISTS room_master_table (id INTEGER PRIMARY KEY,identity_hash TEXT)",
      "INSERT OR REPLACE INTO room_master_table (id,identity_hash) VALUES(42, 'golden_h2')"
    ]
  }
}"#;

const GOLDEN_ROOM_V3: &str = r#"{
  "formatVersion": 1,
  "database": {
    "version": 3,
    "identityHash": "golden_h3",
    "entities": [
      {
        "tableName": "users",
        "createSql": "CREATE TABLE IF NOT EXISTS `users` (`id` INTEGER NOT NULL, `name` TEXT NOT NULL, `email` TEXT NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true },
          { "fieldPath": "email", "columnName": "email", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": []
      },
      {
        "tableName": "orders",
        "createSql": "CREATE TABLE IF NOT EXISTS `orders` (`id` INTEGER NOT NULL, `userId` INTEGER NOT NULL, `amount` TEXT NOT NULL, PRIMARY KEY(`id`), FOREIGN KEY(`userId`) REFERENCES `users`(`id`) ON UPDATE NO ACTION ON DELETE RESTRICT)",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "userId", "columnName": "userId", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "amount", "columnName": "amount", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": [
          {
            "table": "users",
            "onDelete": "RESTRICT",
            "onUpdate": "NO ACTION",
            "columns": ["userId"],
            "referencedColumns": ["id"]
          }
        ]
      },
      {
        "tableName": "users_fts",
        "ftsVersion": "FTS4",
        "ftsOptions": {
          "tokenizer": "simple",
          "tokenizerArgs": [],
          "contentTable": "users",
          "languageIdColumnName": "",
          "matchInfo": "FTS4",
          "notIndexedColumns": [],
          "prefixSizes": [],
          "preferredOrder": "ASC"
        },
        "contentSyncTriggers": [],
        "createSql": "CREATE VIRTUAL TABLE IF NOT EXISTS `users_fts` USING FTS4(`name` TEXT NOT NULL, content=`users`)",
        "fields": [
          { "fieldPath": "name", "columnName": "name", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": [] },
        "indices": [],
        "foreignKeys": []
      },
      {
        "tableName": "audit_log",
        "createSql": "CREATE TABLE IF NOT EXISTS `audit_log` (`id` INTEGER NOT NULL, `event` TEXT NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "event", "columnName": "event", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": []
      }
    ],
    "views": [],
    "setupQueries": [
      "CREATE TABLE IF NOT EXISTS room_master_table (id INTEGER PRIMARY KEY,identity_hash TEXT)",
      "INSERT OR REPLACE INTO room_master_table (id,identity_hash) VALUES(42, 'golden_h3')"
    ]
  }
}"#;

const GOLDEN_ROOM_KT: &str = r#"package com.golden.data

import androidx.room.AutoMigration
import androidx.room.Dao
import androidx.room.Database
import androidx.room.DeleteTable
import androidx.room.Entity
import androidx.room.Fts4
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.RoomDatabase
import androidx.room.migration.AutoMigrationSpec

@Entity(tableName = "users")
data class UserEntity(
    @PrimaryKey val id: Long,
    val name: String,
    val email: String,
)

@Fts4(contentEntity = UserEntity::class)
@Entity(tableName = "users_fts")
data class UserFtsEntity(
    val name: String,
)

@Dao
interface UserDao {
    @Query("SELECT * FROM users WHERE id = :id")
    fun getById(id: Long): UserEntity?
}

@DeleteTable(tableName = "legacy_cache")
class DropLegacyCacheSpec : AutoMigrationSpec

@Database(
    entities = [UserEntity::class, UserFtsEntity::class],
    version = 3,
    exportSchema = true,
    autoMigrations = [
        AutoMigration(from = 1, to = 2, spec = DropLegacyCacheSpec::class),
        AutoMigration(from = 2, to = 3),
    ],
)
abstract class GoldenDatabase : RoomDatabase() {
    abstract fun userDao(): UserDao
}
"#;

const GOLDEN_APP_MAIN_MANIFEST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools"
    package="com.golden.shop">

    <permission
        android:name="${applicationId}.permission.SYNC_DATA"
        android:protectionLevel="signature" />
    <uses-permission android:name="android.permission.INTERNET" />

    <application android:name=".GoldenApp">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
            <intent-filter android:autoVerify="true">
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" android:host="shop.golden.example" android:port="8443" android:pathPrefix="/items" />
                <data android:scheme="goldenshop" android:host="open" android:port="9443" />
            </intent-filter>
        </activity>

        <activity-alias
            android:name=".LegacyEntryAlias"
            android:targetActivity=".MainActivity"
            android:exported="true" />

        <activity
            android:name=".InternalCheckoutActivity"
            android:exported="false" />

        <service
            android:name=".SyncService"
            android:exported="true"
            android:permission="${applicationId}.permission.SYNC_DATA" />

        <receiver
            android:name=".RemovedReceiver"
            tools:node="remove" />
    </application>
</manifest>
"#;

const GOLDEN_APP_DEBUG_MANIFEST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application>
        <activity
            android:name=".DebugOverlayActivity"
            android:exported="true" />
    </application>
</manifest>
"#;

const GOLDEN_FEATURE_CART_MANIFEST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.golden.cart">
    <application>
        <provider
            android:name=".CartInitProvider"
            android:authorities="${applicationId}.cart-init"
            android:exported="false" />
    </application>
</manifest>
"#;

const GOLDEN_DI_CONTRACTS_KT: &str = r#"package com.golden.di

import javax.inject.Inject
import javax.inject.Qualifier

@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class IoDispatcher

interface CartRepository

interface StartupTask

class AnalyticsClient @Inject constructor()

class DefaultCartRepository @Inject constructor(
    private val analytics: AnalyticsClient,
) : CartRepository

class WarmupTask @Inject constructor() : StartupTask

class CartViewModel @Inject constructor(
    private val repo: CartRepository,
)
"#;

const GOLDEN_DI_HILT_MODULE_KT: &str = r#"package com.golden.di

import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.IntoMap
import dagger.multibindings.IntoSet
import dagger.multibindings.StringKey
import javax.inject.Inject

@Module
@InstallIn(SingletonComponent::class)
abstract class CartBindingsModule {
    @Binds
    abstract fun bindCartRepository(impl: DefaultCartRepository): CartRepository

    @Binds
    @IntoSet
    abstract fun bindWarmupTask(impl: WarmupTask): StartupTask

    companion object {
        @Provides
        @IoDispatcher
        fun provideIoTag(): String = "io-pool"

        @Provides
        @IntoMap
        @StringKey("cart")
        fun provideFeatureFlag(): Boolean = true
    }
}

@HiltViewModel
class CheckoutViewModel @Inject constructor(
    private val repo: CartRepository,
)
"#;

const GOLDEN_DI_HILT_TEST_MODULE_KT: &str = r#"package com.golden.di

import dagger.Module
import dagger.Provides
import dagger.hilt.components.SingletonComponent
import dagger.hilt.testing.TestInstallIn

class FakeCartRepository : CartRepository

@Module
@TestInstallIn(
    components = [SingletonComponent::class],
    replaces = [CartBindingsModule::class],
)
object FakeCartModule {
    @Provides
    fun provideFakeCartRepo(): CartRepository = FakeCartRepository()
}
"#;

const GOLDEN_DI_KOIN_KT: &str = r#"package com.golden.koin

import org.koin.core.module.Module
import org.koin.core.module.dsl.bind
import org.koin.core.module.dsl.binds
import org.koin.core.module.dsl.withOptions
import org.koin.core.qualifier.named
import org.koin.dsl.module

interface TokenStore
interface SessionReader
class KoinTokenStore : TokenStore, SessionReader
class KoinSessionClient(private val store: TokenStore)

fun Module.tokenStoreExtensions() {
    single(qualifier = named("secure")) { KoinTokenStore() }.withOptions {
        bind<TokenStore>()
    }
}

val baseKoinModule = module {
    single { KoinTokenStore() } binds arrayOf(TokenStore::class, SessionReader::class)
}

val appKoinModule = module {
    includes(baseKoinModule)
    tokenStoreExtensions()
    factory { KoinSessionClient(get()) }
}
"#;

const GOLDEN_FILES_FOR_IN_MEMORY: &[(&str, analysis::contracts::ParserKind)] = &[
    ("settings.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("gradle/libs.versions.toml", analysis::contracts::ParserKind::Toml),
    ("composite-kit/settings.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("composite-kit/kit-logger/build.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("core/model/build.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("core/data/build.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("feature/cart/build.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("feature/fixtures-consumer/build.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("feature/runtime-consumer/build.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("feature/compile-consumer/build.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("modules/legacy-groovy/build.gradle", analysis::contracts::ParserKind::GradleGroovy),
    ("app/build.gradle.kts", analysis::contracts::ParserKind::GradleKts),
    ("app/src/main/AndroidManifest.xml", analysis::contracts::ParserKind::Xml),
    ("app/src/debug/AndroidManifest.xml", analysis::contracts::ParserKind::Xml),
    ("feature/cart/src/main/AndroidManifest.xml", analysis::contracts::ParserKind::Xml),
    ("core/data/src/main/kotlin/com/golden/di/Contracts.kt", analysis::contracts::ParserKind::Kotlin),
    ("feature/cart/src/main/kotlin/com/golden/di/CartBindingsModule.kt", analysis::contracts::ParserKind::Kotlin),
    ("feature/cart/src/test/kotlin/com/golden/di/FakeCartModule.kt", analysis::contracts::ParserKind::Kotlin),
    ("app/src/main/kotlin/com/golden/koin/KoinModules.kt", analysis::contracts::ParserKind::Kotlin),
];

fn seed_golden_monorepo(root: &Path) {
    write_file(root, "settings.gradle.kts", GOLDEN_SETTINGS_KTS);
    write_file(root, "gradle/libs.versions.toml", GOLDEN_VERSION_CATALOG);
    write_file(root, "composite-kit/settings.gradle.kts", GOLDEN_COMPOSITE_SETTINGS);
    write_file(
        root,
        "composite-kit/kit-logger/build.gradle.kts",
        GOLDEN_COMPOSITE_LOGGER_BUILD,
    );
    write_file(root, "core/model/build.gradle.kts", GOLDEN_CORE_MODEL_BUILD);
    write_file(root, "core/data/build.gradle.kts", GOLDEN_CORE_DATA_BUILD);
    write_file(root, "feature/cart/build.gradle.kts", GOLDEN_FEATURE_CART_BUILD);
    write_file(
        root,
        "feature/fixtures-consumer/build.gradle.kts",
        GOLDEN_FIXTURES_CONSUMER_BUILD,
    );
    write_file(
        root,
        "feature/runtime-consumer/build.gradle.kts",
        GOLDEN_RUNTIME_CONSUMER_BUILD,
    );
    write_file(
        root,
        "feature/compile-consumer/build.gradle.kts",
        GOLDEN_COMPILE_CONSUMER_BUILD,
    );
    write_file(
        root,
        "modules/legacy-groovy/build.gradle",
        GOLDEN_LEGACY_GROOVY_BUILD,
    );
    write_file(root, "app/build.gradle.kts", GOLDEN_APP_BUILD);

    // Room exported schemas + Kotlin sources
    write_file(
        root,
        "core/data/schemas/com.golden.data.GoldenDatabase/1.json",
        GOLDEN_ROOM_V1,
    );
    write_file(
        root,
        "core/data/schemas/com.golden.data.GoldenDatabase/2.json",
        GOLDEN_ROOM_V2,
    );
    write_file(
        root,
        "core/data/schemas/com.golden.data.GoldenDatabase/3.json",
        GOLDEN_ROOM_V3,
    );
    write_file(
        root,
        "core/data/src/main/kotlin/com/golden/data/GoldenDatabase.kt",
        GOLDEN_ROOM_KT,
    );

    // Manifests across multiple source sets
    write_file(
        root,
        "app/src/main/AndroidManifest.xml",
        GOLDEN_APP_MAIN_MANIFEST,
    );
    write_file(
        root,
        "app/src/debug/AndroidManifest.xml",
        GOLDEN_APP_DEBUG_MANIFEST,
    );
    write_file(
        root,
        "feature/cart/src/main/AndroidManifest.xml",
        GOLDEN_FEATURE_CART_MANIFEST,
    );

    // DI: Hilt/Dagger + Koin
    write_file(
        root,
        "core/data/src/main/kotlin/com/golden/di/Contracts.kt",
        GOLDEN_DI_CONTRACTS_KT,
    );
    write_file(
        root,
        "feature/cart/src/main/kotlin/com/golden/di/CartBindingsModule.kt",
        GOLDEN_DI_HILT_MODULE_KT,
    );
    write_file(
        root,
        "feature/cart/src/test/kotlin/com/golden/di/FakeCartModule.kt",
        GOLDEN_DI_HILT_TEST_MODULE_KT,
    );
    write_file(
        root,
        "app/src/main/kotlin/com/golden/koin/KoinModules.kt",
        GOLDEN_DI_KOIN_KT,
    );
}

fn seed_and_index_golden(tag: &str) -> (TempDir, PathBuf, PathBuf, Value) {
    let dir = TempDir::new(tag);
    let repo = dir.path().join("repo");
    let db = dir.path().join("golden.db");
    seed_golden_monorepo(&repo);
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();
    let idx = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_eq!(idx["was_noop"], Value::Bool(false));
    assert_eq!(idx["identity"]["write_generation"], Value::from(1));
    (dir, repo, db, idx)
}

fn query_suite_normalized(repo: &Path, db: &Path) -> BTreeMap<String, Value> {
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();
    let mut out = BTreeMap::new();

    for (name, args) in [
        (
            "status",
            vec!["query", "--repo", r, "--db", d, "--format", "json", "status"],
        ),
        (
            "blast_abi",
            vec![
                "query",
                "--repo",
                r,
                "--db",
                d,
                "--format",
                "json",
                "blast-radius",
                ":core:model",
                "--section",
                "compile-abi",
                "--include-tests",
            ],
        ),
        (
            "di_cart",
            vec![
                "query",
                "--repo",
                r,
                "--db",
                d,
                "--format",
                "json",
                "di",
                "CartRepository",
                "--include-tests",
            ],
        ),
        (
            "di_koin",
            vec![
                "query",
                "--repo",
                r,
                "--db",
                d,
                "--format",
                "json",
                "di",
                "TokenStore",
                "--family",
                "koin",
            ],
        ),
        (
            "room_diff",
            vec![
                "query",
                "--repo",
                r,
                "--db",
                d,
                "--format",
                "json",
                "room-diff",
                "--export-root",
                "core/data/schemas",
                "--from-version",
                "1",
                "--to-version",
                "3",
            ],
        ),
        (
            "manifest_components",
            vec![
                "query",
                "--repo",
                r,
                "--db",
                d,
                "--format",
                "json",
                "manifest",
                "--view",
                "components",
            ],
        ),
        (
            "manifest_filters",
            vec![
                "query",
                "--repo",
                r,
                "--db",
                d,
                "--format",
                "json",
                "manifest",
                "--view",
                "intent-filters",
            ],
        ),
        (
            "trace",
            vec![
                "query", "--repo", r, "--db", d, "--format", "json", "trace", ":app", ":core:model",
            ],
        ),
    ] {
        let mut val = run_cli_json(&args);
        if !matches!(name, "status" | "room_diff") {
            assert_complete_delivery(name, &val);
        }
        normalize_query_volatile(&mut val);
        out.insert(name.to_string(), val);
    }

    out
}

/// Asserts full equivalence between an incrementally mutated DB and a brand-new clean `--full` DB
/// stored at a fresh unique path (digest + cached intrinsic facts + domain digests + diff + all
/// normalized CLI queries).
fn assert_incremental_matches_clean(step: &str, dir: &Path, repo: &Path, inc_db: &Path) {
    let clean_db = dir.join(format!("clean_{step}.db"));
    let r = repo.to_str().unwrap();
    let inc = inc_db.to_str().unwrap();
    let clean = clean_db.to_str().unwrap();

    let clean_idx = run_cli_json(&[
        "index", "--repo", r, "--db", clean, "--full", "--format", "json",
    ]);
    assert_eq!(
        clean_idx["identity"]["write_generation"].as_u64(),
        Some(1),
        "[{step}] clean DB should always have write_generation=1"
    );
    let clean_digest = digest_hex(&clean_idx);

    let inc_status = run_cli_json(&["query", "--repo", r, "--db", inc, "--format", "json", "status"]);
    assert_eq!(
        inc_status["meta"]["identity"]["canonical_digest"],
        clean_idx["identity"]["canonical_digest"],
        "[{step}] canonical_digest mismatch (clean={clean_digest})"
    );

    // Compare persisted cached_files AND domain_digests (outside canonical_digest!).
    let root = canonical_root_str(repo);
    let inc_plan = read_plan_snapshot(inc_db, &root)
        .unwrap_or_else(|e| panic!("[{step}] read inc plan: {e}"))
        .expect("inc baseline");
    let clean_plan = read_plan_snapshot(&clean_db, &root)
        .unwrap_or_else(|e| panic!("[{step}] read clean plan: {e}"))
        .expect("clean baseline");
    assert_eq!(
        inc_plan.cached_files, clean_plan.cached_files,
        "[{step}] cached intrinsic files diverged between incremental and clean DB"
    );
    assert_eq!(
        inc_plan.domain_digests, clean_plan.domain_digests,
        "[{step}] domain_digests diverged between incremental and clean DB"
    );

    // Cross-check via store::diff::diff_snapshots AND CLI diff JSON.
    let diff_report = diff_snapshots(inc_db, &clean_db, &SnapshotDiffOptions::default())
        .unwrap_or_else(|e| panic!("[{step}] diff_snapshots failed: {e}"));
    assert!(
        diff_report.entries.is_empty(),
        "[{step}] store::diff reported delta:\n{:#?}",
        diff_report.entries
    );
    let cli_diff = run_cli_json(&[
        "diff",
        "--base-db",
        inc,
        "--head-db",
        clean,
        "--format",
        "json",
    ]);
    assert!(
        cli_diff["entries"].as_array().unwrap().is_empty(),
        "[{step}] CLI diff reported entries: {}",
        cli_diff["entries"]
    );

    // Compare ALL 8 normalized CLI queries (including manifest intent-filters & Koin DI).
    let inc_queries = query_suite_normalized(repo, inc_db);
    let clean_queries = query_suite_normalized(repo, &clean_db);
    for key in inc_queries.keys() {
        assert_eq!(
            inc_queries[key], clean_queries[key],
            "[{step}] query `{key}` diverged between incremental and clean DB"
        );
    }
}

fn di_item_tuple(i: &Value) -> (String, String, String, String, String, String, String, String) {
    (
        i["family"].as_str().unwrap().to_string(),
        i["binding_kind"].as_str().unwrap().to_string(),
        i["declared_type"].as_str().unwrap().to_string(),
        i["qualifier_key"].as_str().unwrap().to_string(),
        i["purpose"].as_str().unwrap().to_string(),
        i["source_set"].as_str().unwrap().to_string(),
        i["knowledge"].as_str().unwrap().to_string(),
        i["path"].as_str().unwrap().to_string(),
    )
}

// ============================================================================
// TEST 1: Golden Gradle, Blast Radius, Status & In-Memory Projections
// ============================================================================

#[test]
fn golden_gradle_and_blast_radius_and_status() {
    let (_dir, repo, db, idx) = seed_and_index_golden("gradle");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    // Exact domain inventory counts on golden monorepo.
    assert_eq!(idx["total_files"].as_u64(), Some(23));
    assert_eq!(idx["node_counts_by_domain"]["gradle"].as_u64(), Some(17));
    assert_eq!(idx["node_counts_by_domain"]["room"].as_u64(), Some(41));
    assert_eq!(idx["node_counts_by_domain"]["manifest"].as_u64(), Some(15));
    assert_eq!(idx["node_counts_by_domain"]["di"].as_u64(), Some(50));

    // Status (JSON + text) with and without --verify.
    let status = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "status", "--verify",
    ]);
    assert_eq!(status["status"], Value::String("ok".to_string()));
    assert_eq!(
        status["meta"]["root_project_name"],
        Value::String("GoldenShop".to_string())
    );
    assert_eq!(
        status["meta"]["settings_path_from_repo"],
        Value::String("settings.gradle.kts".to_string())
    );
    assert_eq!(status["stored_file_count"].as_u64(), Some(23));
    assert_eq!(
        status["freshness"]["state"],
        Value::String("fresh".to_string())
    );
    let status_text = run_cli_text(&["query", "--repo", r, "--db", d, "status"]);
    assert!(status_text.contains("Project: GoldenShop"), "{status_text}");
    assert!(
        status_text.contains("Freshness: Unknown (check=stored_files_bounded"),
        "{status_text}"
    );
    let status_verify_text =
        run_cli_text(&["query", "--repo", r, "--db", d, "status", "--verify"]);
    assert!(
        status_verify_text.contains("Freshness: Fresh"),
        "{status_verify_text}"
    );

    // Blast radius compile-abi on :core:model: check exact module_id, depth, component_kind, bucket, knowledge.
    let blast_abi = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "blast-radius",
        ":core:model",
        "--section",
        "compile-abi",
        "--include-tests",
    ]);
    assert_complete_delivery("blast_abi", &blast_abi);
    let mut abi_tuples: Vec<(String, String, String, u64, String)> = blast_abi["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["module_id"].as_str().unwrap().to_string(),
                i["component_kind"].as_str().unwrap().to_string(),
                i["bucket"].as_str().unwrap().to_string(),
                i["depth"].as_u64().unwrap(),
                i["knowledge"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    abi_tuples.sort();
    assert_eq!(
        abi_tuples,
        vec![
            (
                "gradle.module:gradle.build%3A%253A/%3Aapp".to_string(),
                "main".to_string(),
                "compile_abi_impact".to_string(),
                2,
                "derived".to_string(),
            ),
            (
                "gradle.module:gradle.build%3A%253A/%3Acore%3Adata".to_string(),
                "main".to_string(),
                "compile_abi_impact".to_string(),
                1,
                "derived".to_string(),
            ),
            (
                "gradle.module:gradle.build%3A%253A/%3Afeature%3Acart".to_string(),
                "main".to_string(),
                "compile_abi_impact".to_string(),
                2,
                "derived".to_string(),
            ),
            (
                "gradle.module:gradle.build%3A%253A/%3Afeature%3Acompile-consumer".to_string(),
                "main".to_string(),
                "compile_abi_impact".to_string(),
                1,
                "derived".to_string(),
            ),
            (
                "gradle.module:gradle.build%3A%253A/%3Alegacy%3Agroovy".to_string(),
                "main".to_string(),
                "compile_abi_impact".to_string(),
                1,
                "derived".to_string(),
            ),
        ],
        "compile-abi blast radius mismatch (runtimeOnly/testFixtures must NOT leak into compile-abi!)"
    );

    // Uniquely reachable testFixtures consumer MUST appear in `test-fixtures` section!
    let blast_tf = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "blast-radius",
        ":core:model",
        "--section",
        "test-fixtures",
        "--include-tests",
    ]);
    let tf_mods: Vec<&str> = blast_tf["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["module_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        tf_mods,
        vec!["gradle.module:gradle.build%3A%253A/%3Afeature%3Afixtures-consumer"],
        "expected uniquely reachable :feature:fixtures-consumer via testFixturesApi(testFixtures(projects.core.model))"
    );

    // Uniquely reachable runtimeOnly consumer MUST appear in `runtime` section!
    let blast_rt = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "blast-radius",
        ":core:model",
        "--section",
        "runtime",
    ]);
    let mut rt_mods: Vec<&str> = blast_rt["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["module_id"].as_str().unwrap())
        .collect();
    rt_mods.sort();
    assert_eq!(
        rt_mods,
        vec![
            "gradle.module:gradle.build%3A%253A/%3Aapp",
            "gradle.module:gradle.build%3A%253A/%3Acore%3Adata",
            "gradle.module:gradle.build%3A%253A/%3Afeature%3Acart",
            "gradle.module:gradle.build%3A%253A/%3Afeature%3Aruntime-consumer",
            "gradle.module:gradle.build%3A%253A/%3Alegacy%3Agroovy",
        ],
        "unexpected exact runtime blast radius (compileOnly must NOT appear!)"
    );

    // Dynamic unresolved expression in :core:data must report exact reason histogram.
    let blast_unresolved = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "blast-radius",
        ":core:data",
        "--section",
        "unresolved",
    ]);
    assert_eq!(
        blast_unresolved["summary"]["unresolved_cone"],
        serde_json::json!({
            "on_blast_cone": 1,
            "candidate_incoming": 0,
            "unattributed_global": 0,
            "reasons": [{ "code": "UNSUPPORTED_EXPRESSION", "count": 1 }]
        })
    );

    // In-memory Gradle context & projection verification:
    // composite substitution target, included build, projectDir override, Groovy DSL edge,
    // and requested version!
    let (_, _, gradle_out, gradle_ctx, _, _) =
        extract_and_resolve_repo_in_memory(&repo, GOLDEN_FILES_FOR_IN_MEMORY);
    assert_eq!(gradle_ctx.root_project_name.as_deref(), Some("GoldenShop"));

    let substitutions: Vec<_> = gradle_ctx
        .dep_edges
        .iter()
        .filter(|e| e.is_substitution)
        .collect();
    assert_eq!(substitutions.len(), 1, "expected exactly 1 substitution edge");
    let sub_ctx = substitutions[0];
    let sub_owner = &gradle_ctx.modules[&sub_ctx.owning_project];
    let sub_target = &gradle_ctx.modules[&sub_ctx.target_project];
    assert_eq!(sub_owner.gradle_path, ":core:data");
    assert_eq!(sub_target.gradle_path, ":kit-logger");
    assert_ne!(sub_owner.build_id, sub_target.build_id);
    assert_eq!(sub_ctx.config_name, "implementation");
    assert_eq!(
        sub_target.project_dir.as_ref().map(RepoPath::as_str),
        Some("composite-kit/kit-logger")
    );

    let legacy_mod = gradle_ctx
        .modules
        .values()
        .find(|m| m.gradle_path == ":legacy:groovy")
        .expect(":legacy:groovy module");
    assert_eq!(
        legacy_mod.project_dir.as_ref().map(RepoPath::as_str),
        Some("modules/legacy-groovy")
    );
    let legacy_api = gradle_ctx
        .dep_edges
        .iter()
        .find(|e| e.owning_project == legacy_mod.module_id && e.config_name == "api")
        .expect("Groovy api edge from :legacy:groovy");
    assert_eq!(
        gradle_ctx.modules[&legacy_api.target_project].gradle_path,
        ":core:model"
    );

    let analysis::contracts::DomainProjections::Gradle(gp) = &gradle_out.projections else {
        panic!("expected Gradle projections");
    };
    let subst = gp
        .deps
        .iter()
        .find(|d| d.substitution_rule_id.is_some())
        .expect("composite substitution dep com.golden:kit-logger");
    assert_eq!(subst.config_name, "implementation");
    assert_eq!(
        subst.version_spec,
        analysis::model::gradle::DepVersionSpec::CatalogEntry {
            version: Some("1.0.0".to_string()),
        }
    );
    let subst_edge = gradle_out
        .edges
        .iter()
        .find(|e| e.id() == &subst.edge_id)
        .expect("substitution edge");
    let subst_sem: Value = serde_json::from_str(subst_edge.semantic_json()).expect("semantic json");
    assert_eq!(
        subst_sem["substitution_coord"],
        Value::String("com.golden:kit-logger".into())
    );
    assert_eq!(
        subst_sem["substitution_rule_id"].as_str(),
        subst.substitution_rule_id.as_ref().map(|r| r.as_str())
    );
    assert_eq!(subst_edge.to_id(), &sub_target.module_id.as_node_id());
}

#[test]
#[ignore = "DEFERRED (v2 external-Maven-coord scope per MASTER_SPEC §4 & p1-gradle-extractor.md): ordinary external Maven dependency nodes are out of graph/v0 v1 scope"]
fn golden_external_dependency_resolved() {
    let (_dir, repo, _db, _idx) = seed_and_index_golden("ext-pub");
    let (_, _, gradle_out, gradle_ctx, _, _) =
        extract_and_resolve_repo_in_memory(&repo, GOLDEN_FILES_FOR_IN_MEMORY);
    let core_model = gradle_ctx
        .modules
        .values()
        .find(|m| m.gradle_path == ":core:model")
        .expect(":core:model")
        .module_id
        .as_node_id();
    let target_node = gradle_out
        .nodes
        .iter()
        .find(|n| n.kind() == "external_coord" && n.label() == "org.slf4j:slf4j-api")
        .expect("resolved external_coord node for org.slf4j:slf4j-api (not unresolved_ref!)");
    assert!(
        gradle_out.edges.iter().any(|e| {
            e.from_id() == &core_model && e.to_id() == target_node.id() && e.kind() == "dep"
        }),
        "expected :core:model -> org.slf4j:slf4j-api dep edge"
    );
}

#[test]
fn golden_trace_module_two_hops() {
    let (_dir, repo, db, _idx) = seed_and_index_golden("trace-mod");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    let trace_mod = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "trace", ":app", ":core:model",
    ]);
    assert_eq!(trace_mod["found"], Value::Bool(true), "trace={trace_mod}");
    assert_eq!(trace_mod["shortest_length"].as_u64(), Some(2));
    let hops = trace_mod["hops"].as_array().unwrap();
    assert_eq!(hops[0]["from_id"], "gradle.module:gradle.build%3A%253A/%3Aapp");
    assert_eq!(hops[0]["to_id"], "gradle.module:gradle.build%3A%253A/%3Acore%3Adata");
    assert_eq!(hops[1]["from_id"], "gradle.module:gradle.build%3A%253A/%3Acore%3Adata");
    assert_eq!(hops[1]["to_id"], "gradle.module:gradle.build%3A%253A/%3Acore%3Amodel");
}

#[test]
#[ignore = "DEFERRED (v2 external-Maven-coord scope per MASTER_SPEC §4 & p1-gradle-extractor.md): external_coord trace targets are out of graph/v0 v1 scope"]
fn golden_trace_external_bundle_member() {
    let (_dir, repo, db, _idx) = seed_and_index_golden("trace-ext");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    let trace_ext = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "trace",
        ":core:data",
        "org.slf4j:slf4j-api",
        "--to-kind",
        "external",
    ]);
    assert_eq!(trace_ext["found"], Value::Bool(true), "trace={trace_ext}");
}

// ============================================================================
// TEST 2: Golden Room Multi-Version Diff & AutoMigrationSpec Attribution
// ============================================================================

#[test]
fn golden_room_multi_version_diff_and_spec_attribution() {
    let (dir, repo, db, _idx) = seed_and_index_golden("room");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    let extract_tuples = |from_v: &str, to_v: &str, db_path: &str| -> (Vec<(String, String, String, bool)>, Value) {
        let rep = run_cli_json(&[
            "query",
            "--repo",
            r,
            "--db",
            db_path,
            "--format",
            "json",
            "room-diff",
            "--export-root",
            "core/data/schemas",
            "--from-version",
            from_v,
            "--to-version",
            to_v,
        ]);
        let mut tuples: Vec<_> = rep["report"]["structural_changes"]
            .as_array()
            .expect("structural_changes array")
            .iter()
            .map(|c| {
                (
                    c["change_code"].as_str().unwrap().to_string(),
                    c["object_key"].as_str().unwrap().to_string(),
                    c["severity"].as_str().unwrap().to_string(),
                    c["declared_by_spec"].as_bool().unwrap(),
                )
            })
            .collect();
        tuples.sort();
        (tuples, rep)
    };

    // Exact structural tuple set for v1 -> v2 (preserving multiplicity).
    let (v1_v2, v1_v2_json) = extract_tuples("1", "2", d);
    assert_eq!(
        v1_v2,
        vec![
            (
                "column_type_changed".to_string(),
                "column:orders.amount".to_string(),
                "high".to_string(),
                false,
            ),
            (
                "identity_hash_changed".to_string(),
                "database:identity_hash".to_string(),
                "info".to_string(),
                false,
            ),
            (
                "room_master_table_query_changed".to_string(),
                "database:setup_queries:room_master_table".to_string(),
                "info".to_string(),
                false,
            ),
            (
                "table_added".to_string(),
                "table:users_fts".to_string(),
                "info".to_string(),
                false,
            ),
            (
                "table_dropped".to_string(),
                "table:legacy_cache".to_string(),
                "destructive".to_string(),
                false,
            ),
            (
                "uniqueness_removed".to_string(),
                "index:users.index_users_email".to_string(),
                "high".to_string(),
                false,
            ),
        ],
        "unexpected exact v1->v2 Room diff tuples; interpreted={}",
        v1_v2_json["report"]["interpreted_findings"]
    );

    let spec_finding = v1_v2_json["report"]["interpreted_findings"]
        .as_array()
        .expect("interpreted_findings array")
        .iter()
        .find(|f| f["change_code"] == "table_dropped" && f["object_key"] == "table:legacy_cache")
        .expect("interpreted table_dropped finding for legacy_cache");
    assert_eq!(
        spec_finding["declared_by_spec"],
        Value::Bool(true),
        "expected DropLegacyCacheSpec to attribute legacy_cache drop: {spec_finding}"
    );
    let (v2_v3, _) = extract_tuples("2", "3", d);
    assert_eq!(
        v2_v3,
        vec![
            (
                "foreign_key_action_changed".to_string(),
                "fk:orders.(userId)->users.(id)".to_string(),
                "warning".to_string(),
                false,
            ),
            (
                "identity_hash_changed".to_string(),
                "database:identity_hash".to_string(),
                "info".to_string(),
                false,
            ),
            (
                "room_master_table_query_changed".to_string(),
                "database:setup_queries:room_master_table".to_string(),
                "info".to_string(),
                false,
            ),
            (
                "table_added".to_string(),
                "table:audit_log".to_string(),
                "info".to_string(),
                false,
            ),
        ],
        "unexpected exact v2->v3 Room diff tuples"
    );

    // Verify v1 -> v3 reports skipped intermediate version 2.
    let v1_v3_json = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "room-diff",
        "--export-root",
        "core/data/schemas",
        "--from-version",
        "1",
        "--to-version",
        "3",
    ]);
    assert_eq!(v1_v3_json["skipped_versions_total"].as_u64(), Some(1));
    assert_eq!(v1_v3_json["skipped_versions_preview"], serde_json::json!([2]));
    let room_text = run_cli_text(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "room-diff",
        "--export-root",
        "core/data/schemas",
        "--from-version",
        "1",
        "--to-version",
        "3",
    ]);
    assert!(room_text.contains("Comparison: v1 -> v3"), "{room_text}");
    assert!(room_text.contains("Skipped intermediate versions: 1"), "{room_text}");

    // Removing `spec = DropLegacyCacheSpec::class` from AutoMigration(1 -> 2) MUST keep
    // `table_dropped:table:legacy_cache` while clearing `declared_by_spec` to `false`!
    write_file(
        &repo,
        "core/data/src/main/kotlin/com/golden/data/GoldenDatabase.kt",
        &GOLDEN_ROOM_KT.replace(
            "AutoMigration(from = 1, to = 2, spec = DropLegacyCacheSpec::class)",
            "AutoMigration(from = 1, to = 2)",
        ),
    );
    let db_no_spec = dir.path().join("no_spec.db");
    run_cli_json(&[
        "index",
        "--repo",
        r,
        "--db",
        db_no_spec.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let (v1_v2_no_spec, v1_v2_no_spec_json) =
        extract_tuples("1", "2", db_no_spec.to_str().unwrap());
    let drop_entry = v1_v2_no_spec
        .iter()
        .find(|t| t.0 == "table_dropped" && t.1 == "table:legacy_cache")
        .expect("table_dropped entry remains");
    assert!(!drop_entry.3);
    let no_spec_finding = v1_v2_no_spec_json["report"]["interpreted_findings"]
        .as_array()
        .expect("interpreted_findings array")
        .iter()
        .find(|f| f["change_code"] == "table_dropped" && f["object_key"] == "table:legacy_cache")
        .expect("interpreted table_dropped finding remains without spec");
    assert_eq!(
        no_spec_finding["declared_by_spec"],
        Value::Bool(false),
        "expected declared_by_spec=false in interpreted_findings after removing spec binding: {no_spec_finding}"
    );
}

// ============================================================================
// TEST 3: Golden Manifest (Source Sets, Separate Names, Merger Directive, Multi-<data>)
// ============================================================================

#[test]
fn golden_manifest_source_sets_and_filters() {
    let (_dir, repo, db, _idx) = seed_and_index_golden("manifest");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    // Complete exact component inventory checking declared_name AND resolved_fqcn SEPARATELY.
    let manifest_all = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "manifest",
        "--view",
        "components",
    ]);
    assert_complete_delivery("manifest_all", &manifest_all);
    let mut comp_tuples: Vec<(String, String, Option<String>, String, String, u64)> =
        manifest_all["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                (
                    i["component_kind"].as_str().unwrap().to_string(),
                    i["declared_name"].as_str().unwrap().to_string(),
                    i["resolved_fqcn"].as_str().map(str::to_string),
                    i["exported_state"].as_str().unwrap().to_string(),
                    i["manifest_path"].as_str().unwrap().to_string(),
                    i["intent_filter_count"].as_u64().unwrap(),
                )
            })
            .collect();
    comp_tuples.sort();
    assert_eq!(
        comp_tuples,
        vec![
            (
                "activity".to_string(),
                ".DebugOverlayActivity".to_string(),
                None,
                "true".to_string(),
                "app/src/debug/AndroidManifest.xml".to_string(),
                0,
            ),
            (
                "activity".to_string(),
                ".InternalCheckoutActivity".to_string(),
                Some("com.golden.shop.InternalCheckoutActivity".to_string()),
                "false".to_string(),
                "app/src/main/AndroidManifest.xml".to_string(),
                0,
            ),
            (
                "activity".to_string(),
                ".MainActivity".to_string(),
                Some("com.golden.shop.MainActivity".to_string()),
                "true".to_string(),
                "app/src/main/AndroidManifest.xml".to_string(),
                2,
            ),
            (
                "activity_alias".to_string(),
                ".LegacyEntryAlias".to_string(),
                Some("com.golden.shop.LegacyEntryAlias".to_string()),
                "true".to_string(),
                "app/src/main/AndroidManifest.xml".to_string(),
                0,
            ),
            (
                "provider".to_string(),
                ".CartInitProvider".to_string(),
                Some("com.golden.cart.CartInitProvider".to_string()),
                "false".to_string(),
                "feature/cart/src/main/AndroidManifest.xml".to_string(),
                0,
            ),
            (
                "receiver".to_string(),
                ".RemovedReceiver".to_string(),
                Some("com.golden.shop.RemovedReceiver".to_string()),
                "removed_by_merger".to_string(),
                "app/src/main/AndroidManifest.xml".to_string(),
                0,
            ),
            (
                "service".to_string(),
                ".SyncService".to_string(),
                Some("com.golden.shop.SyncService".to_string()),
                "true".to_string(),
                "app/src/main/AndroidManifest.xml".to_string(),
                0,
            ),
        ],
        "unexpected exact manifest component inventory"
    );

    // Positive exact exported set.
    let manifest_exported = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "manifest",
        "--view",
        "components",
        "--exported-only",
    ]);
    let mut exported_names: Vec<&str> = manifest_exported["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["declared_name"].as_str().unwrap())
        .collect();
    exported_names.sort();
    assert_eq!(
        exported_names,
        vec![
            ".DebugOverlayActivity",
            ".LegacyEntryAlias",
            ".MainActivity",
            ".SyncService",
        ]
    );

    // Multi-<data> deep link matrix with distinct ports (8443 vs 9443).
    let q_filters = |extra: &[&str]| -> Vec<Value> {
        let mut args = vec![
            "query",
            "--repo",
            r,
            "--db",
            d,
            "--format",
            "json",
            "manifest",
            "--view",
            "intent-filters",
        ];
        args.extend_from_slice(extra);
        run_cli_json(&args)["items"].as_array().unwrap().clone()
    };

    let by_goldenshop = q_filters(&["--scheme", "goldenshop"]);
    assert_eq!(by_goldenshop.len(), 1);
    let view_filter = &by_goldenshop[0];
    assert_eq!(view_filter["filter"]["actions"], serde_json::json!(["android.intent.action.VIEW"]));
    assert_eq!(
        view_filter["filter"]["auto_verify"],
        serde_json::json!({"kind": "literal", "value": true})
    );
    assert_eq!(
        view_filter["filter"]["data"],
        serde_json::json!([
            {
                "extra": {},
                "host": "open",
                "mime_type": null,
                "path": null,
                "path_advanced_pattern": null,
                "path_pattern": null,
                "path_prefix": null,
                "path_suffix": null,
                "port": "9443",
                "scheme": "goldenshop",
                "ssp": null,
                "ssp_pattern": null,
                "ssp_prefix": null,
                "ssp_suffix": null
            },
            {
                "extra": {},
                "host": "shop.golden.example",
                "mime_type": null,
                "path": null,
                "path_advanced_pattern": null,
                "path_pattern": null,
                "path_prefix": "/items",
                "path_suffix": null,
                "port": "8443",
                "scheme": "https",
                "ssp": null,
                "ssp_pattern": null,
                "ssp_prefix": null,
                "ssp_suffix": null
            }
        ])
    );

    assert_eq!(
        q_filters(&["--scheme", "https", "--host", "shop.golden.example", "--port", "8443"])[0]["filter_id"],
        view_filter["filter_id"]
    );
    assert!(
        q_filters(&["--scheme", "https", "--host", "shop.golden.example", "--port", "9443"])
            .is_empty(),
        "host/port pairing must NOT cross distinct <data> elements"
    );
    assert!(
        q_filters(&["--scheme", "https", "--host", "nonexistent.example"]).is_empty()
    );
    assert!(
        q_filters(&["--action", "android.intent.action.MAIN", "--scheme", "goldenshop"])
            .is_empty(),
        "action/scheme filter must NOT match across distinct <intent-filter> blocks"
    );
    assert_eq!(
        q_filters(&["--action", "android.intent.action.VIEW", "--path-prefix", "/items"])[0]["filter_id"],
        view_filter["filter_id"]
    );

    // In-memory Manifest projection checks: `tools:node="remove"`, `${applicationId}` placeholder,
    // custom permission vs uses-permission.
    let (_, _, _, _, manifest_out, _) =
        extract_and_resolve_repo_in_memory(&repo, GOLDEN_FILES_FOR_IN_MEMORY);
    let analysis::contracts::DomainProjections::Manifest(mp) = &manifest_out.projections else {
        panic!("expected Manifest projections");
    };
    let removed = mp
        .components
        .iter()
        .find(|c| c.component.declared_name == ".RemovedReceiver")
        .expect("RemovedReceiver projection");
    assert_eq!(
        removed.component.merger.node,
        analysis::model::manifest::MergerNodeAction::Remove
    );
    let sync = mp
        .components
        .iter()
        .find(|c| c.component.declared_name == ".SyncService")
        .expect("SyncService projection");
    assert_eq!(
        sync.component.permission,
        analysis::model::manifest::StringAttribute::Placeholder {
            raw: "${applicationId}.permission.SYNC_DATA".to_string(),
        }
    );
    let alias = mp
        .components
        .iter()
        .find(|c| c.component.declared_name == ".LegacyEntryAlias")
        .expect("LegacyEntryAlias projection");
    assert_eq!(
        alias.component.target_activity.as_deref(),
        Some(".MainActivity")
    );
}

// ============================================================================
// TEST 4: Golden DI (Hilt/Dagger, Koin, Qualifier, @HiltViewModel, Multibindings)
// ============================================================================

#[test]
fn golden_di_hilt_and_koin() {
    let (_dir, repo, db, _idx) = seed_and_index_golden("di");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    // Production CartRepository: exact @Binds registration + excluded_test_count == 1.
    let di_cart_prod = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "di", "CartRepository",
    ]);
    assert_complete_delivery("di_cart_prod", &di_cart_prod);
    assert_eq!(di_cart_prod["distinct_match_count"].as_u64(), Some(1));
    assert_eq!(di_cart_prod["excluded_test_count"].as_u64(), Some(1));
    assert_eq!(
        di_cart_prod["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(di_item_tuple)
            .collect::<Vec<_>>(),
        vec![(
            "dagger".to_string(),
            "alias".to_string(),
            "CartRepository".to_string(),
            "absent".to_string(),
            "production".to_string(),
            "main".to_string(),
            "derived".to_string(),
            "feature/cart/src/main/kotlin/com/golden/di/CartBindingsModule.kt".to_string(),
        )]
    );

    // With --include-tests: exact prod + fake test registration.
    let di_cart_all = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "di",
        "CartRepository",
        "--include-tests",
    ]);
    assert_eq!(di_cart_all["distinct_match_count"].as_u64(), Some(2));
    assert_eq!(di_cart_all["excluded_test_count"].as_u64(), Some(0));
    let mut all_tuples: Vec<_> = di_cart_all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(di_item_tuple)
        .collect();
    all_tuples.sort();
    assert_eq!(
        all_tuples,
        vec![
            (
                "dagger".to_string(),
                "alias".to_string(),
                "CartRepository".to_string(),
                "absent".to_string(),
                "production".to_string(),
                "main".to_string(),
                "derived".to_string(),
                "feature/cart/src/main/kotlin/com/golden/di/CartBindingsModule.kt".to_string(),
            ),
            (
                "dagger".to_string(),
                "provider".to_string(),
                "CartRepository".to_string(),
                "absent".to_string(),
                "test_replacement".to_string(),
                "test".to_string(),
                "derived".to_string(),
                "feature/cart/src/test/kotlin/com/golden/di/FakeCartModule.kt".to_string(),
            ),
        ]
    );

    // javax.inject.Inject-only constructor (without dagger.* import).
    let di_analytics = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "di", "AnalyticsClient",
    ]);
    assert_eq!(di_analytics["distinct_match_count"].as_u64(), Some(1));
    assert_eq!(
        di_item_tuple(&di_analytics["items"][0]),
        (
            "dagger".to_string(),
            "constructor".to_string(),
            "com.golden.di.AnalyticsClient".to_string(),
            "absent".to_string(),
            "production".to_string(),
            "main".to_string(),
            "derived".to_string(),
            "core/data/src/main/kotlin/com/golden/di/Contracts.kt".to_string(),
        )
    );

    // @HiltViewModel negative invariant: CheckoutViewModel emits ZERO ordinary producer bindings,
    // while CartViewModel emits an ordinary inject_constructor binding.
    let di_cart_vm = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "di", "CartViewModel",
    ]);
    assert_eq!(di_cart_vm["distinct_match_count"].as_u64(), Some(1));
    let di_checkout_vm = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "di", "CheckoutViewModel",
    ]);
    assert_eq!(
        di_checkout_vm["distinct_match_count"].as_u64(),
        Some(0),
        "@HiltViewModel must NOT emit an ordinary producer binding: {di_checkout_vm}"
    );
    assert_eq!(di_checkout_vm["lookup_outcome"], Value::String("missing".into()));

    // Custom @Qualifier: matches exact qualifier, returns missing for wrong qualifier.
    let di_qualified = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "di",
        "String",
        "--qualifier",
        "com.golden.di.IoDispatcher",
    ]);
    assert_eq!(di_qualified["distinct_match_count"].as_u64(), Some(1));
    assert_eq!(
        di_qualified["items"][0]["qualifier_key"],
        Value::String("known:com.golden.di.IoDispatcher:0:".into())
    );
    let di_wrong_qual = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "di",
        "String",
        "--qualifier",
        "com.golden.di.DoesNotExist",
    ]);
    assert_eq!(di_wrong_qual["distinct_match_count"].as_u64(), Some(0));
    assert_eq!(di_wrong_qual["lookup_outcome"], Value::String("missing".into()));

    // Koin: TokenStore MUST distinguish `named("secure")` (from `fun Module.tokenStoreExtensions()`
    // + `withOptions { bind<TokenStore>() }`) from unqualified `binds arrayOf(...)`!
    let di_token = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "di",
        "TokenStore",
        "--family",
        "koin",
    ]);
    let mut token_quals: Vec<String> = di_token["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["qualifier_key"].as_str().unwrap().to_string())
        .collect();
    token_quals.sort();
    assert_eq!(
        token_quals,
        vec!["absent".to_string(), "known:Named:1:secure".to_string()],
        "expected both baseKoinModule (absent) and tokenStoreExtensions .withOptions (known:Named:1:secure): {di_token}"
    );
    let di_session_reader = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "di",
        "SessionReader",
        "--family",
        "koin",
    ]);
    assert_eq!(di_session_reader["distinct_match_count"].as_u64(), Some(1));
    assert_eq!(
        di_item_tuple(&di_session_reader["items"][0]).0,
        "koin"
    );
    let di_koin_client = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "di",
        "KoinSessionClient",
        "--family",
        "koin",
    ]);
    assert_eq!(di_koin_client["distinct_match_count"].as_u64(), Some(0));
    assert_eq!(di_koin_client["possible_match_count"].as_u64(), Some(1));
    assert_eq!(
        di_koin_client["lookup_outcome"],
        Value::String("indeterminate".into())
    );
    assert_eq!(
        di_koin_client["items"][0]["binding_kind"],
        Value::String("koin_factory".into())
    );
    assert_eq!(
        di_koin_client["items"][0]["knowledge"],
        Value::String("heuristic".into())
    );
}

#[test]
fn golden_di_multibinding_projections() {
    let (_dir, repo, _db, _idx) = seed_and_index_golden("di-mb-proj");
    let (_, _, _, _, _, di_out) =
        extract_and_resolve_repo_in_memory(&repo, GOLDEN_FILES_FOR_IN_MEMORY);
    let analysis::contracts::DomainProjections::Di(dp) = &di_out.projections else {
        panic!("expected DI projections");
    };
    let set_reg = dp
        .bindings
        .iter()
        .find(|b| b.multibinding_kind.as_deref() == Some("into_set"))
        .expect("@IntoSet binding projection");
    let set_exp = dp
        .exposes
        .iter()
        .find(|e| e.reg_id == set_reg.node_id)
        .expect("@IntoSet exposure");
    assert_eq!(set_exp.declared_type, "kotlin.collections.Set<StartupTask>");
    assert_eq!(
        set_exp.type_lookup_key,
        "kotlin.collections.Set<com.golden.di.StartupTask>"
    );

    let map_reg = dp
        .bindings
        .iter()
        .find(|b| b.multibinding_kind.as_deref() == Some("into_map"))
        .expect("@IntoMap binding projection");
    let map_exp = dp
        .exposes
        .iter()
        .find(|e| e.reg_id == map_reg.node_id)
        .expect("@IntoMap exposure");
    assert_eq!(
        map_exp.declared_type,
        "kotlin.collections.Map<kotlin.String, Boolean>"
    );
    assert_eq!(
        map_exp.type_lookup_key,
        "kotlin.collections.Map<kotlin.String,kotlin.Boolean>"
    );
    let map_node = di_out
        .nodes
        .iter()
        .find(|n| n.id() == &map_reg.node_id.as_node_id())
        .expect("into_map registration node");
    let map_sem: Value = serde_json::from_str(map_node.semantic_json()).expect("map sem json");
    assert!(
        map_sem["map_key"].as_str().is_some_and(|k| k.contains("cart")),
        "expected @StringKey(\"cart\") preserved on @IntoMap node: {map_sem}"
    );

    // Koin includes(baseKoinModule) must emit an explicit `includes` edge!
    assert!(
        di_out.edges.iter().any(|e| {
            e.kind() == "includes"
                && e.from_id().as_str().contains("appKoinModule")
                && e.to_id().as_str().contains("baseKoinModule")
        }),
        "expected Koin includes edge appKoinModule -> baseKoinModule"
    );

    // @HiltViewModel CheckoutViewModel MUST preserve its managed request for CartRepository!
    assert!(
        dp.requests.iter().any(|req| {
            req.owner_kind == analysis::model::di::RequestOwnerKind::ManagedViewModel
                && req.owner_node_id.as_str().contains("CheckoutViewModel")
                && req.requested_type == "CartRepository"
        }),
        "expected ManagedViewModel request for CartRepository on CheckoutViewModel"
    );
}

#[test]
fn golden_di_generic_query_rejected_at_cli_boundary() {
    let out = run_cli(&["query", "di", "Set<StartupTask>"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("generic type syntax is not supported; pass a nominal type name"),
        "unexpected validation error message: {stderr}"
    );
}

#[test]
fn golden_di_set_exact_fqn_lookup() {
    let (_dir, repo, db, _idx) = seed_and_index_golden("di-set-fqn");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();
    let resp = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "di",
        "kotlin.collections.Set",
    ]);
    assert_eq!(resp["distinct_match_count"].as_u64(), Some(1), "{resp}");
    assert_eq!(
        resp["items"][0]["declared_type"],
        Value::String("kotlin.collections.Set<StartupTask>".into())
    );
}

#[test]
fn golden_di_set_simple_name_lookup() {
    let (_dir, repo, db, _idx) = seed_and_index_golden("di-set-simple");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();
    let resp = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "di", "Set",
    ]);
    assert_eq!(resp["distinct_match_count"].as_u64(), Some(1), "{resp}");
    assert_eq!(
        resp["items"][0]["declared_type"],
        Value::String("kotlin.collections.Set<StartupTask>".into())
    );
}

#[test]
fn golden_di_map_exact_fqn_lookup() {
    let (_dir, repo, db, _idx) = seed_and_index_golden("di-map-fqn");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();
    let resp = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "di",
        "kotlin.collections.Map",
    ]);
    assert_eq!(resp["distinct_match_count"].as_u64(), Some(1), "{resp}");
    assert_eq!(
        resp["items"][0]["declared_type"],
        Value::String("kotlin.collections.Map<kotlin.String, Boolean>".into())
    );
}

#[test]
fn golden_di_map_simple_name_lookup() {
    let (_dir, repo, db, _idx) = seed_and_index_golden("di-map-simple");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();
    let resp = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "di", "Map",
    ]);
    assert_eq!(resp["distinct_match_count"].as_u64(), Some(1), "{resp}");
    assert_eq!(
        resp["items"][0]["declared_type"],
        Value::String("kotlin.collections.Map<kotlin.String, Boolean>".into())
    );
}

// ============================================================================
// TEST 5: Doctor Lifecycle (Fresh, Stale, Recovered, Missing DB, Corrupt DB, Missing Repo)
// ============================================================================

#[test]
fn golden_doctor_lifecycle_and_self_diff() {
    let (dir, repo, db, _idx) = seed_and_index_golden("doctor");
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    // Fresh verified DB.
    let fresh = run_cli_json(&[
        "doctor", "--repo", r, "--db", d, "--verify", "--format", "json",
    ]);
    assert_eq!(fresh["ok"], Value::Bool(true));
    assert_eq!(fresh["freshness"]["state"], Value::String("fresh".into()));
    let fresh_check = fresh["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "freshness")
        .unwrap();
    assert_eq!(fresh_check["status"], Value::String("pass".into()));

    // Self-diff exact normalized emptiness across JSON, text, and markdown.
    let diff_json = run_cli_json(&["diff", "--base-db", d, "--head-db", d, "--format", "json"]);
    assert_eq!(diff_json["entries"], serde_json::json!([]));
    assert_eq!(diff_json["project_name_changed"], Value::Bool(false));
    let diff_text = run_cli_text(&["diff", "--base-db", d, "--head-db", d, "--format", "text"]);
    assert!(
        diff_text.contains("Added: 0") || diff_text.contains("added=0"),
        "expected zero summary in empty text diff: {diff_text}"
    );
    let diff_md = run_cli_text(&[
        "diff", "--base-db", d, "--head-db", d, "--format", "markdown",
    ]);
    assert!(
        diff_md.contains("added `0`, removed `0`, modified `0`, unknown (coverage regression) `0`")
            && diff_md.contains("No differences."),
        "expected explicit zero-change summary in empty markdown diff: {diff_md}"
    );

    // Edit tracked file -> doctor reports stale warning.
    write_file(
        &repo,
        "app/src/debug/AndroidManifest.xml",
        &GOLDEN_APP_DEBUG_MANIFEST.replace("true", "false"),
    );
    let stale = run_cli_json(&[
        "doctor", "--repo", r, "--db", d, "--verify", "--format", "json",
    ]);
    assert_eq!(stale["ok"], Value::Bool(true));
    assert_eq!(stale["freshness"]["state"], Value::String("stale".into()));
    assert_eq!(
        stale["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "freshness")
            .unwrap()["status"],
        Value::String("warn".into())
    );

    // Re-index -> doctor recovers to fresh pass.
    run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    let recovered = run_cli_json(&[
        "doctor", "--repo", r, "--db", d, "--verify", "--format", "json",
    ]);
    assert_eq!(recovered["freshness"]["state"], Value::String("fresh".into()));

    // Missing DB -> ok=true with index_db status="warn".
    let missing_db = dir.path().join("does-not-exist.db");
    let unindexed = run_cli_json(&[
        "doctor",
        "--repo",
        r,
        "--db",
        missing_db.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(unindexed["ok"], Value::Bool(true));
    assert_eq!(
        unindexed["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "index_db")
            .unwrap()["status"],
        Value::String("warn".into())
    );

    // Corrupt SQLite file -> ok=false with index_db status="fail".
    let corrupt_db = dir.path().join("corrupt.db");
    fs::write(&corrupt_db, b"not a sqlite database at all").expect("write corrupt db");
    let corrupt_out = run_cli(&[
        "doctor",
        "--repo",
        r,
        "--db",
        corrupt_db.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let corrupt_json: Value = serde_json::from_slice(&corrupt_out.stdout)
        .unwrap_or_else(|e| panic!("corrupt doctor stdout not JSON: {e}"));
    assert_eq!(corrupt_json["ok"], Value::Bool(false));
    assert_eq!(
        corrupt_json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "index_db")
            .unwrap()["status"],
        Value::String("fail".into())
    );

    // Missing repository root -> ok=false with repo_root status="fail".
    let missing_repo = dir.path().join("no-such-repo");
    let missing_out = run_cli(&[
        "doctor",
        "--repo",
        missing_repo.to_str().unwrap(),
        "--db",
        d,
        "--format",
        "json",
    ]);
    let missing_json: Value = serde_json::from_slice(&missing_out.stdout).unwrap();
    assert_eq!(missing_json["ok"], Value::Bool(false));
    assert_eq!(
        missing_json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "repo_root")
            .unwrap()["status"],
        Value::String("fail".into())
    );
}

// ============================================================================
// TEST 6: Isolated Single-Domain Invalidation & Explicit `MODIFIED` Diff
// ============================================================================

#[test]
fn incremental_isolated_manifest_and_room_and_modified_diff() {
    let (dir, repo, db, s0) = seed_and_index_golden("isolated");
    let db_id = s0["identity"]["db_instance_id"].as_str().unwrap().to_string();
    let base_snap = dir.path().join("base.db");
    export_static_snapshot(&db, &base_snap).expect("export base snapshot");

    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    // Capture exact baseline component_id of `.InternalCheckoutActivity`.
    let base_manifest = run_cli_json(&[
        "query", "--repo", r, "--db", d, "--format", "json", "manifest", "--view", "components",
    ]);
    let expected_comp_id = base_manifest["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["declared_name"] == ".InternalCheckoutActivity")
        .expect("baseline InternalCheckoutActivity")["component_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Isolated Manifest exported-flag toggle: ONLY Manifest recomputes + exact MODIFIED diff!
    write_file(
        &repo,
        "app/src/main/AndroidManifest.xml",
        &GOLDEN_APP_MAIN_MANIFEST.replace(
            "android:name=\".InternalCheckoutActivity\"\n            android:exported=\"false\"",
            "android:name=\".InternalCheckoutActivity\"\n            android:exported=\"true\"",
        ),
    );
    let s1 = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_receipt("manifest_toggle", &s1, &db_id, 2, false, 1, 0, &["manifest"]);
    assert_incremental_matches_clean("iso_manifest", dir.path(), &repo, &db);

    let mod_snap = dir.path().join("after_manifest.db");
    export_static_snapshot(&db, &mod_snap).expect("export after_manifest snapshot");
    let diff = diff_snapshots(&base_snap, &mod_snap, &SnapshotDiffOptions::default()).unwrap();
    let mod_entries: Vec<_> = diff
        .entries
        .iter()
        .filter(|e| e.change == SnapshotDiffKind::Modified)
        .collect();
    assert_eq!(
        mod_entries.len(),
        1,
        "expected exactly 1 MODIFIED entry, got: {:#?}",
        diff.entries
    );
    let mod_entry = mod_entries[0];
    assert_eq!(mod_entry.id, expected_comp_id);
    assert_eq!(mod_entry.domain, Some(DomainKind::Manifest));
    assert_eq!(mod_entry.kind, "android-component");
    assert!(mod_entry.base_hash.is_some());
    assert!(mod_entry.head_hash.is_some());
    assert_ne!(mod_entry.base_hash, mod_entry.head_hash);

    let exported = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "manifest",
        "--view",
        "components",
        "--exported-only",
    ]);
    assert!(
        exported["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["declared_name"] == ".InternalCheckoutActivity"),
        "InternalCheckoutActivity should now appear in --exported-only"
    );

    // 2. Isolated Room JSON edit (replace `audit_log` consistently with `sessions` in 3.json):
    //    ONLY Room recomputes AND room-diff v2->v3 reflects `table:sessions` replacing `table:audit_log`!
    let room_v3_with_session = GOLDEN_ROOM_V3.replace("audit_log", "sessions");
    write_file(
        &repo,
        "core/data/schemas/com.golden.data.GoldenDatabase/3.json",
        &room_v3_with_session,
    );
    let s2 = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_receipt("room_json_edit", &s2, &db_id, 3, false, 1, 0, &["room"]);
    assert_incremental_matches_clean("iso_room", dir.path(), &repo, &db);

    let v2_v3 = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        d,
        "--format",
        "json",
        "room-diff",
        "--export-root",
        "core/data/schemas",
        "--from-version",
        "2",
        "--to-version",
        "3",
    ]);
    let changes: Vec<(&str, &str)> = v2_v3["report"]["structural_changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["change_code"].as_str().unwrap(),
                c["object_key"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(
        changes.contains(&("table_added", "table:sessions")),
        "expected table_added for table:sessions: {changes:?}"
    );
    assert!(
        !changes.contains(&("table_added", "table:audit_log")),
        "stale table:audit_log must not remain: {changes:?}"
    );
    assert!(
        changes.contains(&("foreign_key_action_changed", "fk:orders.(userId)->users.(id)")),
        "unrelated FK change must remain intact: {changes:?}"
    );
}

// ============================================================================
// TEST 7: Catalog Substituted Version Change Probe
// ============================================================================

#[test]
fn incremental_catalog_substituted_version_change() {
    let (dir, repo, db, s0) = seed_and_index_golden("catalog-ver");
    let db_id = s0["identity"]["db_instance_id"].as_str().unwrap().to_string();
    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    let v1_snap = dir.path().join("cat_v1.db");
    export_static_snapshot(&db, &v1_snap).expect("export v1");

    // Capture baseline substituted dependency edge & version (1.0.0).
    let (_, _, g_before, _, _, _) =
        extract_and_resolve_repo_in_memory(&repo, GOLDEN_FILES_FOR_IN_MEMORY);
    let analysis::contracts::DomainProjections::Gradle(gp_before) = &g_before.projections else {
        panic!("expected Gradle projections");
    };
    let sub_before: Vec<_> = gp_before
        .deps
        .iter()
        .filter(|dep| dep.substitution_rule_id.is_some())
        .collect();
    assert_eq!(sub_before.len(), 1);
    assert_eq!(
        sub_before[0].version_spec,
        analysis::model::gradle::DepVersionSpec::CatalogEntry {
            version: Some("1.0.0".to_string()),
        }
    );
    let before_edge_id = sub_before[0].edge_id.clone();

    // Bump ONLY the substituted `kit-logger-ext` version from 1.0.0 -> 1.1.0.
    write_file(
        &repo,
        "gradle/libs.versions.toml",
        &GOLDEN_VERSION_CATALOG.replace(
            "kit-logger-ext = { module = \"com.golden:kit-logger\", version = \"1.0.0\" }",
            "kit-logger-ext = { module = \"com.golden:kit-logger\", version = \"1.1.0\" }",
        ),
    );
    let s1 = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_receipt(
        "catalog_sub_ver",
        &s1,
        &db_id,
        2,
        false,
        1,
        0,
        &["gradle", "room", "manifest", "di"],
    );
    assert_incremental_matches_clean("cat_sub_ver", dir.path(), &repo, &db);

    // Verify resolved projection ACTUALLY updated to CatalogEntry { version: Some("1.1.0") }
    // while keeping the same dependency edge ID!
    let (_, _, g_after, _, _, _) =
        extract_and_resolve_repo_in_memory(&repo, GOLDEN_FILES_FOR_IN_MEMORY);
    let analysis::contracts::DomainProjections::Gradle(gp_after) = &g_after.projections else {
        panic!("expected Gradle projections");
    };
    let sub_after: Vec<_> = gp_after
        .deps
        .iter()
        .filter(|dep| dep.substitution_rule_id.is_some())
        .collect();
    assert_eq!(sub_after.len(), 1);
    assert_eq!(sub_after[0].edge_id, before_edge_id);
    assert_eq!(
        sub_after[0].version_spec,
        analysis::model::gradle::DepVersionSpec::CatalogEntry {
            version: Some("1.1.0".to_string()),
        }
    );

    // Characterize semantic diff visibility: requested_version lives in `gradle_deps` (not edge
    // `semantic_json`), so canonical `diff_snapshots` sees no semantic edge change here.
    let v2_snap = dir.path().join("cat_v2.db");
    export_static_snapshot(&db, &v2_snap).expect("export v2");
    let cat_diff = diff_snapshots(&v1_snap, &v2_snap, &SnapshotDiffOptions::default()).unwrap();
    assert!(
        cat_diff.entries.is_empty(),
        "requested_version is outside canonical edge semantic_json; unexpected diff: {:#?}",
        cat_diff.entries
    );

    // Repeat is true no-op.
    let s_noop = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_receipt("catalog_sub_noop", &s_noop, &db_id, 2, true, 0, 0, &[]);
}

// ============================================================================
// TEST 8: Git Metadata-Only Publications (Dirty / Clean / Empty Commit)
// ============================================================================

#[test]
fn incremental_git_metadata_only_publication() {
    let dir = TempDir::new("git-meta");
    let repo = dir.path().join("repo");
    let db = dir.path().join("git.db");
    seed_golden_monorepo(&repo);

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(&["init"]);
    git(&["config", "user.email", "test@example.invalid"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "."]);
    git(&["commit", "-m", "initial"]);
    let commit1 = git(&["rev-parse", "HEAD"]);

    let r = repo.to_str().unwrap();
    let d = db.to_str().unwrap();

    let s0 = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    let db_id = s0["identity"]["db_instance_id"].as_str().unwrap().to_string();
    let base_digest = digest_hex(&s0);
    let st0 = run_cli_json(&["query", "--repo", r, "--db", d, "--format", "json", "status"]);
    assert_eq!(st0["meta"]["git_commit"].as_str(), Some(commit1.as_str()));
    assert_eq!(st0["meta"]["git_dirty"], Value::Bool(false));
    let base_manifest_digest = st0["meta"]["input_manifest_digest"].clone();

    // Add unindexed README.md -> dirty=true, gen +1, 0 reparsed, 0 domains recomputed, same canonical digest!
    write_file(&repo, "README.md", "# GoldenShop\n");
    let s1 = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_receipt("git_dirty", &s1, &db_id, 2, false, 0, 0, &[]);
    assert_eq!(digest_hex(&s1), base_digest);
    let st1 = run_cli_json(&["query", "--repo", r, "--db", d, "--format", "json", "status"]);
    assert_eq!(st1["meta"]["git_dirty"], Value::Bool(true));
    assert_eq!(st1["meta"]["input_manifest_digest"], base_manifest_digest);

    // Commit README.md -> new commit, dirty=false, gen +1.
    git(&["add", "README.md"]);
    git(&["commit", "-m", "add readme"]);
    let commit2 = git(&["rev-parse", "HEAD"]);
    assert_ne!(commit1, commit2);
    let s2 = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_receipt("git_clean_commit2", &s2, &db_id, 3, false, 0, 0, &[]);
    assert_eq!(digest_hex(&s2), base_digest);
    let st2 = run_cli_json(&["query", "--repo", r, "--db", d, "--format", "json", "status"]);
    assert_eq!(st2["meta"]["git_commit"].as_str(), Some(commit2.as_str()));
    assert_eq!(st2["meta"]["git_dirty"], Value::Bool(false));

    // Empty commit -> new commit SHA, gen +1, unchanged canonical/input digests.
    git(&["commit", "--allow-empty", "-m", "empty"]);
    let commit3 = git(&["rev-parse", "HEAD"]);
    assert_ne!(commit2, commit3);
    let s3 = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_receipt("git_empty_commit", &s3, &db_id, 4, false, 0, 0, &[]);
    assert_eq!(digest_hex(&s3), base_digest);
    let st3 = run_cli_json(&["query", "--repo", r, "--db", d, "--format", "json", "status"]);
    assert_eq!(st3["meta"]["git_commit"].as_str(), Some(commit3.as_str()));
    assert_eq!(st3["meta"]["git_dirty"], Value::Bool(false));
    assert_eq!(st3["meta"]["input_manifest_digest"], base_manifest_digest);

    // Repeat unchanged -> true no-op!
    let s_noop = run_cli_json(&["index", "--repo", r, "--db", d, "--format", "json"]);
    assert_receipt("git_noop", &s_noop, &db_id, 4, true, 0, 0, &[]);
}

// ============================================================================
// TEST 9: Hardened Incremental-vs-Clean Equivalence Mutation Matrix
// ============================================================================

#[test]
fn incremental_vs_clean_full_equivalence_mutation_matrix() {
    let dir = TempDir::new("matrix");
    let repo = dir.path().join("repo");
    let inc_db = dir.path().join("inc.db");
    let ok_snap_db = dir.path().join("ok_snap.db");
    let partial_snap_db = dir.path().join("partial_snap.db");
    let v1_db = dir.path().join("v1.db");
    let v2_db = dir.path().join("v2.db");

    seed_golden_monorepo(&repo);
    // Two distinct directories with identical file bytes for identical-byte symlink retarget.
    let identical_target_src =
        "package com.golden.di\nimport javax.inject.Inject\nclass SymlinkLeaf @Inject constructor()\n";
    write_file(&repo, "core/data/src/sym_a/SymlinkLeaf.kt", identical_target_src);
    write_file(&repo, "core/data/src/sym_b/SymlinkLeaf.kt", identical_target_src);
    #[cfg(unix)]
    let symlink_path = repo.join("core/data/src/main/kotlin/com/golden/di/LinkedLeaf.kt");
    #[cfg(unix)]
    create_symlink(
        &symlink_path,
        Path::new("../../../../../sym_a/SymlinkLeaf.kt"),
    );

    let r = repo.to_str().unwrap();
    let inc = inc_db.to_str().unwrap();

    // Step 0: Baseline index (gen 1).
    let s0 = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    let db_id = s0["identity"]["db_instance_id"].as_str().unwrap().to_string();
    let mut expected_gen = 1u64;
    assert_receipt(
        "step0_baseline",
        &s0,
        &db_id,
        expected_gen,
        false,
        s0["total_files"].as_u64().unwrap(),
        0,
        &["gradle", "room", "manifest", "di"],
    );
    assert_incremental_matches_clean("step0_baseline", dir.path(), &repo, &inc_db);
    export_static_snapshot(&inc_db, &v1_db).expect("export v1 snapshot");

    // Step 1: True no-op re-index.
    let s1 = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt("step1_noop", &s1, &db_id, expected_gen, true, 0, 0, &[]);
    assert_eq!(digest_hex(&s1), digest_hex(&s0));
    assert_incremental_matches_clean("step1_noop", dir.path(), &repo, &inc_db);

    // Step 2: Pure whitespace/comment edits shifting spans in .kt, .gradle.kts, AndroidManifest.xml.
    //         canonical_digest MUST change (provenance shifted), while semantic diff MUST be EMPTY!
    let snap_before_shift = dir.path().join("before_shift.db");
    export_static_snapshot(&inc_db, &snap_before_shift).expect("export before_shift");
    let before_cart = run_cli_json(&[
        "query", "--repo", r, "--db", inc, "--format", "json", "di", "CartRepository",
    ]);
    let before_line = before_cart["items"][0]["span"]["line"].as_u64().unwrap();

    write_file(
        &repo,
        "feature/cart/src/main/kotlin/com/golden/di/CartBindingsModule.kt",
        &format!("// line shift 1\n// line shift 2\n  \n{GOLDEN_DI_HILT_MODULE_KT}"),
    );
    write_file(
        &repo,
        "app/build.gradle.kts",
        &format!("// gradle comment shift\n\n{GOLDEN_APP_BUILD}"),
    );
    write_file(
        &repo,
        "app/src/main/AndroidManifest.xml",
        &GOLDEN_APP_MAIN_MANIFEST.replace(
            "<application",
            "<!-- manifest shift line 1 -->\n    <!-- manifest shift line 2 -->\n    <application",
        ),
    );
    expected_gen += 1;
    let s2 = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step2_span_shift",
        &s2,
        &db_id,
        expected_gen,
        false,
        3,
        0,
        &["gradle", "room", "manifest", "di"],
    );
    assert_ne!(digest_hex(&s2), digest_hex(&s1), "span shifts MUST change canonical_digest");
    let after_cart = run_cli_json(&[
        "query", "--repo", r, "--db", inc, "--format", "json", "di", "CartRepository",
    ]);
    assert_eq!(
        after_cart["items"][0]["span"]["line"].as_u64().unwrap(),
        before_line + 3,
        "expected CartRepository span line to shift by exactly +3"
    );
    let snap_after_shift = dir.path().join("after_shift.db");
    export_static_snapshot(&inc_db, &snap_after_shift).expect("export after_shift");
    let shift_diff =
        diff_snapshots(&snap_before_shift, &snap_after_shift, &SnapshotDiffOptions::default())
            .unwrap();
    assert!(
        shift_diff.entries.is_empty(),
        "pure whitespace/comment span shift must NOT produce semantic diff entries: {:#?}",
        shift_diff.entries
    );
    assert_incremental_matches_clean("step2_span_shift", dir.path(), &repo, &inc_db);

    // Step 3: Add a new Gradle module in settings.gradle.kts + build.gradle.kts.
    write_file(
        &repo,
        "settings.gradle.kts",
        &GOLDEN_SETTINGS_KTS.replace(
            "include(\":legacy:groovy\")",
            "include(\":legacy:groovy\")\ninclude(\":core:analytics\")",
        ),
    );
    write_file(
        &repo,
        "core/analytics/build.gradle.kts",
        "plugins { id(\"com.android.library\") }\ndependencies { implementation(projects.core.model) }\n",
    );
    expected_gen += 1;
    let s3 = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step3_add_module",
        &s3,
        &db_id,
        expected_gen,
        false,
        2,
        0,
        &["gradle", "room", "manifest", "di"],
    );
    assert_incremental_matches_clean("step3_add_gradle_module", dir.path(), &repo, &inc_db);

    // Step 4: Edit gradle/libs.versions.toml (coroutines + moshi-core bundle addition).
    let updated_catalog = r#"[versions]
coroutines = "1.9.1"
junit = "4.13.2"
room = "2.6.1"

[libraries]
kotlinx-coroutines-core = { module = "org.jetbrains.kotlinx:kotlinx-coroutines-core", version.ref = "coroutines" }
junit = { group = "junit", name = "junit", version.ref = "junit" }
androidx-room-compiler = { module = "androidx.room:room-compiler", version.ref = "room" }
slf4j-api = { module = "org.slf4j:slf4j-api" }
moshi-core = { module = "com.squareup.moshi:moshi", version = "1.15.1" }
kit-logger-ext = { module = "com.golden:kit-logger", version = "1.0.0" }

[bundles]
async-core = ["kotlinx-coroutines-core", "slf4j-api", "moshi-core"]
"#;
    write_file(&repo, "gradle/libs.versions.toml", updated_catalog);
    expected_gen += 1;
    let s4 = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step4_catalog_edit",
        &s4,
        &db_id,
        expected_gen,
        false,
        1,
        0,
        &["gradle", "room", "manifest", "di"],
    );
    assert_incremental_matches_clean("step4_edit_version_catalog", dir.path(), &repo, &inc_db);

    // Verify extracted TOML catalog facts in read_plan_snapshot actually updated!
    let root = canonical_root_str(&repo);
    let cat_plan = read_plan_snapshot(&inc_db, &root).unwrap().unwrap();
    let cat_rp = RepoPath::new_non_empty("gradle/libs.versions.toml").unwrap();
    let cat_facts = cat_plan.cached_files[&cat_rp]
        .facts
        .gradle
        .as_ref()
        .expect("gradle facts")
        .catalog
        .as_ref()
        .expect("catalog facts");
    assert_eq!(cat_facts.versions.get("coroutines").map(String::as_str), Some("1.9.1"));
    let moshi = cat_facts
        .libraries
        .get("moshi.core")
        .expect("moshi.core library");
    assert_eq!(moshi.group.as_deref(), Some("com.squareup.moshi"));
    assert_eq!(moshi.artifact.as_deref(), Some("moshi"));
    assert_eq!(moshi.version.as_deref(), Some("1.15.1"));
    assert_eq!(
        cat_facts.bundles.get("async.core"),
        Some(&vec![
            "kotlinx.coroutines.core".to_string(),
            "slf4j.api".to_string(),
            "moshi.core".to_string(),
        ])
    );
    let slf4j = cat_facts
        .libraries
        .get("slf4j.api")
        .expect("slf4j.api library");
    assert_eq!(slf4j.version, None);
    assert_eq!(slf4j.version_ref, None);

    // Step 5: Delete Kotlin DI test file + Room schema 2.json + debug AndroidManifest.xml.
    let baseline_cart_prod = run_cli_json(&[
        "query", "--repo", r, "--db", inc, "--format", "json", "di", "CartRepository",
    ]);
    assert_eq!(baseline_cart_prod["distinct_match_count"].as_u64(), Some(1));
    let expected_surviving_cart = di_item_tuple(&baseline_cart_prod["items"][0]);

    remove_file(
        &repo,
        "feature/cart/src/test/kotlin/com/golden/di/FakeCartModule.kt",
    );
    remove_file(
        &repo,
        "core/data/schemas/com.golden.data.GoldenDatabase/2.json",
    );
    remove_file(&repo, "app/src/debug/AndroidManifest.xml");
    expected_gen += 1;
    let s5 = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step5_delete_multi_domain",
        &s5,
        &db_id,
        expected_gen,
        false,
        0,
        3,
        &["gradle", "room", "manifest", "di"],
    );
    assert_incremental_matches_clean("step5_delete_multi_domain", dir.path(), &repo, &inc_db);

    // Verify deleted declarations actually vanished AND surviving production CartRepository matches baseline!
    let di_after_del = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        inc,
        "--format",
        "json",
        "di",
        "CartRepository",
        "--include-tests",
    ]);
    assert_eq!(di_after_del["distinct_match_count"].as_u64(), Some(1));
    assert_eq!(
        di_item_tuple(&di_after_del["items"][0]),
        expected_surviving_cart
    );
    let manifest_after_del = run_cli_json(&[
        "query", "--repo", r, "--db", inc, "--format", "json", "manifest", "--view", "components",
    ]);
    assert!(
        !manifest_after_del["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["declared_name"] == ".DebugOverlayActivity"),
        "deleted debug manifest component still present"
    );

    // True no-op after deletion.
    let s5_noop = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt("step5_noop", &s5_noop, &db_id, expected_gen, true, 0, 0, &[]);

    // Step 6: Cross-module file relocation (same package `com.golden.koin`).
    let before_koin = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        inc,
        "--format",
        "json",
        "di",
        "KoinSessionClient",
        "--family",
        "koin",
    ]);
    assert_eq!(before_koin["possible_match_count"].as_u64(), Some(1));
    assert_eq!(
        before_koin["items"][0]["path"],
        Value::String("app/src/main/kotlin/com/golden/koin/KoinModules.kt".into())
    );
    assert_eq!(
        before_koin["items"][0]["purpose"],
        Value::String("unknown".into())
    );

    let koin_content = fs::read_to_string(repo.join("app/src/main/kotlin/com/golden/koin/KoinModules.kt"))
        .expect("read KoinModules.kt");
    remove_file(&repo, "app/src/main/kotlin/com/golden/koin/KoinModules.kt");
    write_file(
        &repo,
        "core/data/src/main/kotlin/com/golden/data/koin/MovedKoinModules.kt",
        &koin_content,
    );
    expected_gen += 1;
    let s6 = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step6_cross_module_move",
        &s6,
        &db_id,
        expected_gen,
        false,
        1,
        1,
        &["gradle", "room", "manifest", "di"],
    );
    let moved_koin = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        inc,
        "--format",
        "json",
        "di",
        "KoinSessionClient",
        "--family",
        "koin",
    ]);
    assert_eq!(moved_koin["distinct_match_count"].as_u64(), Some(0));
    assert_eq!(moved_koin["possible_match_count"].as_u64(), Some(1));
    assert_eq!(
        moved_koin["items"][0]["purpose"],
        Value::String("production".into())
    );
    assert_eq!(
        moved_koin["items"][0]["path"],
        Value::String("core/data/src/main/kotlin/com/golden/data/koin/MovedKoinModules.kt".into())
    );
    assert_incremental_matches_clean("step6_cross_module_move", dir.path(), &repo, &inc_db);

    // Step 7: Syntax error regression (Ok -> Partial) and exact recovery to s6 (Partial -> Ok).
    let before_analytics = run_cli_json(&[
        "query", "--repo", r, "--db", inc, "--format", "json", "di", "AnalyticsClient",
    ]);
    let expected_analytics_reg_id = before_analytics["items"][0]["reg_id"]
        .as_str()
        .unwrap()
        .to_string();
    export_static_snapshot(&inc_db, &ok_snap_db).expect("export ok_snap");
    let orig_contracts =
        fs::read_to_string(repo.join("core/data/src/main/kotlin/com/golden/di/Contracts.kt"))
            .expect("read Contracts.kt");
    write_file(
        &repo,
        "core/data/src/main/kotlin/com/golden/di/Contracts.kt",
        "package com.golden.di\nclass Broken {{{ @@@\n",
    );
    expected_gen += 1;
    let s7_bad = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step7a_parse_regression",
        &s7_bad,
        &db_id,
        expected_gen,
        false,
        1,
        0,
        &["gradle", "room", "manifest", "di"],
    );
    assert_incremental_matches_clean("step7a_parse_regression", dir.path(), &repo, &inc_db);

    let contracts_rp =
        RepoPath::new_non_empty("core/data/src/main/kotlin/com/golden/di/Contracts.kt").unwrap();
    let bad_plan = read_plan_snapshot(&inc_db, &root).unwrap().unwrap();
    assert_eq!(
        bad_plan.cached_files[&contracts_rp].parse_status,
        ParseStatus::Partial
    );

    export_static_snapshot(&inc_db, &partial_snap_db).expect("export partial_snap");
    let reg_diff =
        diff_snapshots(&ok_snap_db, &partial_snap_db, &SnapshotDiffOptions::default()).unwrap();
    let analytics_reg_entry = reg_diff
        .entries
        .iter()
        .find(|e| e.id == expected_analytics_reg_id)
        .expect("exact AnalyticsClient registration entry in Ok->Partial diff");
    assert_eq!(
        analytics_reg_entry.change,
        SnapshotDiffKind::UnknownDueToCoverageRegression
    );
    assert_eq!(analytics_reg_entry.domain, Some(DomainKind::Di));

    write_file(
        &repo,
        "core/data/src/main/kotlin/com/golden/di/Contracts.kt",
        &orig_contracts,
    );
    expected_gen += 1;
    let s7_ok = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step7b_parse_recovery",
        &s7_ok,
        &db_id,
        expected_gen,
        false,
        1,
        0,
        &["gradle", "room", "manifest", "di"],
    );
    assert_eq!(
        digest_hex(&s7_ok),
        digest_hex(&s6),
        "recovered snapshot canonical_digest MUST equal pre-error s6"
    );
    let recovered_diff =
        diff_snapshots(&ok_snap_db, &inc_db, &SnapshotDiffOptions::default()).unwrap();
    assert!(
        recovered_diff.entries.is_empty(),
        "recovered snapshot drifted from pre-error snapshot: {:#?}",
        recovered_diff.entries
    );
    assert_incremental_matches_clean("step7b_parse_recovery", dir.path(), &repo, &inc_db);

    // True no-op after recovery.
    let s7_noop = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt("step7_noop", &s7_noop, &db_id, expected_gen, true, 0, 0, &[]);

    // Step 8: Retarget contained symlink to different file with IDENTICAL bytes (topology change).
    #[cfg(unix)]
    {
        let before_sym_status =
            run_cli_json(&["query", "--repo", r, "--db", inc, "--format", "json", "status"]);
        let before_sym_manifest = before_sym_status["meta"]["input_manifest_digest"].clone();
        let before_sym_plan = read_plan_snapshot(&inc_db, &root).unwrap().unwrap();

        create_symlink(
            &symlink_path,
            Path::new("../../../../../sym_b/SymlinkLeaf.kt"),
        );
        expected_gen += 1;
        let s8 = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
        assert_receipt(
            "step8_symlink_retarget",
            &s8,
            &db_id,
            expected_gen,
            false,
            0,
            0,
            &["gradle", "room", "manifest", "di"],
        );
        let after_sym_status =
            run_cli_json(&["query", "--repo", r, "--db", inc, "--format", "json", "status"]);
        assert_ne!(
            after_sym_status["meta"]["input_manifest_digest"],
            before_sym_manifest,
            "identical-byte symlink retarget MUST change input_manifest_digest"
        );
        let after_sym_plan = read_plan_snapshot(&inc_db, &root).unwrap().unwrap();
        assert_eq!(
            after_sym_plan.identity.canonical_digest,
            before_sym_plan.identity.canonical_digest,
            "identical-byte symlink retarget must preserve canonical_digest"
        );
        assert_eq!(after_sym_plan.cached_files, before_sym_plan.cached_files);
        for dom in [
            DomainKind::Gradle,
            DomainKind::Room,
            DomainKind::Manifest,
            DomainKind::Di,
        ] {
            assert_ne!(
                after_sym_plan.domain_digests.get(&dom),
                before_sym_plan.domain_digests.get(&dom),
                "expected domain_digest for {dom:?} to change on symlink retarget"
            );
        }
        assert_incremental_matches_clean("step8_symlink_retarget", dir.path(), &repo, &inc_db);

        // True no-op after symlink retarget.
        let s8_noop = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
        assert_receipt("step8_noop", &s8_noop, &db_id, expected_gen, true, 0, 0, &[]);
    }

    // Step 9: Add and remove explicit `room { schemaDirectory(...) }` under `build/`.
    let build_schema_path =
        "core/data/build/generated-schemas/com.golden.data.GoldenDatabase/4.json";
    let room_v4 = GOLDEN_ROOM_V3
        .replace("\"version\": 3", "\"version\": 4")
        .replace("golden_h3", "golden_h4");
    write_file(&repo, build_schema_path, &room_v4);
    write_file(
        &repo,
        "core/data/build.gradle.kts",
        &format!(
            "{GOLDEN_CORE_DATA_BUILD}\nroom {{\n    schemaDirectory(\"$projectDir/build/generated-schemas\")\n}}\n"
        ),
    );
    expected_gen += 1;
    let s9_add = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step9a_add_room_build_dir",
        &s9_add,
        &db_id,
        expected_gen,
        false,
        2,
        0,
        &["gradle", "room", "manifest", "di"],
    );
    assert_incremental_matches_clean("step9a_add_room_build_dir", dir.path(), &repo, &inc_db);

    // Assert v4 is actually published as a queryable Room history under `core/data/build/generated-schemas`!
    let v4_single = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        inc,
        "--format",
        "json",
        "room-diff",
        "--export-root",
        "core/data/build/generated-schemas",
    ]);
    assert_eq!(v4_single["single_version"].as_u64(), Some(4), "{v4_single}");
    assert_eq!(
        v4_single["export_root"],
        Value::String("core/data/build/generated-schemas".into())
    );

    // Remove the explicit `room { schemaDirectory(...) }` block while file remains under build/.
    write_file(&repo, "core/data/build.gradle.kts", GOLDEN_CORE_DATA_BUILD);
    expected_gen += 1;
    let s9_rem = run_cli_json(&["index", "--repo", r, "--db", inc, "--format", "json"]);
    assert_receipt(
        "step9b_remove_room_build_dir",
        &s9_rem,
        &db_id,
        expected_gen,
        false,
        1,
        1,
        &["gradle", "room", "manifest", "di"],
    );
    assert_incremental_matches_clean("step9b_remove_room_build_dir", dir.path(), &repo, &inc_db);
    let removed_v4_json = run_cli_json(&[
        "query",
        "--repo",
        r,
        "--db",
        inc,
        "--format",
        "json",
        "room-diff",
        "--export-root",
        "core/data/build/generated-schemas",
    ]);
    assert_eq!(
        removed_v4_json["mode"],
        Value::String("no_exports".into()),
        "expected removed build/ schema history to report mode=no_exports: {removed_v4_json}"
    );

    // Save v2 snapshot & check QueryEngine direct invariants across all 4 domains.
    export_static_snapshot(&inc_db, &v2_db).expect("export v2 snapshot");
    let qe = QueryEngine::open(&v2_db, &root, false).expect("open QueryEngine");
    let qe_status = qe
        .graph_status(&GraphStatusRequest {
            verify: false,
            include_top_unresolved: true,
            unresolved_limit: 20,
        })
        .expect("graph_status");
    let mut dom_set = BTreeSet::new();
    for (dom, cnt) in &qe_status.node_counts_by_domain {
        if *cnt > 0 {
            dom_set.insert(*dom);
        }
    }
    assert_eq!(
        dom_set,
        BTreeSet::from([
            DomainKind::Gradle,
            DomainKind::Room,
            DomainKind::Manifest,
            DomainKind::Di,
        ])
    );

    // Step 10: Run `diff --base-db v1.db --head-db v2.db` in text, json, markdown.
    let v1 = v1_db.to_str().unwrap();
    let v2 = v2_db.to_str().unwrap();
    let diff_json = run_cli_json(&["diff", "--base-db", v1, "--head-db", v2, "--format", "json"]);
    let entries = diff_json["entries"].as_array().expect("diff entries");

    let room_history = RoomHistoryId::new("core/data/schemas", "com.golden.data.GoldenDatabase");
    let deleted_room_v2 = RoomSchemaVersionId::new(&room_history, 2);
    let room_v2_entry = entries
        .iter()
        .find(|e| e["id"].as_str() == Some(deleted_room_v2.as_str()))
        .expect("exact deleted RoomSchemaVersionId v2 entry");
    assert_eq!(
        room_v2_entry["change"],
        Value::String("UNKNOWN_DUE_TO_COVERAGE_REGRESSION".into())
    );
    assert_eq!(room_v2_entry["domain"], Value::String("room".into()));

    assert!(
        entries.iter().any(|e| {
            e["change"] == "ADDED"
                && e["id"] == "gradle.module:gradle.build%3A%253A/%3Acore%3Aanalytics"
        }),
        "expected :core:analytics ADDED in v1->v2 diff"
    );
    assert!(
        entries.iter().any(|e| {
            e["change"] == "REMOVED"
                && e["domain"] == "manifest"
                && e["id"].as_str().is_some_and(|id| id.contains("DebugOverlayActivity"))
        }),
        "expected DebugOverlayActivity REMOVED in v1->v2 diff"
    );

    let diff_text = run_cli_text(&["diff", "--base-db", v1, "--head-db", v2, "--format", "text"]);
    assert!(diff_text.contains("ADDED"), "{diff_text}");
    assert!(diff_text.contains("REMOVED"), "{diff_text}");

    let diff_md = run_cli_text(&[
        "diff", "--base-db", v1, "--head-db", v2, "--format", "markdown",
    ]);
    assert!(diff_md.contains("|"), "{diff_md}");
    assert!(diff_md.contains("ADDED"), "{diff_md}");
    assert!(diff_md.contains("REMOVED"), "{diff_md}");
}
