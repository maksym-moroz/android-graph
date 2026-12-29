//! Ruthless adversarial parser fuzzer and edge-case executable falsifier suite.
//!
//! Exercises lexical/AST traps across Kotlin, Groovy, TOML, Java, XML, Room JSON, and SQLite SQL,
//! plus DI edge cases, secret hygiene, `projections-emit` wire validation, incremental indexing
//! equivalence, hostile filesystem entries (symlink loops, escaping symlinks, broken symlinks,
//! direct and symlinked Unix FIFOs), CLI boundary validation, SQL injection payloads, cyclic
//! Gradle graphs, and deterministic seeded mutation fuzzing through `extract_intrinsic`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use analysis::contracts::{
    DomainKind, DomainProjections, IntrinsicFile, ParseStatus, ParserKind, RESOLVER_VERSION,
    ResolutionOptions, compute_domain_input_digest, parse_json_no_dup_keys,
};
use analysis::dispatch::extract_intrinsic;
use analysis::model::di::{BindingFamily, QualifierRef};
use analysis::model::gradle::{GradleContextFacts, GradleRawTargetKind};
use analysis::model::room::{RoomAccessKind, RoomJsonCandidate};
use analysis::provenance::{DiagnosticSeverity, Knowledge, LineIndex, ReasonCode};
use analysis::source::{PathResolutionEntry, RepoInventory, RepoPath, ResolutionOutcome, SourceFile};
use analysis::{di, gradle, room};
use serde_json::{Value, json};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("agm-adv-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, contents: &[u8]) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, contents).expect("write fixture file");
        full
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

/// Runs the CLI binary with concurrent stdout/stderr draining and deadline enforced across stdin.
fn run_cli(args: &[&str], stdin_bytes: Option<&[u8]>, timeout: Duration) -> Output {
    let mut cmd = Command::new(bin_path());
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("spawn android-graph");
    let start = Instant::now();

    let mut stdout_pipe = child.stdout.take().expect("take stdout");
    let mut stderr_pipe = child.stderr.take().expect("take stderr");

    let stdout_handle = thread::spawn(move || -> Result<Vec<u8>, std::io::Error> {
        let mut buf = Vec::new();
        stdout_pipe.read_to_end(&mut buf)?;
        Ok(buf)
    });
    let stderr_handle = thread::spawn(move || -> Result<Vec<u8>, std::io::Error> {
        let mut buf = Vec::new();
        stderr_pipe.read_to_end(&mut buf)?;
        Ok(buf)
    });

    let stdin_handle = stdin_bytes.map(|data| {
        let owned = data.to_vec();
        let mut stdin = child.stdin.take().expect("take stdin");
        thread::spawn(move || -> Result<(), std::io::Error> {
            match stdin.write_all(&owned).and_then(|()| stdin.flush()) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                Err(e) => Err(e),
            }
        })
    });

    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(st) => break st,
            None if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                panic!("CLI command timed out after {timeout:?}: {args:?}");
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    };

    if let Some(h) = stdin_handle {
        h.join().expect("join stdin writer").expect("stdin write error");
    }
    let stdout = stdout_handle.join().expect("join stdout reader").expect("stdout read error");
    let stderr = stderr_handle.join().expect("join stderr reader").expect("stderr read error");
    Output {
        status,
        stdout,
        stderr,
    }
}

fn extract_one(path: &str, bytes: &[u8], kind: ParserKind) -> IntrinsicFile {
    let repo_path = RepoPath::new_non_empty(path).expect("valid repo path");
    extract_intrinsic(
        SourceFile {
            path: &repo_path,
            bytes,
        },
        kind,
    )
    .expect("extract_intrinsic must not return Err on hostile source content")
}

fn make_inventory(files: &[&IntrinsicFile]) -> RepoInventory {
    let resolutions = files
        .iter()
        .map(|f| PathResolutionEntry {
            logical_path: f.path.clone(),
            resolved_path: Some(f.path.clone()),
            outcome: ResolutionOutcome::RegularFile,
        })
        .collect();
    RepoInventory {
        files: Vec::new(),
        resolutions,
        declared_resolutions: Vec::new(),
        room_schema_roots: Vec::new(),
        referenced_missing_paths: Vec::new(),
    }
}

fn scan_bytes_for_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn resolve_gradle_and_di(
    files: &[IntrinsicFile],
) -> (analysis::contracts::DomainOutput, analysis::contracts::DomainOutput) {
    let opts = ResolutionOptions::v1_default();
    let opts_hash = opts.canonical_hash().unwrap();
    let refs: Vec<&IntrinsicFile> = files.iter().collect();
    let inv = make_inventory(&refs);

    let gradle_files: Vec<(&IntrinsicFile, &analysis::model::gradle::GradleFileFacts)> = files
        .iter()
        .filter_map(|f| f.facts.gradle.as_ref().map(|g| (f, g)))
        .collect();
    let gradle_digest = compute_domain_input_digest(
        DomainKind::Gradle,
        RESOLVER_VERSION,
        opts_hash,
        &[],
        &refs
            .iter()
            .copied()
            .filter(|f| f.facts.gradle.is_some())
            .collect::<Vec<_>>(),
        &inv.resolutions,
        &inv.declared_resolutions,
        &inv.room_schema_roots,
        &inv.referenced_missing_paths,
    );
    let (gradle_out, gradle_ctx): (analysis::contracts::DomainOutput, GradleContextFacts) =
        gradle::resolve(gradle_digest, &gradle_files, &inv, &opts);

    let di_files: Vec<(&IntrinsicFile, &analysis::model::di::DiFileFacts)> = files
        .iter()
        .filter_map(|f| f.facts.di.as_ref().map(|d| (f, d)))
        .collect();
    let di_digest = compute_domain_input_digest(
        DomainKind::Di,
        RESOLVER_VERSION,
        opts_hash,
        &[gradle_digest],
        &refs
            .iter()
            .copied()
            .filter(|f| f.facts.di.is_some())
            .collect::<Vec<_>>(),
        &inv.resolutions,
        &inv.declared_resolutions,
        &inv.room_schema_roots,
        &inv.referenced_missing_paths,
    );
    let di_out = di::resolve(di_digest, &di_files, &inv, &gradle_ctx, &opts);
    (gradle_out, di_out)
}

fn di_exposes_of(out: &analysis::contracts::DomainOutput) -> &[analysis::model::di::DiExposeProjection] {
    match &out.projections {
        DomainProjections::Di(d) => &d.exposes,
        other => panic!("expected DI projections, got {other:?}"),
    }
}

fn di_service_node_for<'a>(
    out: &'a analysis::contracts::DomainOutput,
    service_id: &analysis::id::DiServiceId,
) -> &'a analysis::contracts::NodeRecord {
    out.nodes
        .iter()
        .find(|n| n.id().as_str() == service_id.as_str())
        .unwrap_or_else(|| panic!("missing DI service node for {service_id}"))
}

fn di_node_for<'a>(
    out: &'a analysis::contracts::DomainOutput,
    node_id: &analysis::id::DiRegistrationId,
) -> &'a analysis::contracts::NodeRecord {
    out.nodes
        .iter()
        .find(|n| n.id().as_str() == node_id.as_str())
        .unwrap_or_else(|| panic!("missing DI node for {node_id}"))
}

fn gradle_dep_target(d: &analysis::model::gradle::GradleDependencySite) -> Option<String> {
    match &d.target_kind {
        GradleRawTargetKind::ProjectPath { path, .. } => Some(path.clone()),
        GradleRawTargetKind::ExternalCoord { group, artifact, version } => match version {
            Some(v) => Some(format!("{group}:{artifact}:{v}")),
            None => Some(format!("{group}:{artifact}")),
        },
        _ => None,
    }
}

fn valid_room_v1_json(version: i64, extra_field: Option<(&str, &str)>) -> String {
    let mut root = json!({
        "formatVersion": 1,
        "database": {
            "version": version,
            "identityHash": format!("hash-{version}"),
            "entities": [{
                "tableName": "items",
                "createSql": "CREATE TABLE IF NOT EXISTS `${TABLE_NAME}` (`id` INTEGER NOT NULL, PRIMARY KEY(`id`))",
                "fields": [{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],
                "primaryKey": {"autoGenerate": false, "columnNames": ["id"]},
                "indices": [],
                "foreignKeys": []
            }],
            "views": [],
            "setupQueries": []
        }
    });
    if let Some((k, v)) = extra_field {
        root.as_object_mut().unwrap().insert(k.to_string(), json!(v));
    }
    serde_json::to_string(&root).unwrap()
}

fn index_repo_raw(repo: &Path, db: &Path) -> (Value, Output) {
    let out = run_cli(
        &[
            "index",
            "--repo",
            repo.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
        Duration::from_secs(20),
    );
    assert!(
        out.status.success(),
        "index failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val = serde_json::from_slice(&out.stdout).expect("index stdout JSON");
    (val, out)
}

fn index_repo(repo: &Path, db: &Path) -> Value {
    index_repo_raw(repo, db).0
}

fn query_json_raw(repo: &Path, db: &Path, sub_args: &[&str]) -> (Value, Output) {
    let mut args = vec![
        "query",
        "--repo",
        repo.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
        "--format",
        "json",
    ];
    args.extend_from_slice(sub_args);
    let out = run_cli(&args, None, Duration::from_secs(15));
    assert!(
        out.status.success(),
        "query {sub_args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val = serde_json::from_slice(&out.stdout).expect("query stdout JSON");
    (val, out)
}

fn query_json(repo: &Path, db: &Path, sub_args: &[&str]) -> Value {
    query_json_raw(repo, db, sub_args).0
}

/// Normalizes CLI status JSON for semantic comparison between incremental and clean indexes
/// while retaining `meta.identity.canonical_digest` and `meta.input_manifest_digest`.
fn strip_ephemeral_status(mut v: Value) -> Value {
    let obj = v.as_object_mut().expect("status JSON object");
    obj.remove("db_path");
    obj.remove("indexed_root");
    obj.remove("requested_root");
    obj.remove("freshness");
    let meta = obj.remove("meta").expect("status meta object");
    let canonical_digest = meta
        .pointer("/identity/canonical_digest")
        .cloned()
        .expect("meta.identity.canonical_digest");
    let input_manifest_digest = meta
        .get("input_manifest_digest")
        .cloned()
        .expect("meta.input_manifest_digest");
    obj.insert("canonical_digest".to_string(), canonical_digest);
    obj.insert("input_manifest_digest".to_string(), input_manifest_digest);
    v
}

// ============================================================================
// 1. Kotlin, Groovy & Java Lexical / AST Traps
// ============================================================================

#[test]
fn kotlin_raw_strings_nested_comments_and_char_literals_no_phantom_edges_or_bindings() {
    let build_kts = r#"
/* outer comment
   /* deeply nested /* level 3 */ still in comment
      implementation(project(":phantom_comment"))
   */
   implementation(project(":phantom_outer"))
*/
val raw1 = """
    dependencies {
        implementation(project(":phantom_raw"))
    }
"""
val raw2 = """escaped quote \" and ${'$'}{"implementation(project(\":phantom_tmpl\"))"} and """ + "\""
val raw3 = """""implementation(project(":phantom_four_quotes"))""""
val ch1 = '"'
val ch2 = '\''
val ch3 = '\u0022'
val s1 = "implementation(project(\":phantom_str\"))"
val unicode_str = "🎉日本語αβγ"

dependencies {
    implementation(project(":real"))
}
"#;
    let f = extract_one("app/build.gradle.kts", build_kts.as_bytes(), ParserKind::GradleKts);
    let g = f.facts.gradle.as_ref().expect("gradle facts");
    let bf = g.build_file.as_ref().expect("build file facts");
    let targets: Vec<String> = bf
        .dependencies
        .iter()
        .filter_map(gradle_dep_target)
        .collect();
    assert_eq!(targets, vec![":real".to_string()], "expected only :real dependency, got {bf:?}");
    let json = serde_json::to_string(bf).expect("serialize build file");
    for phantom in [
        ":phantom_comment",
        ":phantom_outer",
        ":phantom_raw",
        ":phantom_tmpl",
        ":phantom_four_quotes",
        ":phantom_str",
    ] {
        assert!(!json.contains(phantom), "phantom project dep leaked: {phantom}");
    }
    assert_eq!(bf.dependencies[0].span.line(), 22, "exact line span after emoji/raw strings");

    // Isolate valid 5-quote raw string edge case.
    let raw_quote_edge = r#"
val a = """""implementation(project(":phantom_five"))""""
dependencies { implementation(project(":after_five")) }
"#;
    let f_rq = extract_one("app/build.gradle.kts", raw_quote_edge.as_bytes(), ParserKind::GradleKts);
    let rq_deps: Vec<String> = f_rq
        .facts
        .gradle
        .as_ref()
        .unwrap()
        .build_file
        .as_ref()
        .unwrap()
        .dependencies
        .iter()
        .filter_map(gradle_dep_target)
        .collect();
    assert_eq!(rq_deps, vec![":after_five".to_string()]);

    let di_kt = r#"
package com.example.traps
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

/* outer /* inner
@Module
@InstallIn(SingletonComponent::class)
object PhantomCommentModule {
    @Provides fun providePhantom(): PhantomComment = PhantomComment()
}
*/ still comment @Provides fun providePhantom2(): PhantomComment2 = PhantomComment2() */

const val FAKE_CODE = """
    @Provides fun providePhantomRaw(): PhantomRaw = PhantomRaw()
    singleOf(::PhantomKoin) bind PhantomInterface::class
"""
val trickyChar = '"'
val trickyEsc = '\''
val trickyUni = '\u0022'
val tmpl = """prefix ${'$'} { "@Provides fun provideTmpl(): PhantomTmpl = PhantomTmpl()" } """

@Module
@InstallIn(SingletonComponent::class)
object RealModule {
    @Provides
    fun provideReal(): RealDep = RealDep()
}
class RealDep
"#;
    let f_di = extract_one("app/src/main/kotlin/Traps.kt", di_kt.as_bytes(), ParserKind::Kotlin);
    let di_facts = f_di.facts.di.as_ref().expect("di facts");
    let di_json = serde_json::to_string(di_facts).expect("serialize di facts");
    for phantom in [
        "PhantomComment",
        "PhantomComment2",
        "PhantomRaw",
        "PhantomKoin",
        "PhantomInterface",
        "PhantomTmpl",
    ] {
        assert!(!di_json.contains(phantom), "phantom DI binding leaked: {phantom}");
    }
    assert!(di_facts.bindings.iter().any(|b| b.exposures.iter().any(|e| e.declared_type == "RealDep")));
}

#[test]
fn kotlin_unterminated_comments_and_raw_strings_recover_without_panic() {
    let cases = [
        ("u1.kt", "/* outer /* inner */ still unclosed implementation(project(\":fake\"))"),
        ("u2.kt", "val x = \"\"\"unterminated raw string @Provides fun f(): Fake = Fake()"),
        ("u3.kt", "val x = \"\"\"\"\n\"\"\"\"\n\"\"\"\"\""),
        ("u4.kt", "val c = '\\u00"),
        ("u5.kt", "fun `backtick 😀 name`() { val x = '\\uD800' }"),
    ];
    for (name, src) in cases {
        let f = extract_one(name, src.as_bytes(), ParserKind::Kotlin);
        let serialized = serde_json::to_string(&f).expect("serializable");
        assert!(!serialized.contains(":fake"), "phantom edge in {name}");
        assert!(!serialized.contains("Fake"), "phantom DI binding in {name}");
    }
}

#[test]
fn kotlin_raw_quotes_nested_comments_and_unicode_evidence() {
    let src = "/* 😀 */\r\nval note = \"🎉日本語\"\r\ndependencies {\r\n    implementation(project(\":unicode_target\"))\r\n}\r\n";
    let f = extract_one("app/build.gradle.kts", src.as_bytes(), ParserKind::GradleKts);
    assert_eq!(f.parse_status, ParseStatus::Ok);
    let bf = f.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
    assert_eq!(bf.dependencies.len(), 1);
    let dep = &bf.dependencies[0];
    assert_eq!(gradle_dep_target(dep).as_deref(), Some(":unicode_target"));
    assert_eq!(dep.span.line(), 4);
    assert_eq!(dep.span.col(), 5);
}

#[test]
fn java_text_blocks_and_recovery_preserve_real_dao() {
    let java = r#"
package com.example.db;
import androidx.room.Dao;
import androidx.room.Query;

/*
@Dao
interface PhantomCommentDao {
    @Query("SELECT * FROM phantom_comment_tbl")
    void bad();
}
*/
public class Holder {
    static final String DECOY = """
        @Dao
        interface PhantomTextBlockDao {
            @Query("SELECT * FROM phantom_textblock_tbl")
            void bad();
        }
        """;
}

@Dao
interface RealDao {
    @Query("SELECT id FROM real_java_tbl")
    int count();
}
"#;
    let f = extract_one("app/src/main/java/Holder.java", java.as_bytes(), ParserKind::Java);
    assert_eq!(f.parse_status, ParseStatus::Ok);
    let room_facts = f.facts.room.as_ref().expect("room facts");
    let dao_names: Vec<&str> = room_facts.daos.iter().map(|d| d.class_fqn.as_str()).collect();
    assert_eq!(dao_names, vec!["com.example.db.RealDao"]);
    assert_eq!(room_facts.daos[0].methods.len(), 1);
    assert!(room_facts.daos[0].methods[0].sql_literals.iter().any(|s| s.contains("real_java_tbl")));
    let ser = serde_json::to_string(room_facts).unwrap();
    assert!(!ser.contains("phantom_comment_tbl"));
    assert!(!ser.contains("phantom_textblock_tbl"));
}

#[test]
fn line_index_unicode_emoji_bom_and_mixed_newlines_accuracy() {
    let src = "\u{FEFF}// 😀🎉日本語\r\nval αβγ = \"🚀\" // col check\rline3\n/* 🦀 */ val z = 1";
    let idx = LineIndex::new(src);
    assert_eq!(idx.bom_len(), 3);
    assert_eq!(idx.line_count(), 4);

    let line2_byte = src.find("val αβγ").unwrap();
    assert_eq!(idx.position(line2_byte), Some((2, 1)));
    let alpha_byte = src.find('α').unwrap();
    assert_eq!(idx.position(alpha_byte), Some((2, 5)));
    let rocket_byte = src.find('🚀').unwrap();
    assert_eq!(idx.position(rocket_byte), Some((2, 12)));
    let after_rocket = rocket_byte + '🚀'.len_utf8();
    assert_eq!(idx.position(after_rocket), Some((2, 13)));
    assert_eq!(idx.position(rocket_byte + 1), None);
    assert_eq!(idx.position(rocket_byte + 2), None);
    assert_eq!(idx.position(rocket_byte + 3), None);

    let line3_byte = src.find("line3").unwrap();
    assert_eq!(idx.position(line3_byte), Some((3, 1)));

    let val_z_byte = src.find("val z").unwrap();
    assert_eq!(idx.position(val_z_byte), Some((4, 9)));
}

#[test]
fn groovy_dynamic_and_map_arguments_with_recovery() {
    let groovy = r#"
def pattern = /implementation(project(':phantom_slashy'))/
def dslashy = $/implementation(project(':phantom_dslashy'))/$
def single = 'implementation(project(":phantom_single"))'
def interp = "implementation(project('${dynamicMod}'))"
def dynName = 'phantom_dyn'

dependencies {
    implementation project(':core:single')
    implementation project(path: ':core:map', configuration: 'default')
    api project(path: ":core:api") {
        transitive = false
    }
    implementation "com.example:$dynName:1.0"
    implementation 'com.example:static-dep:2.0'
    implementation(project(broken_syntax_here(
    implementation project(':core:recovered')
}
"#;
    let f = extract_one("app/build.gradle", groovy.as_bytes(), ParserKind::GradleGroovy);
    assert_eq!(f.parse_status, ParseStatus::Partial);
    assert!(
        f.file_diagnostics
            .iter()
            .any(|d| d.reason_code == ReasonCode::MalformedInput),
        "expected syntax error diagnostic for broken Groovy line"
    );
    let bf = f.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
    let targets: BTreeSet<String> = bf
        .dependencies
        .iter()
        .filter_map(gradle_dep_target)
        .collect();
    for required in [":core:single", ":core:map", ":core:api", "com.example:static-dep:2.0"] {
        assert!(targets.contains(required), "missing {required} in {targets:?}");
    }
    let json = serde_json::to_string(bf).unwrap();
    for phantom in [":phantom_slashy", ":phantom_dslashy", ":phantom_single"] {
        assert!(!json.contains(phantom), "phantom Groovy dep leaked: {phantom}");
    }
    assert!(
        !targets.iter().any(|t| t.contains("phantom_dyn")),
        "interpolated GString must not emit concrete phantom target: {targets:?}"
    );
}

#[test]
fn catalog_collision_is_order_independent() {
    let permutations = [
        ("my-lib", "my_lib", "\"my.lib\""),
        ("my_lib", "\"my.lib\"", "my-lib"),
        ("\"my.lib\"", "my-lib", "my_lib"),
    ];
    for (k1, k2, k3) in permutations {
        let toml = format!(
            r#"
[versions]
ok-ver = "1.0.0"

[libraries]
{k1} = {{ module = "com.example:a", version.ref = "ok-ver" }}
{k2} = "com.example:b:2.0.0"
{k3} = "com.example:c:3.0.0"
real-dep = {{ module = "com.example:real", version.ref = "ok-ver" }}

[bundles]
core = ["real-dep", "my-lib"]
"#
        );
        let f = extract_one("gradle/libs.versions.toml", toml.as_bytes(), ParserKind::Toml);
        let cat = f.facts.gradle.as_ref().unwrap().catalog.as_ref().unwrap();
        assert!(
            !cat.libraries.contains_key("my.lib"),
            "colliding library survived permutation ({k1}, {k2}, {k3}): {:?}",
            cat.libraries
        );
        assert!(cat.libraries.contains_key("real.dep"));
        assert!(cat.bundles.contains_key("core"));
        assert!(
            f.file_diagnostics
                .iter()
                .any(|d| d.reason_code == ReasonCode::AmbiguousBinding),
            "expected AmbiguousBinding diagnostic for ({k1}, {k2}, {k3})"
        );
    }

    // Duplicate TOML key & malformed TOML & deep nesting.
    let f_dup = extract_one("gradle/dup.versions.toml", b"[versions]\na = \"1\"\na = \"2\"\n", ParserKind::Toml);
    assert_eq!(f_dup.parse_status, ParseStatus::Error);
    let f_bad = extract_one("gradle/bad.versions.toml", b"[versions\na = { broken = [1, 2, ", ParserKind::Toml);
    assert_eq!(f_bad.parse_status, ParseStatus::Error);
    let nested = format!("[versions]\nx = {}1{}\n", "{a=".repeat(120), "}".repeat(120));
    let f_nested = extract_one("gradle/nested.versions.toml", nested.as_bytes(), ParserKind::Toml);
    assert!(matches!(f_nested.parse_status, ParseStatus::Error | ParseStatus::Partial));
}

#[test]
fn cyclic_graph_returns_exact_shortest_paths() {
    let dir = TempDir::new("cyclic-gradle");
    dir.write("settings.gradle.kts", b"rootProject.name = \"CyclicDemo\"\ninclude(\":a\", \":b\", \":c\", \":self\")\n");
    dir.write("a/build.gradle.kts", b"dependencies { implementation(project(\":b\")) }");
    dir.write("b/build.gradle.kts", b"dependencies { implementation(project(\":c\")) }");
    dir.write("c/build.gradle.kts", b"dependencies { implementation(project(\":a\")) }");
    dir.write("self/build.gradle.kts", b"dependencies { implementation(project(\":self\")) }");
    let db = dir.path().join("graph.db");
    index_repo(dir.path(), &db);

    let br_c = query_json(dir.path(), &db, &["blast-radius", ":c", "--section", "runtime"]);
    let br_c_items = br_c["items"].as_array().expect("blast-radius :c items array");
    let has_mod_depth = |suffix: &str, depth: u64| {
        br_c_items.iter().any(|it| {
            it["module_id"].as_str().is_some_and(|m| m.ends_with(suffix))
                && it["depth"].as_u64() == Some(depth)
        })
    };
    assert!(
        has_mod_depth("/%3Ab", 1) && has_mod_depth("/%3Aa", 2),
        "expected :b (depth 1) and :a (depth 2) in blast-radius :c before testing trace; items={br_c_items:?}"
    );
    let br_self = query_json(dir.path(), &db, &["blast-radius", ":self", "--section", "runtime"]);
    assert!(br_self["items"].as_array().is_some(), "missing items for :self");

    let cases = [
        (":a", ":c", true, Some(2u64)),
        (":c", ":a", true, Some(1u64)),
        (":self", ":self", true, Some(0u64)),
        (":a", ":self", false, None),
    ];
    for (from, to, exp_found, exp_len) in cases {
        let tr = query_json(dir.path(), &db, &["trace", from, to]);
        assert_eq!(tr["found"].as_bool(), Some(exp_found), "trace {from} -> {to}: {tr}");
        assert_eq!(tr["shortest_length"].as_u64(), exp_len, "trace len {from} -> {to}: {tr}");
    }
}

// ============================================================================
// 2. DI Adversarial Traps & Secret Hygiene
// ============================================================================

#[test]
fn di_multibindings_cyclic_typealiases_deep_consts_koin_and_nested_lambdas() {
    let settings = extract_one("settings.gradle.kts", b"rootProject.name = \"DiAdv\"\ninclude(\":app\")", ParserKind::GradleKts);
    let build = extract_one("app/build.gradle.kts", b"dependencies {}", ParserKind::GradleKts);

    let mut deep_consts = String::from("package com.example.di\nconst val C0 = \"seed\"\n");
    for i in 1..=60 {
        deep_consts.push_str(&format!("const val C{i} = C{}\n", i - 1));
    }
    deep_consts.push_str("const val CYC_A = CYC_B\nconst val CYC_B = CYC_A\n");

    let hilt_traps = r#"
package com.example.di

import dagger.Binds
import dagger.MapKey
import dagger.Module
import dagger.Provides
import dagger.Reusable
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import dagger.multibindings.ElementsIntoSet
import dagger.multibindings.IntoMap
import dagger.multibindings.IntoSet
import dagger.multibindings.StringKey
import javax.inject.Named

typealias AliasA = AliasB
typealias AliasB = AliasA
typealias SelfAlias = SelfAlias
typealias Boxed<T> = List<T>

@MapKey(unwrapValue = true)
annotation class StringKeyCustom(val value: String)

@MapKey(unwrapValue = false)
annotation class ComplexKey(val name: String, val version: Int)

interface Plugin
class PluginA : Plugin
class PluginB : Plugin
class PluginC : Plugin

@Module
@InstallIn(SingletonComponent::class)
abstract class MixedModule {
    @Binds
    @IntoSet
    abstract fun bindPluginA(impl: PluginA): Plugin

    @Binds
    @Reusable
    abstract fun bindAlias(impl: AliasA): AliasB

    @Binds
    abstract fun bindSelf(impl: SelfAlias): SelfAlias

    companion object {
        @Provides
        @ElementsIntoSet
        fun providePlugins(): Set<Plugin> = emptySet()

        @Provides
        @IntoMap
        @StringKey("builtin")
        fun provideBuiltinMapped(): Plugin = PluginC()

        @Provides
        @IntoMap
        @StringKeyCustom("alpha")
        fun provideMappedPluginA(): Plugin = PluginA()

        @Provides
        @IntoMap
        @ComplexKey("beta", 2)
        fun provideMappedPluginB(): Plugin = PluginB()

        @Provides
        @Named(C0)
        fun provideC0(): String = "c0"

        @Provides
        @Named(C60)
        fun provideDeepConst(): String = "ok"

        @Provides
        @Named(CYC_A)
        fun provideCyclicConst(): String = "cyc"

        @Provides
        fun provideGenericAlias(): Boxed<String> = emptyList()
    }
}
"#;

    let nested_open = "(".repeat(90);
    let nested_close = ")".repeat(90);
    let koin_traps = format!(
        r#"
package com.example.di
import org.koin.core.module.dsl.bind
import org.koin.core.module.dsl.singleOf
import org.koin.dsl.module

interface Repo
class RealRepo(val a: String, val b: Int) : Repo

val koinMod = module {{
    singleOf(::RealRepo) {{ bind<Repo>() }}
    single(qualifier = org.koin.core.qualifier.named("shallow")) {{
        RealRepo(get<String>(), parameters.get<Int>())
    }}
    single(qualifier = org.koin.core.qualifier.named("deep")) {{
        val x = {nested_open}get<String>(){nested_close}
        val y = parameters.get<Int>()
        RealRepo(x, y)
    }}
}}
"#
    );

    let files = vec![
        settings,
        build,
        extract_one("app/src/main/kotlin/Consts.kt", deep_consts.as_bytes(), ParserKind::Kotlin),
        extract_one("app/src/main/kotlin/HiltTraps.kt", hilt_traps.as_bytes(), ParserKind::Kotlin),
        extract_one("app/src/main/kotlin/KoinTraps.kt", koin_traps.as_bytes(), ParserKind::Kotlin),
    ];

    let (gradle_out, di_out) = resolve_gradle_and_di(&files);
    gradle_out.validate().expect("gradle domain output valid");
    di_out.validate().expect("di domain output valid");
    let exposes = di_exposes_of(&di_out);
    let bindings = match &di_out.projections {
        DomainProjections::Di(d) => &d.bindings,
        _ => unreachable!(),
    };
    let di_reqs = match &di_out.projections {
        DomainProjections::Di(d) => &d.requests,
        _ => unreachable!(),
    };

    let reg_label = |id: &analysis::id::DiRegistrationId| di_node_for(&di_out, id).label().to_string();
    let find_expose = |label_sub: &str| {
        exposes
            .iter()
            .find(|e| reg_label(&e.reg_id).contains(label_sub))
            .unwrap_or_else(|| panic!("missing expose for provider '{label_sub}' in {exposes:?}"))
    };

    // Exact provider-associated alias checks.
    let alias_e = find_expose("bindAlias");
    assert_eq!(di_service_node_for(&di_out, &alias_e.service_id).knowledge(), Knowledge::Unresolved, "cyclic alias service must be Unresolved");
    let self_e = find_expose("bindSelf");
    assert_eq!(di_service_node_for(&di_out, &self_e.service_id).knowledge(), Knowledge::Unresolved, "self alias service must be Unresolved");
    let gen_e = find_expose("provideGenericAlias");
    assert_eq!(di_service_node_for(&di_out, &gen_e.service_id).knowledge(), Knowledge::Unresolved, "generic alias service must be Unresolved");

    // Exact provider-associated unresolved qualifier checks for C60 and CYC_A.
    let c60_e = find_expose("provideDeepConst");
    assert!(matches!(c60_e.declared_qualifier, QualifierRef::Unresolved { .. }), "C60 must be Unresolved: {c60_e:?}");
    let cyc_const_e = find_expose("provideCyclicConst");
    assert!(matches!(cyc_const_e.declared_qualifier, QualifierRef::Unresolved { .. }), "CYC_A must be Unresolved: {cyc_const_e:?}");

    // Exact provider-associated set & map multibindings.
    let into_set_e = find_expose("bindPluginA");
    let into_set_b = bindings.iter().find(|b| b.node_id == into_set_e.reg_id).expect("bindPluginA binding");
    assert_eq!(into_set_b.multibinding_kind.as_deref(), Some("into_set"), "expected @IntoSet multibinding_kind: {into_set_b:?}");
    let elems_set_e = find_expose("providePlugins");
    let elems_set_b = bindings.iter().find(|b| b.node_id == elems_set_e.reg_id).expect("providePlugins binding");
    assert_eq!(elems_set_b.multibinding_kind.as_deref(), Some("elements_into_set"), "expected @ElementsIntoSet multibinding_kind: {elems_set_b:?}");

    let builtin_map_e = find_expose("provideBuiltinMapped");
    assert!(
        builtin_map_e.type_lookup_key.contains("kotlin.String") && builtin_map_e.type_lookup_key.contains("Map"),
        "expected built-in @StringKey kotlin.String map type: {builtin_map_e:?}"
    );
    let complex_map_e = find_expose("provideMappedPluginB");
    assert!(
        complex_map_e.type_lookup_key.contains("ComplexKey"),
        "expected @ComplexKey map binding: {complex_map_e:?}"
    );

    // Koin singleOf(::RealRepo) { bind<Repo>() } produces a Singleton registration binding Repo.
    let koin_repo = exposes
        .iter()
        .find(|e| {
            bindings.iter().any(|b| {
                b.node_id == e.reg_id
                    && b.variant.binding_family() == BindingFamily::Koin
                    && b.lifetime == Some(analysis::model::di::Lifetime::Singleton)
            }) && e.type_lookup_key.contains("Repo")
                && !e.type_lookup_key.contains("RealRepo")
        })
        .expect("expected Koin Singleton Repo binding from singleOf { bind<Repo>() }");
    let _ = koin_repo;

    // Scoped to the Koin `single { ... get<String>() ... parameters.get<Int>() ... }` registrations:
    // resolve owner_node_id (either registration directly or its linked Implementation node).
    let koin_single_regs: Vec<&analysis::model::di::DiBindingProjection> = bindings
        .iter()
        .filter(|b| {
            b.variant.binding_family() == BindingFamily::Koin
                && b.lifetime == Some(analysis::model::di::Lifetime::Singleton)
        })
        .collect();
    let scoped_reqs: Vec<&analysis::model::di::DiRequestProjection> = koin_single_regs
        .iter()
        .flat_map(|b| {
            let impl_ids: BTreeSet<&str> = di_out
                .edges
                .iter()
                .filter(|e| e.from_id().as_str() == b.node_id.as_str() || e.to_id().as_str() == b.node_id.as_str())
                .flat_map(|e| [e.from_id().as_str(), e.to_id().as_str()])
                .collect();
            di_reqs.iter().filter(move |r| {
                r.owner_node_id.as_str() == b.node_id.as_str()
                    || impl_ids.contains(r.owner_node_id.as_str())
            })
        })
        .collect();
    assert!(
        scoped_reqs.iter().any(|r| r.type_lookup_key == "String" || r.type_lookup_key == "kotlin.String"),
        "positive control failed: get<String>() missing on Koin single registrations: reqs={di_reqs:?}"
    );
    assert!(
        !scoped_reqs.iter().any(|r| r.type_lookup_key == "Int" || r.type_lookup_key == "kotlin.Int"),
        "parameters.get<Int>() must not produce a DI request on Koin single registrations: {scoped_reqs:?}"
    );
}

#[test]
fn di_alias_cycles_and_expansion_limit_are_distinct() {
    let settings = extract_one("settings.gradle.kts", b"rootProject.name = \"AliasLimit\"\ninclude(\":app\")", ParserKind::GradleKts);
    let build = extract_one("app/build.gradle.kts", b"dependencies {}", ParserKind::GradleKts);

    // Acyclic chain of 70 aliases (> MAX_ALIAS_EXPANSIONS = 64).
    let mut chain = String::from("package com.example.alias\nimport dagger.Module\nimport dagger.Provides\nclass Leaf\n");
    for i in 0..70 {
        chain.push_str(&format!("typealias Chain{i} = Chain{}\n", i + 1));
    }
    chain.push_str("typealias Chain70 = Leaf\n");
    chain.push_str("typealias CycA = CycB\ntypealias CycB = CycA\n");
    chain.push_str("typealias Gen<T> = List<T>\ntypealias OuterGen = Gen<String>\n");
    chain.push_str(
        r#"
@Module
object AliasMod {
    @Provides fun provideChain(): Chain0 = TODO()
    @Provides fun provideCycle(): CycA = TODO()
    @Provides fun provideGen(): OuterGen = TODO()
}
"#,
    );

    let files = vec![
        settings,
        build,
        extract_one("app/src/main/kotlin/Aliases.kt", chain.as_bytes(), ParserKind::Kotlin),
    ];
    let (_g, di_out) = resolve_gradle_and_di(&files);
    di_out.validate().expect("di output valid");
    let exposes = di_exposes_of(&di_out);

    let chain_e = exposes.iter().find(|e| e.declared_type.contains("Chain0")).expect("Chain0 expose");
    let cyc_e = exposes.iter().find(|e| e.declared_type.contains("CycA")).expect("CycA expose");
    let gen_e = exposes.iter().find(|e| e.declared_type.contains("OuterGen")).expect("OuterGen expose");
    let chain_n = di_service_node_for(&di_out, &chain_e.service_id);
    let cyc_n = di_service_node_for(&di_out, &cyc_e.service_id);
    let gen_n = di_service_node_for(&di_out, &gen_e.service_id);
    assert_eq!(chain_n.knowledge(), Knowledge::Unresolved);
    assert_eq!(cyc_n.knowledge(), Knowledge::Unresolved);
    assert_eq!(gen_n.knowledge(), Knowledge::Unresolved);

    let details = [
        ("chain", chain_n.reason_code(), chain_n.reason_detail()),
        ("cycle", cyc_n.reason_code(), cyc_n.reason_detail()),
        ("generic", gen_n.reason_code(), gen_n.reason_detail()),
    ];
    assert_eq!(
        details,
        [
            ("chain", Some(ReasonCode::UnsupportedExpression), Some("typealias_expansion_limit_exceeded")),
            ("cycle", Some(ReasonCode::UnresolvedSymbol), Some("cyclic_typealias")),
            ("generic", Some(ReasonCode::UnsupportedExpression), Some("generic_typealias_unsupported")),
        ],
        "PRODUCTION BUG (crates/analysis/src/di/resolve.rs:2177): alias unwinding overwrote distinct inner reasons"
    );
}

#[test]
fn di_sensitive_literal_changes_digest_without_persisting_plaintext() {
    let make_koin = |secret: &str| {
        let settings = extract_one("settings.gradle.kts", b"rootProject.name = \"SecDigest\"\ninclude(\":app\")", ParserKind::GradleKts);
        let build = extract_one("app/build.gradle.kts", b"dependencies {}", ParserKind::GradleKts);
        let kt = format!(
            r#"package com.example.sec
import org.koin.core.qualifier.named
import org.koin.dsl.module
const val KEY = "{secret}"
class T
val m = module {{ single(qualifier = named(KEY)) {{ T() }} }}
"#
        );
        resolve_gradle_and_di(&[
            settings,
            build,
            extract_one("app/src/main/kotlin/M.kt", kt.as_bytes(), ParserKind::Kotlin),
        ])
        .1
    };

    let s1 = "AGM_CONST_DIGEST_CANARY_ONE";
    let s2 = "AGM_CONST_DIGEST_CANARY_TWO";
    let out1 = make_koin(s1);
    let out2 = make_koin(s2);

    let j1 = serde_json::to_string(&out1).unwrap();
    let j2 = serde_json::to_string(&out2).unwrap();
    assert!(!j1.contains(s1), "plaintext constant leaked in Koin out1");
    assert!(!j2.contains(s2), "plaintext constant leaked in Koin out2");

    let q1 = di_exposes_of(&out1)[0].qualifier_key.clone();
    let q2 = di_exposes_of(&out2)[0].qualifier_key.clone();
    assert_ne!(q1, q2, "changing Koin named(const) value must change hashed qualifier identity");
    assert!(q1.contains("sha256%3A") || q1.contains("sha256:"), "expected sha256 hashed qualifier key, got {q1}");

    // Dagger @Named(KEY) must also resolve via QUAL_NAMED_CONST_PREFIX (currently known bug at
    // crates/analysis/src/di/dagger.rs:1436-1441).
    let make_dagger = |secret: &str| {
        let settings = extract_one("settings.gradle.kts", b"rootProject.name = \"SecDigest\"\ninclude(\":app\")", ParserKind::GradleKts);
        let build = extract_one("app/build.gradle.kts", b"dependencies {}", ParserKind::GradleKts);
        let kt = format!(
            r#"package com.example.sec
import dagger.Module
import dagger.Provides
import javax.inject.Named
const val KEY = "{secret}"
@Module object M {{ @Provides @Named(KEY) fun provide(): T = T() }}
class T
"#
        );
        resolve_gradle_and_di(&[
            settings,
            build,
            extract_one("app/src/main/kotlin/M.kt", kt.as_bytes(), ParserKind::Kotlin),
        ])
        .1
    };
    let dout1 = make_dagger(s1);
    let dout2 = make_dagger(s2);
    assert!(!serde_json::to_string(&dout1).unwrap().contains(s1));
    assert!(!serde_json::to_string(&dout2).unwrap().contains(s2));
    let dq1 = di_exposes_of(&dout1)[0].qualifier_key.clone();
    let dq2 = di_exposes_of(&dout2)[0].qualifier_key.clone();
    assert_eq!(dq1, q1, "PRODUCTION BUG (crates/analysis/src/di/dagger.rs:1436-1441): Dagger @Named(const) must match Koin canonical sha256 qualifier identity");
    assert_eq!(dq2, q2, "PRODUCTION BUG (crates/analysis/src/di/dagger.rs:1436-1441): Dagger @Named(const) must match Koin canonical sha256 qualifier identity");
    assert_ne!(dq1, dq2);
}

#[test]
fn secret_hygiene_zero_leaks_in_sqlite_cli_and_projections() {
    let dir = TempDir::new("secret-hygiene");
    let prop_secret = "AGMSUPER_SECRET_PROP_9f8e7d6c";
    let meta_secret = "AGMSUPER_SECRET_META_5a4b3c2d";
    let kt_secret = "AGMSUPER_SECRET_KOTLIN_1e2f3a4b";
    let json_secret = "AGMSUPER_SECRET_ROOM_UNKNOWN_8c7d6e5f";
    let all_secrets = [prop_secret, meta_secret, kt_secret, json_secret];

    dir.write("settings.gradle.kts", b"rootProject.name = \"SecretApp\"\ninclude(\":app\")");
    dir.write("gradle.properties", format!("apiToken={prop_secret}\norg.gradle.jvmargs=-Xmx2g\n").as_bytes());
    dir.write("app/build.gradle.kts", b"plugins { id(\"com.android.application\") }\ndependencies {}");
    dir.write(
        "app/src/main/AndroidManifest.xml",
        format!(
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.secret">
  <application android:name=".App">
    <meta-data android:name="api_key" android:value="{meta_secret}" />
    <activity android:name=".MainActivity" android:exported="true" />
  </application>
</manifest>"#
        )
        .as_bytes(),
    );
    dir.write(
        "app/src/main/kotlin/Secrets.kt",
        format!(
            r#"package com.example.secret
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Named
const val API_SECRET = "{kt_secret}"
@Module
@InstallIn(SingletonComponent::class)
object SecretModule {{
    @Provides
    @Named(API_SECRET)
    fun provideToken(): Token = Token()
}}
class Token
"#
        )
        .as_bytes(),
    );
    // Valid Room v1 export carrying a secret canary inside an unknown field (exercises hashing path).
    let room_json = valid_room_v1_json(1, Some(("customSecretMeta", json_secret)));
    dir.write("schemas/com.example.Db/1.json", room_json.as_bytes());

    let db = dir.path().join("graph.db");
    let (_idx, idx_out) = index_repo_raw(dir.path(), &db);
    assert!(db.exists(), "graph.db must exist");

    // Positive controls on every query surface BEFORE asserting secret absence (capturing raw stderr too!).
    let (status, status_out) = query_json_raw(dir.path(), &db, &["status"]);
    assert!(status["node_counts_by_domain"].as_object().unwrap().values().any(|v| v.as_u64().unwrap_or(0) > 0));
    let (manifest_q, manifest_out) = query_json_raw(dir.path(), &db, &["manifest"]);
    assert!(manifest_q.to_string().contains("MainActivity"), "manifest positive control missing");
    let (di_q, di_out) = query_json_raw(dir.path(), &db, &["di", "Token"]);
    assert!(di_q.to_string().contains("Token"), "DI Token positive control missing");
    let (br_q, br_out) = query_json_raw(dir.path(), &db, &["blast-radius", ":app", "--section", "runtime"]);
    assert!(br_q.get("items").is_some(), "blast-radius positive control missing");

    // Scan SQLite DB + WAL/SHM raw bytes.
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", db.display()));
        if p.exists() {
            let bytes = fs::read(&p).expect("read db file");
            for secret in all_secrets {
                assert!(!scan_bytes_for_subslice(&bytes, secret.as_bytes()), "SECRET LEAKED into {}", p.display());
            }
        }
    }

    // Scan BOTH stdout AND stderr of index and all query commands.
    for (name, out) in [
        ("index", &idx_out),
        ("status", &status_out),
        ("manifest", &manifest_out),
        ("di", &di_out),
        ("blast-radius", &br_out),
    ] {
        for secret in all_secrets {
            assert!(
                !scan_bytes_for_subslice(&out.stdout, secret.as_bytes())
                    && !scan_bytes_for_subslice(&out.stderr, secret.as_bytes()),
                "SECRET LEAKED into CLI {name} stdout/stderr"
            );
        }
    }

    // Standalone projections-emit positive controls + secret scan.
    let proj_checks: &[(&[&str], &str)] = &[
        (&["projections-emit", "--extractor", "modules", "--repo"], ":app"),
        (&["projections-emit", "--extractor", "manifest", "--repo"], "MainActivity"),
        (&["projections-emit", "--extractor", "di", "--view", "graph", "--repo"], "Token"),
        (&["projections-emit", "--extractor", "room-schema", "--repo"], "items"),
    ];
    for (prefix, expected_needle) in proj_checks {
        let mut args: Vec<&str> = prefix.to_vec();
        args.push(dir.path().to_str().unwrap());
        let out = run_cli(&args, None, Duration::from_secs(15));
        assert!(
            out.status.success(),
            "{prefix:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected_needle),
            "{prefix:?} missing positive control '{expected_needle}'"
        );
        for secret in all_secrets {
            assert!(
                !scan_bytes_for_subslice(&out.stdout, secret.as_bytes())
                    && !scan_bytes_for_subslice(&out.stderr, secret.as_bytes()),
                "SECRET LEAKED into {prefix:?}"
            );
        }
    }
}

// ============================================================================
// 3. Hostile XML / XXE / Billion-Laughs / Exact Budget Boundaries
// ============================================================================

#[test]
fn hostile_xml_xxe_billion_laughs_budgets_encoding_and_dup_ns() {
    let xxe = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE manifest [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:name="&xxe;" />
</manifest>"#;
    let f_xxe = extract_one("app/AndroidManifest.xml", xxe, ParserKind::Xml);
    assert_eq!(f_xxe.parse_status, ParseStatus::Error);
    assert_eq!(f_xxe.file_diagnostics[0].message_key, "manifest_dtd_rejected");
    assert!(!serde_json::to_string(&f_xxe).unwrap().contains("root:"));

    let billion_laughs = br#"<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
  <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
]>
<manifest><application>&lol5;</application></manifest>"#;
    let start = Instant::now();
    let f_lol = extract_one("app/AndroidManifest.xml", billion_laughs, ParserKind::Xml);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(f_lol.parse_status, ParseStatus::Error);
    assert_eq!(f_lol.file_diagnostics[0].message_key, "manifest_dtd_rejected");

    let dup_ns = br#"<manifest xmlns:a="http://schemas.android.com/apk/res/android"
          xmlns:b="http://schemas.android.com/apk/res/android">
  <application a:name=".One" b:name=".Two" />
</manifest>"#;
    let f_dup_ns = extract_one("app/AndroidManifest.xml", dup_ns, ParserKind::Xml);
    assert_eq!(f_dup_ns.parse_status, ParseStatus::Error);
    assert_eq!(f_dup_ns.file_diagnostics[0].message_key, "manifest_duplicate_attribute");

    let f_decl = extract_one("app/AndroidManifest.xml", br#"<?xml version "1.0"?><manifest/>"#, ParserKind::Xml);
    assert_eq!(f_decl.parse_status, ParseStatus::Error);

    let f_bom = extract_one("app/AndroidManifest.xml", "\u{FEFF}\u{FEFF}<manifest/>".as_bytes(), ParserKind::Xml);
    assert_eq!(f_bom.parse_status, ParseStatus::Error);
    assert_eq!(f_bom.file_diagnostics[0].message_key, "manifest_multiple_bom");

    let f_enc = extract_one("app/AndroidManifest.xml", br#"<?xml version="1.0" encoding="UTF-16"?><manifest/>"#, ParserKind::Xml);
    assert_eq!(f_enc.parse_status, ParseStatus::Error);
    assert_eq!(f_enc.file_diagnostics[0].message_key, "unsupported_encoding");

    let f_utf8 = extract_one("app/AndroidManifest.xml", &[b'<', b'm', 0xFF, 0xFE, b'>'], ParserKind::Xml);
    assert_eq!(f_utf8.parse_status, ParseStatus::Error);
    assert_eq!(f_utf8.file_diagnostics[0].reason_code, ReasonCode::SourceDecodeError);
}

#[test]
fn xml_accepts_exact_budget_rejects_next_byte() {
    // Depth 64 accepted, depth 65 rejected.
    let d64 = format!("<manifest>{}<x/>{}</manifest>", "<a>".repeat(62), "</a>".repeat(62));
    assert_eq!(extract_one("AndroidManifest.xml", d64.as_bytes(), ParserKind::Xml).parse_status, ParseStatus::Ok);
    let d65 = format!("<manifest>{}<x/>{}</manifest>", "<a>".repeat(63), "</a>".repeat(63));
    let fd65 = extract_one("AndroidManifest.xml", d65.as_bytes(), ParserKind::Xml);
    assert_eq!(fd65.parse_status, ParseStatus::Error);
    assert_eq!(fd65.file_diagnostics[0].message_key, "manifest_depth_limit_exceeded");

    // 128 attrs accepted, 129 rejected.
    let a128: String = (0..128).map(|i| format!(" a{i}=\"v\"")).collect();
    assert_eq!(extract_one("AndroidManifest.xml", format!("<manifest{a128}/>").as_bytes(), ParserKind::Xml).parse_status, ParseStatus::Ok);
    let a129: String = (0..129).map(|i| format!(" a{i}=\"v\"")).collect();
    let fa129 = extract_one("AndroidManifest.xml", format!("<manifest{a129}/>").as_bytes(), ParserKind::Xml);
    assert_eq!(fa129.parse_status, ParseStatus::Error);
    assert_eq!(fa129.file_diagnostics[0].message_key, "manifest_attr_count_limit_exceeded");

    // 16384-byte attr value accepted, 16385 rejected.
    let v_ok = format!("<manifest package=\"{}\"/>", "a".repeat(16_384));
    assert_eq!(extract_one("AndroidManifest.xml", v_ok.as_bytes(), ParserKind::Xml).parse_status, ParseStatus::Ok);
    let v_bad = format!("<manifest package=\"{}\"/>", "a".repeat(16_385));
    let fv = extract_one("AndroidManifest.xml", v_bad.as_bytes(), ParserKind::Xml);
    assert_eq!(fv.parse_status, ParseStatus::Error);
    assert_eq!(fv.file_diagnostics[0].message_key, "manifest_attr_length_limit_exceeded");

    // 2048-byte xmlns URI accepted, 2049 rejected.
    let prefix = "http://e.invalid/";
    let ns_ok = format!("<manifest xmlns:x=\"{prefix}{}\"/>", "a".repeat(2_048 - prefix.len()));
    assert_eq!(extract_one("AndroidManifest.xml", ns_ok.as_bytes(), ParserKind::Xml).parse_status, ParseStatus::Ok);
    let ns_bad = format!("<manifest xmlns:x=\"{prefix}{}\"/>", "a".repeat(2_049 - prefix.len()));
    let fns = extract_one("AndroidManifest.xml", ns_bad.as_bytes(), ParserKind::Xml);
    assert_eq!(fns.parse_status, ParseStatus::Error);
    assert_eq!(fns.file_diagnostics[0].message_key, "manifest_xmlns_uri_limit_exceeded");

    // 25,000 elements (> 20k budget).
    let many = format!("<manifest>{}</manifest>", "<x/>".repeat(20_000));
    let fmany = extract_one("AndroidManifest.xml", many.as_bytes(), ParserKind::Xml);
    assert_eq!(fmany.parse_status, ParseStatus::Error);
    assert_eq!(fmany.file_diagnostics[0].message_key, "manifest_element_limit_exceeded");
}

#[test]
fn xml_expanded_namespace_budget_is_independent_of_input_size() {
    let prefix = "http://e.invalid/";
    let valid_long_ns = format!("{prefix}{}", "n".repeat(2_048 - prefix.len()));
    let attrs: String = (0..100).map(|i| format!(" x:k{i}=\"1\"")).collect();
    // 45 <data> elems * 100 attrs * ~2053 expanded bytes ≈ 9.2 MiB > 8 MiB MAX_EXPANDED_URI_BYTES,
    // while raw file bytes are only ~50 KiB (< 4 MiB).
    let data_elems = format!("<data{attrs}/>").repeat(45);
    let xml = format!(
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:x="{valid_long_ns}">
  <application><activity android:name=".Main"><intent-filter>{data_elems}</intent-filter></activity></application>
</manifest>"#
    );
    assert!(xml.len() < 128 * 1024, "test fixture must stay tiny compared to 4 MiB raw limit");
    let f = extract_one("app/AndroidManifest.xml", xml.as_bytes(), ParserKind::Xml);
    assert_eq!(f.parse_status, ParseStatus::Error);
    assert_eq!(
        f.file_diagnostics[0].message_key,
        "manifest_expansion_limit_exceeded",
        "unexpected diag: {:?}",
        f.file_diagnostics
    );
}

#[test]
fn xml_namespace_rebinding_uses_uri_identity() {
    let xml = r#"<manifest xmlns:a="http://schemas.android.com/apk/res/android" xmlns:android="http://evil.invalid/ns">
  <application>
    <activity a:name=".RealActivity" a:exported="true" android:permission="evil.PERM">
      <intent-filter>
        <action a:name="android.intent.action.VIEW" />
        <data a:scheme="https" a:host="example.org" android:pathPrefix="/evil" />
      </intent-filter>
    </activity>
  </application>
</manifest>"#;
    let f = extract_one("app/AndroidManifest.xml", xml.as_bytes(), ParserKind::Xml);
    assert_eq!(f.parse_status, ParseStatus::Ok);
    let mf = f.facts.manifest.as_ref().unwrap();
    assert_eq!(mf.components.len(), 1);
    let comp = &mf.components[0];
    assert_eq!(comp.declared_name, ".RealActivity");
    assert!(matches!(comp.permission, analysis::model::manifest::StringAttribute::Absent));
    assert_eq!(comp.intent_filters[0].data[0].scheme.as_deref(), Some("https"));
    assert_eq!(comp.intent_filters[0].data[0].path_prefix, None);
}

// ============================================================================
// 4. Hostile Room JSON & SQL Traps
// ============================================================================

#[test]
fn room_format_version_classification_matrix() {
    let cases = [
        (r#"{"formatVersion":2,"database":{"version":1}}"#, "UnsupportedFormatVersion"),
        (r#"{"formatVersion":"1","database":{}}"#, "NotRoom"),
        (r#"{"formatVersion":1.0,"database":{}}"#, "NotRoom"),
        (r#"{"database":{"version":1}}"#, "NotRoom"),
        (r#"{"formatVersion":1,"database":"nope"}"#, "NotRoom"),
        (r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#, "NotRoom"),
    ];
    for (raw, expected_variant) in cases {
        let f = extract_one("schemas/doc.json", raw.as_bytes(), ParserKind::Json);
        assert_eq!(f.parse_status, ParseStatus::Ok, "Phase A JSON decode succeeded for raw={raw}");
        let cand = f.facts.room.as_ref().unwrap().json_candidate.as_ref().unwrap();
        let actual = match cand {
            RoomJsonCandidate::NotRoom => "NotRoom",
            RoomJsonCandidate::UnsupportedFormatVersion { .. } => "UnsupportedFormatVersion",
            RoomJsonCandidate::Malformed { .. } => "Malformed",
            RoomJsonCandidate::InvalidUtf8 => "InvalidUtf8",
            RoomJsonCandidate::ParsedV1(_) => "ParsedV1",
        };
        assert_eq!(actual, expected_variant, "raw={raw}");
    }
    assert!(parse_json_no_dup_keys(r#"{"formatVersion":1,"formatVersion":1,"database":{}}"#).is_err());
    assert_eq!(extract_one("schemas/com.example.Db/1.json", br#"{"formatVersion":1,"formatVersion":1,"database":{}}"#, ParserKind::Json).parse_status, ParseStatus::Error);
    assert_eq!(extract_one("schemas/com.example.Db/2.json", &[0xFF, 0xFE, 0xFD], ParserKind::Json).parse_status, ParseStatus::Error);
}

#[test]
fn room_primary_key_field_and_identifier_casing() {
    let wrong_case = valid_room_v1_json(1, None).replace("\"primaryKey\"", "\"primarykey\"");
    let f_bad = extract_one("schemas/com.example.Db/1.json", wrong_case.as_bytes(), ParserKind::Json);
    assert!(
        matches!(
            f_bad.facts.room.as_ref().unwrap().json_candidate,
            Some(RoomJsonCandidate::Malformed { .. })
        ),
        "expected Malformed for wrong-case primarykey, got {:?}",
        f_bad.facts.room
    );

    let upper_pk = valid_room_v1_json(1, None).replace("\"columnNames\":[\"id\"]", "\"columnNames\":[\"ID\"]");
    let f_ok = extract_one("schemas/com.example.Db/1.json", upper_pk.as_bytes(), ParserKind::Json);
    assert_eq!(f_ok.parse_status, ParseStatus::Ok);
    let Some(RoomJsonCandidate::ParsedV1(raw)) = f_ok.facts.room.as_ref().unwrap().json_candidate.as_ref() else {
        panic!("expected ParsedV1");
    };
    assert_eq!(raw.tables[0].primary_key_columns, vec!["ID"]);
}

#[test]
fn room_fts_option_type_and_integer_boundaries() {
    let base = |prefix_sizes: &str| {
        format!(
            r#"{{
  "formatVersion": 1,
  "database": {{
    "version": 1,
    "identityHash": "h",
    "entities": [{{
      "tableName": "notes_fts",
      "createSql": "CREATE VIRTUAL TABLE IF NOT EXISTS `${{TABLE_NAME}}` USING FTS4(`body` TEXT NOT NULL)",
      "ftsVersion": "FTS4",
      "ftsOptions": {{ "tokenizer": "simple", "prefixSizes": {prefix_sizes} }},
      "fields": [{{"fieldPath":"body","columnName":"body","affinity":"TEXT","notNull":true}}],
      "primaryKey": {{"autoGenerate": false, "columnNames": []}},
      "indices": [],
      "foreignKeys": []
    }}],
    "views": [],
    "setupQueries": []
  }}
}}"#
        )
    };
    let f_ok = extract_one("schemas/Db/1.json", base("[2, 4]").as_bytes(), ParserKind::Json);
    assert!(matches!(f_ok.facts.room.as_ref().unwrap().json_candidate, Some(RoomJsonCandidate::ParsedV1(_))));
    let f_str = extract_one("schemas/Db/1.json", base("[\"2\"]").as_bytes(), ParserKind::Json);
    assert!(matches!(f_str.facts.room.as_ref().unwrap().json_candidate, Some(RoomJsonCandidate::Malformed { .. })));
    let f_flt = extract_one("schemas/Db/1.json", base("[2.5]").as_bytes(), ParserKind::Json);
    assert!(matches!(f_flt.facts.room.as_ref().unwrap().json_candidate, Some(RoomJsonCandidate::Malformed { .. })));
}

#[test]
fn room_phase_b_diagnostics_and_identifier_casing() {
    let wrong_case = valid_room_v1_json(1, None).replace("\"primaryKey\"", "\"primarykey\"");
    let dup_pk = valid_room_v1_json(2, None).replace("\"columnNames\":[\"id\"]", "\"columnNames\":[\"id\",\"ID\"]");
    let upper_pk = valid_room_v1_json(3, None).replace("\"columnNames\":[\"id\"]", "\"columnNames\":[\"ID\"]");
    let bad_fts_str = r#"{"formatVersion":1,"database":{"version":4,"identityHash":"h4","entities":[{"tableName":"notes_fts","createSql":"CREATE VIRTUAL TABLE IF NOT EXISTS `${TABLE_NAME}` USING FTS4(`body` TEXT NOT NULL)","ftsVersion":"FTS4","ftsOptions":{"tokenizer":"simple","prefixSizes":["2"]},"fields":[{"fieldPath":"body","columnName":"body","affinity":"TEXT","notNull":true}],"primaryKey":{"autoGenerate":false,"columnNames":[]},"indices":[],"foreignKeys":[]}],"views":[],"setupQueries":[]}}"#.to_string();
    let bad_fts_flt = bad_fts_str.replace("\"version\":4", "\"version\":5").replace("[\"2\"]", "[2.5]");
    let v2_unsup = r#"{"formatVersion":2,"database":{"version":6}}"#.to_string();

    let files = [
        extract_one("schemas/com.example.Db/1.json", wrong_case.as_bytes(), ParserKind::Json),
        extract_one("schemas/com.example.Db/2.json", dup_pk.as_bytes(), ParserKind::Json),
        extract_one("schemas/com.example.Db/3.json", upper_pk.as_bytes(), ParserKind::Json),
        extract_one("schemas/com.example.Db/4.json", bad_fts_str.as_bytes(), ParserKind::Json),
        extract_one("schemas/com.example.Db/5.json", bad_fts_flt.as_bytes(), ParserKind::Json),
        extract_one("schemas/com.example.Db/6.json", v2_unsup.as_bytes(), ParserKind::Json),
    ];
    let refs: Vec<&IntrinsicFile> = files.iter().collect();
    let opts = ResolutionOptions::v1_default();
    let opts_hash = opts.canonical_hash().unwrap();
    let inv = RepoInventory {
        files: Vec::new(),
        resolutions: refs.iter().map(|f| PathResolutionEntry { logical_path: f.path.clone(), resolved_path: Some(f.path.clone()), outcome: ResolutionOutcome::RegularFile }).collect(),
        declared_resolutions: Vec::new(),
        room_schema_roots: vec![RepoPath::new_non_empty("schemas").unwrap()],
        referenced_missing_paths: Vec::new(),
    };
    let digest = compute_domain_input_digest(DomainKind::Room, RESOLVER_VERSION, opts_hash, &[], &refs, &inv.resolutions, &inv.declared_resolutions, &inv.room_schema_roots, &inv.referenced_missing_paths);
    let pairs = refs.iter().map(|f| (*f, f.facts.room.as_ref().unwrap())).collect::<Vec<_>>();
    let room_out = room::resolve(digest, &pairs, &inv, &GradleContextFacts::empty(), &opts);
    room_out.validate().expect("room output valid");

    let has_err = |path: &str, msg_key: &str| {
        room_out.diagnostics.iter().any(|d| {
            d.severity == DiagnosticSeverity::Error
                && d.message_key == msg_key
                && matches!(&d.location, analysis::provenance::DiagnosticLocation::Source { path: p, .. } if p.as_str() == path)
        })
    };
    assert!(has_err("schemas/com.example.Db/1.json", "missing_primary_key_object"), "diags={:?}", room_out.diagnostics);
    assert!(has_err("schemas/com.example.Db/2.json", "duplicate_primary_key_column"), "diags={:?}", room_out.diagnostics);
    assert!(has_err("schemas/com.example.Db/4.json", "invalid_fts_option_value"), "diags={:?}", room_out.diagnostics);
    assert!(has_err("schemas/com.example.Db/5.json", "invalid_fts_option_value"), "diags={:?}", room_out.diagnostics);
    assert!(has_err("schemas/com.example.Db/6.json", "unsupported_room_format_version"), "diags={:?}", room_out.diagnostics);

    // Only version 3 (`PK ["ID"]` matching column `id`) should produce a canonical room_schema_version node.
    let emitted_versions: BTreeSet<&str> = room_out
        .nodes
        .iter()
        .filter(|n| n.kind() == "room_schema_version")
        .map(|n| n.label())
        .collect();
    assert_eq!(emitted_versions, BTreeSet::from(["com.example.Db@v3"]));
    let DomainProjections::Room(room_proj) = &room_out.projections else {
        panic!("expected Room projections");
    };
    assert_eq!(room_proj.snapshots.len(), 1);
    let snapshot = &room_proj.snapshots[0].1;
    assert_eq!(snapshot.version, 3);
    assert_eq!(snapshot.tables[0].primary_key_columns, vec!["id"]);
}

#[test]
fn room_version_overflow_and_conflicting_stems() {
    let valid_v1 = valid_room_v1_json(1, None);
    let valid_v2 = valid_room_v1_json(2, None);
    let f_01 = extract_one("schemas/com.example.Db/01.json", valid_v1.as_bytes(), ParserKind::Json);
    let f_1 = extract_one("schemas/com.example.Db/1.json", valid_v1.as_bytes(), ParserKind::Json);
    let f_2 = extract_one("schemas/com.example.Db/2.json", valid_v2.as_bytes(), ParserKind::Json);
    // Separate stem overflow vs i32 version overflow vs zero vs i32::MAX.
    let f_stem_over = extract_one(
        "schemas/com.example.Db/99999999999999999999.json",
        valid_room_v1_json(1, None).as_bytes(),
        ParserKind::Json,
    );
    let f_ver_over = extract_one(
        "schemas/com.example.Db/2147483648.json",
        valid_room_v1_json(i64::from(i32::MAX) + 1, None).as_bytes(),
        ParserKind::Json,
    );
    let f_zero = extract_one(
        "schemas/com.example.Db/0.json",
        valid_room_v1_json(0, None).as_bytes(),
        ParserKind::Json,
    );
    let f_max = extract_one(
        "schemas/com.example.Db/2147483647.json",
        valid_room_v1_json(i64::from(i32::MAX), None).as_bytes(),
        ParserKind::Json,
    );

    let opts = ResolutionOptions::v1_default();
    let opts_hash = opts.canonical_hash().unwrap();
    let refs = [&f_01, &f_1, &f_2, &f_stem_over, &f_ver_over, &f_zero, &f_max];
    let inv = RepoInventory {
        files: Vec::new(),
        resolutions: refs
            .iter()
            .map(|f| PathResolutionEntry {
                logical_path: f.path.clone(),
                resolved_path: Some(f.path.clone()),
                outcome: ResolutionOutcome::RegularFile,
            })
            .collect(),
        declared_resolutions: Vec::new(),
        room_schema_roots: vec![RepoPath::new_non_empty("schemas").unwrap()],
        referenced_missing_paths: Vec::new(),
    };
    let digest = compute_domain_input_digest(
        DomainKind::Room,
        RESOLVER_VERSION,
        opts_hash,
        &[],
        &refs,
        &inv.resolutions,
        &inv.declared_resolutions,
        &inv.room_schema_roots,
        &inv.referenced_missing_paths,
    );
    let pairs = refs.iter().map(|f| (*f, f.facts.room.as_ref().unwrap())).collect::<Vec<_>>();
    let room_out = room::resolve(digest, &pairs, &inv, &GradleContextFacts::empty(), &opts);
    room_out.validate().expect("room output valid");

    let has_diag = |path: &str, key: &str, sev: DiagnosticSeverity| {
        room_out.diagnostics.iter().any(|d| {
            d.severity == sev
                && d.message_key == key
                && matches!(&d.location, analysis::provenance::DiagnosticLocation::Source { path: p, .. } if p.as_str() == path)
        })
    };
    assert!(has_diag("schemas/com.example.Db/01.json", "leading_zero_room_version", DiagnosticSeverity::Warning));
    assert!(has_diag("schemas/com.example.Db/99999999999999999999.json", "numeric_version_overflow", DiagnosticSeverity::Error));
    assert!(has_diag("schemas/com.example.Db/2147483648.json", "invalid_schema_version", DiagnosticSeverity::Error));
    assert!(has_diag("schemas/com.example.Db/0.json", "invalid_schema_version", DiagnosticSeverity::Error));

    let dup_diags_raw: Vec<String> = room_out
        .diagnostics
        .iter()
        .filter(|d| d.message_key == "duplicate_numeric_room_version" && d.severity == DiagnosticSeverity::Error)
        .filter_map(|d| match &d.location {
            analysis::provenance::DiagnosticLocation::Source { path, .. } => Some(path.as_str().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(dup_diags_raw.len(), 2, "expected exactly 2 duplicate_numeric_room_version diags: {dup_diags_raw:?}");
    let dup_diags: BTreeSet<String> = dup_diags_raw.into_iter().collect();
    assert_eq!(
        dup_diags,
        BTreeSet::from([
            "schemas/com.example.Db/01.json".to_string(),
            "schemas/com.example.Db/1.json".to_string(),
        ])
    );

    let emitted_versions: BTreeSet<&str> = room_out
        .nodes
        .iter()
        .filter(|n| n.kind() == "room_schema_version")
        .map(|n| n.label())
        .collect();
    assert_eq!(
        emitted_versions,
        BTreeSet::from(["com.example.Db@v2", "com.example.Db@v2147483647"]),
        "conflicting/invalid versions must be excluded while valid v2 and i32::MAX remain"
    );
}

#[test]
fn hostile_room_deep_cte_and_recursive_union_sql_no_stack_overflow_or_hang() {
    let mut cte_sql = String::from("WITH RECURSIVE c0(x) AS (SELECT id FROM seed_table UNION ALL SELECT x + 1 FROM c0 WHERE x < 5)");
    for i in 1..=50 {
        cte_sql.push_str(&format!(", c{i}(x) AS (SELECT x FROM c{})", i - 1));
    }
    cte_sql.push_str(" SELECT x FROM c50");

    let res_cte = room::dao_sql::analyze_sql(&cte_sql);
    assert_eq!(
        res_cte.accesses,
        vec![(RoomAccessKind::SqlRead, "seed_table".to_string())],
        "expected exact physical read of seed_table with no synthetic CTE reads"
    );

    let cyclic_sql = "WITH a AS (SELECT * FROM b), b AS (SELECT * FROM a) SELECT * FROM a";
    let res_cyc = room::dao_sql::analyze_sql(cyclic_sql);
    assert!(res_cyc.incomplete_coverage, "cyclic CTE must mark incomplete_coverage");

    // Shallow control succeeds with exact physical read; deep nesting either finds real_tbl or sets incomplete_coverage.
    let shallow_sql = format!("{}SELECT id FROM real_tbl{}", "SELECT * FROM (".repeat(5), ")".repeat(5));
    let res_shallow = room::dao_sql::analyze_sql(&shallow_sql);
    assert_eq!(res_shallow.accesses, vec![(RoomAccessKind::SqlRead, "real_tbl".to_string())]);
    assert!(!res_shallow.incomplete_coverage);

    let deep_sql = format!("{}SELECT id FROM real_tbl{}", "SELECT * FROM (".repeat(60), ")".repeat(60));
    let res_deep = room::dao_sql::analyze_sql(&deep_sql);
    assert!(
        res_deep.accesses == vec![(RoomAccessKind::SqlRead, "real_tbl".to_string())]
            || (res_deep.accesses.is_empty() && res_deep.incomplete_coverage),
        "deep nested SQL produced unexpected accesses: {res_deep:?}"
    );

    let dao_kt = format!(
        r#"
package com.example.db
import androidx.room.Dao
import androidx.room.Query
@Dao
interface HostileDao {{
    @Query("{cte_sql}")
    fun deepCte(): List<Int>
    @Query("{cyclic_sql}")
    fun cyclicCte(): List<Int>
}}
"#
    );
    let f = extract_one("app/src/main/kotlin/HostileDao.kt", dao_kt.as_bytes(), ParserKind::Kotlin);
    let daos = &f.facts.room.as_ref().unwrap().daos;
    assert_eq!(daos.len(), 1);
    let method_names: Vec<&str> = daos[0].methods.iter().map(|m| m.method_name.as_str()).collect();
    assert_eq!(method_names, vec!["deepCte", "cyclicCte"]);
}

#[test]
fn sql_cte_shadowing_preserves_qualified_physical_reads() {
    let sql = "WITH t AS (SELECT id FROM seed_table) SELECT t.id FROM t JOIN main.t AS physical ON physical.id = t.id";
    let res = room::dao_sql::analyze_sql(sql);
    let reads: BTreeSet<&str> = res
        .accesses
        .iter()
        .filter(|(k, _)| *k == RoomAccessKind::SqlRead)
        .map(|(_, t)| t.as_str())
        .collect();
    assert_eq!(reads, BTreeSet::from(["seed_table", "t"]), "res={res:?}");
    assert!(!res.incomplete_coverage);
}

#[test]
fn sql_multistatement_preserves_accesses_and_marks_incomplete() {
    let sql = "SELECT id FROM users WHERE name = :u; DELETE FROM audit_log WHERE id = :id";
    let res = room::dao_sql::analyze_sql(sql);
    assert!(res.incomplete_coverage);
    assert!(res.accesses.contains(&(RoomAccessKind::SqlRead, "users".to_string())));
    assert!(res.accesses.contains(&(RoomAccessKind::SqlWrite, "audit_log".to_string())));
    assert!(res.bind_params.iter().any(|p| p.contains('u')));
    assert!(res.bind_params.iter().any(|p| p.contains("id")));
}

// ============================================================================
// 5. Projections Wire Protocol Validation
// ============================================================================

#[test]
fn stdin_rejects_missing_duplicate_and_noninteger_protocol_version() {
    let dir = TempDir::new("proj-proto");
    dir.write("settings.gradle.kts", b"rootProject.name = \"Proto\"\n");
    let files_list = dir.write("files.json", br#"["settings.gradle.kts"]"#);
    let root = dir.path().to_str().unwrap();
    let fl = files_list.to_str().unwrap();
    let mk = |pv_field: &str| {
        format!(
            r#"{{{pv_field}"projection":{{"id":"p","definition":{{}}}},"repository":{{"mode":"in-place","root":"{root}","revision":"r","files":{{"file":"{fl}"}}}},"capabilities":{{"trusted":false,"network":false}}}}"#
        )
    };
    let bad_payloads = [
        (mk(""), "missing"),
        (mk(r#""protocolVersion":0,"protocolVersion":0,"#), "duplicate"),
        (mk(r#""protocolVersion":0.0,"#), "0.0"),
        (mk(r#""protocolVersion":"0","#), "str0"),
        (mk(r#""protocolVersion":null,"#), "null"),
        (mk(r#""protocolVersion":true,"#), "bool"),
        (mk(r#""protocolVersion":1,"#), "v1"),
    ];
    for (body, label) in bad_payloads {
        let out = run_cli(
            &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
            Some(body.as_bytes()),
            Duration::from_secs(10),
        );
        assert_eq!(out.status.code(), Some(1), "case {label} unexpected status");
        let v: Value = serde_json::from_slice(&out.stdout).expect("structured failure JSON");
        assert_eq!(v["protocolVersion"].as_u64(), Some(0), "case {label}: {v}");
        assert!(v["failure"]["summary"].as_str().is_some_and(|s| !s.is_empty()), "case {label}: {v}");
    }
}

#[test]
fn stdin_validates_absolute_and_repo_relative_paths() {
    let dir = TempDir::new("proj-paths");
    dir.write("settings.gradle.kts", b"rootProject.name = \"Paths\"\n");
    let files_list = dir.write("files.json", br#"["settings.gradle.kts"]"#);
    let reqs = [
        (
            json!({
                "protocolVersion": 0,
                "projection": {"id": "p", "definition": {}},
                "repository": {"mode": "in-place", "root": "relative/root", "revision": "r", "files": {"file": files_list}},
                "capabilities": {"trusted": false, "network": false}
            }),
            "repository.root must be a non-empty absolute path",
        ),
        (
            json!({
                "protocolVersion": 0,
                "projection": {"id": "p", "definition": {}},
                "repository": {"mode": "in-place", "root": dir.path(), "revision": "r", "files": {"file": "rel/files.json"}},
                "capabilities": {"trusted": false, "network": false}
            }),
            "repository.files.file must be a non-empty absolute path",
        ),
        (
            json!({
                "protocolVersion": 0,
                "projection": {"id": "p", "definition": {}},
                "repository": {"mode": "in-place", "root": dir.path(), "revision": "r", "project": "/abs/proj", "files": {"file": files_list}},
                "capabilities": {"trusted": false, "network": false}
            }),
            "invalid repository.project path",
        ),
        (
            json!({
                "protocolVersion": 0,
                "projection": {"id": "p", "definition": {}},
                "repository": {"mode": "in-place", "root": dir.path(), "revision": "r", "project": "../escape", "files": {"file": files_list}},
                "capabilities": {"trusted": false, "network": false}
            }),
            "invalid repository.project path",
        ),
    ];
    for (req, expected_summary) in reqs {
        let body = serde_json::to_vec(&req).unwrap();
        let out = run_cli(
            &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
            Some(&body),
            Duration::from_secs(10),
        );
        assert_eq!(out.status.code(), Some(1), "req={req}");
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            v["failure"]["summary"].as_str(),
            Some(expected_summary),
            "wrong validation branch for {req}: {v}"
        );
    }
}

#[test]
fn stdin_literal_scope_does_not_expand_globs_or_prefix_siblings() {
    let dir = TempDir::new("proj-scope");
    dir.write("settings.gradle.kts", b"rootProject.name = \"Scoped\"\ninclude(\":app\", \":application\")\n");
    dir.write("app/build.gradle.kts", b"plugins { id(\"com.android.application\") }\ndependencies {}");
    dir.write("application/build.gradle.kts", b"plugins { id(\"com.android.library\") }\ndependencies { implementation(project(\":app\")) }");
    let files_list = dir.write(
        "files.json",
        br#"["settings.gradle.kts", "app/build.gradle.kts", "application/build.gradle.kts"]"#,
    );
    let req = json!({
        "protocolVersion": 0,
        "projection": {"id": "p", "definition": {}},
        "repository": {
            "mode": "in-place",
            "root": dir.path(),
            "revision": "rev1",
            "scope": ["settings.gradle.kts", "app", "application/*"],
            "files": {"file": files_list}
        },
        "capabilities": {"trusted": false, "network": false}
    });
    let out = run_cli(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        Some(&serde_json::to_vec(&req).unwrap()),
        Duration::from_secs(10),
    );
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("projections JSON");
    let entities = v["entities"].as_array().expect("entities array");
    let app_ent = entities.iter().find(|e| e["label"] == ":app").expect(":app entity");
    let app_dup_ent = entities.iter().find(|e| e["label"] == ":application").expect(":application entity");
    assert_eq!(app_ent["data"]["pluginKind"], "android-app", "allowed app/build.gradle.kts must be read: {app_ent}");
    assert_ne!(app_dup_ent["data"]["pluginKind"], "android-library", "out-of-scope application/build.gradle.kts must NOT be read: {app_dup_ent}");
    assert!(
        v["relationships"].as_array().is_some_and(Vec::is_empty),
        "out-of-scope application/build.gradle.kts leaked dependency relationship: {v}"
    );
}

#[test]
fn stdin_publishes_failure_to_valid_result_file() {
    let dir = TempDir::new("proj-result");
    let files_list = dir.write("files.json", br#"["settings.gradle.kts"]"#);
    let result_file = dir.path().join("result.json");
    let req = json!({
        "protocolVersion": 99,
        "projection": {"id": "p", "definition": {}},
        "repository": {"mode": "in-place", "root": dir.path(), "revision": "r", "files": {"file": files_list}},
        "capabilities": {"trusted": false, "network": false},
        "result": {"file": result_file, "maxBytes": 65536}
    });
    let out = run_cli(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        Some(&serde_json::to_vec(&req).unwrap()),
        Duration::from_secs(10),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(result_file.exists(), "failure report must be written to result.file");
    let on_disk: Value = serde_json::from_slice(&fs::read(&result_file).unwrap()).unwrap();
    assert_eq!(on_disk["protocolVersion"].as_u64(), Some(0));
    assert!(on_disk["failure"]["summary"].as_str().is_some_and(|s| !s.is_empty()), "on_disk={on_disk}");
    // Per protocol.rs:1419-1422, writing to result.file suppresses stdout output.
    assert!(out.stdout.is_empty(), "expected empty stdout when result.file is set");
}

// ============================================================================
// 6. Incremental Indexing Equivalence
// ============================================================================

#[test]
fn incremental_delete_removes_stale_bindings_and_edges() {
    let dir = TempDir::new("inc-del");
    dir.write("settings.gradle.kts", b"rootProject.name = \"IncDel\"\ninclude(\":app\")\n");
    dir.write("app/build.gradle.kts", b"dependencies {}");
    let prov = dir.write(
        "app/src/main/kotlin/Prov.kt",
        b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object M { @Provides fun f(): GoneDep = GoneDep() }\nclass GoneDep\n",
    );
    let inc_db = dir.path().join("inc.db");
    index_repo(dir.path(), &inc_db);
    assert!(query_json(dir.path(), &inc_db, &["di", "GoneDep"]).to_string().contains("GoneDep"));

    fs::remove_file(&prov).unwrap();
    index_repo(dir.path(), &inc_db);

    let clean_db = dir.path().join("clean.db");
    index_repo(dir.path(), &clean_db);

    assert_eq!(
        strip_ephemeral_status(query_json(dir.path(), &inc_db, &["status"])),
        strip_ephemeral_status(query_json(dir.path(), &clean_db, &["status"]))
    );
    assert_eq!(query_json(dir.path(), &inc_db, &["di", "GoneDep"])["distinct_match_count"].as_u64(), Some(0));
}

#[test]
fn incremental_rename_replaces_evidence_paths() {
    let dir = TempDir::new("inc-ren");
    dir.write("settings.gradle.kts", b"rootProject.name = \"IncRen\"\ninclude(\":app\")\n");
    dir.write("app/build.gradle.kts", b"dependencies {}");
    let body = b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object M { @Provides fun f(): MovedDep = MovedDep() }\nclass MovedDep\n";
    let old = dir.write("app/src/main/kotlin/OldName.kt", body);
    let new = dir.path().join("app/src/main/kotlin/NewName.kt");

    let inc_db = dir.path().join("inc.db");
    index_repo(dir.path(), &inc_db);
    fs::rename(&old, &new).unwrap();
    index_repo(dir.path(), &inc_db);

    let di_res = query_json(dir.path(), &inc_db, &["di", "MovedDep"]).to_string();
    assert!(!di_res.contains("OldName.kt"), "stale path remained: {di_res}");
    assert!(di_res.contains("NewName.kt"), "new path missing: {di_res}");

    let clean_db = dir.path().join("clean.db");
    index_repo(dir.path(), &clean_db);
    assert_eq!(
        strip_ephemeral_status(query_json(dir.path(), &inc_db, &["status"])),
        strip_ephemeral_status(query_json(dir.path(), &clean_db, &["status"]))
    );
}

#[cfg(unix)]
#[test]
fn incremental_symlink_retarget_updates_resolution() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("inc-sym");
    dir.write("settings.gradle.kts", b"rootProject.name = \"IncSym\"\ninclude(\":app\")\n");
    dir.write("app/build.gradle.kts", b"dependencies {}");
    let target_a = dir.write("targets/a.kt", b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object MA { @Provides fun f(): SymTargetA = SymTargetA() }\nclass SymTargetA\n");
    let target_b = dir.write("targets/b.kt", b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object MB { @Provides fun f(): SymTargetB = SymTargetB() }\nclass SymTargetB\n");
    let link = dir.path().join("app/src/main/kotlin/Active.kt");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    symlink("../../../../targets/a.kt", &link).unwrap();
    assert_eq!(fs::canonicalize(&link).unwrap(), fs::canonicalize(&target_a).unwrap());

    let inc_db = dir.path().join("inc.db");
    index_repo(dir.path(), &inc_db);
    let di_a1 = query_json(dir.path(), &inc_db, &["di", "SymTargetA"]);
    assert!(
        di_a1["items"].as_array().unwrap().iter().any(|i| i["path"] == "app/src/main/kotlin/Active.kt"),
        "expected Active.kt evidence on SymTargetA: {di_a1}"
    );

    fs::remove_file(&link).unwrap();
    symlink("../../../../targets/b.kt", &link).unwrap();
    assert_eq!(fs::canonicalize(&link).unwrap(), fs::canonicalize(&target_b).unwrap());
    index_repo(dir.path(), &inc_db);

    let di_a2 = query_json(dir.path(), &inc_db, &["di", "SymTargetA"]);
    assert!(
        !di_a2["items"].as_array().unwrap().iter().any(|i| i["path"] == "app/src/main/kotlin/Active.kt"),
        "stale Active.kt evidence remained on SymTargetA: {di_a2}"
    );
    let di_b2 = query_json(dir.path(), &inc_db, &["di", "SymTargetB"]);
    assert!(
        di_b2["items"].as_array().unwrap().iter().any(|i| i["path"] == "app/src/main/kotlin/Active.kt"),
        "expected Active.kt evidence on SymTargetB: {di_b2}"
    );

    let clean_db = dir.path().join("clean.db");
    index_repo(dir.path(), &clean_db);
    assert_eq!(
        strip_ephemeral_status(query_json(dir.path(), &inc_db, &["status"])),
        strip_ephemeral_status(query_json(dir.path(), &clean_db, &["status"]))
    );
}

#[test]
fn settings_change_invalidates_downstream_ownership() {
    let dir = TempDir::new("inc-settings");
    dir.write("settings.gradle.kts", b"rootProject.name = \"IncSet\"\ninclude(\":app\")\n");
    dir.write("app/build.gradle.kts", b"dependencies {}");
    dir.write("extra/build.gradle.kts", b"dependencies {}");
    dir.write("extra/src/main/kotlin/Extra.kt", b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object ME { @Provides fun f(): ExtraDep = ExtraDep() }\nclass ExtraDep\n");

    let inc_db = dir.path().join("inc.db");
    index_repo(dir.path(), &inc_db);
    let before = query_json(dir.path(), &inc_db, &["di", "ExtraDep"]);
    assert!(before["distinct_match_count"].as_u64().unwrap() > 0, "expected ExtraDep binding before settings update");
    let before_scoped = query_json(dir.path(), &inc_db, &["di", "ExtraDep", "--module", ":extra"]);
    assert_eq!(before_scoped["distinct_match_count"].as_u64(), Some(0), ":extra must not exist before settings include");

    dir.write("settings.gradle.kts", b"rootProject.name = \"IncSet\"\ninclude(\":app\", \":extra\")\n");
    index_repo(dir.path(), &inc_db);

    let clean_db = dir.path().join("clean.db");
    index_repo(dir.path(), &clean_db);

    assert_eq!(
        strip_ephemeral_status(query_json(dir.path(), &inc_db, &["status"])),
        strip_ephemeral_status(query_json(dir.path(), &clean_db, &["status"]))
    );
    let inc_di = query_json(dir.path(), &inc_db, &["di", "ExtraDep", "--module", ":extra"]);
    let clean_di = query_json(dir.path(), &clean_db, &["di", "ExtraDep", "--module", ":extra"]);
    assert!(inc_di["distinct_match_count"].as_u64().unwrap() > 0, "expected :extra-owned ExtraDep after settings include: {inc_di}");
    assert_eq!(inc_di["distinct_match_count"], clean_di["distinct_match_count"]);
    assert_eq!(inc_di["items"], clean_di["items"]);
}

// ============================================================================
// 7. Filesystem Boundaries, CLI Traversal, SQL Injection & Fuzzing
// ============================================================================

#[cfg(unix)]
#[test]
fn filesystem_escape_uses_parseable_external_canary() {
    use std::os::unix::fs::symlink;

    let repo = TempDir::new("fs-esc-repo");
    let outside = TempDir::new("fs-esc-out");
    outside.write(
        "External.kt",
        b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object Ext { @Provides fun f(): ExternalCanary = ExternalCanary() }\nclass ExternalCanary\n",
    );
    repo.write("settings.gradle.kts", b"rootProject.name = \"EscTest\"\ninclude(\":app\")\n");
    repo.write("app/build.gradle.kts", b"dependencies {}");
    repo.write(
        "app/src/main/kotlin/Local.kt",
        b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object Loc { @Provides fun f(): RealLocal = RealLocal() }\nclass RealLocal\n",
    );
    symlink(outside.path().join("External.kt"), repo.path().join("app/src/main/kotlin/Escape.kt")).unwrap();

    let db = repo.path().join("graph.db");
    let _idx = index_repo(repo.path(), &db);
    assert!(query_json(repo.path(), &db, &["di", "RealLocal"]).to_string().contains("RealLocal"));
    let ext = query_json(repo.path(), &db, &["di", "ExternalCanary"]);
    assert_eq!(ext["distinct_match_count"].as_u64(), Some(0), "external canary leaked: {ext}");
}

#[cfg(unix)]
#[test]
fn filesystem_fifo_direct_and_symlinked_are_skipped() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("fs-fifo");
    dir.write("settings.gradle.kts", b"rootProject.name = \"FifoTest\"\ninclude(\":app\")\n");
    dir.write("app/build.gradle.kts", b"dependencies {}");
    dir.write(
        "app/src/main/kotlin/Neighbor.kt",
        b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object N { @Provides fun f(): NeighborDep = NeighborDep() }\nclass NeighborDep\n",
    );
    let fifo = dir.path().join("app/src/main/kotlin/hang.kt");
    let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0, "mkfifo failed");
    symlink("hang.kt", dir.path().join("app/src/main/kotlin/hang_link.kt")).unwrap();

    let db = dir.path().join("graph.db");
    let _idx = index_repo(dir.path(), &db);
    assert!(query_json(dir.path(), &db, &["di", "NeighborDep"]).to_string().contains("NeighborDep"));
}

#[cfg(unix)]
#[test]
fn filesystem_broken_cycle_and_external_links_are_distinguished() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new("fs-links");
    let ext = TempDir::new("fs-links-ext");
    let outside = ext.write("outside.kt", b"class Outside");
    dir.write("settings.gradle.kts", b"rootProject.name = \"LinksTest\"\ninclude(\":app\")\n");
    dir.write("app/build.gradle.kts", b"dependencies {}");
    dir.write("app/src/main/kotlin/Ok.kt", b"package p\nimport dagger.Module\nimport dagger.Provides\n@Module object O { @Provides fun f(): OkDep = OkDep() }\nclass OkDep\n");
    let probe = dir.path().join("app/src/main/kotlin/probe.kt");
    let db = dir.path().join("graph.db");

    // 1. Broken symlink.
    symlink("missing_target.kt", &probe).unwrap();
    index_repo(dir.path(), &db);
    let d_broken = query_json(dir.path(), &db, &["status"])["meta"]["input_manifest_digest"].clone();
    assert!(!d_broken.is_null());

    // 2. Cyclic symlink (self-cycle).
    fs::remove_file(&probe).unwrap();
    symlink("probe.kt", &probe).unwrap();
    index_repo(dir.path(), &db);
    let d_cycle = query_json(dir.path(), &db, &["status"])["meta"]["input_manifest_digest"].clone();

    // 3. External escaping symlink.
    fs::remove_file(&probe).unwrap();
    symlink(&outside, &probe).unwrap();
    index_repo(dir.path(), &db);
    let d_ext = query_json(dir.path(), &db, &["status"])["meta"]["input_manifest_digest"].clone();

    // 4. Restore broken symlink -> digest must match initial broken digest.
    fs::remove_file(&probe).unwrap();
    symlink("missing_target.kt", &probe).unwrap();
    index_repo(dir.path(), &db);
    let d_broken_again = query_json(dir.path(), &db, &["status"])["meta"]["input_manifest_digest"].clone();

    assert_ne!(d_broken, d_cycle, "broken vs cyclic symlink must produce distinct input_manifest_digest");
    assert_ne!(d_cycle, d_ext, "cyclic vs external symlink must produce distinct input_manifest_digest");
    assert_ne!(d_broken, d_ext, "broken vs external symlink must produce distinct input_manifest_digest");
    assert_eq!(d_broken, d_broken_again, "restoring broken symlink must restore input_manifest_digest");
    assert!(query_json(dir.path(), &db, &["di", "OkDep"]).to_string().contains("OkDep"));
}

#[test]
fn cli_path_traversal_and_invalid_boundary_inputs_rejected() {
    let cases: &[(&[&str], &str)] = &[
        (&["query", "room-diff", "--export-root", "../../etc"], "--export-root"),
        (&["query", "room-diff", "--export-root", "/etc/passwd"], "--export-root"),
        (&["query", "room-diff", "--history-id", "not-a-room-id"], "--history-id"),
        (&["query", "manifest", "--component-id", "bad-id"], "--component-id"),
        (&["query", "di", "List<String>"], "nominal type"),
        (&["query", "di", "   "], "non-empty"),
        (&["projections-emit", "--extractor", "modules", "--projections-stdin"], "--contract"),
    ];
    for (args, expected_msg) in cases {
        let out = run_cli(args, None, Duration::from_secs(5));
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected_msg), "stderr for {args:?} missing '{expected_msg}': {stderr}");
    }
}

#[test]
fn sql_injection_payloads_in_queries_do_not_drop_tables_or_corrupt_db() {
    let dir = TempDir::new("sqli");
    dir.write("settings.gradle.kts", b"rootProject.name = \"SqliApp\"\ninclude(\":app\", \":core\")");
    dir.write("app/build.gradle.kts", b"dependencies { implementation(project(\":core\")) }");
    dir.write("core/build.gradle.kts", b"dependencies {}");
    dir.write(
        "app/src/main/AndroidManifest.xml",
        br#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.sqli">
  <application><activity android:name=".Main" android:exported="true"/></application>
</manifest>"#,
    );

    let db = dir.path().join("graph.db");
    let _idx = index_repo(dir.path(), &db);

    let before_status = query_json(dir.path(), &db, &["status"]);
    let before_br = query_json(dir.path(), &db, &["blast-radius", ":core", "--section", "runtime"]);
    assert!(!before_br["items"].as_array().unwrap().is_empty(), "expected :app in blast-radius :core control");

    let payloads = [
        "'; DROP TABLE nodes; --",
        "' OR '1'='1",
        "\"; ATTACH DATABASE '/dev/null' AS evil; --",
        ":app' UNION SELECT sql FROM sqlite_master --",
    ];
    for p in payloads {
        for sub in [
            vec!["blast-radius", p],
            vec!["di", p],
            vec!["manifest", "--action", p, "--module", p],
            vec!["trace", p, ":core"],
        ] {
            let mut args = vec!["query", "--repo", dir.path().to_str().unwrap(), "--db", db.to_str().unwrap(), "--format", "json"];
            args.extend_from_slice(&sub);
            let out = run_cli(&args, None, Duration::from_secs(10));
            let stderr = String::from_utf8_lossy(&out.stderr);
            if sub[0] == "di" {
                assert_eq!(out.status.code(), Some(2), "unexpected exit {:?} for {sub:?}", out.status);
                assert!(!stderr.contains("syntax error"), "unexpected SQL error: {stderr}");
            } else {
                assert!(matches!(out.status.code(), Some(0..=1)), "unexpected exit {:?} for {sub:?}", out.status);
                assert!(!stderr.contains("sqlite_master") && !stderr.contains("syntax error"), "unexpected SQL error: {stderr}");
            }
        }
    }

    let after_status = query_json(dir.path(), &db, &["status"]);
    for field in ["node_counts_by_domain", "edge_counts_by_domain", "knowledge_counts"] {
        let before = before_status.get(field).and_then(Value::as_object).expect("before map");
        let after = after_status.get(field).and_then(Value::as_object).expect("after map");
        assert_eq!(before, after, "{field} changed after SQL injection payloads");
    }
    let before_files = before_status["stored_file_count"].as_u64().expect("before stored_file_count");
    let after_files = after_status["stored_file_count"].as_u64().expect("after stored_file_count");
    assert_eq!(before_files, after_files);
    assert!(before_status["node_counts_by_domain"].as_object().unwrap().values().any(|v| v.as_u64().unwrap_or(0) > 0));
    let after_br = query_json(dir.path(), &db, &["blast-radius", ":core", "--section", "runtime"]);
    assert_eq!(before_br["items"], after_br["items"]);
}

#[test]
fn deterministic_seeded_mutation_fuzzing_1000_inputs_zero_panics() {
    struct Xorshift64(u64);
    impl Xorshift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn next_usize(&mut self, max: usize) -> usize {
            (self.next_u64() as usize) % max
        }
    }

    let mut rng = Xorshift64(0xA1B2_C3D4_E5F6_0718);
    let seeds: &[(&str, ParserKind, &[u8])] = &[
        ("app/build.gradle.kts", ParserKind::GradleKts, br#"plugins { id("com.android.application") }
dependencies { implementation(project(":core")) }"#),
        ("app/build.gradle", ParserKind::GradleGroovy, br#"dependencies { implementation project(path: ':a', configuration: 'default') }"#),
        ("gradle/libs.versions.toml", ParserKind::Toml, br#"[versions]
agp = "8.7.0"
[libraries]
foo = { module = "com.example:foo", version.ref = "agp" }
[bundles]
all = ["foo"]"#),
        ("gradle.properties", ParserKind::Properties, b"org.gradle.jvmargs=-Xmx2g\nandroid.useAndroidX=true\n"),
        ("app/src/main/AndroidManifest.xml", ParserKind::Xml, br#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"><application><activity android:name=".Main" android:exported="true"/></application></manifest>"#),
        ("schemas/com.example.Db/1.json", ParserKind::Json, br#"{"formatVersion":1,"database":{"version":1,"identityHash":"h","entities":[{"tableName":"t","createSql":"CREATE TABLE t (id INTEGER PRIMARY KEY)","fields":[{"fieldPath":"id","columnName":"id","affinity":"INTEGER","notNull":true}],"primaryKey":{"autoGenerate":false,"columnNames":["id"]},"indices":[],"foreignKeys":[]}],"views":[],"setupQueries":[]}}"#),
        ("app/src/main/kotlin/Sample.kt", ParserKind::Kotlin, br#"package p
import dagger.Module
import dagger.Provides
@Module object M { @Provides fun f(): A = A() }
class A
@androidx.room.Dao interface D { @androidx.room.Query("SELECT * FROM t") fun q(): List<Int> }"#),
        ("app/src/main/java/Sample.java", ParserKind::Java, br#"package p;
import javax.inject.Inject;
public class J { @Inject public J(String s) {} }"#),
    ];

    let token_alphabet: &[&[u8]] = &[
        b"\"\"\"", b"/*", b"*/", b"${", b"<!DOCTYPE", b"&xxe;", b"\\u0022", b"\\uD800",
        b"\0", &[0xFF, 0xFE], b"(", b")", b"{", b"}", b"[", b"]", b":", b"/", b"'\''",
        b"\r\n", b"\xEF\xBB\xBF",
    ];

    let mut seen_kinds = BTreeSet::new();
    let mut ok_count = 0usize;
    let mut partial_count = 0usize;
    let mut err_count = 0usize;

    for round in 0..1040usize {
        let (path, kind, seed) = seeds[round % seeds.len()];
        seen_kinds.insert(format!("{kind:?}"));
        let mut buf = seed.to_vec();
        let mutations = 1 + rng.next_usize(6);
        for _ in 0..mutations {
            match rng.next_usize(5) {
                0 if !buf.is_empty() => {
                    let idx = rng.next_usize(buf.len());
                    buf[idx] = rng.next_u64() as u8;
                }
                1 if !buf.is_empty() => {
                    let idx = rng.next_usize(buf.len());
                    buf.remove(idx);
                }
                2 => {
                    let tok = token_alphabet[rng.next_usize(token_alphabet.len())];
                    let pos = if buf.is_empty() { 0 } else { rng.next_usize(buf.len() + 1) };
                    buf.splice(pos..pos, tok.iter().copied());
                }
                3 if buf.len() > 2 => {
                    let new_len = rng.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                _ if buf.len() < 4096 => {
                    let start = if buf.is_empty() { 0 } else { rng.next_usize(buf.len()) };
                    let end = (start + rng.next_usize(24)).min(buf.len());
                    let chunk = buf[start..end].to_vec();
                    let pos = if buf.is_empty() { 0 } else { rng.next_usize(buf.len() + 1) };
                    buf.splice(pos..pos, chunk);
                }
                _ => {}
            }
        }

        let repo_path = RepoPath::new_non_empty(path).unwrap();
        let run = || {
            extract_intrinsic(SourceFile { path: &repo_path, bytes: &buf }, kind)
                .unwrap_or_else(|e| panic!("round {round} ({path}): {e:?}"))
        };
        let first = run();
        let second = run();
        assert_eq!(first.path, repo_path);
        assert_eq!(first.byte_len, buf.len() as u64);
        assert_eq!(first.parser_kind, kind);
        assert_eq!(first.facts_hash, second.facts_hash, "hash drift round {round}");
        assert_eq!(
            serde_json::to_value(&first).unwrap(),
            serde_json::to_value(&second).unwrap(),
            "nondeterministic extraction round {round} ({path})"
        );
        if std::str::from_utf8(&buf).is_err() {
            assert_eq!(first.parse_status, ParseStatus::Error, "invalid UTF-8 must error ({path})");
            assert!(
                first.file_diagnostics.iter().any(|d| d.reason_code == ReasonCode::SourceDecodeError),
                "invalid UTF-8 must emit SourceDecodeError ({path})"
            );
        }
        match first.parse_status {
            ParseStatus::Ok => ok_count += 1,
            ParseStatus::Partial => partial_count += 1,
            ParseStatus::Error => err_count += 1,
        }
    }

    assert_eq!(seen_kinds.len(), 8, "all 8 parser kinds must be exercised");
    assert!(ok_count > 0 && partial_count > 0 && err_count > 0, "degenerate fuzz distribution: ok={ok_count} partial={partial_count} err={err_count}");
}

#[test]
fn deep_java_nested_classes_do_not_overflow_stack() {
    let depth = 2_500usize;
    let mut src = String::with_capacity(depth * 16 + 256);
    src.push_str("import androidx.room.Entity;\n");
    for i in 0..depth {
        src.push_str(&format!("class C{i} {{\n"));
    }
    src.push_str("@Entity class DeepEntity {}\n");
    for _ in 0..depth {
        src.push_str("}\n");
    }
    src.push_str("@Entity class TrailingEntity {}\n");
    let extracted = extract_one("app/src/main/java/Deep.java", src.as_bytes(), ParserKind::Java);
    assert_eq!(extracted.parser_kind, ParserKind::Java);
    assert_eq!(extracted.byte_len, src.len() as u64);
    let room = extracted.facts.room.as_ref().unwrap();
    assert!(
        room.entities.iter().any(|e| e.class_fqn.ends_with(".DeepEntity")),
        "expected DeepEntity extracted at depth {depth}"
    );
    assert!(
        room.entities.iter().any(|e| e.class_fqn == "TrailingEntity"),
        "expected TrailingEntity extracted after closing depth {depth}"
    );
}

#[test]
fn deep_groovy_nested_blocks_do_not_overflow_stack() {
    let depth = 3_500usize;
    let open = "{\n".repeat(depth);
    let close = "}\n".repeat(depth);

    let has_dep = |deps: &[analysis::model::gradle::GradleDependencySite], path: &str| {
        deps.iter().any(|d| matches!(&d.target_kind, analysis::model::gradle::GradleRawTargetKind::ProjectPath { path: p, .. } if p == path))
    };

    // 1. Top-level nested blocks + trailing dependency call.
    let top_src = format!("{open}{close}dependencies {{ implementation project(':after_top') }}\n");
    let top = extract_one("app/build.gradle", top_src.as_bytes(), ParserKind::GradleGroovy);
    let top_deps = &top.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    assert!(has_dep(top_deps, ":after_top"), "got deps={top_deps:?}");

    // 2. Recognized DSL blocks (`dependencies`, `plugins`, `android`, `sourceSets`, `room`).
    let cases: &[(&str, &str, &str)] = &[
        ("dependencies", "implementation project(':deep_dep')\n", "implementation project(':sib_dep')\n"),
        ("plugins", "id 'com.example.deep'\n", "id 'com.example.sib'\n"),
        ("android", "targetProjectPath = ':deep_target'\n", "targetProjectPath = ':sib_target'\n"),
        ("android { sourceSets", "main { manifest.srcFile('deep.xml') }\n", "debug { manifest.srcFile('sib.xml') }\n"),
        ("room", "schemaDirectory('deep_schemas')\n", "schemaDirectory('sib_schemas')\n"),
    ];
    for (header, deep_stmt, sib_stmt) in cases {
        let extra_close = if header.contains('{') { "}\n" } else { "" };
        let src = format!("{header} {{\n{open}{deep_stmt}{close}{sib_stmt}{extra_close}}}\n");
        let extracted = extract_one("app/build.gradle", src.as_bytes(), ParserKind::GradleGroovy);
        let bf = extracted.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
        match *header {
            "dependencies" => {
                assert!(has_dep(&bf.dependencies, ":deep_dep"), "missing :deep_dep in {:?}", bf.dependencies);
                assert!(has_dep(&bf.dependencies, ":sib_dep"), "missing :sib_dep in {:?}", bf.dependencies);
            }
            "plugins" => {
                assert!(bf.applied_plugins.iter().any(|p| p.plugin_id.as_deref() == Some("com.example.deep")));
                assert!(bf.applied_plugins.iter().any(|p| p.plugin_id.as_deref() == Some("com.example.sib")));
            }
            "android" => {
                assert!(bf.relations.iter().any(|r| r.target_path.as_deref() == Some(":deep_target")));
                assert!(bf.relations.iter().any(|r| r.target_path.as_deref() == Some(":sib_target")));
            }
            "android { sourceSets" => {
                let src_files = &extracted.facts.manifest.as_ref().unwrap().gradle_src_files;
                assert_eq!(src_files.len(), 2, "expected deep and sibling manifest.srcFile obs; got {src_files:?}");
            }
            "room" => {
                assert_eq!(bf.room_schema_dirs.len(), 2, "expected deep and sibling schemaDirectory refs");
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn groovy_else_if_preserves_inner_condition_guards() {
    let src = r#"
dependencies {
    if (flagA) {
        implementation project(':one')
    } else if (flagB) {
        implementation project(':two')
    } else {
        implementation project(':three')
    }
}
"#;
    let extracted = extract_one("app/build.gradle", src.as_bytes(), ParserKind::GradleGroovy);
    let deps = &extracted.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap().dependencies;
    let guards_for = |proj: &str| {
        let d = deps
            .iter()
            .find(|d| matches!(&d.target_kind, analysis::model::gradle::GradleRawTargetKind::ProjectPath { path: p, .. } if p == proj))
            .unwrap_or_else(|| panic!("missing {proj} in {deps:?}"));
        d.guards
            .iter()
            .map(|g| format!("{}:{:?}", g.summary, g.branch))
            .collect::<Vec<_>>()
    };
    assert_eq!(guards_for(":one"), vec!["flagA:Then"]);
    assert_eq!(guards_for(":two"), vec!["flagA:Else", "flagB:Then"]);
    assert_eq!(guards_for(":three"), vec!["flagA:Else", "flagB:Else"]);
}

#[test]
fn deep_kotlin_nested_classes_di_does_not_overflow_stack() {
    // 1. Deep nesting (2,500 levels) must not overflow stack or SIGABRT.
    let deep = 2_500usize;
    let mut src = String::with_capacity(deep * 16 + 64);
    for i in 0..deep {
        src.push_str(&format!("class K{i} {{\n"));
    }
    src.push_str("class Leaf\n");
    for _ in 0..deep {
        src.push_str("}\n");
    }
    let _ = extract_one("app/src/main/kotlin/Deep.kt", src.as_bytes(), ParserKind::Kotlin);

    // 2. Moderate clean-parse nesting (100 levels) verifies deepest decl and trailing sibling.
    let depth = 100usize;
    let mut src2 = String::with_capacity(depth * 16 + 128);
    src2.push_str("package com.example\nimport dagger.Module\nimport dagger.hilt.InstallIn\nimport dagger.hilt.components.SingletonComponent\n");
    for i in 0..depth {
        src2.push_str(&format!("class N{i} {{\n"));
    }
    src2.push_str("@Module\n@InstallIn(SingletonComponent::class)\nobject DeepMod {}\n");
    for _ in 0..depth {
        src2.push_str("}\n");
    }
    src2.push_str("@Module\n@InstallIn(SingletonComponent::class)\nobject TrailingMod {}\n");
    let extracted = extract_one("app/src/main/kotlin/Nested.kt", src2.as_bytes(), ParserKind::Kotlin);
    let di = extracted.facts.di.as_ref().unwrap();
    assert!(di.modules.iter().any(|m| m.symbol.ends_with(".DeepMod")));
    assert!(di.modules.iter().any(|m| m.symbol == "com.example.TrailingMod"));
}

#[test]
fn deep_room_embedded_dto_chain_does_not_overflow_stack() {
    let depth = 5_000usize;
    let mut src = String::with_capacity(depth * 48 + 256);
    src.push_str("package com.example\nimport androidx.room.Dao\nimport androidx.room.Embedded\nimport androidx.room.Query\n");
    src.push_str("data class D0(val id: Long)\n");
    for i in 1..=depth {
        src.push_str(&format!("data class D{i}(@Embedded val child: D{})\n", i - 1));
    }
    src.push_str(&format!("@Dao interface ExampleDao {{\n    @Query(\"SELECT id FROM t\")\n    fun load(): D{depth}\n}}\n"));
    let extracted = extract_one("app/src/main/kotlin/DeepDto.kt", src.as_bytes(), ParserKind::Kotlin);
    let room = extracted.facts.room.as_ref().unwrap();
    assert_eq!(room.daos.len(), 1);
    assert_eq!(room.daos[0].methods.len(), 1);
}

#[test]
fn deep_koin_factory_expr_does_not_overflow_stack() {
    let depth = 2_500usize;
    let src = format!(
        "import org.koin.dsl.module\nval m = module {{\n    single {{ {}get<Foo>(){} }}\n}}\n",
        "Wrap(".repeat(depth),
        ")".repeat(depth),
    );
    let extracted = extract_one("app/src/main/kotlin/DeepKoin.kt", src.as_bytes(), ParserKind::Kotlin);
    let di = extracted.facts.di.as_ref().unwrap();
    assert!(!di.modules.is_empty());

    // Also verify moderate clean-parse nested expression actually extracts the deepest `Foo` request.
    let mod_depth = 80usize;
    let mod_src = format!(
        "import org.koin.dsl.module\nval m = module {{\n    single {{ {}get<Foo>(){} }}\n}}\n",
        "Wrap(".repeat(mod_depth),
        ")".repeat(mod_depth),
    );
    let mod_ext = extract_one("app/src/main/kotlin/ModKoin.kt", mod_src.as_bytes(), ParserKind::Kotlin);
    let mod_di = mod_ext.facts.di.as_ref().unwrap();
    assert!(
        mod_di.requests.iter().any(|r| r.requested_type == "Foo"),
        "expected deepest get<Foo>() extracted: {:?}",
        mod_di.requests
    );
}

#[test]
fn deep_dagger_conditional_provides_does_not_overflow_stack() {
    let depth = 2_500usize;
    let mut src = String::with_capacity(depth * 24 + 256);
    src.push_str("package com.example\nimport dagger.Module\nimport dagger.Provides\nclass Foo\n@Module object M {\n    @Provides fun provide(): Foo =\n");
    for _ in 0..depth {
        src.push_str("        if (flag) Foo() else\n");
    }
    src.push_str("        Foo()\n}\n");
    let extracted = extract_one("app/src/main/kotlin/DeepDagger.kt", src.as_bytes(), ParserKind::Kotlin);
    let di = extracted.facts.di.as_ref().unwrap();
    assert!(di.modules.iter().any(|m| m.symbol == "com.example.M"));
    assert!(
        di.bindings
            .iter()
            .any(|b| b.exposures.iter().any(|e| e.declared_type == "Foo")),
        "expected @Provides binding for Foo extracted"
    );

    // Clean-parse moderate depth also asserts conditional-return metadata is extracted.
    let mod_depth = 80usize;
    let mut mod_src = String::with_capacity(mod_depth * 24 + 256);
    mod_src.push_str("package com.example\nimport dagger.Module\nimport dagger.Provides\nclass Foo\n@Module object M {\n    @Provides fun provide(): Foo =\n");
    for _ in 0..mod_depth {
        mod_src.push_str("        if (flag) Foo() else\n");
    }
    mod_src.push_str("        Foo()\n}\n");
    let mod_ext = extract_one("app/src/main/kotlin/ModDagger.kt", mod_src.as_bytes(), ParserKind::Kotlin);
    let mod_di = mod_ext.facts.di.as_ref().unwrap();
    assert!(
        mod_di
            .annotations
            .iter()
            .any(|a| a.name == "__di_meta:conditional_return"),
        "expected __di_meta:conditional_return metadata extracted: {:?}",
        mod_di.annotations
    );
}

#[test]
fn groovy_room_and_source_sets_preserve_source_order() {
    let src = r#"
room {
    schemaDirectory 'schemas/first'
    schemaDirectory 'schemas/second'
}
android {
    sourceSets {
        main {
            manifest.srcFile('first.xml')
        }
        debug {
            manifest.srcFile('second.xml')
        }
    }
}
"#;
    let extracted = extract_one("app/build.gradle", src.as_bytes(), ParserKind::GradleGroovy);
    let bf = extracted.facts.gradle.as_ref().unwrap().build_file.as_ref().unwrap();
    let room_dirs: Vec<String> = bf
        .room_schema_dirs
        .iter()
        .map(|l| format!("{l:?}"))
        .collect();
    assert_eq!(room_dirs.len(), 2);
    assert!(
        room_dirs[0].contains("schemas/first") && room_dirs[1].contains("schemas/second"),
        "room_schema_dirs order reversed: {room_dirs:?}"
    );
    let src_files: Vec<String> = extracted
        .facts
        .manifest
        .as_ref()
        .unwrap()
        .gradle_src_files
        .iter()
        .map(|o| format!("{:?}", o.target_literal))
        .collect();
    assert_eq!(src_files.len(), 2);
    assert!(
        src_files[0].contains("first.xml") && src_files[1].contains("second.xml"),
        "gradle_src_files order reversed: {src_files:?}"
    );
}

#[test]
fn cli_di_rejects_simple_name_with_qualified_query_exit_2() {
    let dir = TempDir::new("cli-di-val");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_android-graph"))
        .args([
            "query",
            "di",
            "com.example.Foo",
            "--match-mode",
            "simple-name",
            "--repo",
        ])
        .arg(dir.path())
        .output()
        .expect("run android-graph");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 before DB open, stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
