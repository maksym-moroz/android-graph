//! End-to-end integration tests for `android-graph projections-emit` against
//! the real upstream `githubnext/projections` CLI (`v0.13.0`), official schemas
//! (via `projections validate`), the `projections-pack/` definitions, and optional
//! real-world corpus repositories.
//!
//! Environment variables (all optional; never hardcode machine-specific paths):
//! - `PROJECTIONS_BIN`: path to the upstream `projections` CLI binary (falls back to `PATH`).
//! - `ANDROID_GRAPH_CORPUS_DIR`: directory containing real-world corpus checkouts
//!   (`nowinandroid`, `thunderbird-android`).
//! - `ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E=1`: fail instead of skipping when `PROJECTIONS_BIN`
//!   or `ANDROID_GRAPH_CORPUS_DIR` is unavailable (for strict CI jobs).
//!
//! Self-contained wire and protocol edge-case tests always run unconditionally.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const PACK_IDS: [&str; 6] = [
    "android-di",
    "android-di-discovery",
    "android-gradle-modules",
    "android-gradle-modules-exploration",
    "android-manifest",
    "android-room-schema",
];

const GRADLE_RULE_IDS: [&str; 4] = [
    "core-never-depends-on-feature",
    "core-never-directly-depends-on-feature",
    "no-module-cycles",
    "no-feature-api-project-dependencies",
];

const ROOM_RULE_IDS: [&str; 2] = ["tables-have-primary-key", "foreign-keys-have-index"];

const MANIFEST_RULE_IDS: [&str; 2] = ["exported-component-review", "no-unresolved-exported-state"];

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a unique directory exclusively (never deletes a pre-existing directory).
    fn new(prefix: &str) -> Self {
        let base = env::temp_dir();
        for _ in 0..1000 {
            let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!(
                "agm-e2e-{prefix}-{}-{id}",
                std::process::id()
            ));
            match fs::create_dir(&dir) {
                Ok(()) => {
                    let canonical = fs::canonicalize(&dir).unwrap_or(dir);
                    return Self { path: canonical };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("failed to create temp dir {}: {e}", dir.display()),
            }
        }
        panic!("exhausted temp dir attempts for prefix {prefix}");
    }

    fn write(&self, rel: &str, contents: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, contents).expect("write file");
        full
    }

    fn copy_file(&self, src: &Path, rel: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::copy(src, &full)
            .unwrap_or_else(|e| panic!("copy {} -> {}: {e}", src.display(), full.display()));
        full
    }

    fn remove(&self, rel: &str) {
        let full = self.path.join(rel);
        if full.exists() {
            fs::remove_file(&full).expect("remove file");
        }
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

fn require_external_e2e() -> bool {
    env::var("ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn agm_bin() -> PathBuf {
    let raw = PathBuf::from(env!("CARGO_BIN_EXE_android-graph"));
    fs::canonicalize(&raw).unwrap_or(raw)
}

fn pack_dir() -> PathBuf {
    let raw = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("projections-pack");
    fs::canonicalize(&raw).unwrap_or(raw)
}

fn find_projections_bin() -> Option<PathBuf> {
    if let Some(explicit) = env::var_os("PROJECTIONS_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            let abs = fs::canonicalize(&p).unwrap_or(p);
            assert_projections_version_compatible(&abs);
            return Some(abs);
        }
        panic!(
            "PROJECTIONS_BIN is set to {}, which does not exist or is not a file",
            p.display()
        );
    }
    if let Some(path_var) = env::var_os("PATH") {
        let exe_name = if cfg!(windows) {
            "projections.exe"
        } else {
            "projections"
        };
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                let abs = fs::canonicalize(&candidate).unwrap_or(candidate);
                assert_projections_version_compatible(&abs);
                return Some(abs);
            }
        }
    }
    if require_external_e2e() {
        panic!("ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E=1 but projections CLI was not found");
    }
    None
}

fn assert_projections_version_compatible(proj_bin: &Path) {
    let out = Command::new(proj_bin)
        .arg("--version")
        .output()
        .unwrap_or_else(|e| panic!("failed running {} --version: {e}", proj_bin.display()));
    assert!(
        out.status.success(),
        "{} --version failed: {}",
        proj_bin.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(
        ver,
        "projections 0.13.0",
        "expected exact tested upstream target projections 0.13.0, got {ver:?}"
    );
}

fn find_corpus_dir() -> Option<PathBuf> {
    let Some(val) = env::var_os("ANDROID_GRAPH_CORPUS_DIR") else {
        if require_external_e2e() {
            panic!("ANDROID_GRAPH_REQUIRE_EXTERNAL_E2E=1 but ANDROID_GRAPH_CORPUS_DIR is not set");
        }
        return None;
    };
    let p = PathBuf::from(val);
    if p.is_dir() {
        Some(fs::canonicalize(&p).unwrap_or(p))
    } else {
        panic!(
            "ANDROID_GRAPH_CORPUS_DIR is set to {}, which is not a directory",
            p.display()
        );
    }
}

fn path_with_agm_bin() -> std::ffi::OsString {
    let bin = agm_bin();
    let bin_dir = bin
        .parent()
        .expect("CARGO_BIN_EXE_android-graph has parent dir")
        .to_path_buf();
    let mut paths = vec![bin_dir];
    if let Some(existing) = env::var_os("PATH") {
        paths.extend(env::split_paths(&existing));
    }
    env::join_paths(paths).expect("join PATH")
}

fn run_projections<I, S>(proj_bin: &Path, cwd: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(proj_bin)
        .current_dir(cwd)
        .env("PATH", path_with_agm_bin())
        .env("PROJECTIONS_OFFLINE", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", proj_bin.display()))
}

fn validate_with_projections_raw(
    proj_bin: &Path,
    cwd: &Path,
    doc_path: &Path,
    comparator_path: Option<&Path>,
) -> Output {
    let mut args = vec![
        "validate".to_string(),
        doc_path.to_string_lossy().to_string(),
        "--json".to_string(),
    ];
    if let Some(comp) = comparator_path {
        args.push("--comparator".to_string());
        args.push(comp.to_string_lossy().to_string());
    }
    run_projections(proj_bin, cwd, &args)
}

fn validate_with_projections(
    proj_bin: &Path,
    cwd: &Path,
    doc_path: &Path,
    comparator_path: Option<&Path>,
) {
    let out = validate_with_projections_raw(proj_bin, cwd, doc_path, comparator_path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "projections validate failed on {} (status {:?})\nstdout: {stdout}\nstderr: {stderr}",
        doc_path.display(),
        out.status.code()
    );
    let parsed: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON from projections validate: {e}\n{stdout}"));
    assert_eq!(
        parsed.get("valid").and_then(Value::as_bool),
        Some(true),
        "projections validate returned valid != true for {}: {parsed}",
        doc_path.display()
    );
    if comparator_path.is_some() {
        assert_ne!(
            parsed.get("reproduced").and_then(Value::as_bool),
            Some(false),
            "projections validate did not reproduce custom comparator for {}: {parsed}",
            doc_path.display()
        );
    }
}

fn run_agm_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = Command::new(agm_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn android-graph");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes).expect("write stdin");
    }
    child.wait_with_output().expect("wait android-graph")
}

fn run_agm_standalone(args: &[&str]) -> Output {
    Command::new(agm_bin())
        .args(args)
        .output()
        .expect("run android-graph")
}

fn git_cmd(repo: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Test Author")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test Author")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("run git")
}

fn git(repo: &Path, args: &[&str]) {
    let out = git_cmd(repo, args);
    assert!(
        out.status.success(),
        "git {:?} failed in {}\nstdout: {}\nstderr: {}",
        args,
        repo.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Test Author"]);
    git(repo, &["config", "core.hooksPath", "/dev/null"]);
    git(repo, &["config", "commit.gpgsign", "false"]);
}

fn git_commit_all(repo: &Path, message: &str) {
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-q", "-m", message]);
}

fn assert_git_clean(repo: &Path) {
    let out = git_cmd(repo, &["status", "--porcelain"]);
    assert!(out.status.success());
    let status = String::from_utf8_lossy(&out.stdout);
    assert!(
        status.trim().is_empty(),
        "expected clean git working tree after read-only projections commands, got:\n{status}"
    );
}

fn install_all_pack_definitions(repo: &TempDir) {
    let src = pack_dir();
    assert!(
        src.is_dir(),
        "projections-pack directory missing at {}",
        src.display()
    );
    repo.copy_file(
        &src.join("android-gradle-modules/projection.json"),
        ".projections/android-gradle-modules/projection.json",
    );
    repo.copy_file(
        &src.join("android-gradle-modules/rules.yaml"),
        ".projections/android-gradle-modules/rules.yaml",
    );
    repo.copy_file(
        &src.join("android-gradle-modules/projection.exploration.json"),
        ".projections/android-gradle-modules-exploration/projection.json",
    );
    for file in ["projection.json", "rules.yaml", "comparator.yaml"] {
        repo.copy_file(
            &src.join("android-room-schema").join(file),
            &format!(".projections/android-room-schema/{file}"),
        );
    }
    for file in ["projection.json", "rules.yaml", "comparator.yaml"] {
        repo.copy_file(
            &src.join("android-manifest").join(file),
            &format!(".projections/android-manifest/{file}"),
        );
    }
    repo.copy_file(
        &src.join("android-di/projection.json"),
        ".projections/android-di/projection.json",
    );
    repo.copy_file(
        &src.join("android-di-discovery/projection.json"),
        ".projections/android-di-discovery/projection.json",
    );
}

fn install_gradle_pack(repo: &TempDir) {
    let src = pack_dir();
    repo.copy_file(
        &src.join("android-gradle-modules/projection.json"),
        ".projections/android-gradle-modules/projection.json",
    );
    repo.copy_file(
        &src.join("android-gradle-modules/rules.yaml"),
        ".projections/android-gradle-modules/rules.yaml",
    );
    repo.copy_file(
        &src.join("android-gradle-modules/projection.exploration.json"),
        ".projections/android-gradle-modules-exploration/projection.json",
    );
}

fn install_room_pack(repo: &TempDir) {
    let src = pack_dir();
    for file in ["projection.json", "rules.yaml", "comparator.yaml"] {
        repo.copy_file(
            &src.join("android-room-schema").join(file),
            &format!(".projections/android-room-schema/{file}"),
        );
    }
}

fn install_manifest_pack(repo: &TempDir) {
    let src = pack_dir();
    for file in ["projection.json", "rules.yaml", "comparator.yaml"] {
        repo.copy_file(
            &src.join("android-manifest").join(file),
            &format!(".projections/android-manifest/{file}"),
        );
    }
}

fn assert_valid_extraction_envelope(doc: &Value) {
    assert_eq!(
        doc.get("protocolVersion").and_then(Value::as_u64),
        Some(0),
        "expected protocolVersion 0: {doc}"
    );
    assert!(doc.get("schema").and_then(Value::as_str).is_some());
    assert!(matches!(
        doc.get("presence").and_then(Value::as_str),
        Some("present" | "absent")
    ));
    let entities = doc
        .get("entities")
        .and_then(Value::as_array)
        .expect("entities array");
    let rels = doc
        .get("relationships")
        .and_then(Value::as_array)
        .expect("relationships array");

    let mut all_ids = BTreeSet::new();
    let mut entity_ids = BTreeSet::new();
    for e in entities {
        let id = e.get("id").and_then(Value::as_str).expect("entity id");
        assert!(!id.trim().is_empty(), "empty entity id");
        assert!(
            e.get("kind")
                .and_then(Value::as_str)
                .is_some_and(|k| !k.trim().is_empty()),
            "entity {id} missing kind"
        );
        assert!(all_ids.insert(id), "duplicate entity id {id}");
        entity_ids.insert(id);
    }
    for r in rels {
        let id = r.get("id").and_then(Value::as_str).expect("rel id");
        assert!(!id.trim().is_empty(), "empty relationship id");
        assert!(all_ids.insert(id), "duplicate relationship id {id}");
        let from = r.get("from").and_then(Value::as_str).expect("rel from");
        let to = r.get("to").and_then(Value::as_str).expect("rel to");
        assert!(
            entity_ids.contains(from),
            "relationship {id} references missing from endpoint {from}"
        );
        assert!(
            entity_ids.contains(to),
            "relationship {id} references missing to endpoint {to}"
        );
    }
}

fn assert_valid_failure_report(doc: &Value, expected_substring: &str) {
    assert_eq!(
        doc.get("protocolVersion").and_then(Value::as_u64),
        Some(0),
        "failure report missing protocolVersion 0: {doc}"
    );
    let summary = doc
        .pointer("/failure/summary")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("failure report missing failure.summary: {doc}"));
    assert!(
        summary
            .to_ascii_lowercase()
            .contains(&expected_substring.to_ascii_lowercase()),
        "expected failure.summary to contain {expected_substring:?}, got {summary:?}"
    );
}

fn assert_is_sha256_digest(val: Option<&str>, label: &str) {
    let s = val.unwrap_or_else(|| panic!("missing {label}"));
    let hex = s
        .strip_prefix("sha256:")
        .unwrap_or_else(|| panic!("{label} must start with 'sha256:', got {s:?}"));
    assert_eq!(hex.len(), 64, "{label} hex length must be 64, got {s:?}");
    assert!(
        hex.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{label} must be lowercase hex, got {s:?}"
    );
}

fn assert_is_raw_sha256(val: Option<&str>, label: &str) {
    let s = val.unwrap_or_else(|| panic!("missing {label}"));
    assert_eq!(s.len(), 64, "{label} length must be 64, got {s:?}");
    assert!(
        s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{label} must be lowercase hex, got {s:?}"
    );
}

/// Strictly parses a metadata array of unique strings (fails on duplicates or non-strings).
fn strict_string_id_set(arr: &Value, label: &str) -> BTreeSet<String> {
    let items = arr
        .as_array()
        .unwrap_or_else(|| panic!("{label} must be an array, got {arr}"));
    let mut set = BTreeSet::new();
    for item in items {
        let s = item
            .as_str()
            .unwrap_or_else(|| panic!("{label} contains non-string element: {item}"));
        assert!(!s.is_empty(), "{label} contains empty string");
        assert!(set.insert(s.to_string()), "{label} contains duplicate id {s:?}");
    }
    set
}

fn gradle_edge_multiset(ext: &Value) -> BTreeMap<(String, String, String, String), usize> {
    let by_id: BTreeMap<&str, &str> = ext["entities"]
        .as_array()
        .expect("entities")
        .iter()
        .filter(|e| e["kind"] == "module")
        .map(|e| {
            (
                e["id"].as_str().expect("module id"),
                e["data"]["gradlePath"].as_str().expect("gradlePath"),
            )
        })
        .collect();
    let mut counts = BTreeMap::new();
    for r in ext["relationships"].as_array().expect("relationships") {
        let from = *by_id
            .get(r["from"].as_str().expect("from"))
            .expect("from entity is module");
        let to = *by_id
            .get(r["to"].as_str().expect("to"))
            .expect("to entity is module");
        let kind = r["kind"].as_str().expect("rel kind").to_string();
        let scope = r["data"]["scope"].as_str().expect("rel scope").to_string();
        *counts
            .entry((from.to_string(), kind, to.to_string(), scope))
            .or_insert(0) += 1;
    }
    counts
}

/// Asserts that an upstream `projections` command failed for the intended extractor reason
/// and NOT because of `RUNNER_ERROR`, the result-dir temp-file race, or signal termination.
fn assert_runner_extraction_failure(out: &Output, expected_substring: &str, label: &str) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "{label}: expected failure, got success\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        out.status.code().is_some(),
        "{label}: process terminated by signal\nstdout: {stdout}\nstderr: {stderr}"
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        !combined.contains("wrote another file to the result directory")
            && !combined.contains("wrote a directory to the result directory")
            && !combined.contains("wrote a link to the result directory")
            && !combined.contains("made its result directory unreadable"),
        "{label}: hit result-dir overrun / temp-file race instead of {expected_substring:?}:\n{combined}"
    );
    assert!(
        combined
            .to_ascii_lowercase()
            .contains(&expected_substring.to_ascii_lowercase()),
        "{label}: expected failure containing {expected_substring:?}, got:\n{combined}"
    );
}

fn assert_enforce_matrix(
    enf_out: &Output,
    expected_exit: i32,
    expected_agg: &str,
    expected_rule_ids: &[&str],
    expected_outcomes: &BTreeMap<&str, (&str, &str, u64)>,
) -> Value {
    let stdout = String::from_utf8_lossy(&enf_out.stdout);
    let stderr = String::from_utf8_lossy(&enf_out.stderr);
    assert_eq!(
        enf_out.status.code(),
        Some(expected_exit),
        "unexpected enforce exit code\nstdout: {stdout}\nstderr: {stderr}"
    );
    let enf: Value = serde_json::from_slice(&enf_out.stdout)
        .unwrap_or_else(|e| panic!("enforce non-JSON: {e}\nstdout: {stdout}\nstderr: {stderr}"));
    assert_eq!(
        enf["enforcement"].as_str(),
        Some(expected_agg),
        "unexpected aggregate enforcement: {}",
        serde_json::to_string_pretty(&enf).unwrap()
    );
    let results = enf["projections"][0]["results"]
        .as_array()
        .unwrap_or_else(|| panic!("enforce missing results: {enf}"));
    assert_eq!(
        results.len(),
        expected_rule_ids.len(),
        "enforce returned unexpected/duplicate rule rows: {results:?}"
    );
    let actual_ids: BTreeSet<&str> = results
        .iter()
        .map(|r| r["rule"].as_str().expect("rule id"))
        .collect();
    let expected_set: BTreeSet<&str> = expected_rule_ids.iter().copied().collect();
    assert_eq!(
        actual_ids, expected_set,
        "unexpected rule set in enforce output: {results:?}"
    );
    for r in results {
        let id = r["rule"].as_str().unwrap();
        let outcome = r["outcome"].as_str().expect("outcome");
        assert!(
            outcome != "error" && outcome != "inconclusive",
            "rule {id} had unexpected outcome {outcome}: {r}"
        );
        let (exp_outcome, exp_enf, exp_unexc) = expected_outcomes
            .get(id)
            .copied()
            .unwrap_or(("pass", "pass", 0));
        assert_eq!(outcome, exp_outcome, "rule {id} outcome mismatch: {r}");
        assert_eq!(
            r["enforcement"].as_str(),
            Some(exp_enf),
            "rule {id} enforcement mismatch: {r}"
        );
        assert_eq!(
            r["unexcepted"].as_u64(),
            Some(exp_unexc),
            "rule {id} unexcepted count mismatch: {r}"
        );
    }
    enf
}

struct StdinRequestSpec<'a> {
    repo_root: &'a Path,
    files_json: &'a Path,
    project: &'a str,
    scope: Option<Vec<&'a str>>,
    declared_scope: Option<Vec<&'a str>>,
    inputs: Value,
    result: Option<(&'a Path, u64)>,
    mode: &'a str,
}

fn make_stdin_request(spec: StdinRequestSpec<'_>) -> Value {
    let StdinRequestSpec {
        repo_root,
        files_json,
        project,
        scope,
        declared_scope,
        inputs,
        result,
        mode,
    } = spec;
    let mut def = json!({
        "id": "e2e-test",
        "extractor": {
            "command": ["android-graph", "projections-emit", "--contract", "1", "--projections-stdin"],
            "access": "files"
        },
        "renderer": "graph"
    });
    if !inputs.is_null() {
        def.as_object_mut()
            .unwrap()
            .insert("inputs".to_string(), inputs);
    }
    let mut repo_obj = json!({
        "mode": mode,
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
    });
    if mode != "git-objects" {
        repo_obj.as_object_mut().unwrap().insert(
            "root".to_string(),
            Value::String(repo_root.to_string_lossy().to_string()),
        );
    }
    if let Some(s) = scope {
        repo_obj
            .as_object_mut()
            .unwrap()
            .insert("scope".to_string(), json!(s));
    }
    if let Some(ds) = declared_scope {
        repo_obj
            .as_object_mut()
            .unwrap()
            .insert("declaredScope".to_string(), json!(ds));
    }
    let mut req = json!({
        "protocolVersion": 0,
        "projection": {
            "id": "e2e-test",
            "definition": def
        },
        "repository": repo_obj,
        "capabilities": {
            "trusted": true,
            "network": false
        }
    });
    if let Some((rf, max_bytes)) = result {
        req.as_object_mut().unwrap().insert(
            "result".to_string(),
            json!({
                "file": rf.to_string_lossy(),
                "maxBytes": max_bytes
            }),
        );
    }
    req
}

fn assert_no_tmp_siblings(target: &Path) {
    let parent = target.parent().expect("target parent");
    let fname = target.file_name().expect("target name").to_string_lossy();
    let exact_tmp = format!("{fname}.tmp");
    let prefix = format!("{fname}.tmp.");
    for entry in fs::read_dir(parent).expect("read parent dir") {
        let name = entry
            .expect("dir entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert!(
            name != exact_tmp && !name.starts_with(&prefix),
            "leftover temp file {} beside {}",
            name,
            target.display()
        );
    }
}

#[cfg(unix)]
fn assert_mode_0644(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)
        .unwrap_or_else(|e| panic!("metadata {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode,
        0o644,
        "expected mode 0644 on {}, got {mode:04o}",
        path.display()
    );
}

fn room_schema_json(version: i32, hash: &str, entities_json: &str) -> String {
    format!(
        r#"{{
  "formatVersion": 1,
  "database": {{
    "version": {version},
    "identityHash": "{hash}",
    "entities": [{entities_json}],
    "views": [],
    "setupQueries": []
  }}
}}"#
    )
}

fn room_users_entity(extra_fields: &str, extra_sql: &str) -> String {
    format!(
        r#"{{
      "tableName": "users",
      "createSql": "CREATE TABLE IF NOT EXISTS `${{TABLE_NAME}}` (`id` INTEGER NOT NULL, `email` TEXT NOT NULL{extra_sql}, PRIMARY KEY(`id`))",
      "fields": [
        {{ "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true }},
        {{ "fieldPath": "email", "columnName": "email", "affinity": "TEXT", "notNull": true }}{extra_fields}
      ],
      "primaryKey": {{ "autoGenerate": false, "columnNames": ["id"] }},
      "indices": [],
      "foreignKeys": []
    }}"#
    )
}

fn room_notes_entity_indexed_fk() -> &'static str {
    r#"{
      "tableName": "notes",
      "createSql": "CREATE TABLE IF NOT EXISTS `${TABLE_NAME}` (`id` INTEGER NOT NULL, `user_id` INTEGER NOT NULL, PRIMARY KEY(`id`), FOREIGN KEY(`user_id`) REFERENCES `users`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE)",
      "fields": [
        { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
        { "fieldPath": "userId", "columnName": "user_id", "affinity": "INTEGER", "notNull": true }
      ],
      "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
      "indices": [
        { "name": "index_notes_user_id", "unique": false, "columnNames": ["user_id"], "orders": [], "createSql": "CREATE INDEX IF NOT EXISTS `index_notes_user_id` ON `${TABLE_NAME}` (`user_id`)" }
      ],
      "foreignKeys": [
        { "table": "users", "onDelete": "CASCADE", "onUpdate": "NO ACTION", "columns": ["user_id"], "referencedColumns": ["id"] }
      ]
    }"#
}

fn room_schema_v1_clean() -> String {
    let entities = format!(
        "{},{}",
        room_users_entity("", ""),
        room_notes_entity_indexed_fk()
    );
    room_schema_json(1, "11111111111111111111111111111111", &entities)
}

fn room_schema_v2_safe_additive() -> String {
    let entities = format!(
        "{},{}",
        room_users_entity(
            r#", { "fieldPath": "bio", "columnName": "bio", "affinity": "TEXT", "notNull": false }"#,
            ", `bio` TEXT"
        ),
        room_notes_entity_indexed_fk()
    );
    room_schema_json(2, "22222222222222222222222222222222", &entities)
}

fn room_schema_v1_risky_base() -> String {
    let entities = format!(
        r#"{},
    {{
      "tableName": "sessions",
      "createSql": "CREATE TABLE IF NOT EXISTS `${{TABLE_NAME}}` (`id` INTEGER NOT NULL, `token` TEXT NOT NULL, PRIMARY KEY(`id`))",
      "fields": [
        {{ "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true }},
        {{ "fieldPath": "token", "columnName": "token", "affinity": "TEXT", "notNull": true }}
      ],
      "primaryKey": {{ "autoGenerate": false, "columnNames": ["id"] }},
      "indices": [],
      "foreignKeys": []
    }},
    {{
      "tableName": "logs",
      "createSql": "CREATE TABLE IF NOT EXISTS `${{TABLE_NAME}}` (`user_id` INTEGER NOT NULL, FOREIGN KEY(`user_id`) REFERENCES `users`(`id`) ON UPDATE NO ACTION ON DELETE NO ACTION)",
      "fields": [
        {{ "fieldPath": "userId", "columnName": "user_id", "affinity": "INTEGER", "notNull": true }}
      ],
      "primaryKey": {{ "autoGenerate": false, "columnNames": [] }},
      "indices": [],
      "foreignKeys": [
        {{ "table": "users", "onDelete": "NO ACTION", "onUpdate": "NO ACTION", "columns": ["user_id"], "referencedColumns": ["id"] }}
      ]
    }}"#,
        room_users_entity("", "")
    );
    room_schema_json(1, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &entities)
}

fn room_schema_v2_destructive() -> String {
    let entities = r#"{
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
      "tableName": "logs",
      "createSql": "CREATE TABLE IF NOT EXISTS `${TABLE_NAME}` (`user_id` INTEGER NOT NULL, FOREIGN KEY(`user_id`) REFERENCES `users`(`id`) ON UPDATE NO ACTION ON DELETE NO ACTION)",
      "fields": [
        { "fieldPath": "userId", "columnName": "user_id", "affinity": "INTEGER", "notNull": true }
      ],
      "primaryKey": { "autoGenerate": false, "columnNames": [] },
      "indices": [],
      "foreignKeys": [
        { "table": "users", "onDelete": "NO ACTION", "onUpdate": "NO ACTION", "columns": ["user_id"], "referencedColumns": ["id"] }
      ]
    }"#;
    room_schema_json(2, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", entities)
}

// ============================================================================
// Slice 1: All 6 Pack Definitions, Strict Check, Exact Graph & DI Topology
// ============================================================================

#[test]
fn pack_all_six_definitions_clean_repo_cli_e2e() {
    let Some(proj_bin) = find_projections_bin() else {
        eprintln!("SKIP: projections CLI not found (set PROJECTIONS_BIN or add to PATH)");
        return;
    };

    let repo = TempDir::new("pack-clean");
    let docs = TempDir::new("pack-clean-docs");
    install_all_pack_definitions(&repo);

    // Base commit (HEAD~1)
    repo.write(
        "settings.gradle.kts",
        "rootProject.name = \"SampleApp\"\ninclude(\":app\", \":core:model\", \":core:data\", \":feature:home\")\n",
    );
    repo.write(
        "app/build.gradle.kts",
        "plugins { id(\"com.android.application\") }\ndependencies {\n    implementation(project(\":feature:home\"))\n    implementation(project(\":core:data\"))\n}\n",
    );
    repo.write(
        "core/model/build.gradle.kts",
        "plugins { id(\"java-library\") }\n",
    );
    repo.write(
        "core/data/build.gradle.kts",
        "plugins { id(\"com.android.library\") }\nroom { schemaDirectory(\"$projectDir/schemas\") }\ndependencies {\n    implementation(project(\":core:model\"))\n}\n",
    );
    repo.write(
        "feature/home/build.gradle.kts",
        "plugins { id(\"com.android.library\") }\ndependencies {\n    implementation(project(\":core:data\"))\n    implementation(project(\":core:model\"))\n}\n",
    );
    repo.write(
        "core/data/schemas/com.example.AppDatabase/1.json",
        &room_schema_v1_clean(),
    );
    repo.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application android:name=".SampleApp">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service android:name=".InternalService" android:exported="false" />
    </application>
</manifest>
"#,
    );
    repo.write(
        "app/src/main/kotlin/com/example/Di.kt",
        r#"package com.example

import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

interface Config
class ConfigImpl : Config
interface Repo
class RepoImpl(private val config: Config) : Repo

@Module
@InstallIn(SingletonComponent::class)
object DataModule {
    @Provides
    fun provideConfig(): Config = ConfigImpl()

    @Provides
    fun provideRepo(config: Config): Repo = RepoImpl(config)
}
"#,
    );

    init_git_repo(repo.path());
    git_commit_all(repo.path(), "base");

    // PR commit (HEAD): safe additive Room v2 + permissioned exported service
    repo.write(
        "core/data/schemas/com.example.AppDatabase/2.json",
        &room_schema_v2_safe_additive(),
    );
    repo.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <permission android:name="com.example.PERM_INTERNAL" android:protectionLevel="signature" />
    <application android:name=".SampleApp">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service android:name=".InternalService" android:exported="false" />
        <service android:name=".HelperService" android:exported="true" android:permission="com.example.PERM_INTERNAL" />
    </application>
</manifest>
"#,
    );
    git_commit_all(repo.path(), "safe additive room v2 and guarded service");

    // 1. `projections list --json`: 0 invalid definitions, exact 6 pack IDs.
    let list_out = run_projections(&proj_bin, repo.path(), ["list", "--json"]);
    assert!(
        list_out.status.success(),
        "projections list failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json: Value = serde_json::from_slice(&list_out.stdout).expect("list JSON");
    assert_eq!(list_json["format"], "projections.list");
    assert_eq!(list_json["invalid"], json!([]));
    let listed_ids: Vec<&str> = list_json["projections"]
        .as_array()
        .expect("projections array")
        .iter()
        .map(|p| p["id"].as_str().expect("id"))
        .collect();
    assert_eq!(listed_ids.len(), 6, "expected no duplicate IDs: {listed_ids:?}");
    let listed_set: BTreeSet<&str> = listed_ids.into_iter().collect();
    assert_eq!(listed_set, PACK_IDS.into_iter().collect());

    // 2. `projections check --trust --no-render --strict-determinism --json`:
    //    Verify each required step explicitly passes (not just aggregate ok != fail).
    let check_out = run_projections(
        &proj_bin,
        repo.path(),
        [
            "check",
            "--trust",
            "--no-render",
            "--strict-determinism",
            "--json",
        ],
    );
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    let check_stderr = String::from_utf8_lossy(&check_out.stderr);
    let check_json: Value = serde_json::from_slice(&check_out.stdout).unwrap_or_else(|e| {
        panic!(
            "projections check returned non-JSON (status {:?}): {e}\nstdout: {check_stdout}\nstderr: {check_stderr}",
            check_out.status.code()
        )
    });
    assert!(
        check_out.status.success() && check_json["ok"] == true,
        "projections check failed (status {:?})\njson: {}\nstderr: {check_stderr}",
        check_out.status.code(),
        serde_json::to_string_pretty(&check_json).unwrap()
    );
    let check_projs = check_json["projections"].as_array().expect("projections");
    assert_eq!(check_projs.len(), 6, "expected exact 6 checked projections");
    let checked_ids: BTreeSet<&str> = check_projs
        .iter()
        .map(|p| p["id"].as_str().expect("id"))
        .collect();
    assert_eq!(checked_ids, PACK_IDS.into_iter().collect());
    for proj in check_projs {
        let pid = proj["id"].as_str().unwrap();
        assert_eq!(proj["ok"], true, "check failed for {pid}: {proj}");
        let steps = proj["steps"].as_array().expect("steps");
        for req_step in ["definition", "extract", "determinism", "compare", "own-files"] {
            let matching: Vec<&Value> = steps.iter().filter(|s| s["id"] == req_step).collect();
            assert_eq!(
                matching.len(),
                1,
                "projection {pid} expected exactly 1 step {req_step:?}, got: {steps:?}"
            );
            assert_eq!(
                matching[0]["status"], "pass",
                "projection {pid} step {req_step:?} did not pass: {}",
                matching[0]
            );
        }
    }

    // 3. `projections show -p <id> --trust --json` + `projections validate` for all 6 IDs.
    let mut strict_modules_ext = None;
    let mut expl_modules_ext = None;
    for id in PACK_IDS {
        let show_out = run_projections(
            &proj_bin,
            repo.path(),
            ["show", "-p", id, "--trust", "--json"],
        );
        assert!(
            show_out.status.success(),
            "projections show -p {id} failed (status {:?})\nstdout: {}\nstderr: {}",
            show_out.status.code(),
            String::from_utf8_lossy(&show_out.stdout),
            String::from_utf8_lossy(&show_out.stderr)
        );
        let doc_path = docs.path().join(format!("show-{id}.json"));
        fs::write(&doc_path, &show_out.stdout).expect("write show doc");
        validate_with_projections(&proj_bin, repo.path(), &doc_path, None);

        let doc: Value = serde_json::from_slice(&show_out.stdout).expect("show doc JSON");
        assert_eq!(doc["format"], "projections.extraction");
        assert_eq!(doc["projection"]["id"], id);
        let ext = &doc["extraction"];
        assert_valid_extraction_envelope(ext);

        match id {
            "android-gradle-modules" => {
                assert_eq!(ext["schema"], "graph/v0");
                assert_eq!(ext["metadata"]["completeness"], "strict");
                assert_eq!(ext["metadata"]["coverage"], "complete-static");
                let expected_edges: BTreeMap<(String, String, String, String), usize> = [
                    (":app", "depends-on", ":feature:home", "implementation"),
                    (":app", "depends-on", ":core:data", "implementation"),
                    (":core:data", "depends-on", ":core:model", "implementation"),
                    (":feature:home", "depends-on", ":core:data", "implementation"),
                    (":feature:home", "depends-on", ":core:model", "implementation"),
                ]
                .into_iter()
                .map(|(f, k, t, s)| ((f.into(), k.into(), t.into(), s.into()), 1))
                .collect();
                assert_eq!(gradle_edge_multiset(ext), expected_edges);
                strict_modules_ext = Some(ext.clone());
            }
            "android-gradle-modules-exploration" => {
                assert_eq!(ext["schema"], "graph/v0");
                assert_eq!(ext["metadata"]["completeness"], "exploration");
                assert_eq!(ext["metadata"]["coverage"], "complete-static");
                expl_modules_ext = Some(ext.clone());
            }
            "android-room-schema" => {
                assert_eq!(ext["schema"], "database/v0");
                assert_eq!(ext["metadata"]["databases"][0]["version"], 2);
                let table_labels: BTreeMap<&str, &str> = ext["entities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|e| e["kind"] == "table")
                    .map(|e| (e["id"].as_str().unwrap(), e["label"].as_str().unwrap()))
                    .collect();
                let tables: BTreeSet<&str> = table_labels.values().copied().collect();
                assert_eq!(tables, ["notes", "users"].into_iter().collect());
                let bio = ext["entities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| {
                        e["kind"] == "column"
                            && e["label"] == "bio"
                            && e["data"]["table"]
                                .as_str()
                                .and_then(|tid| table_labels.get(tid).copied())
                                == Some("users")
                    })
                    .expect("expected users.bio column");
                assert_eq!(bio["data"]["type"], "TEXT");
                assert_eq!(bio["data"]["nullable"], true);
                let fk = ext["entities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["kind"] == "constraint" && e["data"]["type"] == "foreign-key")
                    .expect("expected FK constraint");
                assert_eq!(fk["data"]["hasSupportingIndex"], true);
            }
            "android-manifest" => {
                assert_eq!(ext["schema"], "graph/v0");
                let helper = ext["entities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["kind"] == "android-component" && e["label"].as_str().is_some_and(|l| l.ends_with(".HelperService")))
                    .expect("expected HelperService");
                assert_eq!(helper["data"]["exported"], true);
                assert_eq!(helper["data"]["permission"], "com.example.PERM_INTERNAL");
                let perm = ext["entities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|e| e["kind"] == "android-permission" && e["label"] == "com.example.PERM_INTERNAL")
                    .expect("expected declared PERM_INTERNAL");
                assert_eq!(perm["data"]["declared"], true);
            }
            "android-di" => {
                assert_eq!(ext["schema"], "architecture/v0");
                assert_eq!(ext["vocabularies"], json!(["dependency-injection/v0"]));
                assert_eq!(ext["metadata"]["unresolved"], json!([]));

                let entities = ext["entities"].as_array().unwrap();
                let rels = ext["relationships"].as_array().unwrap();
                let by_id: BTreeMap<&str, &Value> = entities
                    .iter()
                    .map(|e| (e["id"].as_str().unwrap(), e))
                    .collect();

                let services: Vec<&Value> = entities.iter().filter(|e| e["kind"] == "service").collect();
                let regs: Vec<&Value> = entities.iter().filter(|e| e["kind"] == "registration").collect();
                let impls: Vec<&Value> = entities.iter().filter(|e| e["kind"] == "implementation").collect();
                assert_eq!(services.len(), 2, "expected Config and Repo services: {services:?}");
                assert_eq!(regs.len(), 2, "expected 2 registrations: {regs:?}");
                assert_eq!(impls.len(), 2, "expected 2 implementations: {impls:?}");
                assert!(
                    !entities.iter().any(|e| e["kind"] == "provider_method"),
                    "must not fabricate provider_method entity kind: {entities:?}"
                );
                for imp in &impls {
                    assert_ne!(
                        imp["data"].get("type").and_then(Value::as_str),
                        Some("provider_method"),
                        "must not fabricate implementation.data.type == provider_method: {imp}"
                    );
                }
                for r in &regs {
                    assert_eq!(r["data"]["registrationKind"], "factory");
                    assert!(
                        r["evidence"]
                            .as_array()
                            .is_some_and(|ev| ev.iter().any(|x| x["source"].as_str().is_some_and(|s| s.ends_with("Di.kt")))),
                        "expected Di.kt evidence on registration: {r}"
                    );
                }

                // Verify complete 5-edge topology:
                // Config --registration--> regC --implements--> implC
                // Repo   --registration--> regR --implements--> implR --dependsOn--> Config
                let repo_svc = services.iter().find(|s| s["label"].as_str().is_some_and(|l| l.contains("Repo"))).expect("Repo service");
                let config_svc = services.iter().find(|s| s["label"].as_str().is_some_and(|l| l.contains("Config"))).expect("Config service");
                assert_eq!(rels.len(), 5, "expected exact 5 DI relationships: {rels:?}");

                let cfg_reg_edge = rels
                    .iter()
                    .find(|r| r["kind"] == "registration" && r["from"] == config_svc["id"])
                    .expect("Config --registration--> regC");
                let cfg_reg_id = cfg_reg_edge["to"].as_str().unwrap();
                assert_eq!(by_id[cfg_reg_id]["kind"], "registration");
                let cfg_impl_edge = rels
                    .iter()
                    .find(|r| r["kind"] == "implements" && r["from"] == cfg_reg_id)
                    .expect("regC --implements--> implC");
                assert_eq!(by_id[cfg_impl_edge["to"].as_str().unwrap()]["kind"], "implementation");

                let reg_edge = rels
                    .iter()
                    .find(|r| r["kind"] == "registration" && r["from"] == repo_svc["id"])
                    .expect("Repo --registration--> regR");
                let reg_id = reg_edge["to"].as_str().unwrap();
                assert_eq!(by_id[reg_id]["kind"], "registration");
                let impl_edge = rels
                    .iter()
                    .find(|r| r["kind"] == "implements" && r["from"] == reg_id)
                    .expect("regR --implements--> implR");
                let impl_id = impl_edge["to"].as_str().unwrap();
                assert_eq!(by_id[impl_id]["kind"], "implementation");
                let dep_edges: Vec<&Value> = rels.iter().filter(|r| r["kind"] == "dependsOn").collect();
                assert_eq!(dep_edges.len(), 1, "expected exactly 1 dependsOn edge: {dep_edges:?}");
                assert_eq!(dep_edges[0]["from"], impl_id, "dependsOn must originate from implementation, never registration");
                assert_eq!(dep_edges[0]["to"], config_svc["id"]);
            }
            "android-di-discovery" => {
                assert_eq!(ext["schema"], "graph/v0");
                let kinds: BTreeSet<&str> = ext["entities"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|e| e["kind"].as_str())
                    .collect();
                assert!(
                    kinds.contains("di_registration") && kinds.contains("di_service"),
                    "expected DI discovery entities, got kinds {kinds:?}"
                );
            }
            _ => unreachable!(),
        }
    }

    // Strict and exploration semantic graphs must match identically on a clean fixture.
    let s_ext = strict_modules_ext.unwrap();
    let e_ext = expl_modules_ext.unwrap();
    assert_eq!(s_ext["entities"], e_ext["entities"]);
    assert_eq!(s_ext["relationships"], e_ext["relationships"]);

    // 4. `projections enforce` passes with exit 0 and exact rule sets on clean repo.
    for (id, rules) in [
        ("android-gradle-modules", GRADLE_RULE_IDS.as_slice()),
        ("android-room-schema", ROOM_RULE_IDS.as_slice()),
        ("android-manifest", MANIFEST_RULE_IDS.as_slice()),
    ] {
        let enf_out = run_projections(&proj_bin, repo.path(), ["enforce", "-p", id, "--trust", "--json"]);
        assert_enforce_matrix(&enf_out, 0, "pass", rules, &BTreeMap::new());
    }

    // 5. Safe Room comparison: verify exact added `users.bio` column + empty risk set.
    let room_cmp_out = run_projections(
        &proj_bin,
        repo.path(),
        [
            "compare",
            "HEAD~1..HEAD",
            "-p",
            "android-room-schema",
            "--definition-revision",
            "working-tree",
            "--trust",
            "--json",
        ],
    );
    assert!(room_cmp_out.status.success());
    let room_cmp_path = docs.path().join("compare-room-safe.json");
    fs::write(&room_cmp_path, &room_cmp_out.stdout).expect("write room cmp");
    validate_with_projections(
        &proj_bin,
        repo.path(),
        &room_cmp_path,
        Some(&repo.path().join(".projections/android-room-schema/comparator.yaml")),
    );
    let room_cmp: Value = serde_json::from_slice(&room_cmp_out.stdout).expect("room cmp JSON");
    assert_eq!(room_cmp["format"], "projections.comparison");
    assert_eq!(room_cmp["version"], 0);
    assert_is_sha256_digest(room_cmp["comparator"]["digest"].as_str(), "comparator.digest");
    assert!(strict_string_id_set(
        &room_cmp["comparison"]["metadata"]["potentialDataLossChangeIds"],
        "potentialDataLossChangeIds"
    )
    .is_empty());
    let bio_added = room_cmp["comparison"]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| {
            c["collection"] == "entities"
                && c["status"] == "added"
                && c["after"].as_array().is_some_and(|a| {
                    a.iter().any(|v| {
                        v.as_str()
                            .is_some_and(|s| s.contains("users") && s.ends_with("/bio"))
                    })
                })
        });
    assert!(bio_added, "safe Room compare must detect added users.bio column");
    assert!(
        !room_cmp["before"]["extraction"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "column" && e["label"] == "bio")
    );
    assert!(
        room_cmp["after"]["extraction"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "column" && e["label"] == "bio" && e["data"]["nullable"] == true)
    );

    // 6. Safe Manifest comparison: verify exact added `.HelperService` + empty risk set.
    let man_cmp_out = run_projections(
        &proj_bin,
        repo.path(),
        [
            "compare",
            "HEAD~1..HEAD",
            "-p",
            "android-manifest",
            "--definition-revision",
            "working-tree",
            "--trust",
            "--json",
        ],
    );
    assert!(man_cmp_out.status.success());
    let man_cmp_path = docs.path().join("compare-manifest-safe.json");
    fs::write(&man_cmp_path, &man_cmp_out.stdout).expect("write man cmp");
    validate_with_projections(
        &proj_bin,
        repo.path(),
        &man_cmp_path,
        Some(&repo.path().join(".projections/android-manifest/comparator.yaml")),
    );
    let man_cmp: Value = serde_json::from_slice(&man_cmp_out.stdout).expect("man cmp JSON");
    assert_is_sha256_digest(man_cmp["comparator"]["digest"].as_str(), "comparator.digest");
    assert!(strict_string_id_set(
        &man_cmp["comparison"]["metadata"]["potentialExternalExposureChangeIds"],
        "potentialExternalExposureChangeIds"
    )
    .is_empty());
    let helper_added = man_cmp["comparison"]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| {
            c["collection"] == "entities"
                && c["status"] == "added"
                && c["after"].as_array().is_some_and(|a| {
                    a.iter()
                        .any(|v| v.as_str().is_some_and(|s| s.contains("HelperService")))
                })
        });
    assert!(helper_added, "safe Manifest compare must detect added HelperService");

    // 7. Identity comparison HEAD..HEAD: zero non-unchanged changes & empty risk metadata.
    let id_cmp_out = run_projections(
        &proj_bin,
        repo.path(),
        ["compare", "HEAD..HEAD", "-p", "android-room-schema", "--trust", "--json"],
    );
    assert!(id_cmp_out.status.success());
    let id_cmp: Value = serde_json::from_slice(&id_cmp_out.stdout).unwrap();
    let changed: Vec<&Value> = id_cmp["comparison"]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] != "unchanged")
        .collect();
    assert!(changed.is_empty(), "HEAD..HEAD must have 0 changed items: {changed:?}");
    assert!(strict_string_id_set(
        &id_cmp["comparison"]["metadata"]["potentialDataLossChangeIds"],
        "potentialDataLossChangeIds"
    )
    .is_empty());

    // 8. Negative controls on `projections validate --comparator`: corrupted documents must be rejected!
    let valid_cmp: Value = serde_json::from_slice(&fs::read(&room_cmp_path).unwrap()).unwrap();
    let comp_file = repo.path().join(".projections/android-room-schema/comparator.yaml");

    let mut missing_cmp = valid_cmp.clone();
    missing_cmp.as_object_mut().unwrap().remove("comparison");
    let mut bad_ver = valid_cmp.clone();
    bad_ver["version"] = json!(99);
    let mut bad_step_ref = valid_cmp.clone();
    bad_step_ref["comparison"]["steps"] = json!([{ "changes": ["nonexistent-id"], "kind": "add", "summary": "bogus" }]);
    let mut bad_digest = valid_cmp.clone();
    bad_digest["after"]["digest"] = json!("0000000000000000000000000000000000000000000000000000000000000000");
    let mut tampered_risk = valid_cmp.clone();
    tampered_risk["comparison"]["metadata"]["potentialDataLossChangeIds"] = json!(["tampered-id"]);

    for (label, mutated, comparator, expected_err_substr) in [
        ("missing-comparison", missing_cmp, Some(comp_file.as_path()), "comparison"),
        ("bad-version", bad_ver, Some(comp_file.as_path()), "version"),
        ("bad-step-ref", bad_step_ref, Some(comp_file.as_path()), "comparator"),
        ("bad-digest", bad_digest, Some(comp_file.as_path()), "digest"),
        ("tampered-risk-meta", tampered_risk, Some(comp_file.as_path()), "comparator"),
        (
            "wrong-comparator",
            valid_cmp.clone(),
            Some(repo.path().join(".projections/android-manifest/comparator.yaml").as_path()),
            "comparator",
        ),
    ] {
        let p = docs.path().join(format!("neg-{label}.json"));
        fs::write(&p, serde_json::to_vec(&mutated).unwrap()).unwrap();
        let out = validate_with_projections_raw(&proj_bin, repo.path(), &p, comparator);
        assert!(
            !out.status.success(),
            "projections validate must reject corrupted document {label}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .to_ascii_lowercase();
        assert!(
            !combined.contains("no such file or directory")
                && !combined.contains("usage:")
                && combined.contains(&expected_err_substr.to_ascii_lowercase()),
            "validate negative control {label} failed for unexpected reason (wanted {expected_err_substr:?}):\n{combined}"
        );
    }

    assert_git_clean(repo.path());
}

#[test]
fn gradle_isolated_rule_matrix_enforce_cli_e2e() {
    let Some(proj_bin) = find_projections_bin() else {
        eprintln!("SKIP: projections CLI not found");
        return;
    };

    type RuleViolationSpec<'a> = (&'a str, (&'a str, &'a str, u64));
    type GradleCase<'a> = (
        &'a str,
        &'a str,
        Vec<(&'a str, &'a str)>,
        i32,
        &'a str,
        Vec<RuleViolationSpec<'a>>,
    );
    let cases: Vec<GradleCase<'_>> = vec![
        (
            "transitive-only",
            "include(\":core:a\", \":shared\", \":feature:b\")\n",
            vec![
                ("core/a/build.gradle.kts", "plugins { id(\"java-library\") }\ndependencies { implementation(project(\":shared\")) }\n"),
                ("shared/build.gradle.kts", "plugins { id(\"java-library\") }\ndependencies { implementation(project(\":feature:b\")) }\n"),
                ("feature/b/build.gradle.kts", "plugins { id(\"java-library\") }\n"),
            ],
            0,
            "warn",
            vec![("core-never-depends-on-feature", ("violation", "warn", 1))],
        ),
        (
            "direct-and-transitive",
            "include(\":core:a\", \":feature:b\")\n",
            vec![
                ("core/a/build.gradle.kts", "plugins { id(\"java-library\") }\ndependencies { implementation(project(\":feature:b\")) }\n"),
                ("feature/b/build.gradle.kts", "plugins { id(\"java-library\") }\n"),
            ],
            1,
            "fail",
            vec![
                ("core-never-depends-on-feature", ("violation", "warn", 1)),
                ("core-never-directly-depends-on-feature", ("violation", "fail", 1)),
            ],
        ),
        (
            "cycle-only",
            "include(\":a\", \":b\")\n",
            vec![
                ("a/build.gradle.kts", "plugins { id(\"java-library\") }\ndependencies { implementation(project(\":b\")) }\n"),
                ("b/build.gradle.kts", "plugins { id(\"java-library\") }\ndependencies { implementation(project(\":a\")) }\n"),
            ],
            1,
            "fail",
            vec![("no-module-cycles", ("violation", "fail", 1))],
        ),
        (
            "feature-api-only",
            "include(\":feature:a\", \":shared\")\n",
            vec![
                ("feature/a/build.gradle.kts", "plugins { id(\"java-library\") }\ndependencies { api(project(\":shared\")) }\n"),
                ("shared/build.gradle.kts", "plugins { id(\"java-library\") }\n"),
            ],
            0,
            "warn",
            vec![("no-feature-api-project-dependencies", ("violation", "warn", 1))],
        ),
        (
            "feature-impl-clean",
            "include(\":feature:a\", \":shared\")\n",
            vec![
                ("feature/a/build.gradle.kts", "plugins { id(\"java-library\") }\ndependencies { implementation(project(\":shared\")) }\n"),
                ("shared/build.gradle.kts", "plugins { id(\"java-library\") }\n"),
            ],
            0,
            "pass",
            vec![],
        ),
        (
            "selector-boundary-corex-featurex",
            "include(\":corex\", \":featurex\")\n",
            vec![
                ("corex/build.gradle.kts", "plugins { id(\"java-library\") }\ndependencies { implementation(project(\":featurex\")) }\n"),
                ("featurex/build.gradle.kts", "plugins { id(\"java-library\") }\n"),
            ],
            0,
            "pass",
            vec![],
        ),
    ];

    for (name, settings, files, exp_exit, exp_agg, violations) in cases {
        let repo = TempDir::new(&format!("gradle-rule-{name}"));
        install_gradle_pack(&repo);
        repo.write("settings.gradle.kts", settings);
        for (p, body) in files {
            repo.write(p, body);
        }
        init_git_repo(repo.path());
        git_commit_all(repo.path(), name);

        let enf_out = run_projections(
            &proj_bin,
            repo.path(),
            ["enforce", "-p", "android-gradle-modules", "--trust", "--json"],
        );
        let expected: BTreeMap<&str, (&str, &str, u64)> = violations.into_iter().collect();
        assert_enforce_matrix(&enf_out, exp_exit, exp_agg, &GRADLE_RULE_IDS, &expected);
    }
}

// ============================================================================
// Slice 2: Room/Manifest Enforce, Exact Risk Sets, Comparator Matrices & FK Traps
// ============================================================================

#[test]
fn room_and_manifest_violations_exact_risk_and_fk_matrix_cli_e2e() {
    let Some(proj_bin) = find_projections_bin() else {
        eprintln!("SKIP: projections CLI not found");
        return;
    };

    let repo = TempDir::new("pack-violations");
    let docs = TempDir::new("pack-violations-docs");
    install_room_pack(&repo);
    install_manifest_pack(&repo);

    repo.write(
        "settings.gradle.kts",
        "include(\":app\", \":core:data\")\n",
    );
    repo.write(
        "app/build.gradle.kts",
        "plugins { id(\"com.android.application\") }\n",
    );
    repo.write(
        "core/data/build.gradle.kts",
        "plugins { id(\"com.android.library\") }\nroom { schemaDirectory(\"$projectDir/schemas\") }\n",
    );
    repo.write(
        "core/data/schemas/com.example.AppDatabase/1.json",
        &room_schema_v1_risky_base(),
    );
    repo.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application>
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service android:name=".SyncService" android:exported="false" />
    </application>
</manifest>
"#,
    );
    init_git_repo(repo.path());
    git_commit_all(repo.path(), "base");

    repo.write(
        "core/data/schemas/com.example.AppDatabase/2.json",
        &room_schema_v2_destructive(),
    );
    repo.write(
        "app/src/main/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
    <application>
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service android:name=".SyncService" android:exported="false" />
        <receiver android:name=".ExportedReceiver" android:exported="true" />
        <activity android:name=".AmbiguousActivity" android:exported="${dynamicFlag}" />
    </application>
</manifest>
"#,
    );
    git_commit_all(repo.path(), "destructive room and risky manifest");

    // Room advisory enforce exits 0 with aggregate `warn` and exact 1+1 violations.
    let r_enf_out = run_projections(
        &proj_bin,
        repo.path(),
        ["enforce", "-p", "android-room-schema", "--trust", "--json"],
    );
    let r_exp: BTreeMap<&str, (&str, &str, u64)> = [
        ("tables-have-primary-key", ("violation", "warn", 1)),
        ("foreign-keys-have-index", ("violation", "warn", 1)),
    ]
    .into_iter()
    .collect();
    let r_enf = assert_enforce_matrix(&r_enf_out, 0, "warn", &ROOM_RULE_IDS, &r_exp);
    let pk_viol = r_enf["projections"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"] == "tables-have-primary-key")
        .unwrap()["violations"][0]
        .to_string();
    assert!(pk_viol.contains("logs"), "PK violation should name logs: {pk_viol}");

    // Manifest advisory enforce exits 0 with aggregate `warn` and exact 1+1 violations.
    let m_enf_out = run_projections(
        &proj_bin,
        repo.path(),
        ["enforce", "-p", "android-manifest", "--trust", "--json"],
    );
    let m_exp: BTreeMap<&str, (&str, &str, u64)> = [
        ("exported-component-review", ("violation", "warn", 1)),
        ("no-unresolved-exported-state", ("violation", "warn", 1)),
    ]
    .into_iter()
    .collect();
    let m_enf = assert_enforce_matrix(&m_enf_out, 0, "warn", &MANIFEST_RULE_IDS, &m_exp);
    let exp_viol = m_enf["projections"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"] == "exported-component-review")
        .unwrap()["violations"][0]
        .to_string();
    assert!(
        exp_viol.contains("ExportedReceiver"),
        "exported violation should name ExportedReceiver: {exp_viol}"
    );
    let unres_viol = m_enf["projections"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"] == "no-unresolved-exported-state")
        .unwrap()["violations"][0]
        .to_string();
    assert!(
        unres_viol.contains("AmbiguousActivity"),
        "unresolved violation should name AmbiguousActivity: {unres_viol}"
    );

    // Destructive Room compare: EXACT 4 risky removed entity IDs (no duplicates, no false positives).
    let r_cmp_out = run_projections(
        &proj_bin,
        repo.path(),
        [
            "compare",
            "HEAD~1..HEAD",
            "-p",
            "android-room-schema",
            "--definition-revision",
            "working-tree",
            "--trust",
            "--json",
        ],
    );
    assert!(r_cmp_out.status.success());
    let r_cmp_path = docs.path().join("cmp-room-destructive.json");
    fs::write(&r_cmp_path, &r_cmp_out.stdout).unwrap();
    validate_with_projections(
        &proj_bin,
        repo.path(),
        &r_cmp_path,
        Some(&repo.path().join(".projections/android-room-schema/comparator.yaml")),
    );
    let r_cmp: Value = serde_json::from_slice(&r_cmp_out.stdout).unwrap();
    let r_risk = strict_string_id_set(
        &r_cmp["comparison"]["metadata"]["potentialDataLossChangeIds"],
        "potentialDataLossChangeIds",
    );
    let before_entities: BTreeMap<&str, &Value> = r_cmp["before"]["extraction"]["entities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["id"].as_str().unwrap(), e))
        .collect();
    let before_table_labels: BTreeMap<&str, &str> = before_entities
        .values()
        .filter(|e| e["kind"] == "table")
        .map(|e| (e["id"].as_str().unwrap(), e["label"].as_str().unwrap()))
        .collect();
    let expected_removed_entities: BTreeSet<String> = before_entities
        .iter()
        .filter(|(_, e)| {
            let tlabel = e["data"]["table"]
                .as_str()
                .and_then(|tid| before_table_labels.get(tid).copied());
            (e["kind"] == "table" && e["label"] == "sessions")
                || (e["kind"] == "column"
                    && ((tlabel == Some("sessions")
                        && (e["label"] == "id" || e["label"] == "token"))
                        || (tlabel == Some("users") && e["label"] == "email")))
        })
        .map(|(id, _)| (*id).to_string())
        .collect();
    assert_eq!(expected_removed_entities.len(), 4);
    let actual_removed_from_changes: BTreeSet<String> = r_cmp["comparison"]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c["id"].as_str().is_some_and(|id| r_risk.contains(id))
                && c["collection"] == "entities"
                && c["status"] == "removed"
        })
        .flat_map(|c| c["before"].as_array().unwrap().iter().filter_map(Value::as_str))
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        actual_removed_from_changes, expected_removed_entities,
        "Room risk changes[].before must match EXACT removed tables/columns with zero false positives"
    );
    assert_eq!(
        r_risk.len(),
        4,
        "Room risk metadata must have exact 4 change IDs: {r_risk:?}"
    );
    let leading_step = &r_cmp["comparison"]["steps"][0];
    assert_eq!(leading_step["kind"], "remove");
    assert_eq!(
        strict_string_id_set(&leading_step["changes"], "leading step changes"),
        r_risk
    );

    // Risky Manifest compare: EXACT 1 risky change (`ExportedReceiver`).
    let m_cmp_out = run_projections(
        &proj_bin,
        repo.path(),
        [
            "compare",
            "HEAD~1..HEAD",
            "-p",
            "android-manifest",
            "--definition-revision",
            "working-tree",
            "--trust",
            "--json",
        ],
    );
    assert!(m_cmp_out.status.success());
    let m_cmp_path = docs.path().join("cmp-manifest-risky.json");
    fs::write(&m_cmp_path, &m_cmp_out.stdout).unwrap();
    validate_with_projections(
        &proj_bin,
        repo.path(),
        &m_cmp_path,
        Some(&repo.path().join(".projections/android-manifest/comparator.yaml")),
    );
    let m_cmp: Value = serde_json::from_slice(&m_cmp_out.stdout).unwrap();
    let m_risk = strict_string_id_set(
        &m_cmp["comparison"]["metadata"]["potentialExternalExposureChangeIds"],
        "potentialExternalExposureChangeIds",
    );
    assert_eq!(m_risk.len(), 1, "expected only ExportedReceiver risky: {m_risk:?}");
    let only_id = m_risk.iter().next().unwrap();
    assert!(only_id.contains("ExportedReceiver"), "unexpected risky id {only_id}");
    assert_eq!(m_cmp["comparison"]["steps"][0]["kind"], "restructure");
    assert_eq!(
        strict_string_id_set(&m_cmp["comparison"]["steps"][0]["changes"], "restructure step"),
        m_risk
    );

    // Composite FK supporting-index adversarial matrix (all 8 cases, valid PK in every case!).
    let fk_cases: Vec<(&str, &str, &str, bool)> = vec![
        (
            "exact-prefix",
            r#"["id"]"#,
            r#"[{"name":"i1","unique":false,"columnNames":["tenant_id","user_id"],"orders":[],"createSql":"CREATE INDEX i1 ON t(tenant_id,user_id)"}]"#,
            true,
        ),
        (
            "longer-prefix",
            r#"["id"]"#,
            r#"[{"name":"i1","unique":false,"columnNames":["tenant_id","user_id","created_at"],"orders":[],"createSql":"CREATE INDEX i1 ON t(tenant_id,user_id,created_at)"}]"#,
            true,
        ),
        (
            "reversed-order",
            r#"["id"]"#,
            r#"[{"name":"i1","unique":false,"columnNames":["user_id","tenant_id"],"orders":[],"createSql":"CREATE INDEX i1 ON t(user_id,tenant_id)"}]"#,
            false,
        ),
        (
            "non-leading-prefix",
            r#"["id"]"#,
            r#"[{"name":"i1","unique":false,"columnNames":["created_at","tenant_id","user_id"],"orders":[],"createSql":"CREATE INDEX i1 ON t(created_at,tenant_id,user_id)"}]"#,
            false,
        ),
        (
            "too-short-prefix",
            r#"["id"]"#,
            r#"[{"name":"i1","unique":false,"columnNames":["tenant_id"],"orders":[],"createSql":"CREATE INDEX i1 ON t(tenant_id)"}]"#,
            false,
        ),
        (
            "two-single-col-indices",
            r#"["id"]"#,
            r#"[{"name":"i1","unique":false,"columnNames":["tenant_id"],"orders":[],"createSql":"CREATE INDEX i1 ON t(tenant_id)"},{"name":"i2","unique":false,"columnNames":["user_id"],"orders":[],"createSql":"CREATE INDEX i2 ON t(user_id)"}]"#,
            false,
        ),
        (
            "pk-leading-match",
            r#"["tenant_id","user_id"]"#,
            r#"[]"#,
            true,
        ),
        (
            "pk-non-leading",
            r#"["id","tenant_id","user_id"]"#,
            r#"[]"#,
            false,
        ),
    ];

    for (label, pk_cols, indices_json, expect_supported) in fk_cases {
        let fk_repo = TempDir::new(&format!("fk-{label}"));
        install_room_pack(&fk_repo);
        fk_repo.write("settings.gradle.kts", "include(\":db\")\n");
        fk_repo.write(
            "db/build.gradle.kts",
            "plugins { id(\"com.android.library\") }\nroom { schemaDirectory(\"$projectDir/schemas\") }\n",
        );
        let schema = format!(
            r#"{{
  "formatVersion": 1,
  "database": {{
    "version": 1,
    "identityHash": "1234567890abcdef1234567890abcdef",
    "entities": [
      {{
        "tableName": "parents",
        "createSql": "CREATE TABLE parents (tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(tenant_id, user_id))",
        "fields": [
          {{ "fieldPath": "tenantId", "columnName": "tenant_id", "affinity": "INTEGER", "notNull": true }},
          {{ "fieldPath": "userId", "columnName": "user_id", "affinity": "INTEGER", "notNull": true }}
        ],
        "primaryKey": {{ "autoGenerate": false, "columnNames": ["tenant_id", "user_id"] }},
        "indices": [],
        "foreignKeys": []
      }},
      {{
        "tableName": "children",
        "createSql": "CREATE TABLE children (id INTEGER NOT NULL, tenant_id INTEGER NOT NULL, user_id INTEGER NOT NULL, created_at INTEGER NOT NULL)",
        "fields": [
          {{ "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true }},
          {{ "fieldPath": "tenantId", "columnName": "tenant_id", "affinity": "INTEGER", "notNull": true }},
          {{ "fieldPath": "userId", "columnName": "user_id", "affinity": "INTEGER", "notNull": true }},
          {{ "fieldPath": "createdAt", "columnName": "created_at", "affinity": "INTEGER", "notNull": true }}
        ],
        "primaryKey": {{ "autoGenerate": false, "columnNames": {pk_cols} }},
        "indices": {indices_json},
        "foreignKeys": [
          {{ "table": "parents", "onDelete": "CASCADE", "onUpdate": "NO ACTION", "columns": ["tenant_id", "user_id"], "referencedColumns": ["tenant_id", "user_id"] }}
        ]
      }}
    ],
    "views": [],
    "setupQueries": []
  }}
}}"#
        );
        fk_repo.write("db/schemas/com.example.FkDb/1.json", &schema);
        init_git_repo(fk_repo.path());
        git_commit_all(fk_repo.path(), label);

        let show_out = run_projections(
            &proj_bin,
            fk_repo.path(),
            ["show", "-p", "android-room-schema", "--trust", "--json"],
        );
        assert!(show_out.status.success());
        let show_doc: Value = serde_json::from_slice(&show_out.stdout).unwrap();
        let fk = show_doc["extraction"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "constraint" && e["data"]["type"] == "foreign-key")
            .unwrap_or_else(|| panic!("missing FK constraint in {label}"));
        assert_eq!(
            fk["data"]["hasSupportingIndex"].as_bool(),
            Some(expect_supported),
            "FK case {label}: wrong hasSupportingIndex: {fk}"
        );

        let enf_out = run_projections(
            &proj_bin,
            fk_repo.path(),
            ["enforce", "-p", "android-room-schema", "--trust", "--json"],
        );
        let mut expected = BTreeMap::new();
        let agg = if expect_supported {
            "pass"
        } else {
            expected.insert("foreign-keys-have-index", ("violation", "warn", 1));
            "warn"
        };
        assert_enforce_matrix(&enf_out, 0, agg, &ROOM_RULE_IDS, &expected);
    }
}

#[test]
fn room_comparator_branch_matrix_cli_e2e() {
    let Some(proj_bin) = find_projections_bin() else {
        eprintln!("SKIP: projections CLI not found");
        return;
    };

    let tmp = TempDir::new("room-cmp-matrix");
    install_room_pack(&tmp);
    init_git_repo(tmp.path());
    git_commit_all(tmp.path(), "init");
    let comp = tmp.path().join(".projections/android-room-schema/comparator.yaml");

    let make_room = |sub: &str, ver: i32, hash: &str, col_type: &str, not_null: bool, extra_col: &str, idx_json: &str| -> PathBuf {
        let dir = tmp.path().join(sub);
        let schema_path = dir.join(format!("db/schemas/com.example.Db/{ver}.json"));
        fs::create_dir_all(dir.join("db")).unwrap();
        fs::write(dir.join("settings.gradle.kts"), "include(\":db\")\n").unwrap();
        fs::write(
            dir.join("db/build.gradle.kts"),
            "plugins { id(\"com.android.library\") }\nroom { schemaDirectory(\"$projectDir/schemas\") }\n",
        )
        .unwrap();
        fs::create_dir_all(schema_path.parent().unwrap()).unwrap();
        let null_sql = if not_null { " NOT NULL" } else { "" };
        let extra_sql = if extra_col.is_empty() { "" } else { ", `note` TEXT" };
        let json_body = format!(
            r#"{{
  "formatVersion": 1,
  "database": {{
    "version": {ver},
    "identityHash": "{hash}",
    "entities": [
      {{
        "tableName": "items",
        "createSql": "CREATE TABLE items (`id` INTEGER NOT NULL, `val` {col_type}{null_sql}{extra_sql}, PRIMARY KEY(`id`))",
        "fields": [
          {{ "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true }},
          {{ "fieldPath": "val", "columnName": "val", "affinity": "{col_type}", "notNull": {not_null} }}{extra_col}
        ],
        "primaryKey": {{ "autoGenerate": false, "columnNames": ["id"] }},
        "indices": {idx_json},
        "foreignKeys": []
      }}
    ],
    "views": [],
    "setupQueries": []
  }}
}}"#
        );
        fs::write(&schema_path, json_body).unwrap();
        let out_file = tmp.path().join(format!("{sub}.json"));
        let emit = run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "room-schema",
            "--repo",
            dir.to_str().unwrap(),
            "--out",
            out_file.to_str().unwrap(),
        ]);
        assert!(emit.status.success(), "emit failed for {sub}");
        out_file
    };

    let idx = r#"[{"name":"idx_val","unique":false,"columnNames":["val"],"orders":[],"createSql":"CREATE INDEX idx_val ON items(val)"}]"#;
    let extra = r#", { "fieldPath": "note", "columnName": "note", "affinity": "TEXT", "notNull": false }"#;

    type RoomColSpec<'a> = (&'a str, bool, &'a str, &'a str);
    type RoomCmpCase<'a> = (&'a str, RoomColSpec<'a>, RoomColSpec<'a>, bool, Option<&'a str>);
    let cases: Vec<RoomCmpCase<'_>> = vec![
        ("narrow-nullability", ("TEXT", false, "", "[]"), ("TEXT", true, "", "[]"), true, Some("nullable true -> false")),
        ("widen-nullability", ("TEXT", true, "", "[]"), ("TEXT", false, "", "[]"), false, None),
        ("text-to-integer", ("TEXT", true, "", "[]"), ("INTEGER", true, "", "[]"), true, Some("type changed TEXT -> INTEGER")),
        ("integer-to-text", ("INTEGER", true, "", "[]"), ("TEXT", true, "", "[]"), true, Some("type changed INTEGER -> TEXT")),
        ("add-nullable-col", ("TEXT", true, "", "[]"), ("TEXT", true, extra, "[]"), false, None),
        ("add-index", ("TEXT", true, "", "[]"), ("TEXT", true, "", idx), false, None),
        ("remove-index", ("TEXT", true, "", idx), ("TEXT", true, "", "[]"), false, None),
        ("version-only", ("TEXT", true, "", "[]"), ("TEXT", true, "", "[]"), false, None),
        // Combined mutation: nullability-first precedence, single risky modified change.
        ("narrow-and-type", ("TEXT", false, "", "[]"), ("INTEGER", true, "", "[]"), true, Some("nullable true -> false")),
    ];

    for (name, before_spec, after_spec, expect_risk, summary_substr) in cases {
        let b = make_room(&format!("{name}-b"), 1, "11111111111111111111111111111111", before_spec.0, before_spec.1, before_spec.2, before_spec.3);
        let a = make_room(&format!("{name}-a"), 2, "22222222222222222222222222222222", after_spec.0, after_spec.1, after_spec.2, after_spec.3);
        let cmp_out = run_projections(
            &proj_bin,
            tmp.path(),
            [
                "compare",
                "--before-extraction",
                b.to_str().unwrap(),
                "--after-extraction",
                a.to_str().unwrap(),
                "-p",
                "android-room-schema",
                "--comparator",
                comp.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            cmp_out.status.success(),
            "room compare matrix {name} failed: {}",
            String::from_utf8_lossy(&cmp_out.stderr)
        );
        let cmp: Value = serde_json::from_slice(&cmp_out.stdout).unwrap();
        let before_col = cmp["before"]["extraction"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "column" && e["label"] == "val")
            .expect("before items.val column");
        let after_col = cmp["after"]["extraction"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["kind"] == "column" && e["label"] == "val")
            .expect("after items.val column");
        assert_eq!(before_col["data"]["nullable"], json!(!before_spec.1));
        assert_eq!(after_col["data"]["nullable"], json!(!after_spec.1));
        assert_eq!(before_col["data"]["type"], json!(before_spec.0));
        assert_eq!(after_col["data"]["type"], json!(after_spec.0));
        let before_col_id = before_col["id"].as_str().unwrap();
        let after_col_id = after_col["id"].as_str().unwrap();
        assert_eq!(before_col_id, after_col_id, "{name}: column ID must stay stable");

        let risk = strict_string_id_set(
            &cmp["comparison"]["metadata"]["potentialDataLossChangeIds"],
            &format!("{name} risk"),
        );
        let changes = cmp["comparison"]["changes"].as_array().unwrap();
        match name {
            "add-nullable-col" => assert!(
                changes.iter().any(|c| c["status"] == "added"
                    && c["after"].as_array().is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|s| s.ends_with("/note"))))),
                "{name}: expected added items.note change"
            ),
            "add-index" => assert!(
                changes.iter().any(|c| c["status"] == "added"
                    && c["after"].as_array().is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|s| s.contains("idx_val"))))),
                "{name}: expected added idx_val change"
            ),
            "remove-index" => assert!(
                changes.iter().any(|c| c["status"] == "removed"
                    && c["before"].as_array().is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(|s| s.contains("idx_val"))))),
                "{name}: expected removed idx_val change"
            ),
            _ => {}
        }
        if expect_risk {
            assert_eq!(risk.len(), 1, "{name}: expected exactly 1 risky change, got {risk:?}");
            let rid = risk.iter().next().unwrap();
            let ch = changes
                .iter()
                .find(|c| c["id"] == rid.as_str())
                .expect("risk change present");
            assert_eq!(ch["collection"], "entities");
            assert_eq!(ch["status"], "modified", "{name}: must be modified on same column ID, not remove+add");
            assert_eq!(ch["before"], json!([before_col_id]));
            assert_eq!(ch["after"], json!([after_col_id]));
            let leading = &cmp["comparison"]["steps"][0];
            assert_eq!(leading["kind"], "remove");
            assert_eq!(strict_string_id_set(&leading["changes"], "leading remove step"), risk);
            if let Some(sub) = summary_substr {
                let s = ch["summary"].as_str().unwrap_or("");
                assert!(s.contains(sub), "{name}: expected summary containing {sub:?}, got {s:?}");
            }
        } else {
            assert!(risk.is_empty(), "{name}: expected no data loss risk, got {risk:?}");
        }
    }
}

#[test]
fn manifest_comparator_branch_matrix_and_protection_level_limitation_cli_e2e() {
    let Some(proj_bin) = find_projections_bin() else {
        eprintln!("SKIP: projections CLI not found");
        return;
    };

    let tmp = TempDir::new("manifest-cmp-matrix");
    install_manifest_pack(&tmp);
    init_git_repo(tmp.path());
    git_commit_all(tmp.path(), "init");
    let comp = tmp.path().join(".projections/android-manifest/comparator.yaml");

    let emit_xml = |sub: &str, xml: &str| -> PathBuf {
        let dir = tmp.path().join(sub);
        let mp = dir.join("app/src/main/AndroidManifest.xml");
        fs::create_dir_all(mp.parent().unwrap()).unwrap();
        fs::write(&mp, xml).unwrap();
        let out = tmp.path().join(format!("{sub}.json"));
        let res = run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "manifest",
            "--repo",
            dir.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ]);
        assert!(res.status.success(), "manifest emit failed for {sub}");
        out
    };

    let wrap = |inner: &str| {
        format!(
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">{inner}</manifest>"#
        )
    };

    type ManifestCase = (&'static str, String, String, bool, &'static str, &'static str);
    let cases: Vec<ManifestCase> = vec![
        ("add-unguarded-exported", wrap("<application/>"), wrap(r#"<application><receiver android:name=".R" android:exported="true"/></application>"#), true, "added", ".R"),
        ("add-permissioned-exported", wrap("<application/>"), wrap(r#"<application><receiver android:name=".R" android:exported="true" android:permission="com.example.P"/></application>"#), false, "added", ".R"),
        ("add-symbolic-perm-exported", wrap("<application/>"), wrap(r#"<application><receiver android:name=".R" android:exported="true" android:permission="?attr/myPerm"/></application>"#), true, "added", ".R"),
        ("exported-false-to-true-unguarded", wrap(r#"<application><receiver android:name=".R" android:exported="false"/></application>"#), wrap(r#"<application><receiver android:name=".R" android:exported="true"/></application>"#), true, "modified", ".R"),
        // Note: comparator branch for exported != true -> true intentionally flags even permissioned flips!
        ("exported-false-to-true-permissioned", wrap(r#"<application><receiver android:name=".R" android:exported="false" android:permission="com.example.P"/></application>"#), wrap(r#"<application><receiver android:name=".R" android:exported="true" android:permission="com.example.P"/></application>"#), true, "modified", ".R"),
        ("exported-unresolved-to-true", wrap(r#"<application><receiver android:name=".R" android:exported="${flag}"/></application>"#), wrap(r#"<application><receiver android:name=".R" android:exported="true"/></application>"#), true, "modified", ".R"),
        ("exported-true-to-false", wrap(r#"<application><receiver android:name=".R" android:exported="true"/></application>"#), wrap(r#"<application><receiver android:name=".R" android:exported="false"/></application>"#), false, "modified", ".R"),
        ("enabled-false-to-true-unguarded", wrap(r#"<application><service android:name=".S" android:exported="true" android:enabled="false"/></application>"#), wrap(r#"<application><service android:name=".S" android:exported="true" android:enabled="true"/></application>"#), true, "modified", ".S"),
        ("enabled-false-to-true-permissioned", wrap(r#"<application><service android:name=".S" android:exported="true" android:enabled="false" android:permission="com.example.P"/></application>"#), wrap(r#"<application><service android:name=".S" android:exported="true" android:enabled="true" android:permission="com.example.P"/></application>"#), false, "modified", ".S"),
        (
            "launcher-gains-non-launcher-filter",
            wrap(r#"<application><activity android:name=".A" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity></application>"#),
            wrap(r#"<application><activity android:name=".A" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter><intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter></activity></application>"#),
            true, "modified", ".A",
        ),
        (
            "launcher-remains-launcher",
            wrap(r#"<application><activity android:name=".A" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity></application>"#),
            wrap(r#"<application android:label="New"><activity android:name=".A" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity></application>"#),
            false, "unchanged", ".A",
        ),
        ("remove-component-permission", wrap(r#"<application><service android:name=".S" android:exported="true" android:permission="com.example.P"/></application>"#), wrap(r#"<application><service android:name=".S" android:exported="true"/></application>"#), true, "modified", ".S"),
        ("change-component-permission", wrap(r#"<application><service android:name=".S" android:exported="true" android:permission="com.example.A"/></application>"#), wrap(r#"<application><service android:name=".S" android:exported="true" android:permission="com.example.B"/></application>"#), true, "modified", ".S"),
        ("remove-provider-read-perm", wrap(r#"<application><provider android:name=".P" android:authorities="a" android:exported="true" android:readPermission="com.example.R"/></application>"#), wrap(r#"<application><provider android:name=".P" android:authorities="a" android:exported="true"/></application>"#), true, "modified", ".P"),
        ("change-provider-write-perm", wrap(r#"<application><provider android:name=".P" android:authorities="a" android:exported="true" android:writePermission="com.example.W1"/></application>"#), wrap(r#"<application><provider android:name=".P" android:authorities="a" android:exported="true" android:writePermission="com.example.W2"/></application>"#), true, "modified", ".P"),
        ("remove-declared-perm", wrap(r#"<permission android:name="com.example.P"/><application/>"#), wrap("<application/>"), true, "removed", "com.example.P"),
        ("declared-perm-becomes-ref-only", wrap(r#"<permission android:name="com.example.P"/><application><service android:name=".S" android:exported="true" android:permission="com.example.P"/></application>"#), wrap(r#"<application><service android:name=".S" android:exported="true" android:permission="com.example.P"/></application>"#), true, "modified", "com.example.P"),
        ("change-application-perm", wrap(r#"<application android:permission="com.example.A"/>"#), wrap(r#"<application android:permission="com.example.B"/>"#), true, "modified", "application"),
        ("non-exported-perm-change", wrap(r#"<application><service android:name=".S" android:exported="false" android:permission="com.example.A"/></application>"#), wrap(r#"<application><service android:name=".S" android:exported="false" android:permission="com.example.B"/></application>"#), false, "modified", ".S"),
    ];

    for (name, before_xml, after_xml, expect_risk, expected_status, target_label) in cases {
        let b = emit_xml(&format!("{name}-b"), &before_xml);
        let a = emit_xml(&format!("{name}-a"), &after_xml);
        let cmp_out = run_projections(
            &proj_bin,
            tmp.path(),
            [
                "compare",
                "--before-extraction",
                b.to_str().unwrap(),
                "--after-extraction",
                a.to_str().unwrap(),
                "-p",
                "android-manifest",
                "--comparator",
                comp.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            cmp_out.status.success(),
            "manifest compare {name} failed: {}",
            String::from_utf8_lossy(&cmp_out.stderr)
        );
        let cmp: Value = serde_json::from_slice(&cmp_out.stdout).unwrap();
        let before_by_id: BTreeMap<&str, &Value> = cmp["before"]["extraction"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["id"].as_str().unwrap(), e))
            .collect();
        let after_by_id: BTreeMap<&str, &Value> = cmp["after"]["extraction"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (e["id"].as_str().unwrap(), e))
            .collect();
        let target_change = if expected_status == "unchanged" {
            let b_has = before_by_id
                .values()
                .any(|e| e["label"].as_str().is_some_and(|l| l.ends_with(target_label)) && e["data"]["isLauncherOnly"] == true);
            let a_has = after_by_id
                .values()
                .any(|e| e["label"].as_str().is_some_and(|l| l.ends_with(target_label)) && e["data"]["isLauncherOnly"] == true);
            assert!(b_has && a_has, "{name}: expected launcher-only {target_label} in both before and after");
            assert!(
                !cmp["comparison"]["changes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["status"] != "unchanged"),
                "{name}: expected no non-unchanged changes: {}",
                cmp["comparison"]["changes"]
            );
            None
        } else {
            Some(
                cmp["comparison"]["changes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|c| {
                        c["collection"] == "entities"
                            && c["status"] == expected_status
                            && (c["before"].as_array().is_some_and(|arr| {
                                arr.iter().any(|id| {
                                    id.as_str()
                                        .and_then(|s| before_by_id.get(s))
                                        .is_some_and(|e| e["label"].as_str().is_some_and(|l| l.ends_with(target_label)))
                                })
                            }) || c["after"].as_array().is_some_and(|arr| {
                                arr.iter().any(|id| {
                                    id.as_str()
                                        .and_then(|s| after_by_id.get(s))
                                        .is_some_and(|e| e["label"].as_str().is_some_and(|l| l.ends_with(target_label)))
                                })
                            }))
                    })
                    .unwrap_or_else(|| {
                        panic!(
                            "{name}: expected {expected_status} entity change targeting {target_label:?} not found in {}",
                            cmp["comparison"]["changes"]
                        )
                    }),
            )
        };
        let risk = strict_string_id_set(
            &cmp["comparison"]["metadata"]["potentialExternalExposureChangeIds"],
            &format!("{name} risk"),
        );
        if expect_risk {
            let tc = target_change.expect("positive case must resolve target change");
            let expected_risk: BTreeSet<String> = [tc["id"].as_str().unwrap().to_string()]
                .into_iter()
                .collect();
            assert_eq!(
                risk, expected_risk,
                "{name}: expected EXACT risk set {expected_risk:?}, got {risk:?}"
            );
            assert_eq!(cmp["comparison"]["steps"][0]["kind"], "restructure");
            assert_eq!(
                strict_string_id_set(&cmp["comparison"]["steps"][0]["changes"], "restructure step"),
                risk
            );
        } else {
            assert!(
                risk.is_empty(),
                "{name}: expected empty potentialExternalExposureChangeIds, got {risk:?}"
            );
        }
    }

    // Honest `protectionLevel` check: never allow a silently missing fact with empty risk!
    let pl_b = emit_xml(
        "prot-b",
        &wrap(r#"<permission android:name="com.example.P" android:protectionLevel="signature"/><application/>"#),
    );
    let pl_a = emit_xml(
        "prot-a",
        &wrap(r#"<permission android:name="com.example.P" android:protectionLevel="normal"/><application/>"#),
    );
    let pl_b_doc: Value = serde_json::from_slice(&fs::read(&pl_b).unwrap()).unwrap();
    let pl_a_doc: Value = serde_json::from_slice(&fs::read(&pl_a).unwrap()).unwrap();
    let b_perm = pl_b_doc["entities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "android-permission" && e["label"] == "com.example.P")
        .expect("permission in before");
    let a_perm = pl_a_doc["entities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "android-permission" && e["label"] == "com.example.P")
        .expect("permission in after");
    assert_eq!(b_perm["data"]["declared"], true);
    assert_eq!(a_perm["data"]["declared"], true);
    let b_level = b_perm["data"].get("protectionLevel").and_then(Value::as_str);
    let a_level = a_perm["data"].get("protectionLevel").and_then(Value::as_str);
    match (b_level, a_level) {
        (Some(bl), Some(al)) => {
            assert_eq!(bl, "signature");
            assert_eq!(al, "normal");
            let cmp_out = run_projections(
                &proj_bin,
                tmp.path(),
                [
                    "compare",
                    "--before-extraction",
                    pl_b.to_str().unwrap(),
                    "--after-extraction",
                    pl_a.to_str().unwrap(),
                    "-p",
                    "android-manifest",
                    "--comparator",
                    comp.to_str().unwrap(),
                    "--json",
                ],
            );
            assert!(cmp_out.status.success());
            let cmp: Value = serde_json::from_slice(&cmp_out.stdout).unwrap();
            let risk = strict_string_id_set(
                &cmp["comparison"]["metadata"]["potentialExternalExposureChangeIds"],
                "protectionLevel risk",
            );
            let perm_id = b_perm["id"].as_str().unwrap();
            let matched = cmp["comparison"]["changes"].as_array().unwrap().iter().any(|c| {
                c["id"].as_str().is_some_and(|id| risk.contains(id))
                    && c["status"] == "modified"
                    && c["before"] == json!([perm_id])
                    && c["after"] == json!([a_perm["id"].as_str().unwrap()])
            });
            assert!(matched, "protectionLevel signature->normal must flag permission modification: {risk:?}");
        }
        (None, None) => {
            for (side, doc) in [("before", &pl_b_doc), ("after", &pl_a_doc)] {
                let lims = doc["metadata"]["limitations"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{side}: limitations must be present when protectionLevel is omitted"));
                assert!(
                    lims.iter().any(|v| v.as_str().is_some_and(|s| s.contains("protectionLevel"))),
                    "{side}: missing protectionLevel must be surfaced explicitly in metadata.limitations: {lims:?}"
                );
            }
        }
        other => panic!("asymmetric protectionLevel extraction: {other:?}"),
    }
}

// ============================================================================
// Slice 3: Real Runner Strict Failures, Scope, Nested Project & Cache Invalidation
// ============================================================================

#[test]
fn real_runner_strict_gradle_failures_and_exploration_recovery_e2e() {
    let Some(proj_bin) = find_projections_bin() else {
        eprintln!("SKIP: projections CLI not found");
        return;
    };

    // 1. Dynamic dependency expression in real runner
    let dyn_repo = TempDir::new("strict-dyn");
    install_gradle_pack(&dyn_repo);
    dyn_repo.write("settings.gradle.kts", "include(\":app\", \":core:model\")\n");
    dyn_repo.write("core/model/build.gradle.kts", "plugins { id(\"java-library\") }\n");
    dyn_repo.write(
        "app/build.gradle.kts",
        "plugins { id(\"com.android.application\") }\ndependencies {\n    val shared = \":core:model\"\n    implementation(project(shared))\n}\n",
    );
    init_git_repo(dyn_repo.path());
    git_commit_all(dyn_repo.path(), "dynamic dep");

    let strict_show = run_projections(
        &proj_bin,
        dyn_repo.path(),
        ["show", "-p", "android-gradle-modules", "--trust", "--json"],
    );
    assert_runner_extraction_failure(
        &strict_show,
        "unresolved or dynamic dependency declarations",
        "strict show dynamic dep",
    );
    let strict_enf = run_projections(
        &proj_bin,
        dyn_repo.path(),
        ["enforce", "-p", "android-gradle-modules", "--trust", "--json"],
    );
    assert_runner_extraction_failure(
        &strict_enf,
        "unresolved or dynamic dependency declarations",
        "strict enforce dynamic dep",
    );

    let expl_show = run_projections(
        &proj_bin,
        dyn_repo.path(),
        ["show", "-p", "android-gradle-modules-exploration", "--trust", "--json"],
    );
    assert!(expl_show.status.success(), "exploration show must succeed on dynamic dep");
    let expl_tmp = TempDir::new("dyn-expl-doc");
    let expl_doc_path = expl_tmp.path().join("expl.json");
    fs::write(&expl_doc_path, &expl_show.stdout).unwrap();
    validate_with_projections(&proj_bin, dyn_repo.path(), &expl_doc_path, None);
    let expl_doc: Value = serde_json::from_slice(&expl_show.stdout).unwrap();
    assert_eq!(expl_doc["extraction"]["metadata"]["completeness"], "exploration");
    assert_eq!(expl_doc["extraction"]["metadata"]["coverage"], "partial");
    assert!(
        expl_doc["extraction"]["metadata"]["unresolved"]
            .as_array()
            .is_some_and(|u| !u.is_empty()),
        "exploration mode must retain unresolved diagnostics"
    );

    // 2. Convention plugin partial fixture (`buildSrc/` triggers CONVENTION_PLUGIN_PARTIAL) in real runner
    let conv_repo = TempDir::new("strict-conv");
    install_gradle_pack(&conv_repo);
    conv_repo.write("settings.gradle.kts", "include(\":app\", \":core:model\")\n");
    conv_repo.write("core/model/build.gradle.kts", "plugins { id(\"java-library\") }\n");
    conv_repo.write(
        "app/build.gradle.kts",
        "plugins { id(\"my.android.app\") }\ndependencies { implementation(project(\":core:model\")) }\n",
    );
    conv_repo.write(
        "buildSrc/src/main/kotlin/MyPlugin.kt",
        "class MyPlugin\n",
    );
    init_git_repo(conv_repo.path());
    git_commit_all(conv_repo.path(), "convention plugin");

    let conv_strict = run_projections(
        &proj_bin,
        conv_repo.path(),
        ["show", "-p", "android-gradle-modules", "--trust", "--json"],
    );
    assert_runner_extraction_failure(
        &conv_strict,
        "convention plugins",
        "strict show convention plugin",
    );
    let conv_expl = run_projections(
        &proj_bin,
        conv_repo.path(),
        ["show", "-p", "android-gradle-modules-exploration", "--trust", "--json"],
    );
    assert!(conv_expl.status.success(), "exploration show must succeed on convention plugin");
    let conv_doc: Value = serde_json::from_slice(&conv_expl.stdout).unwrap();
    assert_eq!(conv_doc["extraction"]["metadata"]["coverage"], "partial");
    let conv_edges = gradle_edge_multiset(&conv_doc["extraction"]);
    assert!(
        conv_edges.contains_key(&(
            ":app".to_string(),
            "depends-on".to_string(),
            ":core:model".to_string(),
            "implementation".to_string()
        )),
        "exploration mode must retain resolvable :app -> :core:model edge"
    );
}

#[test]
fn real_runner_cache_consistency_and_invalidation_e2e() {
    let Some(proj_bin) = find_projections_bin() else {
        eprintln!("SKIP: projections CLI not found");
        return;
    };

    let repo = TempDir::new("cache-inv");
    install_gradle_pack(&repo);
    let settings = "include(\":app\", \":core:a\", \":core:b\")\n";
    repo.write("settings.gradle.kts", settings);
    repo.write("core/a/build.gradle.kts", "plugins { id(\"java-library\") }\n");
    repo.write("core/b/build.gradle.kts", "plugins { id(\"java-library\") }\n");
    let app_a = "plugins { id(\"com.android.application\") }\ndependencies { implementation(project(\":core:a\")) }\n";
    let app_b = "plugins { id(\"com.android.application\") }\ndependencies { implementation(project(\":core:b\")) }\n";
    repo.write("app/build.gradle.kts", app_a);
    init_git_repo(repo.path());
    git_commit_all(repo.path(), "state A");

    let run_show = |no_cache: bool| -> Value {
        let mut args = vec!["show", "-p", "android-gradle-modules", "--trust", "--json"];
        if no_cache {
            args.push("--no-cache");
        }
        let out = run_projections(&proj_bin, repo.path(), args);
        assert!(out.status.success(), "show failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let expected_a: BTreeMap<(String, String, String, String), usize> = [((
        ":app".into(),
        "depends-on".into(),
        ":core:a".into(),
        "implementation".into(),
    ), 1)]
    .into_iter()
    .collect();
    let expected_b: BTreeMap<(String, String, String, String), usize> = [((
        ":app".into(),
        "depends-on".into(),
        ":core:b".into(),
        "implementation".into(),
    ), 1)]
    .into_iter()
    .collect();

    let a_cold = run_show(false);
    let a_warm = run_show(false);
    assert_is_raw_sha256(a_cold["digest"].as_str(), "a_cold.digest");
    assert_eq!(a_cold["digest"], a_warm["digest"]);
    assert_eq!(gradle_edge_multiset(&a_cold["extraction"]), expected_a);

    repo.write("app/build.gradle.kts", app_b);
    let b_warm = run_show(false);
    let b_nocache = run_show(true);
    assert_ne!(b_warm["digest"], a_cold["digest"], "edit must invalidate cache digest");
    assert_eq!(b_warm["digest"], b_nocache["digest"]);
    assert_eq!(gradle_edge_multiset(&b_warm["extraction"]), expected_b);
    assert_eq!(gradle_edge_multiset(&b_nocache["extraction"]), expected_b);

    // Restore state A -> digest and edge set must match original A!
    repo.write("app/build.gradle.kts", app_a);
    let a_restored = run_show(false);
    assert_eq!(a_restored["digest"], a_cold["digest"]);
    assert_eq!(gradle_edge_multiset(&a_restored["extraction"]), expected_a);
}

#[test]
fn real_runner_execution_scope_and_nested_root_e2e() {
    let Some(proj_bin) = find_projections_bin() else {
        eprintln!("SKIP: projections CLI not found");
        return;
    };

    let repo = TempDir::new("runner-scope");
    let src = pack_dir();
    let mut def: Value = serde_json::from_slice(
        &fs::read(src.join("android-gradle-modules/projection.json")).unwrap(),
    )
    .unwrap();
    def["execution"]["scope"] = json!(["settings.gradle.kts", "app/**", "core/**"]);
    repo.write(
        ".projections/android-gradle-modules/projection.json",
        &serde_json::to_string_pretty(&def).unwrap(),
    );
    repo.write("settings.gradle.kts", "include(\":app\", \":core\")\n");
    repo.write("core/build.gradle.kts", "plugins { id(\"java-library\") }\n");
    repo.write(
        "app/build.gradle.kts",
        "plugins { id(\"com.android.application\") }\ndependencies { implementation(project(\":core\")) }\n",
    );
    // Extraction-relevant `buildSrc/` file outside `execution.scope`: must NOT trigger strict failure
    // until `execution.scope` is widened to include `buildSrc/**`.
    repo.write("buildSrc/src/main/kotlin/MyPlugin.kt", "class MyPlugin\n");
    init_git_repo(repo.path());
    git_commit_all(repo.path(), "scoped base");

    // In-scope anchor present, buildSrc excluded -> present
    let s1 = run_projections(&proj_bin, repo.path(), ["show", "-p", "android-gradle-modules", "--trust", "--json"]);
    assert!(s1.status.success(), "s1 failed: {}", String::from_utf8_lossy(&s1.stderr));
    let d1: Value = serde_json::from_slice(&s1.stdout).unwrap();
    assert_eq!(d1["extraction"]["presence"], "present");

    // Modifying excluded buildSrc file leaves scoped digest unchanged
    repo.write("buildSrc/src/main/kotlin/MyPlugin.kt", "class MyPlugin { val x = 1 }\n");
    let s2 = run_projections(&proj_bin, repo.path(), ["show", "-p", "android-gradle-modules", "--trust", "--json"]);
    assert!(s2.status.success(), "s2 failed: {}", String::from_utf8_lossy(&s2.stderr));
    let d2: Value = serde_json::from_slice(&s2.stdout).unwrap();
    assert_eq!(d2["digest"], d1["digest"], "out-of-scope buildSrc change must not alter digest");

    // Widening scope to include buildSrc/** flips strict extraction to convention-plugin failure!
    let mut widened = def.clone();
    widened["execution"]["scope"] = json!(["settings.gradle.kts", "app/**", "core/**", "buildSrc/**"]);
    repo.write(
        ".projections/android-gradle-modules/projection.json",
        &serde_json::to_string_pretty(&widened).unwrap(),
    );
    let s_wide = run_projections(&proj_bin, repo.path(), ["show", "-p", "android-gradle-modules", "--trust", "--json"]);
    assert_runner_extraction_failure(&s_wide, "convention plugins", "widened scope includes buildSrc");

    // Restore narrow scope, delete settings anchor inside declared scope -> presence: "absent"
    repo.write(
        ".projections/android-gradle-modules/projection.json",
        &serde_json::to_string_pretty(&def).unwrap(),
    );
    repo.remove("settings.gradle.kts");
    let s3 = run_projections(&proj_bin, repo.path(), ["show", "-p", "android-gradle-modules", "--trust", "--json"]);
    assert!(s3.status.success(), "deleted in-scope anchor should return absent: {}", String::from_utf8_lossy(&s3.stderr));
    let d3: Value = serde_json::from_slice(&s3.stdout).unwrap();
    assert_eq!(d3["extraction"]["presence"], "absent");
    assert_eq!(d3["extraction"]["missingInputs"], json!(["settings.gradle.kts"]));

    // Neither anchor covered by execution.scope -> extraction failure (NOT runner race!)
    def["execution"]["scope"] = json!(["app/**"]);
    repo.write(
        ".projections/android-gradle-modules/projection.json",
        &serde_json::to_string_pretty(&def).unwrap(),
    );
    let s4 = run_projections(&proj_bin, repo.path(), ["show", "-p", "android-gradle-modules", "--trust", "--json"]);
    assert_runner_extraction_failure(&s4, "outside the declared scope", "out-of-scope missing anchor");

    // Real upstream `--root apps/mobile` nested-project test with conflicting root build!
    let nested = TempDir::new("runner-nested-root");
    nested.write("settings.gradle.kts", "include(\":rootonly\")\n");
    nested.write("apps/mobile/settings.gradle.kts", "include(\":mobileapp\")\n");
    nested.write("apps/mobile/mobileapp/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    nested.copy_file(
        &src.join("android-gradle-modules/projection.json"),
        "apps/mobile/.projections/android-gradle-modules/projection.json",
    );
    init_git_repo(nested.path());
    git_commit_all(nested.path(), "nested root");
    let n_out = run_projections(
        &proj_bin,
        nested.path(),
        ["show", "--root", "apps/mobile", "-p", "android-gradle-modules", "--trust", "--json"],
    );
    assert!(
        n_out.status.success(),
        "nested --root show failed: {}",
        String::from_utf8_lossy(&n_out.stderr)
    );
    let n_doc: Value = serde_json::from_slice(&n_out.stdout).unwrap();
    let n_mods: BTreeSet<&str> = n_doc["extraction"]["entities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "module")
        .filter_map(|e| e["data"]["gradlePath"].as_str())
        .collect();
    assert_eq!(n_mods, [":", ":mobileapp"].into_iter().collect());
    for e in n_doc["extraction"]["entities"].as_array().unwrap() {
        let evs = e["evidence"].as_array().expect("module evidence array");
        assert!(!evs.is_empty(), "module evidence must be non-empty: {e}");
        for ev in evs {
            let s = ev["source"].as_str().expect("evidence source");
            assert!(!s.is_empty() && !s.starts_with("apps/mobile/"), "expected project-relative evidence, got {s:?}");
        }
    }
}

// ============================================================================
// Slice 4: Self-Contained Protocol Matrix, Scope Separation & DI Rejections
// ============================================================================

#[test]
fn protocol_edge_cases_contract_permissions_git_objects_and_scope() {
    let tmp = TempDir::new("proto-matrix");
    tmp.write("settings.gradle.kts", "include(\":app\")\n");
    tmp.write("app/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    let files_json = tmp.write(
        "_files.json",
        &serde_json::to_string(&["settings.gradle.kts", "app/build.gradle.kts"]).unwrap(),
    );

    // 1. Bad `--contract 99` publishes failure to `result.file` (0644), exit 1, zero stdout.
    let bad_contract_out = tmp.path().join("res-bad-contract.json");
    let req_ok = make_stdin_request(StdinRequestSpec {
        repo_root: tmp.path(),
        files_json: &files_json,
        project: "",
        scope: None,
        declared_scope: None,
        inputs: Value::Null,
        result: Some((&bad_contract_out, 1024 * 1024)),
        mode: "materialized",
    });
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "99", "--projections-stdin"],
        &serde_json::to_vec(&req_ok).unwrap(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_no_tmp_siblings(&bad_contract_out);
    #[cfg(unix)]
    assert_mode_0644(&bad_contract_out);
    let bad_doc: Value = serde_json::from_slice(&fs::read(&bad_contract_out).unwrap()).unwrap();
    assert_valid_failure_report(&bad_doc, "--contract 99");

    // 2. Valid `--contract 1` writes valid extraction to `result.file` (0644), exit 0, zero stdout.
    let ok_out = tmp.path().join("res-ok.json");
    let req_happy = make_stdin_request(StdinRequestSpec {
        repo_root: tmp.path(),
        files_json: &files_json,
        project: "",
        scope: None,
        declared_scope: None,
        inputs: Value::Null,
        result: Some((&ok_out, 1024 * 1024)),
        mode: "materialized",
    });
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&req_happy).unwrap(),
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert_no_tmp_siblings(&ok_out);
    #[cfg(unix)]
    assert_mode_0644(&ok_out);
    let ok_bytes = fs::read(&ok_out).unwrap();
    let ok_doc: Value = serde_json::from_slice(&ok_bytes).unwrap();
    assert_valid_extraction_envelope(&ok_doc);
    assert_eq!(ok_doc["schema"], "graph/v0");
    assert_eq!(ok_doc["presence"], "present");

    // 3. Exact `result.maxBytes` boundary: N succeeds, N-1 fails with exact SDK wording and replaces stale file!
    let n = ok_bytes.len() as u64;
    let exact_out = tmp.path().join("res-exact.json");
    let req_n = make_stdin_request(StdinRequestSpec {
        repo_root: tmp.path(),
        files_json: &files_json,
        project: "",
        scope: None,
        declared_scope: None,
        inputs: Value::Null,
        result: Some((&exact_out, n)),
        mode: "materialized",
    });
    let out_n = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&req_n).unwrap(),
    );
    assert_eq!(out_n.status.code(), Some(0), "maxBytes == N ({n}) must succeed");
    assert!(out_n.stdout.is_empty());
    #[cfg(unix)]
    assert_mode_0644(&exact_out);

    // Prepopulate stale JSON before N-1 failure to confirm complete atomic replacement.
    fs::write(&exact_out, b"{\"stale\":true}").unwrap();
    let req_n1 = make_stdin_request(StdinRequestSpec {
        repo_root: tmp.path(),
        files_json: &files_json,
        project: "",
        scope: None,
        declared_scope: None,
        inputs: Value::Null,
        result: Some((&exact_out, n - 1)),
        mode: "materialized",
    });
    let out_n1 = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&req_n1).unwrap(),
    );
    assert_eq!(out_n1.status.code(), Some(1), "maxBytes == N-1 must fail");
    assert!(out_n1.stdout.is_empty());
    assert_no_tmp_siblings(&exact_out);
    #[cfg(unix)]
    assert_mode_0644(&exact_out);
    let too_large_doc: Value = serde_json::from_slice(&fs::read(&exact_out).unwrap()).unwrap();
    let expected_msg = format!(
        "The extraction is {n} bytes, more than the {} the runner reads; raise execution.maxOutputBytes or extract less",
        n - 1
    );
    assert_eq!(
        too_large_doc.pointer("/failure/summary").and_then(Value::as_str),
        Some(expected_msg.as_str())
    );

    // 4. `git-objects` mode rejected cleanly to `result.file` (0644), exit 1, zero stdout.
    let git_obj_out = tmp.path().join("res-git-objects.json");
    let req_git = make_stdin_request(StdinRequestSpec {
        repo_root: tmp.path(),
        files_json: &files_json,
        project: "",
        scope: None,
        declared_scope: None,
        inputs: Value::Null,
        result: Some((&git_obj_out, 1024 * 1024)),
        mode: "git-objects",
    });
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&req_git).unwrap(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_no_tmp_siblings(&git_obj_out);
    #[cfg(unix)]
    assert_mode_0644(&git_obj_out);
    let git_doc: Value = serde_json::from_slice(&fs::read(&git_obj_out).unwrap()).unwrap();
    assert_valid_failure_report(&git_doc, "git-objects");

    // 5. Malformed stdin failure paths & sentinel redaction.
    let sentinel = "SECRET_SENTINEL_9f8e7d6c";
    // 5a. Truncated syntactically invalid JSON -> stdout failure, no file created.
    let trunc_out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        format!("{{\"broken\":\"{sentinel}").as_bytes(),
    );
    assert_eq!(trunc_out.status.code(), Some(1));
    let trunc_doc: Value = serde_json::from_slice(&trunc_out.stdout).expect("stdout failure JSON");
    assert_eq!(trunc_doc["protocolVersion"], 0);
    assert!(
        !String::from_utf8_lossy(&trunc_out.stdout).contains(sentinel),
        "sentinel must be redacted from failure report"
    );

    // 5b. Valid JSON with wrong field type + valid result.file -> writes failure to result.file, empty stdout.
    let bad_type_file = tmp.path().join("res-bad-type.json");
    let mut bad_type = req_happy.clone();
    bad_type["protocolVersion"] = json!("0");
    bad_type["result"]["file"] = Value::String(bad_type_file.to_string_lossy().to_string());
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&bad_type).unwrap(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let bt_doc: Value = serde_json::from_slice(&fs::read(&bad_type_file).unwrap()).unwrap();
    assert_valid_failure_report(&bt_doc, "protocolVersion");

    // 5c. `--protocolVersion: 1` rejected to result.file.
    let bad_ver_file = tmp.path().join("res-bad-ver.json");
    let mut bad_ver = req_happy.clone();
    bad_ver["protocolVersion"] = json!(1);
    bad_ver["result"]["file"] = Value::String(bad_ver_file.to_string_lossy().to_string());
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&bad_ver).unwrap(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let bv_doc: Value = serde_json::from_slice(&fs::read(&bad_ver_file).unwrap()).unwrap();
    assert_valid_failure_report(&bv_doc, "protocolVersion");

    // 5d. Malformed files.json -> failure in result.file, sentinel absent.
    let bad_files_json = tmp.write("_bad_files.json", &format!("[\"{sentinel}\","));
    let bf_out_file = tmp.path().join("res-bad-files.json");
    let req_bf = make_stdin_request(StdinRequestSpec {
        repo_root: tmp.path(),
        files_json: &bad_files_json,
        project: "",
        scope: None,
        declared_scope: None,
        inputs: Value::Null,
        result: Some((&bf_out_file, 1024 * 1024)),
        mode: "materialized",
    });
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&req_bf).unwrap(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let bf_raw = fs::read_to_string(&bf_out_file).unwrap();
    assert!(!bf_raw.contains(sentinel));
    let bf_doc: Value = serde_json::from_str(&bf_raw).unwrap();
    assert_valid_failure_report(&bf_doc, "file list");

    // 5e. `--view di` with `--extractor modules` is rejected at CLI validation boundary (exit 2).
    let bad_view_file = tmp.path().join("res-bad-view.json");
    let mut req_bv = req_happy.clone();
    req_bv["result"]["file"] = Value::String(bad_view_file.to_string_lossy().to_string());
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--view", "di", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&req_bv).unwrap(),
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--view"),
        "expected --view usage error on stderr, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 6. Symlink at `result.file` is refused; symlink remains intact, victim untouched, no tmp siblings.
    #[cfg(unix)]
    {
        let victim = tmp.write("victim.txt", "do-not-overwrite");
        let sym = tmp.path().join("res-symlink.json");
        std::os::unix::fs::symlink(&victim, &sym).expect("create symlink");
        let req_sym = make_stdin_request(StdinRequestSpec {
            repo_root: tmp.path(),
            files_json: &files_json,
            project: "",
            scope: None,
            declared_scope: None,
            inputs: Value::Null,
            result: Some((&sym, 1024 * 1024)),
            mode: "materialized",
        });
        let out = run_agm_with_stdin(
            &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
            &serde_json::to_vec(&req_sym).unwrap(),
        );
        assert!(!out.status.success(), "must refuse symlink result.file");
        assert!(fs::symlink_metadata(&sym).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-overwrite");
        assert_no_tmp_siblings(&sym);
    }

    // 7. `declaredScope` absent vs out-of-scope on deleted settings files.
    tmp.remove("settings.gradle.kts");
    let deleted_files_json = tmp.write(
        "_deleted_files.json",
        &serde_json::to_string(&["app/build.gradle.kts"]).unwrap(),
    );
    let absent_out = tmp.path().join("res-absent.json");
    let req_absent = make_stdin_request(StdinRequestSpec {
        repo_root: tmp.path(),
        files_json: &deleted_files_json,
        project: "",
        scope: None,
        declared_scope: Some(vec!["settings.gradle.kts", "app/**"]),
        inputs: Value::Null,
        result: Some((&absent_out, 1024 * 1024)),
        mode: "materialized",
    });
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&req_absent).unwrap(),
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    let absent_doc: Value = serde_json::from_slice(&fs::read(&absent_out).unwrap()).unwrap();
    assert_valid_extraction_envelope(&absent_doc);
    assert_eq!(absent_doc["presence"], "absent");
    assert_eq!(absent_doc["entities"], json!([]));
    assert_eq!(absent_doc["relationships"], json!([]));
    assert_eq!(absent_doc["missingInputs"], json!(["settings.gradle.kts"]));

    let oos_out = tmp.path().join("res-oos.json");
    let req_oos = make_stdin_request(StdinRequestSpec {
        repo_root: tmp.path(),
        files_json: &deleted_files_json,
        project: "",
        scope: None,
        declared_scope: Some(vec!["feature/**"]),
        inputs: Value::Null,
        result: Some((&oos_out, 1024 * 1024)),
        mode: "materialized",
    });
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&req_oos).unwrap(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let oos_doc: Value = serde_json::from_slice(&fs::read(&oos_out).unwrap()).unwrap();
    assert_valid_failure_report(&oos_doc, "outside the declared scope");

    // 8. Decoupled literal `scope` test: BOTH `dir[a]` and `dira` reside inside the SAME project!
    let glob_tmp = TempDir::new("literal-scope-same-proj");
    glob_tmp.write(
        "dir[a]/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.literal"><application><service android:name=".LiteralOnly" android:exported="false"/></application></manifest>"#,
    );
    glob_tmp.write(
        "dira/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.glob"><application><service android:name=".GlobLeak" android:exported="false"/></application></manifest>"#,
    );
    // Also place an unlisted file on disk and verify it never leaks!
    glob_tmp.write(
        "dir[a]/unlisted/AndroidManifest.xml",
        r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.unlisted"><application><service android:name=".UnlistedLeak" android:exported="false"/></application></manifest>"#,
    );
    let glob_files = glob_tmp.write(
        "_files.json",
        &serde_json::to_string(&["dir[a]/AndroidManifest.xml", "dira/AndroidManifest.xml"]).unwrap(),
    );
    let glob_out = glob_tmp.path().join("res-glob.json");
    let glob_req = make_stdin_request(StdinRequestSpec {
        repo_root: glob_tmp.path(),
        files_json: &glob_files,
        project: "",
        scope: Some(vec!["dir[a]"]),
        declared_scope: None,
        inputs: Value::Null,
        result: Some((&glob_out, 1024 * 1024)),
        mode: "materialized",
    });
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "manifest", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&glob_req).unwrap(),
    );
    assert_eq!(out.status.code(), Some(0));
    let glob_doc: Value = serde_json::from_slice(&fs::read(&glob_out).unwrap()).unwrap();
    let labels: BTreeSet<&str> = glob_doc["entities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "android-component")
        .filter_map(|e| e["label"].as_str())
        .collect();
    assert_eq!(labels, [".LiteralOnly"].into_iter().collect(), "literal scope leaked extra components: {labels:?}");

    // 9. Nested project rebasing: `project = "apps/mobile"` excludes root and `apps/mobile-other`,
    //    and emits project-relative evidence paths with NO doubled prefix.
    let nested_tmp = TempDir::new("nested-project");
    nested_tmp.write("settings.gradle.kts", "include(\":rootonly\")\n");
    nested_tmp.write("apps/mobile/settings.gradle.kts", "include(\":mobileapp\")\n");
    nested_tmp.write("apps/mobile/mobileapp/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    nested_tmp.write("apps/mobile-other/settings.gradle.kts", "include(\":otherapp\")\n");
    let nested_files = nested_tmp.write(
        "_files.json",
        &serde_json::to_string(&[
            "settings.gradle.kts",
            "apps/mobile/settings.gradle.kts",
            "apps/mobile/mobileapp/build.gradle.kts",
            "apps/mobile-other/settings.gradle.kts",
        ])
        .unwrap(),
    );
    let nested_out = nested_tmp.path().join("res-nested.json");
    let nested_req = make_stdin_request(StdinRequestSpec {
        repo_root: nested_tmp.path(),
        files_json: &nested_files,
        project: "apps/mobile",
        scope: None,
        declared_scope: None,
        inputs: Value::Null,
        result: Some((&nested_out, 1024 * 1024)),
        mode: "materialized",
    });
    let out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "modules", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&nested_req).unwrap(),
    );
    assert_eq!(out.status.code(), Some(0));
    let nested_doc: Value = serde_json::from_slice(&fs::read(&nested_out).unwrap()).unwrap();
    let mod_paths: BTreeSet<&str> = nested_doc["entities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "module")
        .filter_map(|e| e["data"]["gradlePath"].as_str())
        .collect();
    assert_eq!(mod_paths, [":", ":mobileapp"].into_iter().collect());
    for e in nested_doc["entities"].as_array().unwrap() {
        let evs = e["evidence"].as_array().expect("nested entity evidence");
        assert!(!evs.is_empty(), "nested entity evidence must be non-empty: {e}");
        for ev in evs {
            let s = ev["source"].as_str().expect("evidence source");
            assert!(
                !s.is_empty() && !s.starts_with("apps/mobile/"),
                "nested project evidence must be non-empty and project-relative, got {s:?}"
            );
        }
    }
}

#[test]
fn standalone_di_rejection_codes_koin_multi_exposure_and_kotlin21_guard_repro() {
    let proj_bin = find_projections_bin();

    // 1. Koin multi-service exposure: exact MULTI_SERVICE_EXPOSURE code + discovery graph integrity.
    let k_tmp = TempDir::new("koin-multi");
    k_tmp.write("settings.gradle.kts", "include(\":app\")\n");
    k_tmp.write("app/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    k_tmp.write(
        "app/src/main/kotlin/com/example/KoinMod.kt",
        r#"package com.example

import org.koin.dsl.binds
import org.koin.dsl.module

interface ServiceA
interface ServiceB
class SharedImpl : ServiceA, ServiceB

val koinMod = module {
    single { SharedImpl() } binds arrayOf(ServiceA::class, ServiceB::class)
}
"#,
    );

    let di_strict_out = run_agm_standalone(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "di",
        "--repo",
        k_tmp.path().to_str().unwrap(),
    ]);
    assert_eq!(di_strict_out.status.code(), Some(1));
    let di_strict_doc: Value = serde_json::from_slice(&di_strict_out.stdout).unwrap();
    assert_eq!(
        di_strict_doc.pointer("/failure/first/code"),
        Some(&json!("MULTI_SERVICE_EXPOSURE")),
        "expected exact MULTI_SERVICE_EXPOSURE code, got: {di_strict_doc}"
    );
    assert_valid_failure_report(&di_strict_doc, "shared-implementation multi-service exposure");
    assert!(
        di_strict_doc
            .pointer("/failure/first/path")
            .and_then(Value::as_str)
            .is_some_and(|p| p.ends_with("KoinMod.kt")),
        "expected KoinMod.kt path: {di_strict_doc}"
    );

    let di_graph_path = k_tmp.path().join("koin-graph.json");
    let di_graph_out = run_agm_standalone(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "graph",
        "--repo",
        k_tmp.path().to_str().unwrap(),
        "--out",
        di_graph_path.to_str().unwrap(),
    ]);
    assert!(di_graph_out.status.success());
    let g: Value = serde_json::from_slice(&fs::read(&di_graph_path).unwrap()).unwrap();
    assert_valid_extraction_envelope(&g);
    let by_id: BTreeMap<&str, &Value> = g["entities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["id"].as_str().unwrap(), e))
        .collect();
    let exposes: Vec<&Value> = g["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kind"] == "exposes")
        .collect();
    assert_eq!(exposes.len(), 3, "expected exact 3 exposes edges: {exposes:?}");
    let from_ids: BTreeSet<&str> = exposes.iter().map(|r| r["from"].as_str().unwrap()).collect();
    let to_ids: BTreeSet<&str> = exposes.iter().map(|r| r["to"].as_str().unwrap()).collect();
    assert_eq!(from_ids.len(), 3, "expected 3 distinct di_service sources: {exposes:?}");
    assert_eq!(to_ids.len(), 1, "expected 1 shared di_registration target: {exposes:?}");
    for fid in &from_ids {
        assert_eq!(by_id[fid]["kind"], "di_service", "exposes.from must be di_service");
    }
    let target_reg = *to_ids.iter().next().unwrap();
    assert_eq!(by_id[target_reg]["kind"], "di_registration", "exposes.to must be di_registration");
    let mut declared_types: BTreeMap<&str, bool> = BTreeMap::new();
    for r in &exposes {
        let dt = r["data"]["declared_type"].as_str().expect("declared_type");
        let prim = r["data"]["is_primary"].as_bool().expect("is_primary");
        declared_types.insert(dt, prim);
    }
    assert_eq!(
        declared_types,
        [("ServiceA", false), ("ServiceB", false), ("SharedImpl", true)]
            .into_iter()
            .collect(),
        "unexpected Koin exposed declared_type/is_primary mapping"
    );
    assert!(
        !g["metadata"]["unresolved"]
            .as_array()
            .is_some_and(|u| u.iter().any(|x| x["reason"] == "syntax_error_node")),
        "unexpected syntax error in Koin discovery graph: {}",
        g["metadata"]
    );
    if let Some(ref pb) = proj_bin {
        validate_with_projections(pb, k_tmp.path(), &di_graph_path, None);
    }

    // 2. Duplicate Hilt @Provides -> exact AMBIGUOUS_BINDING.
    let dup_tmp = TempDir::new("di-ambig");
    dup_tmp.write("settings.gradle.kts", "include(\":app\")\n");
    dup_tmp.write("app/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    dup_tmp.write(
        "app/src/main/kotlin/com/example/Dup.kt",
        r#"package com.example
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
interface Repo
class Impl1 : Repo
class Impl2 : Repo
@Module
@InstallIn(SingletonComponent::class)
object M1 {
    @Provides
    fun p1(): Repo = Impl1()
}
@Module
@InstallIn(SingletonComponent::class)
object M2 {
    @Provides
    fun p2(): Repo = Impl2()
}
"#,
    );
    let dup_out = run_agm_standalone(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "di",
        "--repo",
        dup_tmp.path().to_str().unwrap(),
    ]);
    assert_eq!(dup_out.status.code(), Some(1));
    let dup_doc: Value = serde_json::from_slice(&dup_out.stdout).unwrap();
    assert_eq!(dup_doc.pointer("/failure/first/code"), Some(&json!("AMBIGUOUS_BINDING")));

    // 3. Unresolved @Binds alias target (generic/wildcard) -> exact UNRESOLVED_ALIAS_TARGET.
    let alias_tmp = TempDir::new("di-alias");
    alias_tmp.write("settings.gradle.kts", "include(\":app\")\n");
    alias_tmp.write("app/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    alias_tmp.write(
        "app/src/main/kotlin/com/example/Alias.kt",
        r#"package com.example
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
interface Repo
interface MissingImpl<T> : Repo
@Module
@InstallIn(SingletonComponent::class)
abstract class AliasModule {
    @Binds
    abstract fun bindRepo(impl: MissingImpl<*>): Repo
}
"#,
    );
    let alias_out = run_agm_standalone(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "di",
        "--repo",
        alias_tmp.path().to_str().unwrap(),
    ]);
    assert_eq!(alias_out.status.code(), Some(1));
    let alias_doc: Value = serde_json::from_slice(&alias_out.stdout).unwrap();
    assert_eq!(
        alias_doc.pointer("/failure/first/code"),
        Some(&json!("UNRESOLVED_ALIAS_TARGET")),
        "unexpected unresolved @Binds failure: {alias_doc}"
    );

    // 4. Minimal repro of the Kotlin 2.1 `when` guard condition parser limitation observed in
    //    thunderbird-android, paired with an identical unguarded control that parses cleanly.
    let ok_wg_tmp = TempDir::new("kotlin21-when-unguarded");
    ok_wg_tmp.write("settings.gradle.kts", "include(\":app\")\n");
    ok_wg_tmp.write("app/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    ok_wg_tmp.write(
        "app/src/main/kotlin/com/example/WhenGuard.kt",
        r#"package com.example
sealed class F { data class C(val v: String) : F() }
fun m(f: F): Int = when (f) {
    is F.C -> 1
    else -> 0
}
"#,
    );
    let ok_wg_out = run_agm_standalone(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "di",
        "--repo",
        ok_wg_tmp.path().to_str().unwrap(),
    ]);
    assert_eq!(ok_wg_out.status.code(), Some(0), "unguarded control must parse cleanly");

    let wg_tmp = TempDir::new("kotlin21-when-guard");
    wg_tmp.write("settings.gradle.kts", "include(\":app\")\n");
    wg_tmp.write("app/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    wg_tmp.write(
        "app/src/main/kotlin/com/example/WhenGuard.kt",
        r#"package com.example
sealed class F { data class C(val v: String) : F() }
fun m(f: F): Int = when (f) {
    is F.C if f.v == "x" -> 1
    else -> 0
}
"#,
    );
    let wg_out = run_agm_standalone(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "di",
        "--repo",
        wg_tmp.path().to_str().unwrap(),
    ]);
    assert_eq!(wg_out.status.code(), Some(1));
    let wg_doc: Value = serde_json::from_slice(&wg_out.stdout).unwrap();
    assert_eq!(wg_doc.pointer("/failure/first/code"), Some(&json!("MALFORMED_INPUT")));
    assert_eq!(wg_doc.pointer("/failure/first/message"), Some(&json!("syntax_error_node")));
    assert_eq!(wg_doc.pointer("/failure/first/line"), Some(&json!(2)));
    assert_eq!(wg_doc.pointer("/failure/first/column"), Some(&json!(1)));
    assert!(
        wg_doc
            .pointer("/failure/first/path")
            .and_then(Value::as_str)
            .is_some_and(|p| p.ends_with("/WhenGuard.kt"))
    );
}

/// Red regression test documenting the discovered single-line Hilt `@Module` parsing bug:
/// whitespace formatting alone must NOT erase a `@Provides` binding or hide `AMBIGUOUS_BINDING`.
#[test]
fn hilt_single_line_object_regression() {
    let single_tmp = TempDir::new("hilt-single-line");
    single_tmp.write("settings.gradle.kts", "include(\":app\")\n");
    single_tmp.write("app/build.gradle.kts", "plugins { id(\"com.android.application\") }\n");
    single_tmp.write(
        "app/src/main/kotlin/com/example/Single.kt",
        "package com.example\nimport dagger.Module\nimport dagger.Provides\nimport dagger.hilt.InstallIn\nimport dagger.hilt.components.SingletonComponent\ninterface Repo\nclass Impl1 : Repo\n@Module @InstallIn(SingletonComponent::class) object M1 { @Provides fun p(): Repo = Impl1() }\n",
    );
    let single_out = run_agm_standalone(&[
        "projections-emit",
        "--extractor",
        "di",
        "--view",
        "di",
        "--repo",
        single_tmp.path().to_str().unwrap(),
    ]);
    assert_eq!(single_out.status.code(), Some(0));
    let single_doc: Value = serde_json::from_slice(&single_out.stdout).unwrap();
    let single_regs = single_doc["entities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "registration")
        .count();
    assert_eq!(
        single_regs, 1,
        "KNOWN PRODUCTION BUG: single-line Hilt @Module silently dropped @Provides binding: {single_doc}"
    );
}

// ============================================================================
// Slice 5: Real-World Corpus Continuity & Snapshot-Pinned Validation
// ============================================================================

#[test]
fn corpus_nowinandroid_and_thunderbird_projections_cli_e2e() {
    let Some(corpus_dir) = find_corpus_dir() else {
        eprintln!("SKIP: ANDROID_GRAPH_CORPUS_DIR not set");
        return;
    };
    let proj_bin = find_projections_bin();
    let out_dir = TempDir::new("corpus-out");

    let nia = corpus_dir.join("nowinandroid");
    let tbird = corpus_dir.join("thunderbird-android");
    assert!(
        nia.is_dir() && tbird.is_dir(),
        "ANDROID_GRAPH_CORPUS_DIR ({}) must contain both nowinandroid and thunderbird-android",
        corpus_dir.display()
    );

    // 1. nowinandroid: verify ALL 14 Room schema versions (1..=14) against source JSON files + nonexistent version!
    let nia_db_fqn = "com.google.samples.apps.nowinandroid.core.database.NiaDatabase";
    let nia_schema_dir = nia.join("core/database/schemas").join(nia_db_fqn);
    let mut nia_files = vec![
        "settings.gradle.kts".to_string(),
        "core/database/build.gradle.kts".to_string(),
    ];
    for v in 1..=14 {
        let rel = format!("core/database/schemas/{nia_db_fqn}/{v}.json");
        assert!(nia.join(&rel).is_file(), "missing expected NiaDatabase schema {rel}");
        nia_files.push(rel);
    }
    let nia_files_json = out_dir.write(
        "nia-room-files.json",
        &serde_json::to_string(&nia_files).unwrap(),
    );

    let mut v1_tables = BTreeSet::new();
    let mut v14_tables = BTreeSet::new();
    for v in 1..=14 {
        let src_json: Value = serde_json::from_slice(
            &fs::read(nia_schema_dir.join(format!("{v}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(src_json["database"]["version"], v);
        let exp_tables: BTreeSet<String> = src_json["database"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["tableName"].as_str().unwrap().to_string())
            .collect();
        let exp_cols: BTreeSet<(String, String)> = src_json["database"]["entities"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|e| {
                let tn = e["tableName"].as_str().unwrap().to_string();
                e["fields"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(move |f| (tn.clone(), f["columnName"].as_str().unwrap().to_string()))
            })
            .collect();

        let target = out_dir.path().join(format!("nia-room-v{v}.json"));
        let req = make_stdin_request(StdinRequestSpec {
            repo_root: &nia,
            files_json: &nia_files_json,
            project: "",
            scope: None,
            declared_scope: None,
            inputs: json!({ "version": v }),
            result: Some((&target, 16 * 1024 * 1024)),
            mode: "in-place",
        });
        let out = run_agm_with_stdin(
            &["projections-emit", "--extractor", "room-schema", "--contract", "1", "--projections-stdin"],
            &serde_json::to_vec(&req).unwrap(),
        );
        assert_eq!(out.status.code(), Some(0), "nia room v{v} failed");
        assert!(out.stdout.is_empty());
        let doc: Value = serde_json::from_slice(&fs::read(&target).unwrap()).unwrap();
        assert_valid_extraction_envelope(&doc);
        assert_eq!(doc["metadata"]["databases"][0]["name"], nia_db_fqn);
        assert_eq!(doc["metadata"]["databases"][0]["version"], v);

        let table_labels: BTreeMap<&str, &str> = doc["entities"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "table")
            .map(|e| (e["id"].as_str().unwrap(), e["label"].as_str().unwrap()))
            .collect();
        let actual_tables: BTreeSet<String> = table_labels
            .values()
            .map(|s| (*s).to_string())
            .collect();
        let actual_cols: BTreeSet<(String, String)> = doc["entities"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "column")
            .map(|e| {
                let tid = e["data"]["table"].as_str().unwrap();
                let tlabel = table_labels.get(tid).copied().unwrap_or(tid);
                (tlabel.to_string(), e["label"].as_str().unwrap().to_string())
            })
            .collect();
        assert_eq!(actual_tables, exp_tables, "v{v} table mismatch");
        assert_eq!(actual_cols, exp_cols, "v{v} column mismatch");

        if v == 1 {
            v1_tables = actual_tables;
        } else if v == 14 {
            v14_tables = actual_tables;
        }
        if let Some(ref pb) = proj_bin {
            validate_with_projections(pb, out_dir.path(), &target, None);
        }
    }
    assert_ne!(v1_tables, v14_tables, "expected schema evolution between v1 and v14");

    // Nonexistent pinned version 999 must fail explicitly.
    let miss_target = out_dir.path().join("nia-room-v999.json");
    let miss_req = make_stdin_request(StdinRequestSpec {
        repo_root: &nia,
        files_json: &nia_files_json,
        project: "",
        scope: None,
        declared_scope: None,
        inputs: json!({ "version": 999 }),
        result: Some((&miss_target, 16 * 1024 * 1024)),
        mode: "in-place",
    });
    let miss_out = run_agm_with_stdin(
        &["projections-emit", "--extractor", "room-schema", "--contract", "1", "--projections-stdin"],
        &serde_json::to_vec(&miss_req).unwrap(),
    );
    assert_eq!(miss_out.status.code(), Some(1), "pinned version 999 must fail");
    let miss_doc: Value = serde_json::from_slice(&fs::read(&miss_target).unwrap()).unwrap();
    assert_valid_failure_report(&miss_doc, "999");

    // 2. nowinandroid: manifest -> 26 manifests
    let nia_man_path = out_dir.path().join("nia-manifest.json");
    assert!(
        run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "manifest",
            "--repo",
            nia.to_str().unwrap(),
            "--out",
            nia_man_path.to_str().unwrap(),
        ])
        .status
        .success()
    );
    let nia_man: Value = serde_json::from_slice(&fs::read(&nia_man_path).unwrap()).unwrap();
    assert_valid_extraction_envelope(&nia_man);
    assert_eq!(
        nia_man["entities"].as_array().unwrap().iter().filter(|e| e["kind"] == "android-manifest").count(),
        26
    );
    if let Some(ref pb) = proj_bin {
        validate_with_projections(pb, out_dir.path(), &nia_man_path, None);
    }

    // 3. nowinandroid: modules strict (fail on build-logic) vs exploration (partial valid graph/v0)
    let nia_mod_strict_path = out_dir.path().join("nia-mod-strict.json");
    assert_eq!(
        run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "modules",
            "--completeness",
            "strict",
            "--repo",
            nia.to_str().unwrap(),
            "--out",
            nia_mod_strict_path.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(1)
    );
    let nia_mod_strict: Value = serde_json::from_slice(&fs::read(&nia_mod_strict_path).unwrap()).unwrap();
    assert_valid_failure_report(&nia_mod_strict, "convention plugins");
    assert!(
        nia_mod_strict
            .pointer("/failure/first/path")
            .and_then(Value::as_str)
            .is_some_and(|p| p.starts_with("build-logic/"))
    );

    let nia_mod_expl_path = out_dir.path().join("nia-mod-expl.json");
    assert!(
        run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "modules",
            "--completeness",
            "exploration",
            "--repo",
            nia.to_str().unwrap(),
            "--out",
            nia_mod_expl_path.to_str().unwrap(),
        ])
        .status
        .success()
    );
    let nia_mod_expl: Value = serde_json::from_slice(&fs::read(&nia_mod_expl_path).unwrap()).unwrap();
    assert_valid_extraction_envelope(&nia_mod_expl);
    assert_eq!(nia_mod_expl["metadata"]["completeness"], "exploration");
    assert_eq!(nia_mod_expl["metadata"]["coverage"], "partial");
    if let Some(ref pb) = proj_bin {
        validate_with_projections(pb, out_dir.path(), &nia_mod_expl_path, None);
    }

    // 4. nowinandroid: di --view graph (valid) & di --view di (AMBIGUOUS_BINDING)
    let nia_di_graph_path = out_dir.path().join("nia-di-graph.json");
    assert!(
        run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "di",
            "--view",
            "graph",
            "--repo",
            nia.to_str().unwrap(),
            "--out",
            nia_di_graph_path.to_str().unwrap(),
        ])
        .status
        .success()
    );
    if let Some(ref pb) = proj_bin {
        validate_with_projections(pb, out_dir.path(), &nia_di_graph_path, None);
    }

    let nia_di_strict_path = out_dir.path().join("nia-di-strict.json");
    assert_eq!(
        run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "di",
            "--view",
            "di",
            "--repo",
            nia.to_str().unwrap(),
            "--out",
            nia_di_strict_path.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(1)
    );
    let nia_di_strict: Value = serde_json::from_slice(&fs::read(&nia_di_strict_path).unwrap()).unwrap();
    assert_eq!(nia_di_strict.pointer("/failure/first/code"), Some(&json!("AMBIGUOUS_BINDING")));

    // 5. thunderbird-android: di --view di hits pinned Kotlin 2.1 when-guard syntax error at line 1 col 1.
    let tbird_di_strict_path = out_dir.path().join("tbird-di-strict.json");
    assert_eq!(
        run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "di",
            "--view",
            "di",
            "--repo",
            tbird.to_str().unwrap(),
            "--out",
            tbird_di_strict_path.to_str().unwrap(),
        ])
        .status
        .code(),
        Some(1)
    );
    let tbird_di_strict: Value = serde_json::from_slice(&fs::read(&tbird_di_strict_path).unwrap()).unwrap();
    assert_eq!(tbird_di_strict.pointer("/failure/first/code"), Some(&json!("MALFORMED_INPUT")));
    assert_eq!(tbird_di_strict.pointer("/failure/first/message"), Some(&json!("syntax_error_node")));
    assert_eq!(tbird_di_strict.pointer("/failure/first/line"), Some(&json!(1)));
    assert_eq!(tbird_di_strict.pointer("/failure/first/column"), Some(&json!(1)));
    assert!(
        tbird_di_strict
            .pointer("/failure/first/path")
            .and_then(Value::as_str)
            .is_some_and(|p| p.ends_with("/DomainToLegacyMessageMapper.kt")),
        "unexpected thunderbird path: {tbird_di_strict}"
    );

    // 6. thunderbird-android: di --view graph preserves BOTH the unresolved syntax diagnostic AND valid Koin registrations.
    let tbird_di_graph_path = out_dir.path().join("tbird-di-graph.json");
    assert!(
        run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "di",
            "--view",
            "graph",
            "--repo",
            tbird.to_str().unwrap(),
            "--out",
            tbird_di_graph_path.to_str().unwrap(),
        ])
        .status
        .success()
    );
    let tbird_g: Value = serde_json::from_slice(&fs::read(&tbird_di_graph_path).unwrap()).unwrap();
    assert_valid_extraction_envelope(&tbird_g);
    assert!(
        tbird_g["entities"].as_array().unwrap().len() >= 1000
            && tbird_g["relationships"].as_array().unwrap().len() >= 1000,
        "expected large unified DI graph for thunderbird-android"
    );
    assert!(
        tbird_g["metadata"]["unresolved"].as_array().is_some_and(|u| {
            u.iter().any(|item| {
                item["source"]
                    .as_str()
                    .is_some_and(|s| s.ends_with("/DomainToLegacyMessageMapper.kt"))
                    && item["code"] == "MALFORMED_INPUT"
                    && item["reason"] == "syntax_error_node"
            })
        }),
        "thunderbird discovery graph must retain matching MALFORMED_INPUT/syntax_error_node diagnostic for DomainToLegacyMessageMapper.kt"
    );
    let koin_reg_count = tbird_g["entities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "di_registration" && e["data"]["binding_family"] == "koin")
        .count();
    assert!(
        koin_reg_count >= 100,
        "expected >= 100 Koin di_registration entities in thunderbird-android, got {koin_reg_count}"
    );
    if let Some(ref pb) = proj_bin {
        validate_with_projections(pb, out_dir.path(), &tbird_di_graph_path, None);
    }
}

#[test]
fn metro_strict_and_discovery_projections_validate_with_upstream_cli() {
    let proj_bin = find_projections_bin();
    let repo = TempDir::new("metro_cli_e2e");
    repo.write("settings.gradle.kts", "include(\":app\")\n");
    repo.write(
        "app/build.gradle.kts",
        "plugins { id(\"com.android.application\") }\n",
    );
    repo.write(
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
    let out_dir = TempDir::new("metro_cli_out");
    for (view, file_name, expected_schema) in [
        ("di", "metro-di.json", "architecture/v0"),
        ("graph", "metro-graph.json", "graph/v0"),
    ] {
        let out_path = out_dir.path().join(file_name);
        let res = run_agm_standalone(&[
            "projections-emit",
            "--extractor",
            "di",
            "--view",
            view,
            "--repo",
            repo.path().to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ]);
        assert!(
            res.status.success(),
            "projections-emit --view {view} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let doc: Value = serde_json::from_slice(&fs::read(&out_path).unwrap()).unwrap();
        assert_valid_extraction_envelope(&doc);
        assert_eq!(doc["schema"], expected_schema);
        if let Some(ref pb) = proj_bin {
            validate_with_projections(pb, out_dir.path(), &out_path, None);
        }
    }
}
