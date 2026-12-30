//! Full subprocess stdio MCP JSON-RPC 2.0 E2E and real-world corpus verification tests.
//!
//! - Synthetic subprocess tests ALWAYS run against the real compiled `android-graph`
//!   binary over real OS pipes (`stdin`/`stdout`/`stderr`), indexing real files on disk.
//! - Corpus tests (`Signal-Android` 7,000+ files and `nowinandroid`) run when
//!   `ANDROID_GRAPH_CORPUS_DIR` points at the directory containing those checkouts.
//! - No host paths or proprietary code are hardcoded anywhere in this file.
//!
//! Known production defects kept intentionally LOUD as failing regression tests (no production
//! edits permitted in this verification branch):
//! 1. P0 `trace_dependency_path` edge-kind mismatch (`analysis/src/gradle/resolve.rs:3215,3220`
//!    emits `"dep"`, `store/src/query.rs:3059` allowlists `"depends_on" | "gradle_dep" | ...`).
//! 2. P1 `room_schema_diff` advertises `limit`/`cursor` (`mcp/tools.rs:195-219`) but ignores them
//!    (`store/src/query.rs:1566-1821`, `mcp/tools.rs:803-827`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_android-graph");
const MAX_WIRE_BYTES: usize = 32_768;
const MAX_LINE_ALLOC_BYTES: usize = 512 * 1024;
const MAX_STDERR_BYTES: usize = 1024 * 1024;
const MAX_REQUEST_LINE_BYTES: usize = 262_144;
const PROTOCOL_2025_06_18: &str = "2025-06-18";
const PROTOCOL_2025_11_25: &str = "2025-11-25";
const PROTOCOL_2026_07_28: &str = "2026-07-28";
const EXPECTED_TOOLS: [&str; 6] = [
    "find_di_binding",
    "graph_status",
    "manifest_entrypoints",
    "module_blast_radius",
    "room_schema_diff",
    "trace_dependency_path",
];
const RPC_METHOD_NOT_FOUND: i64 = -32601;
const RPC_INVALID_PARAMS: i64 = -32602;
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_EXIT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(60);

const SIGNAL_PINNED_HEAD: &str = "c05596c69b6af86bd7383ff32c30090f6d80d0d2";
const NIA_PINNED_HEAD: &str = "2982e63cb691ad49cd009aab43dc206fee6699c2";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Exclusively created temporary workspace directory (never deletes pre-existing paths).
struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        for _ in 0..1_000 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let candidate = base.join(format!(
                "agm-p3-e2e-{tag}-{}-{seq}-{nanos}",
                std::process::id()
            ));
            match std::fs::create_dir(&candidate) {
                Ok(()) => return Self { dir: candidate },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("failed to create exclusive temp workspace: {e}"),
            }
        }
        panic!("exhausted attempts creating exclusive temp workspace");
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(full, content).expect("write fixture file");
}

fn db_total_size_bytes(db_path: &Path) -> u64 {
    let base = db_path.as_os_str().to_string_lossy().into_owned();
    let mut total = 0u64;
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{base}{suffix}"));
        if let Ok(meta) = std::fs::metadata(p) {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Runs a short-lived subprocess with bounded stdout/stderr readers and a hard wall timeout.
fn run_command_bounded(cmd: &mut Command, label: &str, timeout: Duration) -> (i32, Vec<u8>, Vec<u8>) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {label}: {e}"));
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stdout.take(16 * 1024 * 1024).read_to_end(&mut buf);
        res.map(|_| buf).map_err(|e| e.to_string())
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let res = stderr.take(MAX_STDERR_BYTES as u64).read_to_end(&mut buf);
        res.map(|_| buf).map_err(|e| e.to_string())
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().expect("try_wait subprocess") {
            Some(s) => break s,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                panic!("{label} timed out after {timeout:?}");
            }
        }
    };

    let out_bytes = out_handle
        .join()
        .expect("join stdout thread")
        .unwrap_or_else(|e| panic!("{label} stdout read error: {e}"));
    let err_bytes = err_handle
        .join()
        .expect("join stderr thread")
        .unwrap_or_else(|e| panic!("{label} stderr read error: {e}"));
    (status.code().unwrap_or(-1), out_bytes, err_bytes)
}

fn run_cli_index(repo: &Path, db: &Path, full: bool) -> (Value, Duration) {
    let mut cmd = Command::new(BIN);
    cmd.args(["index", "--repo"])
        .arg(repo)
        .arg("--db")
        .arg(db)
        .args(["--format", "json"]);
    if full {
        cmd.arg("--full");
    }
    let started = Instant::now();
    let (code, stdout, stderr) = run_command_bounded(&mut cmd, "index", DEFAULT_CMD_TIMEOUT);
    let elapsed = started.elapsed();
    assert_eq!(
        code,
        0,
        "index failed (exit {code}); stderr_len={}",
        stderr.len()
    );
    assert!(
        stderr.is_empty(),
        "unexpected stderr during index ({} bytes)",
        stderr.len()
    );
    let parsed: Value = serde_json::from_slice(&stdout).expect("index stdout must be valid JSON");
    (parsed, elapsed)
}

fn run_cli_query_json(repo: &Path, db: &Path, extra_args: &[&str]) -> Value {
    let mut cmd = Command::new(BIN);
    cmd.args(["query", "--repo"])
        .arg(repo)
        .arg("--db")
        .arg(db)
        .args(["--format", "json"])
        .args(extra_args);
    let (code, stdout, stderr) = run_command_bounded(&mut cmd, "query", DEFAULT_CMD_TIMEOUT);
    assert_eq!(
        code,
        0,
        "query {:?} failed (exit {code}); stderr_len={}",
        extra_args,
        stderr.len()
    );
    assert!(
        stderr.is_empty(),
        "unexpected stderr during query {:?} ({} bytes)",
        extra_args,
        stderr.len()
    );
    serde_json::from_slice(&stdout).expect("query stdout must be valid JSON")
}

fn ensure_sqlite3_available() {
    let mut cmd = Command::new("sqlite3");
    cmd.args(["-readonly", "-json", ":memory:", "SELECT 1 AS ok;"]);
    let (code, out, _err) =
        run_command_bounded(&mut cmd, "sqlite3 -readonly -json probe", Duration::from_secs(5));
    assert_eq!(
        code, 0,
        "prerequisite missing: `sqlite3` CLI with `-readonly -json` support is required"
    );
    let parsed: Vec<Value> =
        serde_json::from_slice(&out).expect("sqlite3 -json probe output must parse");
    assert_eq!(parsed.first().and_then(|r| r["ok"].as_i64()), Some(1));
}

fn verify_corpus_revision(repo: &Path, expected_head: &str, name: &str) {
    let mut cmd = Command::new("git");
    cmd.args(["-C"]).arg(repo).args(["rev-parse", "HEAD"]);
    let (code, stdout, _stderr) =
        run_command_bounded(&mut cmd, "git rev-parse HEAD", Duration::from_secs(5));
    assert_eq!(code, 0, "failed to read git HEAD for corpus {name}");
    let actual = String::from_utf8(stdout)
        .expect("git HEAD utf-8")
        .trim()
        .to_string();
    assert_eq!(
        actual, expected_head,
        "corpus {name} checkout drift: pinned revision is {expected_head}, found {actual}"
    );
}

fn sqlite_query_json(db: &Path, sql: &str) -> Vec<Value> {
    let mut cmd = Command::new("sqlite3");
    cmd.args(["-readonly", "-json"]).arg(db).arg(sql);
    let (code, stdout, stderr) = run_command_bounded(&mut cmd, "sqlite3", Duration::from_secs(15));
    assert_eq!(
        code,
        0,
        "sqlite3 failed (exit {code}) for SQL `{sql}`: {}",
        String::from_utf8_lossy(&stderr)
    );
    let text = String::from_utf8(stdout).expect("sqlite3 utf-8 output");
    if text.trim().is_empty() {
        return Vec::new();
    }
    serde_json::from_str(&text).expect("sqlite3 -json output must parse")
}

/// Dynamic host-path markers (avoids false positives on unrelated repo-relative paths).
fn host_path_markers(repo: &Path, db: &Path) -> Vec<(&'static str, String)> {
    let mut markers = Vec::new();
    let mut push_unique = |label: &'static str, raw: String| {
        if raw.len() >= 6 && !markers.iter().any(|(_, v): &(&str, String)| v == &raw) {
            markers.push((label, raw));
        }
    };
    if let Ok(canon_repo) = std::fs::canonicalize(repo) {
        push_unique("canonical_repo_root", canon_repo.to_string_lossy().into_owned());
    }
    push_unique("repo_path", repo.to_string_lossy().into_owned());
    if let Ok(canon_db) = std::fs::canonicalize(db) {
        push_unique("canonical_db_path", canon_db.to_string_lossy().into_owned());
    }
    push_unique("db_path", db.to_string_lossy().into_owned());
    if let Some(db_parent) = db.parent() {
        push_unique("db_parent_dir", db_parent.to_string_lossy().into_owned());
    }
    if let Ok(home) = std::env::var("HOME") {
        push_unique("home_dir", home);
    }
    markers
}

/// Recursively inspects decoded JSON strings (catching JSON Unicode escapes and nested JSON text)
/// without printing raw sensitive values on failure.
fn check_value_for_leaks(
    value: &Value,
    pointer: &str,
    markers: &[(&'static str, String)],
    canaries: &[&str],
) {
    match value {
        Value::String(s) => {
            for (label, needle) in markers {
                assert!(
                    !s.contains(needle.as_str()),
                    "host path leak (category={label}) at JSON pointer `{pointer}`"
                );
            }
            for canary in canaries {
                assert!(
                    !s.contains(canary),
                    "input canary reflected at JSON pointer `{pointer}`"
                );
            }
            // If this string itself embeds JSON (like `content[0].text`), inspect recursively.
            let trimmed = s.trim();
            if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
                || (trimmed.starts_with('[') && trimmed.ends_with(']')))
                && let Ok(nested) = serde_json::from_str::<Value>(trimmed)
            {
                check_value_for_leaks(&nested, &format!("{pointer}<embedded>"), markers, canaries);
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                check_value_for_leaks(item, &format!("{pointer}/{idx}"), markers, canaries);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                for (label, needle) in markers {
                    assert!(
                        !k.contains(needle.as_str()),
                        "host path leak in JSON key (category={label}) at `{pointer}`"
                    );
                }
                check_value_for_leaks(v, &format!("{pointer}/{k}"), markers, canaries);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Reads a single LF-terminated line bounded to `max_bytes` so broken output cannot OOM the test.
fn read_bounded_line(reader: &mut BufReader<impl Read>, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    loop {
        let available = reader.fill_buf().map_err(|e| e.to_string())?;
        if available.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_bytes {
                return Err(format!("stdout line exceeded {max_bytes} byte safety bound"));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(Some(out));
        }
        let len = available.len();
        if out.len() + len > max_bytes {
            return Err(format!("unterminated stdout exceeded {max_bytes} byte safety bound"));
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

/// Strict JSON-RPC 2.0 response envelope validation (requires exactly one of `result` / `error`).
fn validate_jsonrpc_response_envelope(parsed: &Value) {
    let obj = parsed
        .as_object()
        .expect("JSON-RPC response must be an object");
    assert_eq!(
        obj.get("jsonrpc").and_then(Value::as_str),
        Some("2.0"),
        "missing or wrong jsonrpc version"
    );
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    assert_ne!(
        has_result, has_error,
        "JSON-RPC response must contain exactly one of `result` or `error`"
    );
    if let Some(err) = obj.get("error") {
        let err_obj = err.as_object().expect("JSON-RPC error must be an object");
        assert!(
            err_obj.get("code").and_then(Value::as_i64).is_some(),
            "JSON-RPC error.code must be an integer"
        );
        assert!(
            err_obj.get("message").and_then(Value::as_str).is_some(),
            "JSON-RPC error.message must be a string"
        );
    }
}

/// Real subprocess stdio JSON-RPC 2.0 client over OS pipes with bounded reads, non-blocking
/// writer thread, strict envelope validation, and race-free EOF drain.
struct McpStdioClient {
    child: Child,
    write_tx: Option<mpsc::SyncSender<Vec<u8>>>,
    write_thread: Option<JoinHandle<Result<(), String>>>,
    stdout_rx: Receiver<Result<Vec<u8>, String>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<Result<String, String>>>,
    next_id: i64,
    markers: Vec<(&'static str, String)>,
    read_timeout: Duration,
    max_wire_seen: usize,
    frames_received: usize,
}

impl McpStdioClient {
    fn spawn(repo: &Path, db: &Path) -> Self {
        let mut child = Command::new(BIN)
            .args(["mcp", "serve", "--repo"])
            .arg(repo)
            .arg("--db")
            .arg(db)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn android-graph mcp serve");

        let stdin: ChildStdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");

        // Writer thread prevents deadlocks when sending large/concurrent payloads while reading.
        let (write_tx, write_rx) = mpsc::sync_channel::<Vec<u8>>(64);
        let write_thread = std::thread::spawn(move || {
            let mut stdin = stdin;
            while let Ok(chunk) = write_rx.recv() {
                if let Err(e) = stdin.write_all(&chunk) {
                    return Err(e.to_string());
                }
                if let Err(e) = stdin.flush() {
                    return Err(e.to_string());
                }
            }
            drop(stdin);
            Ok(())
        });

        let (tx, rx) = mpsc::channel();
        let stdout_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                match read_bounded_line(&mut reader, MAX_LINE_ALLOC_BYTES) {
                    Ok(None) => break,
                    Ok(Some(bytes)) => {
                        if tx.send(Ok(bytes)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });

        let stderr_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            stderr
                .take(MAX_STDERR_BYTES as u64)
                .read_to_end(&mut buf)
                .map_err(|e| format!("stderr read error: {e}"))?;
            String::from_utf8(buf).map_err(|e| format!("stderr invalid UTF-8: {e}"))
        });

        Self {
            child,
            write_tx: Some(write_tx),
            write_thread: Some(write_thread),
            stdout_rx: rx,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            next_id: 1,
            markers: host_path_markers(repo, db),
            read_timeout: DEFAULT_READ_TIMEOUT,
            max_wire_seen: 0,
            frames_received: 0,
        }
    }

    fn try_send_raw_bytes(&mut self, bytes: &[u8]) -> Result<(), String> {
        let tx = self.write_tx.as_ref().ok_or_else(|| "stdin already closed".to_string())?;
        tx.send(bytes.to_vec()).map_err(|e| format!("stdin writer closed: {e}"))
    }

    fn send_raw_bytes(&mut self, bytes: &[u8]) {
        self.try_send_raw_bytes(bytes).expect("send raw bytes to MCP stdin");
    }

    fn send_raw_line(&mut self, line: &str) {
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        self.send_raw_bytes(&buf);
    }

    fn send_request_with_id(&mut self, id: Value, method: &str, params: Value) {
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.send_raw_line(&serde_json::to_string(&msg).expect("serialize request"));
    }

    fn send_request(&mut self, method: &str, params: Value) -> i64 {
        let id = self.next_id;
        self.next_id += 1;
        self.send_request_with_id(json!(id), method, params);
        id
    }

    fn read_jsonrpc_line(&mut self, canaries: &[&str]) -> (Value, usize) {
        let bytes = match self.stdout_rx.recv_timeout(self.read_timeout) {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => panic!("stdout read error: {e}"),
            Err(RecvTimeoutError::Timeout) => {
                panic!("timed out after {:?} waiting for MCP stdout frame", self.read_timeout);
            }
            Err(RecvTimeoutError::Disconnected) => {
                panic!("MCP stdout closed unexpectedly before sending response");
            }
        };

        let wire_len = bytes.len();
        self.frames_received += 1;
        if wire_len > self.max_wire_seen {
            self.max_wire_seen = wire_len;
        }
        assert!(
            bytes.ends_with(b"\n"),
            "stdout line must end with '\\n' (got {wire_len} bytes)"
        );
        let raw_line = String::from_utf8(bytes).expect("stdout line must be strict UTF-8");
        assert!(
            !raw_line.trim().is_empty(),
            "stdout contained blank contamination line"
        );
        let parsed: Value = serde_json::from_str(raw_line.trim_end_matches('\n'))
            .unwrap_or_else(|e| panic!("non-JSON-RPC stdout contamination: {e}"));
        validate_jsonrpc_response_envelope(&parsed);
        check_value_for_leaks(&parsed, "", &self.markers, canaries);
        (parsed, wire_len)
    }

    fn request(&mut self, method: &str, params: Value) -> (Value, usize) {
        self.request_with_canaries(method, params, &[])
    }

    fn request_with_canaries(&mut self, method: &str, params: Value, canaries: &[&str]) -> (Value, usize) {
        let id = self.send_request(method, params);
        let (resp, wire_len) = self.read_jsonrpc_line(canaries);
        assert_eq!(
            resp.get("id").and_then(Value::as_i64),
            Some(id),
            "mismatched response id for {method}"
        );
        (resp, wire_len)
    }

    fn notify(&mut self, method: &str, params: Option<Value>) {
        let mut msg = serde_json::Map::new();
        msg.insert("jsonrpc".to_string(), json!("2.0"));
        msg.insert("method".to_string(), json!(method));
        if let Some(p) = params {
            msg.insert("params".to_string(), p);
        }
        self.send_raw_line(&serde_json::to_string(&Value::Object(msg)).expect("serialize notify"));
    }

    fn assert_no_spurious_stdout(&self, window: Duration) {
        match self.stdout_rx.recv_timeout(window) {
            Err(RecvTimeoutError::Timeout) => {}
            Ok(Ok(bytes)) => panic!("unexpected stdout frame during silence window ({} bytes)", bytes.len()),
            Ok(Err(e)) => panic!("stdout read error during silence window: {e}"),
            Err(RecvTimeoutError::Disconnected) => panic!("stdout disconnected unexpectedly"),
        }
    }

    fn initialize_version(&mut self, requested: &str, expected: &str) -> Value {
        let (resp, _len) = self.request(
            "initialize",
            json!({
                "protocolVersion": requested,
                "capabilities": {},
                "clientInfo": {
                    "name": "corpus-signal-mcp-e2e",
                    "version": "0.1.0"
                }
            }),
        );
        assert!(resp.get("error").is_none(), "initialize failed: {resp}");
        let result = resp.get("result").expect("initialize result").clone();
        assert_eq!(
            result.get("protocolVersion").and_then(Value::as_str),
            Some(expected)
        );
        assert_eq!(
            result["serverInfo"]["name"].as_str(),
            Some("android-graph")
        );
        assert!(
            result["capabilities"]["tools"].is_object(),
            "expected tools capability in initialize result"
        );
        self.notify("notifications/initialized", None);
        self.assert_no_spurious_stdout(Duration::from_millis(80));
        result
    }

    fn initialize(&mut self) -> Value {
        self.initialize_version(PROTOCOL_2025_06_18, PROTOCOL_2025_06_18)
    }

    fn list_tools(&mut self) -> Vec<Value> {
        let (resp, _len) = self.request("tools/list", json!({}));
        assert!(resp.get("error").is_none(), "tools/list failed: {resp}");
        let tools = resp["result"]["tools"]
            .as_array()
            .expect("tools/list result.tools must be an array")
            .clone();
        let mut names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name string"))
            .collect();
        names.sort_unstable();
        assert_eq!(names, EXPECTED_TOOLS, "unexpected tool catalog");
        for tool in &tools {
            let name = tool["name"].as_str().unwrap_or("?");
            let ann = &tool["annotations"];
            assert_eq!(ann["readOnlyHint"].as_bool(), Some(true), "{name}: readOnlyHint");
            assert_eq!(ann["destructiveHint"].as_bool(), Some(false), "{name}: destructiveHint");
            assert_eq!(ann["idempotentHint"].as_bool(), Some(true), "{name}: idempotentHint");
            assert_eq!(ann["openWorldHint"].as_bool(), Some(false), "{name}: openWorldHint");
        }
        tools
    }

    fn verify_dual_encoding(tool_name: &str, result: &Value) -> Value {
        let content = result["content"]
            .as_array()
            .unwrap_or_else(|| panic!("{tool_name}: content must be an array"));
        assert_eq!(content.len(), 1, "{tool_name}: expected exactly 1 content block");
        assert_eq!(content[0]["type"].as_str(), Some("text"));
        let text = content[0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{tool_name}: content[0].text must be string"));
        let parsed_text: Value = serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("{tool_name}: content[0].text invalid JSON: {e}"));
        let structured = result
            .get("structuredContent")
            .unwrap_or_else(|| panic!("{tool_name}: missing structuredContent"));
        assert!(
            structured.is_object(),
            "{tool_name}: structuredContent must be a JSON object"
        );
        assert_eq!(
            &parsed_text, structured,
            "{tool_name}: content[0].text JSON must equal structuredContent"
        );
        structured.clone()
    }

    fn call_tool(&mut self, name: &str, args: Value) -> (Value, usize) {
        let (resp, wire_len) = self.request(
            "tools/call",
            json!({
                "name": name,
                "arguments": args,
            }),
        );
        assert!(
            wire_len <= MAX_WIRE_BYTES,
            "{name}: wire frame {wire_len} bytes exceeds {MAX_WIRE_BYTES}"
        );
        assert!(resp.get("error").is_none(), "{name}: unexpected JSON-RPC error: {resp}");
        let result = &resp["result"];
        if let Some(is_err) = result.get("isError") {
            let b = is_err
                .as_bool()
                .unwrap_or_else(|| panic!("{name}: isError must be boolean"));
            assert!(!b, "{name}: unexpected tool error: {result}");
        }
        let structured = Self::verify_dual_encoding(name, result);
        (structured, wire_len)
    }

    fn call_tool_expect_tool_error(
        &mut self,
        name: &str,
        args: Value,
        canaries: &[&str],
    ) -> (Value, usize) {
        let (resp, wire_len) = self.request_with_canaries(
            "tools/call",
            json!({
                "name": name,
                "arguments": args,
            }),
            canaries,
        );
        assert!(
            wire_len <= MAX_WIRE_BYTES,
            "{name} error: wire frame {wire_len} bytes exceeds {MAX_WIRE_BYTES}"
        );
        assert!(
            resp.get("error").is_none(),
            "{name}: expected tool error envelope, got RPC error: {resp}"
        );
        let result = &resp["result"];
        assert_eq!(
            result.get("isError").and_then(Value::as_bool),
            Some(true),
            "{name}: expected isError: true, got: {result}"
        );
        let structured = Self::verify_dual_encoding(name, result);
        (structured, wire_len)
    }

    fn call_tool_expect_rpc_error(
        &mut self,
        name: &str,
        args: Value,
        canaries: &[&str],
    ) -> (i64, Value, usize) {
        let (resp, wire_len) = self.request_with_canaries(
            "tools/call",
            json!({
                "name": name,
                "arguments": args,
            }),
            canaries,
        );
        assert!(
            wire_len <= MAX_WIRE_BYTES,
            "{name} RPC error: wire frame {wire_len} bytes exceeds {MAX_WIRE_BYTES}"
        );
        let err = resp
            .get("error")
            .unwrap_or_else(|| panic!("{name}: expected JSON-RPC error, got: {resp}"));
        assert!(
            err.get("data").is_none(),
            "{name}: sanitized RPC error must not carry `data` field"
        );
        let code = err["code"].as_i64().expect("error.code integer");
        (code, err.clone(), wire_len)
    }

    /// Waits for autonomous exit WITHOUT closing stdin (used to prove server-side rejection).
    fn wait_autonomous_exit(mut self, timeout: Duration) -> (i32, String, Vec<Vec<u8>>) {
        let deadline = Instant::now() + timeout;
        let status = loop {
            match self.child.try_wait().expect("try_wait child") {
                Some(s) => break s,
                None if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                None => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    drop(self.write_tx.take());
                    let _ = self.write_thread.take().map(|t| t.join());
                    let _ = self.stdout_thread.take().map(|t| t.join());
                    let _ = self.stderr_thread.take().map(|t| t.join());
                    panic!("server did not autonomously close transport within {timeout:?}");
                }
            }
        };

        drop(self.write_tx.take());
        let _ = self.write_thread.take().map(|t| t.join());
        // Race-free drain: join stdout reader BEFORE checking channel.
        if let Some(t) = self.stdout_thread.take() {
            t.join().expect("join stdout reader thread");
        }
        let mut emitted = Vec::new();
        for item in self.stdout_rx.try_iter() {
            match item {
                Ok(b) => emitted.push(b),
                Err(e) => panic!("stdout read error during autonomous exit: {e}"),
            }
        }
        let stderr = self
            .stderr_thread
            .take()
            .expect("stderr thread")
            .join()
            .expect("join stderr thread")
            .expect("stderr valid UTF-8");
        (status.code().unwrap_or(-1), stderr, emitted)
    }

    /// Closes stdin, waits for exit, joins stdout reader FIRST, and verifies zero trailing bytes.
    fn shutdown_and_verify_clean_with_stderr(
        mut self,
        allow_stderr: bool,
    ) -> (i32, String, usize, usize) {
        drop(self.write_tx.take());
        let deadline = Instant::now() + DEFAULT_EXIT_TIMEOUT;
        let status = loop {
            match self.child.try_wait().expect("try_wait child") {
                Some(s) => break s,
                None if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                None => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    if let Some(wt) = self.write_thread.take() {
                        let _ = wt.join();
                    }
                    panic!("MCP server did not exit within {DEFAULT_EXIT_TIMEOUT:?} after stdin EOF");
                }
            }
        };
        if let Some(wt) = self.write_thread.take() {
            wt.join()
                .expect("join stdin writer thread")
                .expect("stdin writer must flush cleanly before EOF");
        }

        // Join stdout reader FIRST so no buffered pipe bytes can race past try_iter().
        if let Some(t) = self.stdout_thread.take() {
            t.join().expect("join stdout reader thread");
        }
        let mut leftover_bytes = 0usize;
        for item in self.stdout_rx.try_iter() {
            match item {
                Ok(b) => leftover_bytes += b.len(),
                Err(e) => panic!("stdout read error at EOF: {e}"),
            }
        }
        assert_eq!(
            leftover_bytes, 0,
            "unexpected trailing stdout bytes after EOF: {leftover_bytes}"
        );

        let stderr = self
            .stderr_thread
            .take()
            .expect("stderr thread")
            .join()
            .expect("join stderr reader thread")
            .expect("stderr must be valid UTF-8 without read errors");

        assert!(
            !stderr.contains("panicked at") && !stderr.contains("RUST_BACKTRACE"),
            "panic detected on MCP server stderr"
        );
        if !allow_stderr {
            assert!(
                stderr.is_empty(),
                "expected empty stderr on clean MCP session, got {} bytes",
                stderr.len()
            );
        }
        let code = status.code().unwrap_or(-1);
        assert_eq!(code, 0, "expected exit code 0 on stdin EOF, got {code}");
        (code, stderr, self.frames_received, self.max_wire_seen)
    }

    fn shutdown_and_verify_clean(self) -> (i32, String, usize, usize) {
        self.shutdown_and_verify_clean_with_stderr(false)
    }
}

impl Drop for McpStdioClient {
    fn drop(&mut self) {
        if self.write_tx.is_some() {
            drop(self.write_tx.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Shared strict paginator: enforces progress, non-empty non-terminal pages, limit bounds,
/// snapshot identity invariance, delivery/cursor agreement, and bounded page count.
fn paginate_all(
    client: &mut McpStdioClient,
    tool: &str,
    base_args: Value,
    limit: usize,
    max_pages: usize,
) -> (Vec<Value>, usize, Option<String>) {
    let mut all_items = Vec::new();
    let mut seen_cursors = BTreeSet::new();
    let mut first_cursor = None;
    let mut cursor: Option<String> = None;
    let mut expected_identity: Option<Value> = None;
    let mut pages = 0usize;

    loop {
        let mut args = base_args.clone();
        args["limit"] = json!(limit);
        if let Some(ref c) = cursor {
            args["cursor"] = json!(c);
        }
        let (page, _) = client.call_tool(tool, args);
        pages += 1;
        assert!(
            pages <= max_pages,
            "{tool}: pagination exceeded max_pages={max_pages}"
        );

        let identity = page["meta"]["identity"].clone();
        assert!(
            identity.is_object(),
            "{tool}: missing meta.identity object"
        );
        if let Some(ref exp) = expected_identity {
            assert_eq!(&identity, exp, "{tool}: snapshot identity changed mid-pagination");
        } else {
            expected_identity = Some(identity);
        }

        let items = page["items"]
            .as_array()
            .unwrap_or_else(|| panic!("{tool}: items must be array"));
        assert!(
            items.len() <= limit,
            "{tool}: page returned {} items > limit {limit}",
            items.len()
        );
        let next = match page.get("next_cursor") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Null) => None,
            other => panic!("{tool}: next_cursor must be string or null, got {other:?}"),
        };
        if let Some(ref next_c) = next {
            assert_eq!(
                page["completeness"]["delivery"].as_str(),
                Some("has_more"),
                "{tool}: next_cursor present requires delivery=has_more"
            );
            assert!(
                !items.is_empty(),
                "{tool}: non-terminal page must not be empty"
            );
            assert!(
                seen_cursors.insert(next_c.clone()),
                "{tool}: pagination cursor repeated (infinite loop hazard)"
            );
            if first_cursor.is_none() {
                first_cursor = Some(next_c.clone());
            }
        } else {
            assert_eq!(
                page["completeness"]["delivery"].as_str(),
                Some("complete"),
                "{tool}: null next_cursor requires delivery=complete"
            );
        }

        all_items.extend(items.iter().cloned());
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }

    (all_items, pages, first_cursor)
}

fn build_synthetic_repo(root: &Path) {
    write_file(
        root,
        "settings.gradle.kts",
        r#"rootProject.name = "SynthApp"
include(":app")
include(":feature:home")
include(":core:ui")
include(":core:model")
include(":screener")
"#,
    );

    write_file(
        root,
        "app/build.gradle.kts",
        r#"plugins {
    id("com.android.application")
}
android {
    namespace = "com.example.synth"
}
dependencies {
    implementation(project(":feature:home"))
}
"#,
    );
    write_file(
        root,
        "feature/home/build.gradle.kts",
        r#"plugins {
    id("com.android.library")
}
android {
    namespace = "com.example.synth.home"
}
dependencies {
    implementation(project(":core:ui"))
}
"#,
    );
    // Intentional 2-node cross-configuration cycle (:core:ui <-> :screener).
    write_file(
        root,
        "core/ui/build.gradle.kts",
        r#"plugins {
    id("com.android.library")
}
android {
    namespace = "com.example.synth.ui"
}
dependencies {
    api(project(":core:model"))
    testFixturesApi(project(":screener"))
}
"#,
    );
    write_file(
        root,
        "screener/build.gradle.kts",
        r#"plugins {
    id("com.android.library")
}
android {
    namespace = "com.example.synth.screener"
}
dependencies {
    implementation(project(":core:ui"))
}
"#,
    );
    write_file(
        root,
        "core/model/build.gradle.kts",
        r#"plugins {
    id("com.android.library")
    id("androidx.room")
}
android {
    namespace = "com.example.synth.model"
}
room {
    schemaDirectory("$projectDir/schemas")
}
"#,
    );

    write_file(
        root,
        "core/model/schemas/com.example.synth.model.AppDatabase/1.json",
        r#"{
  "formatVersion": 1,
  "database": {
    "version": 1,
    "identityHash": "synth_v1",
    "entities": [
      {
        "tableName": "items",
        "createSql": "CREATE TABLE IF NOT EXISTS `items` (`id` INTEGER NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": []
      }
    ],
    "views": [],
    "setupQueries": []
  }
}"#,
    );
    write_file(
        root,
        "core/model/schemas/com.example.synth.model.AppDatabase/2.json",
        r#"{
  "formatVersion": 1,
  "database": {
    "version": 2,
    "identityHash": "synth_v2",
    "entities": [
      {
        "tableName": "items",
        "createSql": "CREATE TABLE IF NOT EXISTS `items` (`id` INTEGER NOT NULL, `title` TEXT NOT NULL, PRIMARY KEY(`id`))",
        "fields": [
          { "fieldPath": "id", "columnName": "id", "affinity": "INTEGER", "notNull": true },
          { "fieldPath": "title", "columnName": "title", "affinity": "TEXT", "notNull": true }
        ],
        "primaryKey": { "autoGenerate": false, "columnNames": ["id"] },
        "indices": [],
        "foreignKeys": []
      }
    ],
    "views": [],
    "setupQueries": []
  }
}"#,
    );

    write_file(
        root,
        "core/model/src/main/kotlin/com/example/synth/model/SampleRepository.kt",
        "package com.example.synth.model\n\ninterface SampleRepository\n",
    );
    write_file(
        root,
        "core/model/src/main/kotlin/com/example/synth/model/RealSampleRepository.kt",
        "package com.example.synth.model\n\nimport javax.inject.Inject\n\nclass RealSampleRepository @Inject constructor() : SampleRepository\n",
    );
    write_file(
        root,
        "core/model/src/main/kotlin/com/example/synth/model/ModelModule.kt",
        r#"package com.example.synth.model

import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent

@Module
@InstallIn(SingletonComponent::class)
abstract class ModelModule {
    @Binds
    abstract fun bindSampleRepository(impl: RealSampleRepository): SampleRepository
}
"#,
    );

    let mut manifest = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:name=".SynthApplication">
        <activity
            android:name=".DeepLinkActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="synth" android:host="open" android:pathPrefix="/items" />
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <data android:scheme="https" android:host="example.org" />
            </intent-filter>
        </activity>
        <activity-alias
            android:name=".DeepLinkAlias"
            android:targetActivity=".DeepLinkActivity"
            android:exported="true" />
"#,
    );
    for i in 0..24 {
        manifest.push_str(&format!(
            "        <activity android:name=\".Screen{i:02}Activity\" android:exported=\"true\" />\n"
        ));
    }
    manifest.push_str("    </application>\n</manifest>\n");
    write_file(root, "app/src/main/AndroidManifest.xml", &manifest);
}

fn gradle_module_id_map(db: &Path) -> BTreeMap<String, String> {
    let rows = sqlite_query_json(
        db,
        "SELECT label, id FROM nodes WHERE domain='gradle' AND kind='module' ORDER BY label;",
    );
    rows.into_iter()
        .map(|r| {
            (
                r["label"].as_str().unwrap().to_string(),
                r["id"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PersistedDepEdge {
    from_id: String,
    to_id: String,
    kind: String,
    config_name: String,
}

fn gradle_dep_edge_map(db: &Path) -> BTreeMap<String, PersistedDepEdge> {
    let rows = sqlite_query_json(
        db,
        "SELECT e.id, e.from_id, e.to_id, e.kind, g.config_name \
         FROM edges e JOIN gradle_deps g ON g.edge_id = e.id \
         WHERE e.domain = 'gradle';",
    );
    rows.into_iter()
        .map(|r| {
            (
                r["id"].as_str().unwrap().to_string(),
                PersistedDepEdge {
                    from_id: r["from_id"].as_str().unwrap().to_string(),
                    to_id: r["to_id"].as_str().unwrap().to_string(),
                    kind: r["kind"].as_str().unwrap().to_string(),
                    config_name: r["config_name"].as_str().unwrap().to_string(),
                },
            )
        })
        .collect()
}

fn verify_exact_trace_result(
    label: &str,
    res: &Value,
    expected_hops: &[(&str, &str, &str)], // (from_label, to_label, config_name)
    module_ids: &BTreeMap<String, String>,
    dep_edges: &BTreeMap<String, PersistedDepEdge>,
) -> Vec<String> {
    let mut errs = Vec::new();
    if res["found"].as_bool() != Some(true) {
        errs.push(format!(
            "{label}: expected found=true, got found={} stop_reason={} coverage={}",
            res["found"], res["stop_reason"], res["coverage"]
        ));
        return errs;
    }
    if res["stop_reason"].as_str() != Some("FOUND") {
        errs.push(format!("{label}: expected stop_reason=FOUND, got {}", res["stop_reason"]));
    }
    let exp_len = expected_hops.len() as u64;
    if res["shortest_length"].as_u64() != Some(exp_len) {
        errs.push(format!("{label}: expected shortest_length={exp_len}, got {}", res["shortest_length"]));
    }
    if res["hops_total"].as_u64() != Some(exp_len) {
        errs.push(format!("{label}: expected hops_total={exp_len}, got {}", res["hops_total"]));
    }
    if res["hops_truncated"].as_bool() != Some(false) {
        errs.push(format!("{label}: expected hops_truncated=false"));
    }
    if res["truncated"].as_bool() != Some(false) {
        errs.push(format!("{label}: expected truncated=false"));
    }
    if res["completeness"]["delivery"].as_str() != Some("complete") {
        errs.push(format!("{label}: expected delivery=complete"));
    }
    if res["hop_confidence_scope"].as_str() != Some("declaration_knowledge_only") {
        errs.push(format!("{label}: expected hop_confidence_scope=declaration_knowledge_only"));
    }
    let hops = res["hops"].as_array().cloned().unwrap_or_default();
    if hops.len() != expected_hops.len() {
        errs.push(format!("{label}: expected {} hops, got {}", expected_hops.len(), hops.len()));
        return errs;
    }
    for (idx, ((from_lbl, to_lbl, exp_cfg), hop)) in expected_hops.iter().zip(hops.iter()).enumerate() {
        let Some(exp_from) = module_ids.get(*from_lbl) else {
            errs.push(format!("{label} hop[{idx}]: missing indexed module node {from_lbl}"));
            continue;
        };
        let Some(exp_to) = module_ids.get(*to_lbl) else {
            errs.push(format!("{label} hop[{idx}]: missing indexed module node {to_lbl}"));
            continue;
        };
        if hop["from_id"].as_str() != Some(exp_from.as_str())
            || hop["to_id"].as_str() != Some(exp_to.as_str())
        {
            errs.push(format!(
                "{label} hop[{idx}]: expected ({exp_from} -> {exp_to}), got ({} -> {})",
                hop["from_id"], hop["to_id"]
            ));
        }
        if hop["kind"].as_str() != Some("dep") {
            errs.push(format!("{label} hop[{idx}]: expected kind=dep, got {}", hop["kind"]));
        }
        let edge_id = hop["edge_id"].as_str().unwrap_or("");
        match dep_edges.get(edge_id) {
            None => errs.push(format!("{label} hop[{idx}]: returned edge_id `{edge_id}` not found in persisted gradle_deps")),
            Some(pe) => {
                if pe.from_id != *exp_from || pe.to_id != *exp_to || pe.kind != "dep" || pe.config_name != *exp_cfg {
                    errs.push(format!(
                        "{label} hop[{idx}]: persisted edge mismatch for `{edge_id}`: got {pe:?}, expected ({exp_from} -> {exp_to}, dep, {exp_cfg})"
                    ));
                }
            }
        }
    }
    errs
}

#[test]
fn synthetic_mcp_stdio_lifecycle_pagination_cursor_binding_errors_and_freshness() {
    let ws = TempWorkspace::new("synth-lifecycle");
    let repo = ws.path().join("repo");
    let db = ws.path().join("graph.db");
    let other_repo = ws.path().join("other-repo");
    let other_db = ws.path().join("other.db");
    let missing_db = ws.path().join("does-not-exist.db");
    build_synthetic_repo(&repo);
    build_synthetic_repo(&other_repo);

    let (idx_v1, _) = run_cli_index(&repo, &db, true);
    let gen_v1 = idx_v1["identity"]["write_generation"].as_u64().unwrap();
    run_cli_index(&other_repo, &other_db, true);
    let mod_ids = gradle_module_id_map(&db);

    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();
    client.list_tools();

    // 1. module_blast_radius: exact IDs, self-exclusion, max_depth, include_tests, summary agreement.
    let (br_model_sum, _) = client.call_tool(
        "module_blast_radius",
        json!({ "target": ":core:model", "section": "summary" }),
    );
    assert_eq!(
        br_model_sum["summary"]["truth_boundary"].as_str(),
        Some("static_declarations_only")
    );
    let (br_model_items, br_pages, _) = paginate_all(
        &mut client,
        "module_blast_radius",
        json!({ "target": ":core:model", "section": "runtime_impact" }),
        1,
        10,
    );
    assert!(br_pages >= 4);
    let affected_ids: BTreeSet<&str> = br_model_items
        .iter()
        .map(|i| i["module_id"].as_str().unwrap())
        .collect();
    assert_eq!(affected_ids.len(), br_model_items.len(), "duplicate module in blast bucket");
    assert!(
        !affected_ids.contains(mod_ids[":core:model"].as_str()),
        "target module must be excluded from its own blast radius"
    );
    for expected in [":core:ui", ":feature:home", ":app", ":screener"] {
        assert!(
            affected_ids.contains(mod_ids[expected].as_str()),
            "expected {expected} in :core:model runtime_impact"
        );
    }
    assert_eq!(
        br_model_sum["summary"]["runtime_impact"].as_u64(),
        Some(br_model_items.len() as u64),
        "summary runtime_impact must equal paginated item count"
    );

    // max_depth=1 caps propagation to direct dependents (:core:ui only).
    let (br_depth1, _) = client.call_tool(
        "module_blast_radius",
        json!({
            "target": ":core:model",
            "section": "runtime_impact",
            "max_depth": 1,
            "limit": 50
        }),
    );
    let d1_ids: BTreeSet<&str> = br_depth1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["module_id"].as_str().unwrap())
        .collect();
    assert_eq!(d1_ids, BTreeSet::from([mod_ids[":core:ui"].as_str()]));

    // Cycle termination with include_tests true vs false on :screener.
    let (br_scr_tests, _) = client.call_tool(
        "module_blast_radius",
        json!({
            "target": ":screener",
            "section": "test_fixtures",
            "include_tests": true,
            "limit": 50
        }),
    );
    let scr_items = br_scr_tests["items"].as_array().unwrap();
    assert_eq!(scr_items.len(), 1);
    assert_eq!(scr_items[0]["module_id"].as_str(), Some(mod_ids[":core:ui"].as_str()));
    assert_eq!(scr_items[0]["component_kind"].as_str(), Some("test_fixtures"));
    assert_eq!(scr_items[0]["depth"].as_u64(), Some(1));

    let (br_scr_no_tests, _) = client.call_tool(
        "module_blast_radius",
        json!({
            "target": ":screener",
            "section": "test_fixtures",
            "include_tests": false,
            "limit": 50
        }),
    );
    assert!(
        br_scr_no_tests["items"].as_array().unwrap().is_empty(),
        "include_tests=false must exclude fixture-only edge"
    );

    // 2. find_di_binding
    let (di_res, _) = client.call_tool("find_di_binding", json!({ "type": "SampleRepository" }));
    assert_eq!(di_res["lookup_outcome"].as_str(), Some("unique"));
    assert_eq!(di_res["distinct_match_count"].as_u64(), Some(1));
    assert_eq!(di_res["possible_match_count"].as_u64(), Some(0));
    assert_eq!(di_res["blocker_count"].as_u64(), Some(0));
    assert_eq!(di_res["items"][0]["family"].as_str(), Some("dagger"));
    assert_eq!(di_res["items"][0]["binding_kind"].as_str(), Some("alias"));

    // 3. room_schema_diff (default args — ignored limit/cursor contract bug has dedicated test).
    let (room_res, _) = client.call_tool("room_schema_diff", json!({}));
    assert_eq!(room_res["mode"].as_str(), Some("comparison"));
    assert_eq!(room_res["report"]["from_version"].as_i64(), Some(1));
    assert_eq!(room_res["report"]["to_version"].as_i64(), Some(2));
    assert!(
        room_res["report"]["structural_changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["change_code"].as_str() == Some("non_null_column_added_without_usable_default"))
    );

    // 4. manifest_entrypoints: strict pagination + full cursor binding sequence.
    let (all_manifest, _) = client.call_tool(
        "manifest_entrypoints",
        json!({ "view": "components", "limit": 50 }),
    );
    let expected_ids: Vec<String> = all_manifest["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["component_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(expected_ids.len(), 26);

    let (paged_items, pages, first_cursor) = paginate_all(
        &mut client,
        "manifest_entrypoints",
        json!({ "view": "components" }),
        6,
        10,
    );
    assert_eq!(pages, 5);
    let paged_ids: Vec<String> = paged_items
        .iter()
        .map(|i| i["component_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(paged_ids, expected_ids);

    // Limit change alone MUST remain valid and return exact 7th component.
    let c1 = first_cursor.expect("page 1 cursor");
    let (limit1_page, _) = client.call_tool(
        "manifest_entrypoints",
        json!({ "view": "components", "limit": 1, "cursor": c1 }),
    );
    assert_eq!(limit1_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(limit1_page["items"][0]["component_id"].as_str(), Some(expected_ids[6].as_str()));

    // Cross-view, extra-filter, and cross-tool cursor misuse MUST return INVALID_CURSOR.
    for (tool, bad_args) in [
        (
            "manifest_entrypoints",
            json!({ "view": "intent_filters", "limit": 6, "cursor": c1 }),
        ),
        (
            "manifest_entrypoints",
            json!({ "view": "components", "exported_only": true, "limit": 6, "cursor": c1 }),
        ),
        (
            "module_blast_radius",
            json!({ "target": ":core:model", "section": "runtime_impact", "limit": 6, "cursor": c1 }),
        ),
    ] {
        let (err, _) = client.call_tool_expect_tool_error(tool, bad_args, &[]);
        assert_eq!(err["code"].as_str(), Some("INVALID_CURSOR"), "{tool} cursor misuse");
    }

    // Same-filter <data> matching (positive + negative cross-filter).
    let (if_match, _) = client.call_tool(
        "manifest_entrypoints",
        json!({
            "view": "intent_filters",
            "scheme": "synth",
            "host": "open",
            "path_prefix": "/items"
        }),
    );
    assert_eq!(if_match["items"].as_array().unwrap().len(), 1);
    let (if_cross, _) = client.call_tool(
        "manifest_entrypoints",
        json!({
            "view": "intent_filters",
            "scheme": "synth",
            "host": "example.org"
        }),
    );
    assert_eq!(if_cross["items"].as_array().unwrap().len(), 0);

    // 5. trace_dependency_path transport smoke ONLY (exact found=true regression is separate).
    let (trace_smoke, _) = client.call_tool(
        "trace_dependency_path",
        json!({ "from": ":app", "to": ":core:model" }),
    );
    assert!(matches!(
        trace_smoke["stop_reason"].as_str(),
        Some("FOUND" | "EXHAUSTED" | "MAX_HOPS")
    ));

    // 6. graph_status + live dirty-file freshness transitions on the SAME server process.
    let (st_quick, _) = client.call_tool("graph_status", json!({ "verify": false }));
    assert_eq!(st_quick["freshness"]["state"].as_str(), Some("unknown"));
    let (st_verify, _) = client.call_tool("graph_status", json!({ "verify": true }));
    assert_eq!(st_verify["freshness"]["state"].as_str(), Some("fresh"));

    // Incremental no-op leaves cursor valid.
    let (noop, _) = run_cli_index(&repo, &db, false);
    assert_eq!(noop["was_noop"].as_bool(), Some(true));
    assert_eq!(noop["identity"]["write_generation"].as_u64(), Some(gen_v1));
    let (after_noop, _) = client.call_tool(
        "manifest_entrypoints",
        json!({ "view": "components", "limit": 1, "cursor": c1 }),
    );
    assert_eq!(after_noop["items"][0]["component_id"].as_str(), Some(expected_ids[6].as_str()));

    // Same-length content edit: quick check is metadata-only (unknown), full verify detects stale!
    let repo_kt_path = repo.join("core/model/src/main/kotlin/com/example/synth/model/SampleRepository.kt");
    let orig_kt = std::fs::read_to_string(&repo_kt_path).unwrap();
    let edited_kt = orig_kt.replace("SampleRepository", "SampleRepositorX");
    assert_eq!(orig_kt.len(), edited_kt.len());
    std::fs::write(&repo_kt_path, &edited_kt).unwrap();
    let (st_edit_q, _) = client.call_tool("graph_status", json!({ "verify": false }));
    assert_eq!(st_edit_q["freshness"]["state"].as_str(), Some("unknown"));
    let (st_edit_v, _) = client.call_tool("graph_status", json!({ "verify": true }));
    assert_eq!(st_edit_v["freshness"]["state"].as_str(), Some("stale"));
    std::fs::write(&repo_kt_path, &orig_kt).unwrap();

    // Length-changing edit: BOTH quick (stat-only) & full detect stale!
    let longer_kt = format!("{orig_kt}\n// longer edit\n");
    std::fs::write(&repo_kt_path, &longer_kt).unwrap();
    let (st_len_q, _) = client.call_tool("graph_status", json!({ "verify": false }));
    assert_eq!(st_len_q["freshness"]["state"].as_str(), Some("stale"));
    let (st_len_v, _) = client.call_tool("graph_status", json!({ "verify": true }));
    assert_eq!(st_len_v["freshness"]["state"].as_str(), Some("stale"));
    std::fs::write(&repo_kt_path, &orig_kt).unwrap();

    // Creating .android-graph.toml without touching sources: BOTH quick & full detect stale!
    let cfg_path = repo.join(".android-graph.toml");
    std::fs::write(&cfg_path, "[manifest]\nplaceholders = { appId = \"com.example.test\" }\n").unwrap();
    let (st_cfg_q, _) = client.call_tool("graph_status", json!({ "verify": false }));
    assert_eq!(st_cfg_q["freshness"]["state"].as_str(), Some("stale"));
    assert_eq!(st_cfg_q["freshness"]["reason"].as_str(), Some("repo_config_changed"));
    let (st_cfg_v, _) = client.call_tool("graph_status", json!({ "verify": true }));
    assert_eq!(st_cfg_v["freshness"]["state"].as_str(), Some("stale"));
    assert_eq!(st_cfg_v["freshness"]["reason"].as_str(), Some("repo_config_changed"));
    std::fs::remove_file(&cfg_path).unwrap();

    // Newly added source file: quick=unknown, full=stale!
    let extra_kt = repo.join("core/model/src/main/kotlin/com/example/synth/model/ExtraNew.kt");
    std::fs::write(&extra_kt, "package com.example.synth.model\nclass ExtraNew\n").unwrap();
    let (st_add_q, _) = client.call_tool("graph_status", json!({ "verify": false }));
    assert_eq!(st_add_q["freshness"]["state"].as_str(), Some("unknown"));
    let (st_add_v, _) = client.call_tool("graph_status", json!({ "verify": true }));
    assert_eq!(st_add_v["freshness"]["state"].as_str(), Some("stale"));
    std::fs::remove_file(&extra_kt).unwrap();

    // Real manifest mutation + re-index: old cursor STALE_CURSOR, fresh pagination sees new entry.
    let manifest_path = repo.join("app/src/main/AndroidManifest.xml");
    let updated_manifest = std::fs::read_to_string(&manifest_path).unwrap().replace(
        "</application>",
        "        <activity android:name=\".AddedAfterIndexActivity\" android:exported=\"false\" />\n    </application>",
    );
    std::fs::write(&manifest_path, updated_manifest).unwrap();
    let (idx_v2, _) = run_cli_index(&repo, &db, false);
    assert_eq!(idx_v2["was_noop"].as_bool(), Some(false));
    let gen_v2 = idx_v2["identity"]["write_generation"].as_u64().unwrap();
    assert!(gen_v2 > gen_v1);

    let (stale_err, _) = client.call_tool_expect_tool_error(
        "manifest_entrypoints",
        json!({ "view": "components", "limit": 6, "cursor": c1 }),
        &[],
    );
    assert_eq!(stale_err["code"].as_str(), Some("STALE_CURSOR"));

    let (fresh_items, _, _) = paginate_all(
        &mut client,
        "manifest_entrypoints",
        json!({ "view": "components" }),
        10,
        10,
    );
    assert_eq!(fresh_items.len(), 27);
    assert!(
        fresh_items
            .iter()
            .any(|i| i["declared_name"].as_str() == Some(".AddedAfterIndexActivity")),
        "live MCP server must observe newly added manifest component after re-index"
    );
    let (st_clean_v2, _) = client.call_tool("graph_status", json!({ "verify": true }));
    assert_eq!(st_clean_v2["freshness"]["state"].as_str(), Some("fresh"));

    // --- Error classification matrix + privacy canaries ---
    let canary_target = "CANARY_PRIVACY_TARGET_91827";
    let canary_method = "canary/nonexistent_method_91827";
    let canary_cursor = "CANARY_CURSOR_TOKEN_91827";

    let (unk_method_resp, _) = client.request_with_canaries(canary_method, json!({}), &[canary_method]);
    assert_eq!(unk_method_resp["error"]["code"].as_i64(), Some(RPC_METHOD_NOT_FOUND));
    assert!(unk_method_resp["error"].get("data").is_none());

    for (tool, args, canaries) in [
        ("module_blast_radius", json!({ "target": canary_target, "bogus": 1 }), vec![canary_target]),
        ("find_di_binding", json!({ "type": "Foo<Bar>" }), vec![]),
        ("find_di_binding", json!({ "type": "`SampleRepository`" }), vec![]),
        ("nonexistent_tool", json!({}), vec![]),
        ("manifest_entrypoints", json!({ "view": "components", "limit": 0 }), vec![]),
        ("manifest_entrypoints", json!({ "view": "components", "limit": 51 }), vec![]),
        ("room_schema_diff", json!({ "from_version": 1 }), vec![]),
        ("trace_dependency_path", json!({ "from": ":app", "to": ":core:model", "max_hops": 31 }), vec![]),
    ] {
        let (code, _, _) = client.call_tool_expect_rpc_error(tool, args, &canaries);
        assert_eq!(code, RPC_INVALID_PARAMS, "{tool} expected -32602");
    }

    // Non-object `arguments` -> -32602 without reflecting canary.
    let (non_obj_resp, _) = client.request_with_canaries(
        "tools/call",
        json!({ "name": "graph_status", "arguments": [canary_target] }),
        &[canary_target],
    );
    assert_eq!(non_obj_resp["error"]["code"].as_i64(), Some(RPC_INVALID_PARAMS));

    let (bad_cur, _) = client.call_tool_expect_tool_error(
        "manifest_entrypoints",
        json!({ "view": "components", "limit": 6, "cursor": canary_cursor }),
        &[canary_cursor],
    );
    assert_eq!(bad_cur["code"].as_str(), Some("INVALID_CURSOR"));

    let (not_found, _) = client.call_tool_expect_tool_error(
        "module_blast_radius",
        json!({ "target": canary_target }),
        &[canary_target],
    );
    assert_eq!(not_found["code"].as_str(), Some("NOT_FOUND"));

    let (rc, _stderr, frames, max_wire) = client.shutdown_and_verify_clean();
    assert_eq!(rc, 0);
    assert!(max_wire <= MAX_WIRE_BYTES);
    eprintln!("[synth-lifecycle] frames={frames} max_wire={max_wire} gen={gen_v1}->{gen_v2}");

    // INDEX_MISSING and ROOT_MISMATCH on separate short-lived servers.
    let mut miss_client = McpStdioClient::spawn(&repo, &missing_db);
    miss_client.initialize();
    let (miss_err, _) = miss_client.call_tool_expect_tool_error("graph_status", json!({}), &[]);
    assert_eq!(miss_err["code"].as_str(), Some("INDEX_MISSING"));
    let _ = miss_client.shutdown_and_verify_clean();

    let mut wrong_root = McpStdioClient::spawn(&repo, &other_db);
    wrong_root.initialize();
    let (rm_err, _) = wrong_root.call_tool_expect_tool_error("graph_status", json!({}), &[]);
    assert_eq!(rm_err["code"].as_str(), Some("ROOT_MISMATCH"));
    let _ = wrong_root.shutdown_and_verify_clean();
}

#[test]
fn synthetic_mcp_stdio_framing_concurrency_cancellation_and_protocol_versions() {
    let ws = TempWorkspace::new("synth-stdio-adv");
    let repo = ws.path().join("repo");
    let db = ws.path().join("graph.db");
    build_synthetic_repo(&repo);
    run_cli_index(&repo, &db, true);

    // Immediate EOF before initialize: exit 0, zero stdout bytes, empty stderr.
    let eof_client = McpStdioClient::spawn(&repo, &db);
    let (rc, _err, frames, _) = eof_client.shutdown_and_verify_clean();
    assert_eq!(rc, 0);
    assert_eq!(frames, 0);

    // Oversized request ID (> 256 serialized bytes): server MUST autonomously close transport
    // without waiting for stdin EOF!
    let mut huge_id_client = McpStdioClient::spawn(&repo, &db);
    let huge_id = "x".repeat(300);
    huge_id_client.send_raw_line(&format!(
        r#"{{"jsonrpc":"2.0","id":"{huge_id}","method":"initialize","params":{{"protocolVersion":"{PROTOCOL_2025_06_18}","capabilities":{{}},"clientInfo":{{"name":"t","version":"1"}}}}}}"#
    ));
    let (huge_rc, huge_stderr, huge_emitted) = huge_id_client.wait_autonomous_exit(Duration::from_secs(5));
    assert_eq!(huge_rc, 0, "oversized id should exit cleanly");
    assert!(huge_emitted.is_empty(), "oversized id must emit zero stdout bytes");
    assert!(
        huge_stderr.contains("request id exceeds 256 serialized bytes"),
        "expected sanitized oversized-id diagnostic on stderr ({} bytes)",
        huge_stderr.len()
    );
    assert!(!huge_stderr.contains(&huge_id));

    // Version negotiation: 2025-11-25 accepted, 2026-07-28 falls back to 2025-06-18.
    let mut v2 = McpStdioClient::spawn(&repo, &db);
    v2.initialize_version(PROTOCOL_2025_11_25, PROTOCOL_2025_11_25);
    let (v2_st, _) = v2.call_tool("graph_status", json!({}));
    assert_eq!(v2_st["status"].as_str(), Some("ok"));
    let _ = v2.shutdown_and_verify_clean();

    let mut v3 = McpStdioClient::spawn(&repo, &db);
    v3.initialize_version(PROTOCOL_2026_07_28, PROTOCOL_2025_06_18);
    let (v3_st, _) = v3.call_tool("graph_status", json!({}));
    assert_eq!(v3_st["status"].as_str(), Some("ok"));
    let _ = v3.shutdown_and_verify_clean();

    // Raw framing recovery, CRLF, fragmented writes, pipelined batch, oversized lines,
    // concurrent burst (> 4 permits) + cancellation.
    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();

    // Blank line & malformed JSON ignored under pinned rmcp 3.17.0.
    client.send_raw_bytes(b"\n{not valid json\n");
    // CRLF line framing.
    client.send_raw_bytes(
        b"{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"tools/list\",\"params\":{}}\r\n",
    );
    let (r101, _) = client.read_jsonrpc_line(&[]);
    assert_eq!(r101["id"].as_i64(), Some(101));
    assert!(r101["result"]["tools"].is_array());

    // Fragmented single request across 3 separate writes.
    let frag = r#"{"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"graph_status","arguments":{}}}"#;
    client.send_raw_bytes(&frag.as_bytes()[..20]);
    std::thread::sleep(Duration::from_millis(15));
    client.send_raw_bytes(&frag.as_bytes()[20..55]);
    std::thread::sleep(Duration::from_millis(15));
    client.send_raw_bytes(&frag.as_bytes()[55..]);
    client.send_raw_bytes(b"\n");
    let (r102, _) = client.read_jsonrpc_line(&[]);
    assert_eq!(r102["id"].as_i64(), Some(102));

    // Multiple requests in a single write.
    client.send_raw_bytes(
        b"{\"jsonrpc\":\"2.0\",\"id\":103,\"method\":\"tools/call\",\"params\":{\"name\":\"graph_status\",\"arguments\":{}}}\n{\"jsonrpc\":\"2.0\",\"id\":\"str-104\",\"method\":\"tools/call\",\"params\":{\"name\":\"graph_status\",\"arguments\":{}}}\n",
    );
    let mut batch_ids = BTreeSet::new();
    for _ in 0..2 {
        let (r, _) = client.read_jsonrpc_line(&[]);
        batch_ids.insert(r["id"].to_string());
    }
    assert_eq!(batch_ids, BTreeSet::from(["103".to_string(), "\"str-104\"".to_string()]));

    // Exact framing boundary using semantically VALID `graph_status` padded only with legal
    // JSON whitespace: 262,144 bytes (incl. LF) MUST succeed; 262,145 bytes MUST return -32600.
    let valid_base_prefix = r#"{"jsonrpc":"2.0","id":105,"method":"tools/call","params":{"name":"graph_status","arguments":{}}"#;
    let valid_base_suffix = "}\n";
    let exact_pad = MAX_REQUEST_LINE_BYTES - valid_base_prefix.len() - valid_base_suffix.len();
    let mut exact_256k = String::with_capacity(MAX_REQUEST_LINE_BYTES);
    exact_256k.push_str(valid_base_prefix);
    exact_256k.extend(std::iter::repeat_n(' ', exact_pad));
    exact_256k.push_str(valid_base_suffix);
    assert_eq!(exact_256k.len(), MAX_REQUEST_LINE_BYTES);
    client.send_raw_bytes(exact_256k.as_bytes());
    let (r105_ok, r105_ok_len) = client.read_jsonrpc_line(&[]);
    assert!(r105_ok_len <= MAX_WIRE_BYTES);
    assert_eq!(r105_ok["id"].as_i64(), Some(105));
    assert!(r105_ok.get("error").is_none(), "262,144-byte valid request must succeed");
    let st_105 = McpStdioClient::verify_dual_encoding("graph_status", &r105_ok["result"]);
    assert_eq!(st_105["status"].as_str(), Some("ok"));

    let over_prefix = r#"{"jsonrpc":"2.0","id":106,"method":"tools/call","params":{"name":"graph_status","arguments":{}}"#;
    let over_pad = MAX_REQUEST_LINE_BYTES + 1 - over_prefix.len() - valid_base_suffix.len();
    let mut over_256k = String::with_capacity(MAX_REQUEST_LINE_BYTES + 1);
    over_256k.push_str(over_prefix);
    over_256k.extend(std::iter::repeat_n(' ', over_pad));
    over_256k.push_str(valid_base_suffix);
    assert_eq!(over_256k.len(), MAX_REQUEST_LINE_BYTES + 1);
    client.send_raw_bytes(over_256k.as_bytes());
    let (r106, r106_len) = client.read_jsonrpc_line(&[]);
    assert!(r106_len <= MAX_WIRE_BYTES);
    assert_eq!(r106["id"].as_i64(), Some(106));
    assert_eq!(r106["error"]["code"].as_i64(), Some(-32600));
    assert_eq!(r106["error"]["message"].as_str(), Some("Invalid request"));
    assert!(r106["error"].get("data").is_none());

    // Oversized line WITHOUT recoverable ID -> discarded, next valid request succeeds.
    let mut oversized_no_id = String::with_capacity(MAX_REQUEST_LINE_BYTES + 16);
    oversized_no_id.push_str("{\"pad\":\"");
    oversized_no_id.extend(std::iter::repeat_n('z', MAX_REQUEST_LINE_BYTES));
    oversized_no_id.push_str("\"}\n");
    client.send_raw_bytes(oversized_no_id.as_bytes());
    let (ok_after, _) = client.request("tools/call", json!({ "name": "graph_status", "arguments": {} }));
    assert!(ok_after.get("result").is_some());

    // Concurrent burst (10 requests > 4 semaphore permits) with mixed numeric/string IDs + cancel.
    // Keep the correlated loop open through an explicit health-check request so a late response
    // for `cancel_id` can NEVER falsely break the health check!
    let mut expected_survivors = BTreeSet::new();
    let cancel_id = json!("burst-cancel");
    for i in 0..10 {
        let id = if i == 5 {
            cancel_id.clone()
        } else if i % 2 == 0 {
            json!(200 + i)
        } else {
            json!(format!("burst-{i}"))
        };
        if i != 5 {
            expected_survivors.insert(id.to_string());
        }
        client.send_request_with_id(
            id,
            "tools/call",
            json!({
                "name": "manifest_entrypoints",
                "arguments": { "view": "components", "limit": 10 }
            }),
        );
    }
    client.notify(
        "notifications/cancelled",
        Some(json!({ "requestId": cancel_id, "reason": "test_cancel" })),
    );
    let health_id = client.send_request(
        "tools/call",
        json!({ "name": "graph_status", "arguments": {} }),
    );
    let health_id_str = health_id.to_string();

    let mut seen_survivors = BTreeSet::new();
    let mut seen_all = BTreeSet::new();
    let mut saw_health = false;
    let burst_deadline = Instant::now() + Duration::from_secs(15);
    let cancel_id_str = cancel_id.to_string();
    while seen_survivors.len() < expected_survivors.len() || !saw_health {
        assert!(Instant::now() < burst_deadline, "concurrent burst timed out");
        let (r, wlen) = client.read_jsonrpc_line(&[]);
        assert!(wlen <= MAX_WIRE_BYTES);
        let id_str = r["id"].to_string();
        assert!(seen_all.insert(id_str.clone()), "duplicate response id {id_str}");
        if id_str == cancel_id_str {
            continue;
        }
        assert!(r.get("error").is_none(), "unexpected RPC error for {id_str}");
        assert_ne!(r["result"]["isError"].as_bool(), Some(true), "unexpected tool error for {id_str}");
        if id_str == health_id_str {
            let st = McpStdioClient::verify_dual_encoding("graph_status", &r["result"]);
            assert_eq!(st["status"].as_str(), Some("ok"));
            saw_health = true;
        } else {
            assert!(expected_survivors.contains(&id_str), "unexpected response id {id_str}");
            let page = McpStdioClient::verify_dual_encoding("manifest_entrypoints", &r["result"]);
            assert_eq!(page["items"].as_array().unwrap().len(), 10);
            assert_eq!(page["completeness"]["delivery"].as_str(), Some("has_more"));
            seen_survivors.insert(id_str);
        }
    }
    assert_eq!(seen_survivors, expected_survivors);
    assert!(saw_health);

    // Syntactically VALID JSON missing ONLY its terminating LF before EOF must be discarded.
    // During shutdown drain, allow at most one late response for `cancel_id` if it was not
    // already observed inside the burst loop; reject every other trailing frame (incl. 999).
    let mut saw_cancel = seen_all.contains(&cancel_id_str);
    client.send_raw_bytes(br#"{"jsonrpc":"2.0","id":999,"method":"tools/list"}"#);
    drop(client.write_tx.take());
    let close_deadline = Instant::now() + DEFAULT_EXIT_TIMEOUT;
    let close_status = loop {
        match client.child.try_wait().expect("try_wait burst client") {
            Some(s) => break s,
            None if Instant::now() < close_deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = client.child.kill();
                let _ = client.child.wait();
                if let Some(wt) = client.write_thread.take() {
                    let _ = wt.join();
                }
                panic!("burst MCP server did not exit cleanly after stdin EOF");
            }
        }
    };
    if let Some(wt) = client.write_thread.take() {
        wt.join()
            .expect("join burst stdin writer")
            .expect("burst stdin writer must flush cleanly");
    }
    assert_eq!(close_status.code(), Some(0));
    client.stdout_thread.take().unwrap().join().unwrap();
    for item in client.stdout_rx.try_iter() {
        let b = item.expect("valid burst trailing stdout read");
        assert!(b.ends_with(b"\n"), "late burst frame missing LF terminator");
        assert!(b.len() <= MAX_WIRE_BYTES);
        let parsed: Value = serde_json::from_slice(&b).expect("valid JSON in burst drain");
        validate_jsonrpc_response_envelope(&parsed);
        check_value_for_leaks(&parsed, "", &client.markers, &[]);
        let id_str = parsed["id"].to_string();
        assert!(
            id_str == cancel_id_str && !saw_cancel,
            "unexpected trailing stdout frame on burst EOF (id={id_str})"
        );
        saw_cancel = true;
    }
    let burst_stderr = client
        .stderr_thread
        .take()
        .unwrap()
        .join()
        .unwrap()
        .expect("burst stderr valid UTF-8");
    assert!(
        burst_stderr.is_empty(),
        "expected empty stderr on burst MCP session ({} bytes)",
        burst_stderr.len()
    );

    // In-flight EOF with 6 outstanding requests: bounded clean exit 0, valid LF-terminated
    // correlated frames, empty stderr, zero host path leaks.
    let mut inflight = McpStdioClient::spawn(&repo, &db);
    inflight.initialize();
    let expected_inflight_ids: BTreeSet<i64> = (300..306).collect();
    for id in &expected_inflight_ids {
        inflight.send_request_with_id(
            json!(id),
            "tools/call",
            json!({ "name": "graph_status", "arguments": { "verify": true } }),
        );
    }
    drop(inflight.write_tx.take());
    let deadline = Instant::now() + DEFAULT_EXIT_TIMEOUT;
    let status = loop {
        match inflight.child.try_wait().expect("try_wait inflight") {
            Some(s) => break s,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = inflight.child.kill();
                let _ = inflight.child.wait();
                if let Some(wt) = inflight.write_thread.take() {
                    let _ = wt.join();
                }
                panic!("in-flight EOF did not terminate cleanly");
            }
        }
    };
    if let Some(wt) = inflight.write_thread.take() {
        wt.join()
            .expect("join in-flight stdin writer")
            .expect("all in-flight requests must flush before EOF");
    }
    assert_eq!(status.code(), Some(0));
    inflight.stdout_thread.take().unwrap().join().unwrap();
    let mut inflight_seen = BTreeSet::new();
    for item in inflight.stdout_rx.try_iter() {
        let b = item.expect("valid stdout read");
        assert!(b.ends_with(b"\n"), "in-flight EOF frame missing LF terminator");
        assert!(b.len() <= MAX_WIRE_BYTES);
        let parsed: Value = serde_json::from_slice(&b).expect("valid JSON on in-flight EOF");
        validate_jsonrpc_response_envelope(&parsed);
        check_value_for_leaks(&parsed, "", &inflight.markers, &[]);
        let id = parsed["id"].as_i64().expect("in-flight response id int");
        assert!(expected_inflight_ids.contains(&id), "unexpected in-flight response id {id}");
        assert!(inflight_seen.insert(id), "duplicate in-flight response id {id}");
    }
    let inflight_stderr = inflight
        .stderr_thread
        .take()
        .unwrap()
        .join()
        .unwrap()
        .expect("in-flight stderr valid UTF-8");
    assert!(inflight_stderr.is_empty(), "expected empty stderr on in-flight EOF ({} bytes)", inflight_stderr.len());
}

#[test]
fn synthetic_mcp_forced_wire_truncation_and_item_too_large() {
    let ws = TempWorkspace::new("synth-wire-pressure");
    let repo = ws.path().join("repo");
    let db = ws.path().join("graph.db");

    write_file(&repo, "settings.gradle.kts", "rootProject.name = \"WireTest\"\ninclude(\":app\")\n");
    write_file(
        &repo,
        "app/build.gradle.kts",
        "plugins { id(\"com.android.application\") }\nandroid { namespace = \"com.example.wire\" }\n",
    );

    // Build 40 valid activities with long ASCII names (> 1 KiB each -> > 80 KiB dual-encoded
    // for limit=50) forcing paginate_to_wire() to truncate mid-store-page!
    let mut manifest = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">\n  <application>\n",
    );
    let long_seg = "VeryLongComponentSegment_".repeat(38); // ~950 bytes
    for i in 0..40 {
        manifest.push_str(&format!(
            "    <activity android:name=\"com.example.wire.{long_seg}A{i:02}\" android:exported=\"true\" />\n"
        ));
    }
    manifest.push_str("  </application>\n</manifest>\n");
    write_file(&repo, "app/src/main/AndroidManifest.xml", &manifest);
    run_cli_index(&repo, &db, true);

    let oracle_rows = sqlite_query_json(
        &db,
        "SELECT node_id FROM manifest_components ORDER BY component_kind COLLATE BINARY, node_id COLLATE BINARY;",
    );
    let expected_ids: Vec<String> = oracle_rows
        .iter()
        .map(|r| r["node_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(expected_ids.len(), 40);

    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();
    let (page1, wlen1) = client.call_tool(
        "manifest_entrypoints",
        json!({ "view": "components", "limit": 50 }),
    );
    assert!(wlen1 <= MAX_WIRE_BYTES);
    let p1_len = page1["items"].as_array().unwrap().len();
    assert!(
        p1_len > 0 && p1_len < 40,
        "expected forced wire truncation mid-page, got {p1_len} items"
    );
    assert_eq!(page1["completeness"]["delivery"].as_str(), Some("has_more"));
    assert!(page1["next_cursor"].as_str().is_some());

    let (all_items, pages, _) = paginate_all(
        &mut client,
        "manifest_entrypoints",
        json!({ "view": "components" }),
        50,
        20,
    );
    assert!(pages >= 2, "expected multiple wire-truncated pages");
    let got_ids: Vec<String> = all_items
        .iter()
        .map(|i| i["component_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got_ids, expected_ids, "wire-truncated pagination dropped or reordered items");
    let _ = client.shutdown_and_verify_clean();

    // Single oversized intent_filter (> 32 KiB dual-encoded via many actions) -> ITEM_TOO_LARGE!
    let ws2 = TempWorkspace::new("synth-item-too-large");
    let repo2 = ws2.path().join("repo");
    let db2 = ws2.path().join("graph.db");
    write_file(&repo2, "settings.gradle.kts", "rootProject.name = \"HugeItem\"\ninclude(\":app\")\n");
    write_file(
        &repo2,
        "app/build.gradle.kts",
        "plugins { id(\"com.android.application\") }\nandroid { namespace = \"com.example.huge\" }\n",
    );
    let mut huge_manifest = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\">\n  <application>\n    <activity android:name=\".HugeFilterActivity\" android:exported=\"true\">\n      <intent-filter>\n",
    );
    let act_pad = "x".repeat(120);
    for i in 0..160 {
        huge_manifest.push_str(&format!(
            "        <action android:name=\"com.example.huge.ACTION_{act_pad}_{i:03}\" />\n"
        ));
    }
    huge_manifest.push_str(
        "        <category android:name=\"android.intent.category.DEFAULT\" />\n      </intent-filter>\n    </activity>\n  </application>\n</manifest>\n",
    );
    write_file(&repo2, "app/src/main/AndroidManifest.xml", &huge_manifest);
    run_cli_index(&repo2, &db2, true);
    let flt_cnt = sqlite_query_json(&db2, "SELECT COUNT(*) AS cnt FROM manifest_intent_filters;");
    assert_eq!(
        flt_cnt[0]["cnt"].as_i64(),
        Some(1),
        "expected exactly 1 oversized intent_filter indexed"
    );
    let mut client2 = McpStdioClient::spawn(&repo2, &db2);
    client2.initialize();
    let (too_large, too_large_len) = client2.call_tool_expect_tool_error(
        "manifest_entrypoints",
        json!({ "view": "intent_filters", "limit": 1 }),
        &[],
    );
    assert!(too_large_len <= MAX_WIRE_BYTES);
    assert_eq!(too_large["code"].as_str(), Some("ITEM_TOO_LARGE"));
    let _ = client2.shutdown_and_verify_clean();
}

#[test]
fn synthetic_incremental_modify_delete_rename_matches_clean_full_index() {
    let ws = TempWorkspace::new("synth-incr-diff");
    let repo_a = ws.path().join("repo-a");
    let db_a = ws.path().join("a.db");
    let db_clean = ws.path().join("clean.db");
    build_synthetic_repo(&repo_a);

    let (cold, _) = run_cli_index(&repo_a, &db_a, true);
    let db_id = cold["identity"]["db_instance_id"].clone();
    let gen1 = cold["identity"]["write_generation"].as_u64().unwrap();

    // Modify, delete, and rename files.
    write_file(
        &repo_a,
        "core/model/src/main/kotlin/com/example/synth/model/ToDelete.kt",
        "package com.example.synth.model\nclass ToDelete\n",
    );
    write_file(
        &repo_a,
        "core/model/src/main/kotlin/com/example/synth/model/OldName.kt",
        "package com.example.synth.model\nclass OldName\n",
    );
    let (with_extras, _) = run_cli_index(&repo_a, &db_a, false);
    let gen2 = with_extras["identity"]["write_generation"].as_u64().unwrap();
    assert!(gen2 > gen1);

    std::fs::remove_file(repo_a.join("core/model/src/main/kotlin/com/example/synth/model/ToDelete.kt")).unwrap();
    std::fs::rename(
        repo_a.join("core/model/src/main/kotlin/com/example/synth/model/OldName.kt"),
        repo_a.join("core/model/src/main/kotlin/com/example/synth/model/NewName.kt"),
    )
    .unwrap();
    let manifest_p = repo_a.join("app/src/main/AndroidManifest.xml");
    let mod_manifest = std::fs::read_to_string(&manifest_p).unwrap().replace(
        ".Screen00Activity",
        ".RenamedScreen00Activity",
    );
    std::fs::write(&manifest_p, mod_manifest).unwrap();

    let (incr, _) = run_cli_index(&repo_a, &db_a, false);
    let (clean, _) = run_cli_index(&repo_a, &db_clean, true);

    assert!(cold["identity"]["db_instance_id"].is_string());
    assert!(incr["identity"]["canonical_digest"].is_array());
    assert_eq!(incr["identity"]["db_instance_id"], db_id);
    assert!(incr["identity"]["write_generation"].as_u64().unwrap() > gen2);
    assert_eq!(
        incr["identity"]["canonical_digest"],
        clean["identity"]["canonical_digest"],
        "incremental digest after modify/delete/rename must equal clean full rebuild"
    );

    let files = sqlite_query_json(&db_a, "SELECT path FROM files ORDER BY path;");
    let paths: BTreeSet<&str> = files.iter().map(|r| r["path"].as_str().unwrap()).collect();
    assert!(!paths.contains("core/model/src/main/kotlin/com/example/synth/model/ToDelete.kt"));
    assert!(!paths.contains("core/model/src/main/kotlin/com/example/synth/model/OldName.kt"));
    assert!(paths.contains("core/model/src/main/kotlin/com/example/synth/model/NewName.kt"));
}

/// Known P1 contract defect: `room_schema_diff` advertises `limit` and `cursor` in its MCP
/// schema (`mcp/tools.rs:195-219`) and validates them (`tools.rs:490-522`), yet silently ignores
/// both (`store/src/query.rs:1566-1821`, `mcp/tools.rs:803-827`).
#[test]
fn synthetic_room_schema_diff_rejects_invalid_cursor_regression() {
    let ws = TempWorkspace::new("synth-room-cursor-bug");
    let repo = ws.path().join("repo");
    let db = ws.path().join("graph.db");
    build_synthetic_repo(&repo);
    run_cli_index(&repo, &db, true);

    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();
    let tools = client.list_tools();
    let room_tool = tools
        .iter()
        .find(|t| t["name"].as_str() == Some("room_schema_diff"))
        .expect("room_schema_diff tool present");
    let props = &room_tool["inputSchema"]["properties"];
    let advertises_pagination =
        props.get("limit").is_some() || props.get("cursor").is_some();

    let (resp, wire_len) = client.request(
        "tools/call",
        json!({
            "name": "room_schema_diff",
            "arguments": { "limit": 1, "cursor": "obviously-invalid" }
        }),
    );
    let _ = client.shutdown_and_verify_clean();
    assert!(wire_len <= MAX_WIRE_BYTES);

    if advertises_pagination {
        assert_eq!(
            resp["result"]["isError"].as_bool(),
            Some(true),
            "room_schema_diff advertises limit/cursor yet accepted invalid cursor: {resp}"
        );
        let err = McpStdioClient::verify_dual_encoding("room_schema_diff", &resp["result"]);
        assert_eq!(
            err["code"].as_str(),
            Some("INVALID_CURSOR"),
            "room_schema_diff must return INVALID_CURSOR when pagination is advertised"
        );
    } else {
        assert_eq!(
            resp["error"]["code"].as_i64(),
            Some(RPC_INVALID_PARAMS),
            "room_schema_diff without pagination params must reject limit/cursor with -32602"
        );
        assert!(resp["error"].get("data").is_none());
    }
}

/// Known P0 defect: `analysis/src/gradle/resolve.rs:3215,3220` emits `"dep"`, while
/// `store/src/query.rs:3059` (`is_allowed_trace_edge_kind`) omits `"dep"`.
#[test]
fn synthetic_trace_dependency_path_finds_real_indexed_gradle_edges() {
    let ws = TempWorkspace::new("synth-trace-bug");
    let repo = ws.path().join("repo");
    let db = ws.path().join("graph.db");
    build_synthetic_repo(&repo);
    run_cli_index(&repo, &db, true);
    let mod_ids = gradle_module_id_map(&db);
    let dep_edges = gradle_dep_edge_map(&db);

    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();
    let (fwd, _) = client.call_tool("trace_dependency_path", json!({ "from": ":app", "to": ":core:model" }));
    let (cyc_fwd, _) = client.call_tool("trace_dependency_path", json!({ "from": ":core:ui", "to": ":screener", "include_tests": true }));
    let (cyc_no_tests, _) = client.call_tool("trace_dependency_path", json!({ "from": ":core:ui", "to": ":screener", "include_tests": false }));
    let (cyc_rev, _) = client.call_tool("trace_dependency_path", json!({ "from": ":screener", "to": ":core:ui" }));
    let (self_tr, _) = client.call_tool("trace_dependency_path", json!({ "from": ":app", "to": ":app" }));
    let (depth_lim, _) = client.call_tool("trace_dependency_path", json!({ "from": ":app", "to": ":core:model", "max_hops": 2 }));
    let (unreach, _) = client.call_tool("trace_dependency_path", json!({ "from": ":core:model", "to": ":app" }));
    let (missing_err, _) = client.call_tool_expect_tool_error("trace_dependency_path", json!({ "from": ":app", "to": ":no:such" }), &[]);
    let _ = client.shutdown_and_verify_clean();

    let mut failures = Vec::new();
    failures.extend(verify_exact_trace_result(
        ":app -> :core:model",
        &fwd,
        &[
            (":app", ":feature:home", "implementation"),
            (":feature:home", ":core:ui", "implementation"),
            (":core:ui", ":core:model", "api"),
        ],
        &mod_ids,
        &dep_edges,
    ));
    failures.extend(verify_exact_trace_result(
        ":core:ui -> :screener (include_tests=true)",
        &cyc_fwd,
        &[(":core:ui", ":screener", "testFixturesApi")],
        &mod_ids,
        &dep_edges,
    ));
    failures.extend(verify_exact_trace_result(
        ":screener -> :core:ui",
        &cyc_rev,
        &[(":screener", ":core:ui", "implementation")],
        &mod_ids,
        &dep_edges,
    ));
    if cyc_no_tests["found"].as_bool() != Some(false) || cyc_no_tests["stop_reason"].as_str() != Some("EXHAUSTED") {
        failures.push(format!("include_tests=false should not traverse testFixturesApi: {cyc_no_tests}"));
    }
    if self_tr["found"].as_bool() != Some(true) || self_tr["shortest_length"].as_u64() != Some(0) {
        failures.push(format!("self-trace expected found=true len=0: {self_tr}"));
    }
    if depth_lim["found"].as_bool() != Some(false)
        || depth_lim["stop_reason"].as_str() != Some("MAX_HOPS")
        || depth_lim["completeness"]["search"].as_str() != Some("depth_limited")
    {
        failures.push(format!("max_hops=2 expected found=false stop_reason=MAX_HOPS search=depth_limited: {depth_lim}"));
    }
    if unreach["found"].as_bool() != Some(false) || unreach["stop_reason"].as_str() != Some("EXHAUSTED") {
        failures.push(format!("unreachable reverse expected EXHAUSTED: {unreach}"));
    }
    if missing_err["code"].as_str() != Some("NOT_FOUND") {
        failures.push(format!("missing target expected NOT_FOUND: {missing_err}"));
    }
    assert!(failures.is_empty(), "trace regression failures ({}):\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn corpus_nowinandroid_mcp_stdio_e2e() {
    let Ok(corpus_dir) = std::env::var("ANDROID_GRAPH_CORPUS_DIR") else {
        eprintln!("skipping corpus_nowinandroid_mcp_stdio_e2e: ANDROID_GRAPH_CORPUS_DIR unset");
        return;
    };
    ensure_sqlite3_available();
    let repo = PathBuf::from(corpus_dir).join("nowinandroid");
    assert!(repo.is_dir(), "missing nowinandroid corpus checkout");
    verify_corpus_revision(&repo, NIA_PINNED_HEAD, "nowinandroid");

    let ws = TempWorkspace::new("corpus-nia");
    let db = ws.path().join("nia.db");
    let (idx, elapsed) = run_cli_index(&repo, &db, true);
    let db_bytes = db_total_size_bytes(&db);
    let mod_ids = gradle_module_id_map(&db);

    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();
    client.list_tools();

    let (status, _) = client.call_tool("graph_status", json!({ "verify": true }));
    assert_eq!(status["freshness"]["state"].as_str(), Some("fresh"));

    // DI: exact TopicsRepository binding from DataModule.kt:42-45.
    let (di, _) = client.call_tool("find_di_binding", json!({ "type": "TopicsRepository" }));
    assert_eq!(di["lookup_outcome"].as_str(), Some("unique"));
    assert_eq!(di["distinct_match_count"].as_u64(), Some(1));
    assert_eq!(di["possible_match_count"].as_u64(), Some(0));
    assert_eq!(di["blocker_count"].as_u64(), Some(0));
    let di_item = &di["items"][0];
    assert_eq!(di_item["family"].as_str(), Some("dagger"));
    assert_eq!(di_item["binding_kind"].as_str(), Some("alias"));
    assert_eq!(di_item["declared_type"].as_str(), Some("TopicsRepository"));
    assert_eq!(di_item["source_set"].as_str(), Some("main"));
    assert_eq!(
        di_item["provenance"]["file"].as_str(),
        Some("core/data/src/main/kotlin/com/google/samples/apps/nowinandroid/core/data/di/DataModule.kt")
    );
    assert_eq!(di["excluded_test_count"].as_u64(), Some(1));
    let sql_di = sqlite_query_json(
        &db,
        "SELECT x.reg_id FROM di_exposes x JOIN di_bindings b ON b.node_id = x.reg_id WHERE x.declared_type='TopicsRepository' AND b.source_set='main' AND b.purpose='production';",
    );
    assert_eq!(sql_di.len(), 1);
    assert_eq!(di_item["reg_id"].as_str(), sql_di[0]["reg_id"].as_str());

    // Room: default 13 -> 14 adding recentSearchQueries + explicit + negative queries.
    let (room, _) = client.call_tool("room_schema_diff", json!({}));
    assert_eq!(room["mode"].as_str(), Some("comparison"));
    assert_eq!(
        room["database_fqn"].as_str(),
        Some("com.google.samples.apps.nowinandroid.core.database.NiaDatabase")
    );
    assert_eq!(room["export_root"].as_str(), Some("core/database/schemas"));
    assert_eq!(room["report"]["from_version"].as_i64(), Some(13));
    assert_eq!(room["report"]["to_version"].as_i64(), Some(14));
    assert!(
        room["report"]["structural_changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["change_code"].as_str() == Some("table_added")
                && c["table_name"].as_str() == Some("recentSearchQueries"))
    );
    let (room_exp, _) = client.call_tool(
        "room_schema_diff",
        json!({ "from_version": 13, "to_version": 14 }),
    );
    assert_eq!(room_exp["report"], room["report"]);
    let (room_nf, _) = client.call_tool_expect_tool_error(
        "room_schema_diff",
        json!({ "from_version": 99, "to_version": 100 }),
        &[],
    );
    assert_eq!(room_nf["code"].as_str(), Some("NOT_FOUND"));
    let (room_bad, _, _) = client.call_tool_expect_rpc_error(
        "room_schema_diff",
        json!({ "from_version": 13 }),
        &[],
    );
    assert_eq!(room_bad, RPC_INVALID_PARAMS);

    // Blast radius: exact SQL-verified direct consumer set for :core:model.
    let (br_d1, _) = client.call_tool(
        "module_blast_radius",
        json!({ "target": ":core:model", "section": "runtime_impact", "max_depth": 1, "limit": 50 }),
    );
    let br_ids: BTreeSet<&str> = br_d1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["module_id"].as_str().unwrap())
        .collect();
    assert!(!br_ids.contains(mod_ids[":core:model"].as_str()));
    let expected_d1: BTreeSet<&str> = [
        ":app",
        ":core:database",
        ":core:datastore",
        ":core:domain",
        ":core:network",
        ":core:notifications",
        ":core:testing",
        ":core:ui",
    ]
    .into_iter()
    .map(|lbl| mod_ids[lbl].as_str())
    .collect();
    assert_eq!(br_ids, expected_d1);

    // Manifest: exact ordered SQLite equivalence + MainActivity check.
    let sql_comps = sqlite_query_json(
        &db,
        "SELECT node_id, component_kind, declared_name FROM manifest_components ORDER BY component_kind COLLATE BINARY, node_id COLLATE BINARY;",
    );
    let expected_comps: Vec<(String, String, String)> = sql_comps
        .iter()
        .map(|r| {
            (
                r["node_id"].as_str().unwrap().to_string(),
                r["component_kind"].as_str().unwrap().to_string(),
                r["declared_name"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let (mcp_comps, _, _) = paginate_all(
        &mut client,
        "manifest_entrypoints",
        json!({ "view": "components" }),
        5,
        20,
    );
    let got_comps: Vec<(String, String, String)> = mcp_comps
        .iter()
        .map(|i| {
            (
                i["component_id"].as_str().unwrap().to_string(),
                i["component_kind"].as_str().unwrap().to_string(),
                i["declared_name"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(got_comps, expected_comps);
    assert!(got_comps.iter().any(|(_, k, n)| k == "activity" && n == ".MainActivity"));

    let (rc, _stderr, frames, max_wire) = client.shutdown_and_verify_clean();
    assert_eq!(rc, 0);
    assert!(max_wire <= MAX_WIRE_BYTES);
    eprintln!(
        "[nia] files={} elapsed={}ms db_bytes={} frames={frames} max_wire={max_wire} comps={}",
        idx["total_files"],
        elapsed.as_millis(),
        db_bytes,
        got_comps.len()
    );
}

#[test]
fn corpus_signal_android_scale_ground_truth_and_mcp_e2e() {
    let Ok(corpus_dir) = std::env::var("ANDROID_GRAPH_CORPUS_DIR") else {
        eprintln!(
            "skipping corpus_signal_android_scale_ground_truth_and_mcp_e2e: ANDROID_GRAPH_CORPUS_DIR unset"
        );
        return;
    };
    ensure_sqlite3_available();
    let repo = PathBuf::from(corpus_dir).join("Signal-Android");
    assert!(repo.is_dir(), "missing Signal-Android corpus checkout");
    verify_corpus_revision(&repo, SIGNAL_PINNED_HEAD, "Signal-Android");

    let ws = TempWorkspace::new("corpus-signal");
    let db = ws.path().join("signal.db");

    // 1. Cold full index of ALL 7,000+ files.
    let (cold, cold_elapsed) = run_cli_index(&repo, &db, true);
    let total_files = cold["total_files"].as_u64().expect("total_files");
    assert!(total_files >= 7_000, "expected >= 7,000 files, got {total_files}");
    assert_eq!(cold["was_noop"].as_bool(), Some(false));
    let cold_digest = cold["identity"]["canonical_digest"].clone();
    let cold_gen = cold["identity"]["write_generation"].as_u64().unwrap();
    let db_bytes = db_total_size_bytes(&db);

    // 2. Incremental no-op matches clean canonical_digest and write_generation.
    let (noop, noop_elapsed) = run_cli_index(&repo, &db, false);
    assert_eq!(noop["was_noop"].as_bool(), Some(true));
    assert_eq!(noop["reparsed_files"].as_u64(), Some(0));
    assert_eq!(noop["removed_files"].as_u64(), Some(0));
    assert!(noop["domains_recomputed"].as_array().unwrap().is_empty());
    assert_eq!(noop["identity"]["canonical_digest"], cold_digest);
    assert_eq!(noop["identity"]["write_generation"].as_u64(), Some(cold_gen));

    // 3. Parser status distribution checks (separate ok vs partial vs error).
    let parse_counts = sqlite_query_json(
        &db,
        "SELECT parser_kind, parse_status, COUNT(*) AS cnt FROM files GROUP BY parser_kind, parse_status ORDER BY parser_kind, parse_status;",
    );
    let mut by_parser: BTreeMap<(String, String), i64> = BTreeMap::new();
    for row in &parse_counts {
        by_parser.insert(
            (
                row["parser_kind"].as_str().unwrap().to_string(),
                row["parse_status"].as_str().unwrap().to_string(),
            ),
            row["cnt"].as_i64().unwrap(),
        );
    }
    assert_eq!(by_parser.get(&("xml".into(), "ok".into())).copied(), Some(61));
    assert_eq!(by_parser.get(&("gradle_groovy".into(), "ok".into())).copied(), Some(4));
    assert_eq!(by_parser.get(&("toml".into(), "ok".into())).copied(), Some(4));
    assert_eq!(by_parser.get(&("gradle_kts".into(), "ok".into())).copied(), Some(66));
    for ((parser, status), cnt) in &by_parser {
        if matches!(parser.as_str(), "xml" | "gradle_groovy" | "toml" | "gradle_kts") {
            assert_eq!(status, "ok", "unexpected non-ok status {status} ({cnt}) for {parser}");
        }
        assert_ne!(status, "error", "unexpected parse error ({cnt}) for {parser}");
    }
    // Excludes 15 lintchecks/src/test/resources/*Stub.kt files.
    assert!(by_parser.get(&("kotlin".into(), "ok".into())).copied().unwrap_or(0) >= 5_455);
    assert!(by_parser.get(&("java".into(), "ok".into())).copied().unwrap_or(0) >= 1_585);

    // 4. Gradle ground truth via exact SQL node joins (no LIKE wildcards!).
    let mod_ids = gradle_module_id_map(&db);
    assert!(mod_ids.contains_key(":Signal-Android"));
    assert!(!mod_ids.contains_key(":app"));
    assert!(!mod_ids.keys().any(|k| k.contains("wire-handler")));

    for groovy_lbl in [":demo:image-editor", ":demo:contacts", ":lib:image-editor", ":lib:contacts"] {
        let edges = sqlite_query_json(
            &db,
            &format!(
                "SELECT COUNT(*) AS cnt FROM edges e \
                 JOIN nodes src ON src.id = e.from_id \
                 JOIN gradle_deps g ON e.id = g.edge_id \
                 WHERE src.domain='gradle' AND src.kind='module' AND src.label='{groovy_lbl}';"
            ),
        );
        assert!(edges[0]["cnt"].as_i64().unwrap_or(0) >= 2, "missing Groovy deps for {groovy_lbl}");
    }

    // Exact directed 2-node cross-configuration cycle (:core:ui <-> :screener).
    let cycle_rows = sqlite_query_json(
        &db,
        "SELECT src.label AS source, dst.label AS target, e.kind, g.config_name, g.component_kind, g.dep_role \
         FROM edges e \
         JOIN nodes src ON src.id = e.from_id \
         JOIN nodes dst ON dst.id = e.to_id \
         JOIN gradle_deps g ON g.edge_id = e.id \
         WHERE src.domain='gradle' AND dst.domain='gradle' \
           AND src.kind='module' AND dst.kind='module' \
           AND ((src.label=':core:ui' AND dst.label=':screener') OR (src.label=':screener' AND dst.label=':core:ui')) \
         ORDER BY source, target, g.config_name;",
    );
    assert_eq!(
        cycle_rows,
        vec![
            json!({
                "source": ":core:ui",
                "target": ":screener",
                "kind": "dep",
                "config_name": "testFixturesApi",
                "component_kind": "test_fixtures",
                "dep_role": "api"
            }),
            json!({
                "source": ":screener",
                "target": ":core:ui",
                "kind": "dep",
                "config_name": "implementation",
                "component_kind": "main",
                "dep_role": "implementation"
            })
        ]
    );

    // 5. Manifest ground truth: benchmarkShared, exact removals, activity-alias count.
    let bshared = sqlite_query_json(
        &db,
        "SELECT registered_source_sets_json, application_json FROM manifest_files WHERE path='app/src/benchmarkShared/AndroidManifest.xml';",
    );
    assert_eq!(bshared.len(), 1);
    let ss_json: Value = serde_json::from_str(bshared[0]["registered_source_sets_json"].as_str().unwrap()).unwrap();
    let ss_names: BTreeSet<String> = ss_json
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["source_set_name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        ss_names,
        BTreeSet::from(["benchmark".to_string(), "mocked".to_string()])
    );
    let app_json: Value = serde_json::from_str(bshared[0]["application_json"].as_str().unwrap()).unwrap();
    assert!(
        app_json["merger"]["replace"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["local_name"].as_str() == Some("name"))
    );

    // Exact service removal: JobInfoSchedulerService.
    let job_removed = sqlite_query_json(
        &db,
        "SELECT c.component_kind, c.declared_name, c.merge_directive, m.path \
         FROM manifest_components c JOIN manifest_files m ON m.node_id = c.manifest_file_id \
         WHERE m.path='app/src/main/AndroidManifest.xml' \
           AND c.declared_name='com.google.android.datatransport.runtime.scheduling.jobscheduling.JobInfoSchedulerService';",
    );
    assert_eq!(
        job_removed,
        vec![json!({
            "component_kind": "service",
            "declared_name": "com.google.android.datatransport.runtime.scheduling.jobscheduling.JobInfoSchedulerService",
            "merge_directive": "remove",
            "path": "app/src/main/AndroidManifest.xml"
        })]
    );

    // Exact child meta-data removal inside InitializationProvider.
    let init_prov = sqlite_query_json(
        &db,
        "SELECT c.component_kind, c.merge_directive, c.child_directives_json \
         FROM manifest_components c JOIN manifest_files m ON m.node_id = c.manifest_file_id \
         WHERE m.path='app/src/main/AndroidManifest.xml' \
           AND c.declared_name='androidx.startup.InitializationProvider';",
    );
    assert_eq!(init_prov.len(), 1);
    assert_eq!(init_prov[0]["component_kind"].as_str(), Some("provider"));
    assert_eq!(init_prov[0]["merge_directive"].as_str(), Some("merge"));
    let child_dirs: Value = serde_json::from_str(init_prov[0]["child_directives_json"].as_str().unwrap()).unwrap();
    assert!(
        child_dirs.as_array().unwrap().iter().any(|d| {
            d["tag"].as_str() == Some("meta-data")
                && d["name"].as_str() == Some("okhttp3.internal.platform.PlatformInitializer")
                && d["merger"]["node"]["kind"].as_str() == Some("remove")
        }),
        "expected PlatformInitializer tools:node=remove on InitializationProvider: {child_dirs}"
    );

    let alias_row = sqlite_query_json(
        &db,
        "SELECT COUNT(*) AS cnt FROM manifest_components WHERE component_kind='activity_alias';",
    );
    assert_eq!(alias_row[0]["cnt"].as_i64(), Some(12));

    // Room & DI: strictly 0 rows & 0 diagnostics.
    for tbl in [
        "room_schema_histories",
        "room_schema_versions",
        "room_tables",
        "room_columns",
        "room_indices",
        "room_fks",
        "di_modules",
        "di_bindings",
        "di_exposes",
        "di_requests",
    ] {
        let r = sqlite_query_json(&db, &format!("SELECT COUNT(*) AS cnt FROM {tbl};"));
        assert_eq!(r[0]["cnt"].as_i64(), Some(0), "expected 0 rows in {tbl}");
    }
    let rd = sqlite_query_json(&db, "SELECT COUNT(*) AS cnt FROM diagnostics WHERE domain IN ('room', 'di');");
    assert_eq!(rd[0]["cnt"].as_i64(), Some(0));

    // Diagnostic origin breakdown (specifically `.idea/fileTemplates/%`).
    let diag_breakdown = sqlite_query_json(
        &db,
        "SELECT d.domain, d.reason_code, CASE WHEN f.path LIKE '.idea/fileTemplates/%' THEN 'ide_file_template' ELSE 'repo' END AS origin, COUNT(*) AS cnt \
         FROM diagnostics d LEFT JOIN files f ON d.file_id = f.file_id \
         GROUP BY 1, 2, 3 ORDER BY 1, 2, 3;",
    );
    eprintln!("[signal-diags] {diag_breakdown:?}");

    // 6. Live Subprocess Stdio MCP verification against indexed Signal-Android.
    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();
    client.list_tools();

    // Freshness: must never falsely report `stale` on unchanged checkout.
    let (status, _) = client.call_tool("graph_status", json!({ "verify": true }));
    assert_eq!(status["counts"]["files"].as_u64(), Some(total_files));
    assert_eq!(status["freshness"]["check"].as_str(), Some("full_inventory_digest"));
    let f_state = status["freshness"]["state"].as_str();
    let f_reason = status["freshness"]["reason"].as_str();
    assert!(
        f_state == Some("fresh")
            || (f_state == Some("unknown") && f_reason == Some("freshness_check_timed_out")),
        "unexpected freshness result on clean Signal-Android: {}",
        status["freshness"]
    );
    eprintln!("[signal-mcp] freshness={}", status["freshness"]);

    let (room_res, _) = client.call_tool("room_schema_diff", json!({}));
    assert_eq!(room_res["mode"].as_str(), Some("no_exports"));
    assert!(room_res["report"].is_null());

    let (di_res, _) = client.call_tool("find_di_binding", json!({ "type": "SignalDatabase" }));
    assert_eq!(di_res["lookup_outcome"].as_str(), Some("missing"));
    assert_eq!(di_res["distinct_match_count"].as_u64(), Some(0));

    // Exact cycle blast radius verification.
    let (br_ui, _) = client.call_tool(
        "module_blast_radius",
        json!({ "target": ":core:ui", "section": "runtime_impact", "limit": 50 }),
    );
    let ui_items = br_ui["items"].as_array().unwrap();
    let ui_map: BTreeMap<&str, (&str, u64)> = ui_items
        .iter()
        .map(|i| {
            (
                i["module_id"].as_str().unwrap(),
                (i["bucket"].as_str().unwrap(), i["depth"].as_u64().unwrap()),
            )
        })
        .collect();
    assert_eq!(ui_map.len(), ui_items.len(), "duplicate module_id in Signal :core:ui blast radius");
    assert!(!ui_map.contains_key(mod_ids[":core:ui"].as_str()));
    assert_eq!(ui_map.get(mod_ids[":screener"].as_str()), Some(&("runtime_impact", 1)));
    assert_eq!(ui_map.get(mod_ids[":Signal-Android"].as_str()), Some(&("runtime_impact", 1)));
    let br_ui_sum = br_ui["summary"]["runtime_impact"].as_u64().expect("summary runtime_impact int");
    assert_eq!(br_ui_sum, ui_items.len() as u64);

    let (br_scr, _) = client.call_tool(
        "module_blast_radius",
        json!({ "target": ":screener", "section": "test_fixtures", "include_tests": true, "limit": 50 }),
    );
    let scr_items = br_scr["items"].as_array().unwrap();
    assert_eq!(scr_items.len(), 1);
    assert_eq!(scr_items[0]["module_id"].as_str(), Some(mod_ids[":core:ui"].as_str()));
    assert_eq!(scr_items[0]["component_kind"].as_str(), Some("test_fixtures"));
    assert_eq!(scr_items[0]["depth"].as_u64(), Some(1));

    let (br_scr_nt, _) = client.call_tool(
        "module_blast_radius",
        json!({ "target": ":screener", "section": "test_fixtures", "include_tests": false, "limit": 50 }),
    );
    assert!(br_scr_nt["items"].as_array().unwrap().is_empty());

    // Exact DeviceProvisioningActivity deep links + negative cross-filter query.
    let dp_comp = sqlite_query_json(
        &db,
        "SELECT node_id FROM manifest_components WHERE declared_name='.DeviceProvisioningActivity';",
    );
    assert_eq!(dp_comp.len(), 1);
    let dp_id = dp_comp[0]["node_id"].as_str().unwrap();

    let (tsdevice, _) = client.call_tool(
        "manifest_entrypoints",
        json!({ "view": "intent_filters", "scheme": "tsdevice" }),
    );
    let ts_items = tsdevice["items"].as_array().unwrap();
    assert_eq!(ts_items.len(), 1);
    assert_eq!(ts_items[0]["component_id"].as_str(), Some(dp_id));

    let (sgnl_link, _) = client.call_tool(
        "manifest_entrypoints",
        json!({ "view": "intent_filters", "scheme": "sgnl", "host": "linkdevice" }),
    );
    let sg_items = sgnl_link["items"].as_array().unwrap();
    assert_eq!(sg_items.len(), 1);
    assert_eq!(sg_items[0]["component_id"].as_str(), Some(dp_id));
    assert_ne!(
        ts_items[0]["filter_id"].as_str(),
        sg_items[0]["filter_id"].as_str(),
        "tsdevice and sgnl://linkdevice must be distinct intent filters"
    );

    let (cross_dl, _) = client.call_tool(
        "manifest_entrypoints",
        json!({ "view": "intent_filters", "scheme": "tsdevice", "host": "linkdevice" }),
    );
    assert!(
        cross_dl["items"].as_array().unwrap().is_empty(),
        "cross-filter tsdevice + linkdevice must return 0 items"
    );

    // Full ordered SQLite equivalence across ALL paginated components and intent filters.
    let sql_comps = sqlite_query_json(
        &db,
        "SELECT node_id, component_kind, declared_name FROM manifest_components ORDER BY component_kind COLLATE BINARY, node_id COLLATE BINARY;",
    );
    let expected_comps: Vec<(String, String, String)> = sql_comps
        .iter()
        .map(|r| {
            (
                r["node_id"].as_str().unwrap().to_string(),
                r["component_kind"].as_str().unwrap().to_string(),
                r["declared_name"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let (mcp_comps, comp_pages, _) = paginate_all(
        &mut client,
        "manifest_entrypoints",
        json!({ "view": "components" }),
        10,
        50,
    );
    let got_comps: Vec<(String, String, String)> = mcp_comps
        .iter()
        .map(|i| {
            (
                i["component_id"].as_str().unwrap().to_string(),
                i["component_kind"].as_str().unwrap().to_string(),
                i["declared_name"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(got_comps, expected_comps, "component pagination mismatch vs ordered SQLite oracle");

    let sql_filters = sqlite_query_json(
        &db,
        "SELECT node_id, component_id, ordinal FROM manifest_intent_filters ORDER BY component_id COLLATE BINARY, ordinal, node_id COLLATE BINARY;",
    );
    let expected_filters: Vec<(String, String, i64)> = sql_filters
        .iter()
        .map(|r| {
            (
                r["node_id"].as_str().unwrap().to_string(),
                r["component_id"].as_str().unwrap().to_string(),
                r["ordinal"].as_i64().unwrap(),
            )
        })
        .collect();
    let (mcp_filters, flt_pages, _) = paginate_all(
        &mut client,
        "manifest_entrypoints",
        json!({ "view": "intent_filters" }),
        10,
        50,
    );
    let got_filters: Vec<(String, String, i64)> = mcp_filters
        .iter()
        .map(|i| {
            (
                i["filter_id"].as_str().unwrap().to_string(),
                i["component_id"].as_str().unwrap().to_string(),
                i["ordinal"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(got_filters, expected_filters, "intent_filter pagination mismatch vs ordered SQLite oracle");

    // Cross-check CLI blast-radius summary integer equals MCP summary integer.
    let cli_br = run_cli_query_json(&repo, &db, &["blast-radius", ":core:ui"]);
    assert_eq!(
        cli_br["summary"]["distinct_affected_modules"].as_u64().expect("cli distinct int"),
        br_ui["summary"]["distinct_affected_modules"].as_u64().expect("mcp distinct int")
    );

    let (rc, _stderr, frames, max_wire) = client.shutdown_and_verify_clean();
    assert_eq!(rc, 0);
    assert!(max_wire <= MAX_WIRE_BYTES);
    eprintln!(
        "[signal] files={total_files} cold={}ms noop={}ms db_bytes={db_bytes} frames={frames} max_wire={max_wire} comp_pages={comp_pages} comps={} flt_pages={flt_pages} flts={}",
        cold_elapsed.as_millis(),
        noop_elapsed.as_millis(),
        got_comps.len(),
        got_filters.len()
    );
}

#[test]
fn corpus_signal_android_trace_cycle_regression() {
    let Ok(corpus_dir) = std::env::var("ANDROID_GRAPH_CORPUS_DIR") else {
        eprintln!("skipping corpus_signal_android_trace_cycle_regression: ANDROID_GRAPH_CORPUS_DIR unset");
        return;
    };
    ensure_sqlite3_available();
    let repo = PathBuf::from(corpus_dir).join("Signal-Android");
    verify_corpus_revision(&repo, SIGNAL_PINNED_HEAD, "Signal-Android");
    let ws = TempWorkspace::new("corpus-signal-trace");
    let db = ws.path().join("signal.db");
    run_cli_index(&repo, &db, true);
    let mod_ids = gradle_module_id_map(&db);
    let dep_edges = gradle_dep_edge_map(&db);

    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();
    let (fwd, _) = client.call_tool("trace_dependency_path", json!({ "from": ":core:ui", "to": ":screener", "include_tests": true }));
    let (fwd_no_tests, _) = client.call_tool("trace_dependency_path", json!({ "from": ":core:ui", "to": ":screener", "include_tests": false }));
    let (rev, _) = client.call_tool("trace_dependency_path", json!({ "from": ":screener", "to": ":core:ui" }));
    let _ = client.shutdown_and_verify_clean();

    let mut failures = Vec::new();
    failures.extend(verify_exact_trace_result(
        "Signal :core:ui -> :screener (include_tests=true)",
        &fwd,
        &[(":core:ui", ":screener", "testFixturesApi")],
        &mod_ids,
        &dep_edges,
    ));
    failures.extend(verify_exact_trace_result(
        "Signal :screener -> :core:ui",
        &rev,
        &[(":screener", ":core:ui", "implementation")],
        &mod_ids,
        &dep_edges,
    ));
    if fwd_no_tests["found"].as_bool() != Some(false) || fwd_no_tests["stop_reason"].as_str() != Some("EXHAUSTED") {
        failures.push(format!("Signal include_tests=false should not traverse testFixturesApi: {fwd_no_tests}"));
    }
    assert!(failures.is_empty(), "Signal trace failures ({}):\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn corpus_nowinandroid_trace_regression() {
    let Ok(corpus_dir) = std::env::var("ANDROID_GRAPH_CORPUS_DIR") else {
        eprintln!("skipping corpus_nowinandroid_trace_regression: ANDROID_GRAPH_CORPUS_DIR unset");
        return;
    };
    ensure_sqlite3_available();
    let repo = PathBuf::from(corpus_dir).join("nowinandroid");
    verify_corpus_revision(&repo, NIA_PINNED_HEAD, "nowinandroid");
    let ws = TempWorkspace::new("corpus-nia-trace");
    let db = ws.path().join("nia.db");
    run_cli_index(&repo, &db, true);
    let mod_ids = gradle_module_id_map(&db);
    let dep_edges = gradle_dep_edge_map(&db);

    let mut client = McpStdioClient::spawn(&repo, &db);
    client.initialize();
    let (res, _) = client.call_tool("trace_dependency_path", json!({ "from": ":app", "to": ":core:data" }));
    let _ = client.shutdown_and_verify_clean();

    let failures = verify_exact_trace_result(
        "nowinandroid :app -> :core:data",
        &res,
        &[(":app", ":core:data", "implementation")],
        &mod_ids,
        &dep_edges,
    );
    assert!(failures.is_empty(), "nowinandroid trace failures:\n{}", failures.join("\n"));
}
