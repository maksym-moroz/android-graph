//! `android-graph` unified CLI binary entrypoint.

mod cli;
mod config;
mod diff;
mod doctor;
mod freshness;
mod indexer;
mod mcp;
mod projections;
mod query_cli;
mod room_query;
mod source;
mod types;

use std::io::Write;

use clap::Parser;
use serde::Serialize;
use store::StoreError;
use store::query::QueryError;

use crate::cli::{Cli, Commands, McpSubcommand, json_error_format_for};
use crate::query_cli::{
    execute_query, format_diff_report, format_doctor_report, format_index_summary,
};
use crate::source::SourceIoError;
use crate::types::AppError;

const MAX_DISPLAYED_SELECTION_CANDIDATES: usize = 10;

#[derive(Debug, Eq, PartialEq, Serialize)]
struct JsonErrorEnvelope<'a> {
    error: JsonErrorBody<'a>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct JsonErrorBody<'a> {
    code: &'a str,
    message: String,
}

/// Maps an [`AppError`] to a stable machine-readable code and a sanitized message
/// that never echoes host filesystem paths into structured or text error output.
fn classify_app_error(err: &AppError) -> (&'static str, String) {
    match err {
        AppError::Analysis(_) => ("ANALYSIS_ERROR", "analysis failed".to_string()),
        AppError::SourceIo(s) => match s {
            SourceIoError::UnsupportedPlatform => (
                "UNSUPPORTED_PLATFORM",
                "unsupported platform for symlink-safe standalone repository access".to_string(),
            ),
            SourceIoError::RootInaccessible => (
                "ROOT_INACCESSIBLE",
                "repository root is missing, not a directory, or inaccessible".to_string(),
            ),
            SourceIoError::InvalidPath(_, _) => {
                ("INVALID_PATH", "invalid repository path".to_string())
            }
            SourceIoError::PathOutsideRepo(_) => (
                "PATH_OUTSIDE_REPO",
                "path escapes repository root".to_string(),
            ),
            SourceIoError::OutOfScope(_) => {
                ("OUT_OF_SCOPE", "path is outside allowed scope".to_string())
            }
            SourceIoError::SymlinkRejected(_) => (
                "SYMLINK_REJECTED",
                "symlink traversal rejected under current policy".to_string(),
            ),
            SourceIoError::SymlinkCycle(_) => {
                ("SYMLINK_CYCLE", "symlink cycle detected".to_string())
            }
            SourceIoError::NonRegularFile(_) => (
                "NON_REGULAR_FILE",
                "non-regular file rejected".to_string(),
            ),
            SourceIoError::FileTooLarge(_) => (
                "FILE_TOO_LARGE",
                "file exceeds maximum allowed size".to_string(),
            ),
            SourceIoError::Missing(_) => ("FILE_MISSING", "required file is missing".to_string()),
            SourceIoError::ConcurrentMutation(_) => (
                "CONCURRENT_MUTATION",
                "repository input mutated during verification".to_string(),
            ),
            SourceIoError::Io(_) => ("IO_ERROR", "repository I/O failed".to_string()),
        },
        AppError::Store(s) => match s {
            StoreError::IndexMissing => (
                "INDEX_MISSING",
                "index database is missing or unpublished".to_string(),
            ),
            StoreError::IndexBusy => (
                "INDEX_BUSY",
                "index database is locked by another writer".to_string(),
            ),
            StoreError::IndexInaccessible => (
                "INDEX_INACCESSIBLE",
                "index database or WAL sidecars are inaccessible".to_string(),
            ),
            StoreError::IncompatibleSchema(_) => (
                "INCOMPATIBLE_SCHEMA",
                "index schema or environment is incompatible".to_string(),
            ),
            StoreError::IncompatibleAnalysisVersion(_) => (
                "INCOMPATIBLE_SCHEMA",
                "index analysis version is incompatible; rerun with --full to rebuild index"
                    .to_string(),
            ),
            StoreError::RootMismatch => (
                "ROOT_MISMATCH",
                "index root or project identity does not match request".to_string(),
            ),
            StoreError::GenerationConflict => (
                "GENERATION_CONFLICT",
                "baseline snapshot no longer matches committed generation".to_string(),
            ),
            StoreError::ConcurrentMutation => (
                "CONCURRENT_MUTATION",
                "input files changed during publication verification".to_string(),
            ),
            StoreError::CorruptIndex(_) => (
                "CORRUPT_INDEX",
                "index database is corrupt or inconsistent".to_string(),
            ),
            StoreError::ForeignKeyViolation(_) => (
                "FOREIGN_KEY_VIOLATION",
                "foreign key verification failed".to_string(),
            ),
            StoreError::Io(_) => ("IO_ERROR", "store I/O failed".to_string()),
            StoreError::Sqlite(_) => ("SQLITE_ERROR", "SQLite operation failed".to_string()),
        },
        AppError::Query(q) => match q {
            QueryError::IndexMissing => (
                "INDEX_MISSING",
                "index database is missing or unpublished".to_string(),
            ),
            QueryError::IndexBusy => ("INDEX_BUSY", "index database is busy".to_string()),
            QueryError::IndexInaccessible => (
                "INDEX_INACCESSIBLE",
                "index database is inaccessible".to_string(),
            ),
            QueryError::IncompatibleSchema => (
                "INCOMPATIBLE_SCHEMA",
                "index schema or environment is incompatible".to_string(),
            ),
            QueryError::IncompatibleAnalysisVersion => (
                "INCOMPATIBLE_SCHEMA",
                "index analysis version is incompatible; rerun with --full to rebuild index"
                    .to_string(),
            ),
            QueryError::RootMismatch => (
                "ROOT_MISMATCH",
                "index root does not match requested repository".to_string(),
            ),
            QueryError::InvalidInput(_) => ("INVALID_INPUT", "invalid query input".to_string()),
            QueryError::InvalidCursor => ("INVALID_CURSOR", "invalid cursor".to_string()),
            QueryError::StaleCursor => (
                "STALE_CURSOR",
                "cursor no longer matches current snapshot or query semantics".to_string(),
            ),
            QueryError::SelectionRequired {
                candidates,
                total_candidates,
            } => {
                let preview: Vec<&str> = candidates
                    .iter()
                    .take(MAX_DISPLAYED_SELECTION_CANDIDATES)
                    .map(|id| id.as_str())
                    .collect();
                let list = if preview.is_empty() {
                    String::new()
                } else {
                    format!(": {}", preview.join(", "))
                };
                (
                    "SELECTION_REQUIRED",
                    format!(
                        "multiple Room schema histories match ({total_candidates} candidates){list}; specify --history-id or --export-root"
                    ),
                )
            }
            QueryError::NotFound(_) => ("NOT_FOUND", "requested target was not found".to_string()),
            QueryError::CorruptIndex(_) => (
                "CORRUPT_INDEX",
                "index database is corrupt or inconsistent".to_string(),
            ),
        },
        AppError::InvalidArgument(_) => ("INVALID_ARGUMENT", "invalid argument".to_string()),
        AppError::InvalidConfig(msg) => ("INVALID_CONFIG", msg.clone()),
        AppError::Unsupported(_) => ("UNSUPPORTED", "operation is not supported".to_string()),
        AppError::Io(_) => ("IO_ERROR", "I/O operation failed".to_string()),
    }
}

fn format_json_error(err: &AppError) -> String {
    let (code, message) = classify_app_error(err);
    let env = JsonErrorEnvelope {
        error: JsonErrorBody { code, message },
    };
    serde_json::to_string(&env)
        .unwrap_or_else(|_| r#"{"error":{"code":"INTERNAL_ERROR","message":"error"}}"#.to_string())
}

fn format_text_error(err: &AppError) -> String {
    let (code, message) = classify_app_error(err);
    format!("error[{code}]: {message}")
}

fn emit_app_error(err: &AppError, json_mode: bool) -> i32 {
    if json_mode {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", format_json_error(err));
    } else {
        let mut eout = std::io::stderr().lock();
        let _ = writeln!(eout, "{}", format_text_error(err));
    }
    1
}

fn emit_usage_error(msg: &str) -> i32 {
    let mut eout = std::io::stderr().lock();
    let _ = writeln!(eout, "usage error: {msg}");
    2
}

fn write_stdout(content: &str) -> i32 {
    let mut out = std::io::stdout().lock();
    if out.write_all(content.as_bytes()).is_err() || out.flush().is_err() {
        return 1;
    }
    0
}

fn dispatch(cli: Cli) -> i32 {
    let json_errors = json_error_format_for(&cli.command);
    match cli.command {
        Commands::Index(args) => {
            let opts = args.to_options();
            match indexer::run_index(&opts).and_then(|s| format_index_summary(&s, args.format)) {
                Ok(rendered) => write_stdout(&rendered),
                Err(e) => emit_app_error(&e, json_errors),
            }
        }
        Commands::Query(args) => {
            if let Err(msg) = cli::validate_query_args(&args) {
                return emit_usage_error(&msg);
            }
            match execute_query(&args) {
                Ok(out) => {
                    let write_rc = write_stdout(&out.rendered);
                    if write_rc != 0 {
                        write_rc
                    } else {
                        out.exit_code
                    }
                }
                Err(e) => emit_app_error(&e, json_errors),
            }
        }
        Commands::Diff(args) => {
            let opts = args.to_options();
            match diff::run_diff(&opts).and_then(|r| format_diff_report(&r, args.format)) {
                Ok(rendered) => write_stdout(&rendered),
                Err(e) => emit_app_error(&e, json_errors),
            }
        }
        Commands::ProjectionsEmit(args) => {
            let opts = match args.validate_into_options() {
                Ok(o) => o,
                Err(msg) => return emit_usage_error(&msg),
            };
            match projections::run_projections_emit(&opts) {
                Ok(code) => code,
                Err(e) => emit_app_error(&e, false),
            }
        }
        Commands::Mcp(args) => {
            // Strictly zero stdout output before handing stdio to `mcp::run_mcp_serve`.
            let McpSubcommand::Serve(serve_args) = args.command;
            let opts = serve_args.to_options();
            match mcp::run_mcp_serve(&opts) {
                Ok(()) => 0,
                Err(e) => emit_app_error(&e, false),
            }
        }
        Commands::Doctor(args) => {
            let opts = args.to_options();
            match doctor::run_doctor(&opts) {
                Ok(report) => match format_doctor_report(&report, args.format) {
                    Ok(rendered) => {
                        let write_rc = write_stdout(&rendered);
                        if write_rc != 0 {
                            write_rc
                        } else if report.ok {
                            0
                        } else {
                            1
                        }
                    }
                    Err(e) => emit_app_error(&e, json_errors),
                },
                Err(e) => emit_app_error(&e, json_errors),
            }
        }
    }
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            use clap::error::ErrorKind;
            let is_help_or_version = matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            );
            if is_help_or_version {
                if err.print().is_err() {
                    std::process::exit(1);
                }
                std::process::exit(0);
            }
            // Usage errors go strictly to stderr, never corrupting JSON stdout.
            let _ = write!(std::io::stderr().lock(), "{err}");
            std::process::exit(2);
        }
    };
    let code = dispatch(cli);
    if code != 0 {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    use analysis::id::RoomHistoryId;
    use rmcp::model::{
        CallToolRequestParams, CallToolResponse, ListToolsResult, PaginatedRequestParams,
        ProtocolVersion, ServerConfig,
    };
    use rmcp::service::{RequestContext, RoleServer};
    use rmcp::transport::async_rw::AsyncRwTransport;
    use rmcp::transport::stdio_pipes;
    use rmcp::{ErrorData as McpError, ServerHandler};

    #[derive(Clone, Default)]
    struct SmokeServer;

    impl ServerHandler for SmokeServer {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::default()
        }

        fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
            Cow::Borrowed(&[ProtocolVersion::V_2025_06_18, ProtocolVersion::V_2025_11_25])
        }

        async fn list_tools(
            &self,
            _request: Option<PaginatedRequestParams>,
            _context: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, McpError> {
            Ok(ListToolsResult::with_all_items(Vec::new()))
        }

        async fn call_tool(
            &self,
            _request: CallToolRequestParams,
            _context: RequestContext<RoleServer>,
        ) -> Result<CallToolResponse, McpError> {
            Err(McpError::invalid_params("smoke", None))
        }
    }

    #[test]
    fn json_and_text_errors_strip_host_paths_and_surface_selection_candidates() {
        let host_path = "/var/private/secret-workspace/project/graph.db";
        let errors = vec![
            AppError::Store(StoreError::CorruptIndex(format!("bad file at {host_path}"))),
            AppError::Query(QueryError::CorruptIndex(format!("failed {host_path}"))),
            AppError::SourceIo(SourceIoError::Io(format!("open {host_path}: EACCES"))),
            AppError::Io(format!("write failed: {host_path}")),
            AppError::InvalidArgument(format!("bad path {host_path}")),
            AppError::Query(QueryError::InvalidInput(format!("bad input {host_path}"))),
            AppError::Query(QueryError::NotFound(format!("missing {host_path}"))),
            AppError::Unsupported(format!("unsupported {host_path}")),
        ];
        for err in errors {
            let rendered_json = format_json_error(&err);
            assert!(
                !rendered_json.contains(host_path),
                "JSON error leaked host path: {rendered_json}"
            );
            let val: serde_json::Value = serde_json::from_str(&rendered_json).unwrap();
            assert!(val["error"]["code"].is_string());
            assert!(val["error"]["message"].is_string());

            let rendered_text = format_text_error(&err);
            assert!(
                !rendered_text.contains(host_path),
                "Text error leaked host path: {rendered_text}"
            );
            assert!(rendered_text.starts_with("error["));
        }

        // SelectionRequired surfaces capped canonical candidate IDs (max 10) for actionability.
        let cands: Vec<RoomHistoryId> = (0..12)
            .map(|i| RoomHistoryId::from_raw(format!("room.history:h{i}")).unwrap())
            .collect();
        let sel_err = AppError::Query(QueryError::SelectionRequired {
            candidates: cands,
            total_candidates: 12,
        });
        let sel_json = format_json_error(&sel_err);
        let sv: serde_json::Value = serde_json::from_str(&sel_json).unwrap();
        assert_eq!(sv["error"]["code"], "SELECTION_REQUIRED");
        let msg = sv["error"]["message"].as_str().unwrap();
        assert!(msg.contains("12 candidates"));
        assert!(msg.contains("room.history:h0"));
        assert!(msg.contains("room.history:h9"));
        assert!(!msg.contains("room.history:h10"));
    }

    #[test]
    fn projections_usage_errors_return_exit_2() {
        let cli = Cli::try_parse_from([
            "android-graph",
            "projections-emit",
            "--extractor",
            "modules",
            "--projections-stdin",
        ])
        .unwrap();
        assert_eq!(dispatch(cli), 2);

        let cli2 = Cli::try_parse_from([
            "android-graph",
            "projections-emit",
            "--extractor",
            "modules",
            "--view",
            "di",
            "--repo",
            "proj",
        ])
        .unwrap();
        assert_eq!(dispatch(cli2), 2);
    }

    #[test]
    fn rmcp_api_smoke_check() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime builds");
        rt.block_on(async {
            let server = SmokeServer;
            let versions = server.supported_protocol_versions();
            assert_eq!(
                versions.as_ref(),
                &[ProtocolVersion::V_2025_06_18, ProtocolVersion::V_2025_11_25]
            );
            let _ctor = || {
                let (reader, writer) = stdio_pipes();
                AsyncRwTransport::new_server(reader, writer).with_max_line_length(262_144)
            };
        });
    }
}
