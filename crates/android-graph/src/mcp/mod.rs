//! Read-only stdio JSON-RPC 2.0 MCP server (`rmcp = "=3.17.0"`).

mod server;
mod tools;
mod wire;

#[cfg(test)]
mod tests;

use rmcp::service::{QuitReason, serve_server};
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::transport::stdio_pipes;

use crate::source::SourceIoError;
use crate::types::{AppError, McpServeOptions, default_db_path};

use self::server::{AndroidGraphMcpServer, BoundedTransport};
use self::wire::MAX_REQUEST_LINE_BYTES;

/// Runs the strictly read-only stdio JSON-RPC 2.0 MCP server until stdin EOF or fatal transport error.
///
/// Uses a single-threaded Tokio runtime with `.enable_all()` so `rmcp`'s `sleep_until` shutdown
/// drain never panics on a missing timer driver. Never writes non-protocol bytes to stdout.
pub fn run_mcp_serve(opts: &McpServeOptions) -> Result<(), AppError> {
    let canonical_root_path =
        std::fs::canonicalize(&opts.repo_root).map_err(|_| SourceIoError::RootInaccessible)?;
    if !canonical_root_path.is_dir() {
        return Err(SourceIoError::RootInaccessible.into());
    }
    let canonical_root = canonical_root_path
        .to_str()
        .ok_or_else(|| AppError::InvalidArgument("repo_root must be valid UTF-8".to_string()))?
        .to_string();
    let db_path = match &opts.db_path {
        Some(path) => path.clone(),
        None => default_db_path(&canonical_root)?,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::Io(format!("failed to start tokio runtime: {e}")))?;

    rt.block_on(async move {
        let server = AndroidGraphMcpServer::new(canonical_root_path, canonical_root, db_path);
        let (reader, writer) = stdio_pipes();
        let inner =
            AsyncRwTransport::new_server(reader, writer).with_max_line_length(MAX_REQUEST_LINE_BYTES);
        let transport = BoundedTransport::new(inner);

        let running = match serve_server(server, transport).await {
            Ok(service) => service,
            Err(
                rmcp::service::ServerInitializeError::ConnectionClosed(_)
                | rmcp::service::ServerInitializeError::Cancelled,
            ) => {
                // Clean EOF or cancellation before initialize; exit 0 with zero stdout noise.
                return Ok(());
            }
            Err(rmcp::service::ServerInitializeError::ExpectedInitializeRequest(_)) => {
                eprintln!("mcp initialize failed: expected initialize request");
                return Err(AppError::Io("mcp initialize failed".to_string()));
            }
            Err(rmcp::service::ServerInitializeError::InitializeFailed(_)) => {
                eprintln!("mcp initialize failed: handshake rejected");
                return Err(AppError::Io("mcp initialize failed".to_string()));
            }
            Err(_) => {
                eprintln!("mcp initialize failed: transport or protocol error");
                return Err(AppError::Io("mcp initialize failed".to_string()));
            }
        };

        match running.waiting().await {
            Ok(QuitReason::Closed) | Ok(QuitReason::Cancelled) => Ok(()),
            Ok(QuitReason::JoinError(_)) => {
                eprintln!("mcp service task failed");
                Err(AppError::Io("mcp service task failed".to_string()))
            }
            Ok(_) => {
                eprintln!("mcp service exited unexpectedly");
                Err(AppError::Io("mcp service exited unexpectedly".to_string()))
            }
            Err(_) => {
                eprintln!("mcp shutdown wait failed");
                Err(AppError::Io("mcp shutdown wait failed".to_string()))
            }
        }
    })
}
