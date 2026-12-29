//! `rmcp` `ServerHandler` implementation and bounded transport wrapper for the read-only MCP server.

use std::borrow::Cow;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ClientJsonRpcMessage, ErrorCode, Implementation,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
    ServerJsonRpcMessage, Tool,
};
use rmcp::service::{RequestContext, RoleServer, RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;
use rmcp::{ErrorData as McpError, ServerHandler};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::tools::{build_tool_catalog, execute_tool_call, parse_and_validate_call};
use super::wire::{MAX_REQUEST_ID_BYTES, serialized_request_id_len};

/// Maximum number of concurrent synchronous SQLite query workers admitted by the server.
pub const MAX_CONCURRENT_QUERIES: usize = 4;

const MAX_STATIC_ERROR_MSG_BYTES: usize = 128;

const SUPPORTED_PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion::V_2025_06_18,
    ProtocolVersion::V_2025_11_25,
];

fn static_message_for_error_code(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::PARSE_ERROR => "parse error",
        ErrorCode::INVALID_REQUEST => "invalid request",
        ErrorCode::METHOD_NOT_FOUND => "method not found",
        ErrorCode::INVALID_PARAMS => "invalid parameters",
        ErrorCode::UNSUPPORTED_PROTOCOL_VERSION => "unsupported protocol version",
        ErrorCode::INTERNAL_ERROR => "internal error",
        _ => "request failed",
    }
}

/// Sanitizes outbound JSON-RPC protocol errors so SDK-generated diagnostics (such as
/// `unsupported_protocol_version`, `validate_peer_request` malformed `tools/call` arguments,
/// or custom-request `method_not_found`) never reflect raw user input or exceed the 32 KiB cap.
pub(crate) fn sanitize_outbound_error(err: McpError) -> McpError {
    if err.code == ErrorCode::UNSUPPORTED_PROTOCOL_VERSION {
        // Deliberately omit `requested` (untrusted client input) to prevent reflection while
        // returning the static `supported` list required for client legacy fallback negotiation.
        return McpError::new(
            err.code,
            static_message_for_error_code(err.code),
            Some(serde_json::json!({
                "supported": SUPPORTED_PROTOCOL_VERSIONS,
            })),
        );
    }
    if err.code == ErrorCode::METHOD_NOT_FOUND
        || err.data.is_some()
        || err.message.len() > MAX_STATIC_ERROR_MSG_BYTES
    {
        return McpError::new(err.code, static_message_for_error_code(err.code), None);
    }
    err
}

/// Transport wrapper enforcing `MAX_REQUEST_ID_BYTES` on all decoded inbound requests and
/// sanitizing outbound SDK-generated JSON-RPC errors against input reflection and size overflow.
///
/// Scope note: the pinned `rmcp` framing layer handles raw lines exceeding `MAX_REQUEST_LINE_BYTES`
/// (256 KiB) internally from its 8 KiB retained prefix before `Transport::receive` runs.
pub struct BoundedTransport<T> {
    inner: T,
}

impl<T> BoundedTransport<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T> Transport<RoleServer> for BoundedTransport<T>
where
    T: Transport<RoleServer>,
{
    type Error = T::Error;

    fn send(
        &mut self,
        mut item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        if let ServerJsonRpcMessage::Error(ref mut err_msg) = item {
            err_msg.error = sanitize_outbound_error(std::mem::take(&mut err_msg.error));
        }
        self.inner.send(item)
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        let msg = self.inner.receive().await?;
        if let ClientJsonRpcMessage::Request(ref req) = msg
            && serialized_request_id_len(&req.id) > MAX_REQUEST_ID_BYTES
        {
            eprintln!(
                "mcp transport closed: request id exceeds {MAX_REQUEST_ID_BYTES} serialized bytes"
            );
            return None;
        }
        Some(msg)
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        self.inner.close().await
    }
}

pub(crate) async fn acquire_query_permit(
    sem: &Arc<Semaphore>,
    cancelled: impl Future<Output = ()>,
) -> Result<OwnedSemaphorePermit, McpError> {
    tokio::select! {
        biased;
        _ = cancelled => Err(McpError::internal_error("request cancelled", None)),
        acquired = Arc::clone(sem).acquire_owned() => {
            acquired.map_err(|_| McpError::internal_error("query limiter closed", None))
        }
    }
}

struct ServerState {
    canonical_root_path: PathBuf,
    canonical_root: String,
    db_path: PathBuf,
    tools: Vec<Tool>,
    query_permits: Arc<Semaphore>,
}

/// Strictly read-only local Android architecture graph MCP server.
///
/// Advertises only `tools` capability (6 read-only tools) and implements direct `list_tools` /
/// `call_tool` dispatch so invalid parameters return exact JSON-RPC `-32602` with bounded static
/// messages. Bounds concurrent blocking workers and checks cancellation before admission and
/// before opening SQLite.
#[derive(Clone)]
pub struct AndroidGraphMcpServer {
    state: Arc<ServerState>,
}

impl AndroidGraphMcpServer {
    pub fn new(canonical_root_path: PathBuf, canonical_root: String, db_path: PathBuf) -> Self {
        Self {
            state: Arc::new(ServerState {
                canonical_root_path,
                canonical_root,
                db_path,
                tools: build_tool_catalog(),
                query_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES)),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn query_permits(&self) -> Arc<Semaphore> {
        Arc::clone(&self.state.query_permits)
    }
}

impl ServerHandler for AndroidGraphMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(ProtocolVersion::V_2025_06_18)
            .with_server_info(Implementation::new(
                "android-graph",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Read-only static declaration graph server for Android repositories (Gradle, Room, Manifest, DI). graph_status verification reads the live repository; never triggers builds or modifies source or graph files.",
            )
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(SUPPORTED_PROTOCOL_VERSIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(self.state.tools.clone()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if context.ct.is_cancelled() {
            return Err(McpError::internal_error("request cancelled", None));
        }

        let validated = parse_and_validate_call(request.name.as_ref(), request.arguments)?;
        let state = Arc::clone(&self.state);
        let id = context.id.clone();
        let protocol_version = context.protocol_version();
        let ct = context.ct.clone();

        let permit = acquire_query_permit(&state.query_permits, ct.cancelled()).await?;

        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let is_cancelled = || ct.is_cancelled();
            execute_tool_call(
                validated,
                &state.db_path,
                &state.canonical_root_path,
                &state.canonical_root,
                &id,
                protocol_version.as_ref(),
                &is_cancelled,
            )
        })
        .await
        .map_err(|_| McpError::internal_error("query worker failed", None))?;

        Ok(CallToolResponse::Complete(result))
    }
}
