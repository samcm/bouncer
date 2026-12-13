use crate::config::McpServerConfig;
use crate::server::{ApiError, AppState, AskResponse, AuthedClient, ask_as, request_as};
use axum::http::request::Parts;
use rmcp::ErrorData;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    InitializeResult, ListToolsResult, PaginatedRequestParams, ServerCapabilities, Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::{Value, json};
use std::sync::Arc;

const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024;
const ASK: &str = "ask";
const GET_REQUEST: &str = "get_request";

#[derive(Clone)]
pub struct Facade {
    state: Arc<AppState>,
}

pub fn service(
    state: Arc<AppState>,
    cfg: &McpServerConfig,
) -> StreamableHttpService<Facade, LocalSessionManager> {
    let mut config = StreamableHttpServerConfig::default()
        .with_json_response(true)
        .with_max_request_body_bytes(MAX_REQUEST_BODY_BYTES);
    if !cfg.allowed_hosts.is_empty() {
        config = config.with_allowed_hosts(cfg.allowed_hosts.clone());
    }
    StreamableHttpService::new(
        move || {
            Ok(Facade {
                state: state.clone(),
            })
        },
        Arc::new(LocalSessionManager::default()),
        config,
    )
}

fn schema(value: Value) -> Arc<serde_json::Map<String, Value>> {
    match value {
        Value::Object(map) => Arc::new(map),
        _ => Arc::default(),
    }
}

fn tools() -> Vec<Tool> {
    vec![
        Tool::new(
            ASK,
            "Ask a question about the owner's private data. Returns a short, redacted answer, or a \
             pending id to check later with get_request when a person must approve it first.",
            schema(json!({
                "type": "object",
                "properties": {
                    "question": { "type": "string", "maxLength": 500 },
                    "purpose": {
                        "type": "string",
                        "maxLength": 200,
                        "description": "Why you are asking, shown to the owner if approval is needed."
                    }
                },
                "required": ["question"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            GET_REQUEST,
            "Check a request returned by ask, such as one pending approval.",
            schema(json!({
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"],
                "additionalProperties": false
            })),
        ),
    ]
}

fn reply(result: Result<AskResponse, ApiError>) -> CallToolResponse {
    match result {
        Ok(resp) => CallToolResult::success(vec![ContentBlock::text(
            serde_json::to_string(&resp).unwrap_or_default(),
        )]),
        Err(ApiError(_, message)) => CallToolResult::error(vec![ContentBlock::text(message)]),
    }
    .into()
}

impl ServerHandler for Facade {
    fn get_info(&self) -> InitializeResult {
        InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("bouncer", env!("CARGO_PKG_VERSION")))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(AuthedClient(client)) = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<AuthedClient>())
            .cloned()
        else {
            return Err(ErrorData::invalid_request("unauthenticated", None));
        };
        let arg = |name: &str| {
            request
                .arguments
                .as_ref()
                .and_then(|a| a.get(name))
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| {
                    ErrorData::invalid_params(format!("'{name}' must be a string"), None)
                })
        };
        match request.name.as_ref() {
            ASK => {
                let purpose = request
                    .arguments
                    .as_ref()
                    .and_then(|a| a.get("purpose"))
                    .map(|p| {
                        p.as_str().map(str::to_string).ok_or_else(|| {
                            ErrorData::invalid_params("'purpose' must be a string", None)
                        })
                    })
                    .transpose()?;
                Ok(reply(
                    ask_as(
                        &self.state,
                        &client,
                        &arg("question")?,
                        purpose.as_deref(),
                        false,
                    )
                    .await,
                ))
            }
            GET_REQUEST => Ok(reply(request_as(&self.state, &client, &arg("id")?))),
            other => Err(ErrorData::invalid_params(
                format!("unknown tool '{other}'"),
                None,
            )),
        }
    }
}
