use crate::config::McpServerConfig;
use crate::server::{
    ApiError, AppState, AskRequest, AskResponse, AuthedClient, ask_as, request_as,
};
use axum::http::{StatusCode, request::Parts};
use rmcp::ErrorData;
use rmcp::handler::server::ServerHandler;
use rmcp::handler::server::tool::{parse_json_object, schema_for_type};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    InitializeResult, ListToolsResult, PaginatedRequestParams, ServerCapabilities, Tool,
};
use rmcp::schemars::{self, JsonSchema};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use serde::Deserialize;
use serde_json::json;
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

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct GetRequest {
    id: String,
}

fn caller(context: &RequestContext<RoleServer>) -> Result<&str, ErrorData> {
    context
        .extensions
        .get::<Parts>()
        .and_then(|parts| parts.extensions.get::<AuthedClient>())
        .map(|client| client.0.as_str())
        .ok_or_else(|| ErrorData::invalid_request("unauthenticated", None))
}

fn reply(result: Result<AskResponse, ApiError>) -> CallToolResponse {
    match result {
        Ok(resp) => CallToolResult::structured(json!(resp)),
        Err(ApiError(StatusCode::BAD_REQUEST, message)) => {
            CallToolResult::structured_error(AskRequest::rejected(&message))
        }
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
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut tools = Vec::new();
        if self.state.policy.may_ask(caller(&context)?) {
            tools.push(Tool::new(
                ASK,
                "Ask a question about the owner's private data. Returns a short, redacted answer, or a \
                 pending id to check later with get_request when a person must approve it first.",
                schema_for_type::<AskRequest>(),
            ).with_output_schema::<AskResponse>());
        }
        tools.push(
            Tool::new(
                GET_REQUEST,
                "Check a request returned by ask, such as one pending approval.",
                schema_for_type::<GetRequest>(),
            )
            .with_output_schema::<AskResponse>(),
        );
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let client = caller(&context)?;
        let arguments = request.arguments.unwrap_or_default();
        match request.name.as_ref() {
            ASK => {
                let Ok(input) = parse_json_object(arguments) else {
                    return Ok(CallToolResult::structured_error(AskRequest::rejected(
                        AskRequest::INVALID_INPUT,
                    ))
                    .into());
                };
                Ok(reply(ask_as(&self.state, client, input, false).await))
            }
            GET_REQUEST => {
                let GetRequest { id } = parse_json_object(arguments)
                    .map_err(|_| ErrorData::invalid_params("expected only a string id", None))?;
                Ok(reply(request_as(&self.state, client, &id)))
            }
            other => Err(ErrorData::invalid_params(
                format!("unknown tool '{other}'"),
                None,
            )),
        }
    }
}
