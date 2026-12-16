use crate::approvals::standing::{Edit, Standing, StandingPermissions};
use crate::approvals::{self, Approver, DecideError, Decision, EditReply};
use crate::config::{
    ClientConfig, ClientPermissions, Config, PipelineConfig, Review, parse_sha256,
};
use crate::connectors::Connectors;
use crate::model::ModelClient;
use crate::permissions::{Grant, Permissions};
use crate::pipeline::{Deps, FALLBACK_ANSWER, PipelineOutcome, run_pipeline};
use crate::policy::{Disclosure, Policy, Release};
use crate::secrets::Secrets;
use crate::store::{ApprovalKind, ApprovalRecord, AuditEvent, RequestStatus, Store};
use crate::vault::Vault;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use rmcp::handler::server::common::{schema_for_output, schema_for_type};
use rmcp::schemars::{self, JsonSchema};
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 8 * 1024;
pub(crate) const MAX_QUESTION_CHARS: usize = 500;

pub struct AppState {
    pub config: Config,
    pub pipeline: PipelineConfig,
    pub policy: Arc<Policy>,
    pub store: Arc<Store>,
    pub model: Arc<dyn ModelClient>,
    pub secrets: Arc<Secrets>,
    pub connectors: Connectors,
    pub approver: Arc<dyn Approver>,
    pub standing: Arc<dyn Standing>,
    pub approvals_wake: Notify,
    pub permissions: Arc<Permissions>,
}

impl AppState {
    pub fn new(
        config: Config,
        store: Arc<Store>,
        secrets: Arc<Secrets>,
        model: Arc<dyn ModelClient>,
    ) -> anyhow::Result<Self> {
        let connectors = Connectors::from_config(&config, secrets.clone())?;
        let approver = approvals::approver_from_config(&config, secrets.clone())?;
        let pipeline = PipelineConfig::from_config(&config)?;
        let policy = Arc::new(Policy::from_config(&config)?);
        let permissions = Arc::new(Permissions::new(
            &config,
            store.clone(),
            secrets.clone(),
            policy.clone(),
        )?);
        Ok(Self {
            standing: Arc::new(StandingPermissions {
                permissions: permissions.clone(),
                model: model.clone(),
                solver: pipeline.solver.clone(),
            }),
            pipeline,
            policy,
            config,
            store,
            model,
            secrets,
            connectors,
            approver,
            approvals_wake: Notify::new(),
            permissions,
        })
    }

    fn ask_permissions(&self, client: &str) -> Result<&ClientPermissions, ApiError> {
        self.config
            .permissions
            .get(client)
            .filter(|_| self.policy.may_ask(client))
            .ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "forbidden".to_string()))
    }
}

pub fn build_secrets(config: &Config, store: &Arc<Store>) -> anyhow::Result<Arc<Secrets>> {
    let vault = config
        .vault
        .as_ref()
        .map(|v| Vault::from_config(store.clone(), v).map(Arc::new))
        .transpose()?;
    Ok(Arc::new(Secrets::new(
        vault,
        config.credential_brokers.clone(),
    )))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct AskRequest {
    #[schemars(length(min = 1, max = MAX_QUESTION_CHARS), regex(pattern = r"\S"))]
    pub question: String,
    /// Why you are asking, shown privately to the owner during approval.
    pub purpose: Option<String>,
}

impl<'de> Deserialize<'de> for AskRequest {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Object;

        impl<'de> Visitor<'de> for Object {
            type Value = AskRequest;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a question object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<AskRequest, M::Error> {
                AskRequest::deserialize(MapAccessDeserializer::new(map))
            }
        }

        de.deserialize_map(Object)
    }
}

impl AskRequest {
    pub(crate) const INVALID_INPUT: &str = "expected a JSON object matching inputSchema";

    pub(crate) fn rejected(message: &str) -> Value {
        json!({
            "accepted": false,
            "error": message,
            "inputSchema": schema_for_type::<Self>().as_ref(),
        })
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct AskResponse {
    pub id: String,
    pub status: RequestStatus,
    /// Only an answered request carries a released answer. A denial may contain a fallback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

impl ApiError {
    fn internal() -> Self {
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error".to_string(),
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorResponse { error: self.1 })).into_response()
    }
}

#[derive(Debug, Clone)]
pub struct AuthedClient(pub String);

pub fn router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/ask", get(describe_ask).post(ask))
        .route("/v1/requests/{id}", get(get_request))
        .route("/v1/approvals", get(list_approvals))
        .route("/v1/approvals/{id}", post(decide_approval))
        .route("/v1/permissions", get(list_permissions))
        .route("/v1/permissions/{id}", delete(revoke_permission))
        .route("/v1/approvals/{id}/edits", post(edit_approval))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));
    if let Some(mcp) = &state.config.mcp_server {
        let facade = Router::new()
            .fallback_service(crate::mcp_server::service(state.clone(), mcp))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                require_client,
            ));
        router = router.nest("/mcp", facade);
    }
    router.with_state(state)
}

async fn require_client(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    let key = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
        });
    match key.and_then(|k| find_client(k, &state.config.clients)) {
        Some(client) => {
            req.extensions_mut()
                .insert(AuthedClient(client.name.clone()));
            next.run(req).await
        }
        None => ApiError(StatusCode::UNAUTHORIZED, "unauthorized".to_string()).into_response(),
    }
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

async fn describe_ask(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let client = authenticate(&headers, &state.config.clients)?;
    let permissions = state.ask_permissions(&client.name)?;
    let contract = json!({
        "method": "POST",
        "description": "Submit a question to this URL. Use the same API key to check its status.",
        "headers": {"Content-Type": "application/json", "Prefer": "respond-async"},
        "max_body_bytes": MAX_BODY_BYTES,
        "inputSchema": schema_for_type::<AskRequest>().as_ref(),
        "outputSchema": schema_for_output::<AskResponse>().as_ref(),
        "quota": {"questions": permissions.questions.count, "window_seconds": permissions.questions.window_secs},
        "review": permissions.review,
        "approval_timeout_seconds": state.config.approvals.expires_secs,
        "poll": {
            "method": "GET",
            "url_from_header": "Location",
            "delay_seconds_from_header": "Retry-After",
            "while": [RequestStatus::Processing, RequestStatus::PendingApproval],
        },
        "terminal": [RequestStatus::Answered, RequestStatus::Denied],
    });
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(contract)))
}

async fn ask(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Json<AskRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let client = authenticate(&headers, &state.config.clients)?;
    let reject = |status: StatusCode, message: &str| {
        Ok((status, Json(AskRequest::rejected(message))).into_response())
    };
    let Json(payload) = match body {
        Ok(request) => request,
        Err(err) => {
            let message = match err.status() {
                StatusCode::PAYLOAD_TOO_LARGE => format!("body exceeds {MAX_BODY_BYTES} bytes"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE => "expected application/json".to_string(),
                _ => AskRequest::INVALID_INPUT.to_string(),
            };
            return reject(err.status(), &message);
        }
    };
    let respond_async = headers
        .get_all("prefer")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case("respond-async"));
    let resp = match ask_as(&state, &client.name, payload, respond_async).await {
        Err(ApiError(StatusCode::BAD_REQUEST, message)) => {
            return reject(StatusCode::BAD_REQUEST, &message);
        }
        result => result?,
    };
    Ok(match resp.status {
        RequestStatus::Processing | RequestStatus::PendingApproval => (
            StatusCode::ACCEPTED,
            [
                (header::LOCATION, format!("requests/{}", resp.id)),
                (header::RETRY_AFTER, "10".to_string()),
            ],
            Json(resp),
        )
            .into_response(),
        RequestStatus::Answered | RequestStatus::Denied => Json(resp).into_response(),
    })
}

pub(crate) async fn ask_as(
    state: &Arc<AppState>,
    client_name: &str,
    request: AskRequest,
    respond_async: bool,
) -> Result<AskResponse, ApiError> {
    let cfg = &state.config;
    let permissions = state.ask_permissions(client_name)?;
    let question = request.question.trim();
    if question.is_empty() || request.question.chars().count() > MAX_QUESTION_CHARS {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("question must be 1..={MAX_QUESTION_CHARS} characters"),
        ));
    }
    let purpose = request.purpose.as_deref().filter(|p| !p.trim().is_empty());

    let store = &state.store;
    let id = Uuid::now_v7().to_string();
    if !store
        .reserve_request(&id, client_name, permissions.questions, question, purpose)
        .map_err(|_| ApiError::internal())?
    {
        let mut message = "quota exceeded".to_string();
        if !permissions.more_questions.is_empty() {
            let approval =
                approvals::new_approval(cfg, None, client_name, ApprovalKind::Quota, "quota");
            if store
                .request_quota(&approval)
                .map_err(|_| ApiError::internal())?
            {
                state.approvals_wake.notify_one();
            }
            message.push_str("; asked the owner for more questions");
        }
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, message));
    }

    if respond_async {
        let response = AskResponse {
            id: id.clone(),
            status: RequestStatus::Processing,
            answer: None,
            reason: None,
        };
        let state = state.clone();
        let client = client_name.to_owned();
        let question = question.to_owned();
        tokio::spawn(async move {
            if run_request(&state, id.clone(), &client, &question, false)
                .await
                .is_err()
            {
                tracing::error!(request = %id, "background request failed");
                let _ = state.store.finish_request(
                    &id,
                    RequestStatus::Denied,
                    Some(FALLBACK_ANSWER),
                    Some("request_failed"),
                );
            }
        });
        return Ok(response);
    }
    run_request(state, id, client_name, question, false)
        .await
        .map_err(|_| ApiError::internal())
}

pub(crate) async fn run_request(
    state: &AppState,
    id: String,
    client: &str,
    question: &str,
    owner_approved: bool,
) -> anyhow::Result<AskResponse> {
    let outcome = run_pipeline(
        &id,
        client,
        question,
        owner_approved,
        &state.pipeline,
        Deps {
            model: state.model.as_ref(),
            connectors: &state.connectors,
            permissions: &state.permissions,
        },
    )
    .await;
    let outcome = gate_release(state, &id, client, outcome).await;
    for event in &outcome.audit_events {
        state.store.record_audit(event)?;
    }
    if let Some(kind) = outcome.approval {
        let approval = approvals::new_approval(
            &state.config,
            Some(&id),
            client,
            kind,
            outcome.reason.as_deref().unwrap_or("hold"),
        );
        state.store.hold_request(
            &id,
            outcome.held_answer.as_deref(),
            outcome.disclosure.map(|d| d.proof()),
            &approval,
        )?;
        state.approvals_wake.notify_one();
    } else {
        state.store.finish_request(
            &id,
            outcome.status,
            outcome.answer.as_deref(),
            outcome.reason.as_deref(),
        )?;
    }

    Ok(AskResponse {
        id,
        status: outcome.status,
        answer: outcome.answer,
        reason: outcome.reason,
    })
}

async fn gate_release(
    state: &AppState,
    request_id: &str,
    client: &str,
    mut outcome: PipelineOutcome,
) -> PipelineOutcome {
    if outcome.approval == Some(ApprovalKind::Run) {
        return outcome;
    }
    let flagged = outcome.approval.is_some();
    let text = outcome
        .held_answer
        .take()
        .or_else(|| outcome.answer.take())
        .unwrap_or_default();
    let granted = if flagged && let Some(disclosure) = &outcome.disclosure {
        state
            .permissions
            .covering(client, disclosure)
            .await
            .is_ok_and(|id| id.is_some())
    } else {
        false
    };
    let release = state.policy.release(&Disclosure {
        client,
        recipient: client,
        text: &text,
        flagged,
        approved: false,
        granted,
    });
    let decision = match release {
        Release::Send => {
            outcome.status = RequestStatus::Answered;
            outcome.answer = Some(text);
            outcome.reason = None;
            outcome.approval = None;
            if granted { "granted" } else { "send" }
        }
        Release::AskOwner => {
            outcome.status = RequestStatus::PendingApproval;
            let always = state
                .config
                .permissions
                .get(client)
                .is_none_or(|p| p.review == Review::Always);
            outcome.reason.get_or_insert_with(|| {
                if always {
                    "review_always"
                } else {
                    "no_covering_grant"
                }
                .to_string()
            });
            outcome.approval = Some(ApprovalKind::Release);
            outcome.held_answer = Some(text);
            "ask_owner"
        }
        Release::Withhold => {
            outcome.status = RequestStatus::PendingApproval;
            outcome.reason = Some("policy_withheld".to_string());
            outcome.approval = Some(ApprovalKind::Run);
            outcome.disclosure = None;
            "withhold"
        }
    };
    outcome.audit_events.push(AuditEvent {
        request_id: request_id.to_string(),
        client: client.to_string(),
        stage: "policy_release".to_string(),
        outcome: decision.to_string(),
        rule: None,
        redaction_counts: BTreeMap::new(),
        duration_ms: 0,
    });
    outcome
}

async fn get_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let client = authenticate(&headers, &state.config.clients)?;
    let resp = request_as(&state, &client.name, &id)?;
    let mut response = ([(header::CACHE_CONTROL, "no-store")], Json(&resp)).into_response();
    if matches!(
        resp.status,
        RequestStatus::Processing | RequestStatus::PendingApproval
    ) {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
    }
    Ok(response)
}

pub fn request_as(state: &AppState, client: &str, id: &str) -> Result<AskResponse, ApiError> {
    let record = state
        .store
        .get_request_for_client(id, client)
        .map_err(|_| ApiError::internal())?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "not found".to_string()))?;
    Ok(AskResponse {
        id: record.id,
        status: record.status,
        answer: record.answer,
        reason: record.reason,
    })
}

async fn list_approvals(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ApprovalRecord>>, ApiError> {
    authenticate_approver(&headers, &state.config)?;
    state
        .store
        .pending_approvals()
        .map(Json)
        .map_err(|_| ApiError::internal())
}

async fn decide_approval(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(decision): Json<Decision>,
) -> Result<StatusCode, ApiError> {
    authenticate_approver(&headers, &state.config)?;
    approvals::decide(&state.config, &state.store, &id, &decision)
        .map_err(|_| ApiError::internal())?
        .map_err(decide_error)?;
    state.approvals_wake.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

async fn edit_approval(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(edit): Json<Edit>,
) -> Result<Json<EditReply>, ApiError> {
    authenticate_approver(&headers, &state.config)?;
    approvals::edit(&state, &id, &edit)
        .await
        .map_err(|_| ApiError::internal())?
        .map(Json)
        .map_err(decide_error)
}

fn decide_error(err: DecideError) -> ApiError {
    let (status, message) = match err {
        DecideError::NotFound => (StatusCode::NOT_FOUND, "not found"),
        DecideError::AlreadySettled => (StatusCode::CONFLICT, "already settled"),
        DecideError::Expired => (StatusCode::CONFLICT, "expired"),
        DecideError::StaleRevision => (StatusCode::CONFLICT, "stale revision"),
        DecideError::InvalidChoice => (StatusCode::BAD_REQUEST, "invalid choice"),
        DecideError::NotEditable => (StatusCode::BAD_REQUEST, "not editable"),
        DecideError::InvalidEdit => (StatusCode::BAD_REQUEST, "invalid edit"),
    };
    ApiError(status, message.to_string())
}

async fn list_permissions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<Grant>>, ApiError> {
    authenticate_approver(&headers, &state.config)?;
    state
        .permissions
        .list(None)
        .map(Json)
        .map_err(|_| ApiError::internal())
}

async fn revoke_permission(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    authenticate_approver(&headers, &state.config)?;
    match state
        .permissions
        .revoke(&id)
        .map_err(|_| ApiError::internal())?
    {
        Some(_) => Ok(StatusCode::NO_CONTENT),
        None => Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string())),
    }
}

fn authenticate<'a>(
    headers: &HeaderMap,
    clients: &'a [ClientConfig],
) -> Result<&'a ClientConfig, ApiError> {
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| find_client(raw, clients))
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unauthorized".to_string()))
}

fn authenticate_approver(headers: &HeaderMap, cfg: &Config) -> Result<(), ApiError> {
    let unauthorized = || ApiError(StatusCode::UNAUTHORIZED, "unauthorized".to_string());
    let expected = cfg
        .approvals
        .decision_key_sha256
        .as_deref()
        .ok_or_else(unauthorized)?;
    let raw = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(unauthorized)?;
    if key_matches(raw, expected) {
        Ok(())
    } else {
        Err(unauthorized())
    }
}

fn find_client<'a>(raw: &str, clients: &'a [ClientConfig]) -> Option<&'a ClientConfig> {
    clients.iter().find(|c| key_matches(raw, &c.api_key_sha256))
}

fn key_matches(raw: &str, expected_sha256_hex: &str) -> bool {
    let digest = Sha256::digest(raw.as_bytes());
    parse_sha256(expected_sha256_hex)
        .is_ok_and(|expected| bool::from(digest.as_slice().ct_eq(&expected)))
}
