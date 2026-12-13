use crate::approvals::{self, Approver, DecideError};
use crate::config::{ClientConfig, Config, QuotaAction};
use crate::connectors::Connectors;
use crate::model::ModelClient;
use crate::permissions::{Grant, NoStanding, Permissions};
use crate::pipeline::{Deps, run_pipeline};
use crate::secrets::Secrets;
use crate::store::{
    ApprovalKind, ApprovalRecord, Decision, RequestRecord, RequestStatus, Store, now_unix,
};
use crate::vault::Vault;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 2048;
const MAX_QUESTION_CHARS: usize = 500;

pub struct AppState {
    pub config: Config,
    pub store: Arc<Store>,
    pub model: Arc<dyn ModelClient>,
    pub secrets: Arc<Secrets>,
    pub connectors: Connectors,
    pub approver: Arc<dyn Approver>,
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
        let permissions = Arc::new(Permissions::new(
            &config,
            store.clone(),
            secrets.clone(),
            Arc::new(NoStanding),
        )?);
        Ok(Self {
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskRequest {
    pub question: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AskResponse {
    pub id: String,
    pub status: RequestStatus,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "decision")]
pub enum DecisionRequest {
    Approve {
        #[serde(default)]
        grant: Option<usize>,
    },
    Deny,
}

pub fn router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/ask", post(ask))
        .route("/v1/requests/{id}", get(get_request))
        .route("/v1/approvals", get(list_approvals))
        .route("/v1/approvals/{id}", post(decide_approval))
        .route("/v1/permissions", get(list_permissions))
        .route("/v1/permissions/{id}", delete(revoke_permission))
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

async fn ask(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<AskRequest>,
) -> Result<(StatusCode, Json<AskResponse>), ApiError> {
    let client = authenticate(&headers, &state.config.clients)?;
    let resp = ask_as(&state, &client.name, &payload.question).await?;
    let code = match resp.status {
        RequestStatus::PendingApproval => StatusCode::ACCEPTED,
        RequestStatus::Answered | RequestStatus::Denied => StatusCode::OK,
    };
    Ok((code, Json(resp)))
}

pub async fn ask_as(
    state: &Arc<AppState>,
    client_name: &str,
    question: &str,
) -> Result<AskResponse, ApiError> {
    let cfg = &state.config;
    let Some(client) = cfg.clients.iter().find(|c| c.name == client_name) else {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "unauthorized".to_string(),
        ));
    };
    let question = question.trim();
    if question.is_empty() || question.chars().count() > MAX_QUESTION_CHARS {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("question must be 1..={MAX_QUESTION_CHARS} characters"),
        ));
    }

    let base_limit = client.max_requests.unwrap_or(cfg.quota.max_requests);
    let store = &state.store;
    let bonus = store
        .active_quota_bonus(&client.name)
        .map_err(|_| ApiError::internal())?;
    let recent = store
        .count_recent_requests(&client.name, cfg.quota.window_secs)
        .map_err(|_| ApiError::internal())?;
    if recent >= base_limit.saturating_add(bonus) {
        let mut message = "quota exceeded".to_string();
        if cfg.quota.on_exceeded == QuotaAction::RequestGrant {
            if !store
                .has_open_quota_approval(&client.name)
                .map_err(|_| ApiError::internal())?
            {
                let approval =
                    approvals::new_approval(cfg, None, &client.name, ApprovalKind::Quota, "quota");
                store
                    .insert_approval(&approval)
                    .map_err(|_| ApiError::internal())?;
                state.approvals_wake.notify_one();
            }
            message.push_str("; more requests were requested from the approver");
        }
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, message));
    }

    let id = Uuid::now_v7().to_string();
    let outcome = run_pipeline(
        &id,
        &client.name,
        question,
        &cfg.pipeline,
        Deps {
            model: state.model.as_ref(),
            connectors: &state.connectors,
        },
    )
    .await;

    let approval: Option<ApprovalRecord> = outcome.approval.map(|kind| {
        approvals::new_approval(
            cfg,
            Some(&id),
            &client.name,
            kind,
            outcome.reason.as_deref().unwrap_or("hold"),
        )
    });
    let now = now_unix();
    let record = RequestRecord {
        id: id.clone(),
        client: client.name.clone(),
        status: outcome.status,
        answer: outcome.answer.clone(),
        reason: outcome.reason.clone(),
        question: approval.as_ref().map(|_| question.to_string()),
        held_answer: outcome.held_answer,
        created_at: now,
        updated_at: now,
    };
    store
        .insert_request(&record, approval.as_ref())
        .map_err(|_| ApiError::internal())?;
    for event in &outcome.audit_events {
        store
            .record_audit(event)
            .map_err(|_| ApiError::internal())?;
    }
    if approval.is_some() {
        state.approvals_wake.notify_one();
    }

    Ok(AskResponse {
        id,
        status: outcome.status,
        answer: outcome.answer,
        reason: outcome.reason,
    })
}

async fn get_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<AskResponse>, ApiError> {
    let client = authenticate(&headers, &state.config.clients)?;
    request_as(&state, &client.name, &id).map(Json)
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
    Json(payload): Json<DecisionRequest>,
) -> Result<StatusCode, ApiError> {
    authenticate_approver(&headers, &state.config)?;
    let decision = match payload {
        DecisionRequest::Approve { grant } => Decision::Approve { grant },
        DecisionRequest::Deny => Decision::Deny,
    };
    match approvals::decide(&state.config, &state.store, &id, decision)
        .map_err(|_| ApiError::internal())?
    {
        Ok(()) => {
            state.approvals_wake.notify_one();
            Ok(StatusCode::NO_CONTENT)
        }
        Err(DecideError::NotFound) => Err(ApiError(StatusCode::NOT_FOUND, "not found".to_string())),
        Err(DecideError::AlreadySettled) => Err(ApiError(
            StatusCode::CONFLICT,
            "already settled".to_string(),
        )),
        Err(DecideError::InvalidGrant) => Err(ApiError(
            StatusCode::BAD_REQUEST,
            "invalid grant".to_string(),
        )),
    }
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
    hex::decode(expected_sha256_hex).is_ok_and(|expected| {
        expected.len() == 32 && bool::from(digest.as_slice().ct_eq(&expected))
    })
}
