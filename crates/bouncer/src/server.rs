use crate::approvals::standing::{Edit, Standing, StandingPermissions};
use crate::approvals::{self, Approver, DecideError, Decision, EditReply};
use crate::config::{ClientConfig, Config, PipelineConfig};
use crate::connectors::Connectors;
use crate::model::ModelClient;
use crate::permissions::{Grant, Permissions};
use crate::pipeline::{Deps, FALLBACK_ANSWER, PipelineOutcome, run_pipeline};
use crate::policy::{Disclosure, Policy, Release};
use crate::secrets::Secrets;
use crate::store::{ApprovalKind, ApprovalRecord, AuditEvent, RequestStatus, Store};
use crate::vault::Vault;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 8 * 1024;
const MAX_QUESTION_CHARS: usize = 500;
const MAX_PURPOSE_CHARS: usize = 200;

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
    #[serde(default)]
    pub purpose: Option<String>,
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

pub fn router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/ask", post(ask))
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

async fn ask(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<AskRequest>,
) -> Result<(StatusCode, Json<AskResponse>), ApiError> {
    let client = authenticate(&headers, &state.config.clients)?;
    let respond_async = headers
        .get_all("prefer")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case("respond-async"));
    let resp = ask_as(
        &state,
        &client.name,
        &payload.question,
        payload.purpose.as_deref(),
        respond_async,
    )
    .await?;
    let code = match resp.status {
        RequestStatus::Processing | RequestStatus::PendingApproval => StatusCode::ACCEPTED,
        RequestStatus::Answered | RequestStatus::Denied => StatusCode::OK,
    };
    Ok((code, Json(resp)))
}

pub async fn ask_as(
    state: &Arc<AppState>,
    client_name: &str,
    question: &str,
    purpose: Option<&str>,
    respond_async: bool,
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
    let purpose = purpose.map(str::trim);
    if purpose.is_some_and(|p| p.is_empty() || p.chars().count() > MAX_PURPOSE_CHARS) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!("purpose must be 1..={MAX_PURPOSE_CHARS} characters"),
        ));
    }

    let permissions = cfg
        .permissions
        .get(&client.name)
        .filter(|_| state.policy.may_ask(&client.name))
        .ok_or_else(|| ApiError(StatusCode::FORBIDDEN, "forbidden".to_string()))?;

    let store = &state.store;
    let id = Uuid::now_v7().to_string();
    if !store
        .reserve_request(&id, &client.name, permissions.questions)
        .map_err(|_| ApiError::internal())?
    {
        let mut message = "quota exceeded".to_string();
        if !permissions.more_questions.is_empty() {
            let approval =
                approvals::new_approval(cfg, None, &client.name, ApprovalKind::Quota, "quota");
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
        let client = client.name.clone();
        let question = question.to_owned();
        let purpose = purpose.map(str::to_owned);
        tokio::spawn(async move {
            if run_request(&state, id.clone(), &client, &question, purpose.as_deref())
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
    run_request(state, id, &client.name, question, purpose)
        .await
        .map_err(|_| ApiError::internal())
}

pub(crate) async fn run_request(
    state: &AppState,
    id: String,
    client: &str,
    question: &str,
    purpose: Option<&str>,
) -> anyhow::Result<AskResponse> {
    let outcome = run_pipeline(
        &id,
        client,
        question,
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
            question,
            purpose,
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
    if outcome.status == RequestStatus::Denied {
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
            outcome
                .reason
                .get_or_insert_with(|| "review_always".to_string());
            outcome.approval = Some(ApprovalKind::Release);
            outcome.held_answer = Some(text);
            "ask_owner"
        }
        Release::Withhold => {
            outcome.status = RequestStatus::Denied;
            outcome.answer = Some(FALLBACK_ANSWER.to_string());
            outcome.reason = Some("policy_withheld".to_string());
            outcome.approval = None;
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
    hex::decode(expected_sha256_hex).is_ok_and(|expected| {
        expected.len() == 32 && bool::from(digest.as_slice().ct_eq(&expected))
    })
}
