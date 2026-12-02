use crate::config::{ClientConfig, Config};
use crate::model::ModelClient;
use crate::pipeline::run_pipeline;
use crate::store::{RequestRecord, RequestStatus, Store, now_unix};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 2048;
const MAX_QUESTION_CHARS: usize = 500;

pub struct AppState {
    pub config: Config,
    pub store: Store,
    pub model: Arc<dyn ModelClient>,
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

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/ask", post(ask))
        .route("/v1/requests/{id}", get(get_request))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

async fn ask(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<AskRequest>,
) -> Result<(StatusCode, Json<AskResponse>), (StatusCode, Json<ErrorResponse>)> {
    let client = authenticate(&headers, &state.config.clients).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "unauthorized".to_string(),
            }),
        )
    })?;

    let question = payload.question.trim();
    if question.is_empty() || question.chars().count() > MAX_QUESTION_CHARS {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("question must be 1..={MAX_QUESTION_CHARS} characters"),
            }),
        ));
    }

    let base_limit = client
        .max_requests
        .unwrap_or(state.config.quota.max_requests);
    let bonus = state
        .store
        .active_quota_bonus(&client.name)
        .map_err(|_| internal_err())?;
    let recent = state
        .store
        .count_recent_requests(&client.name, state.config.quota.window_secs)
        .map_err(|_| internal_err())?;

    if recent >= base_limit.saturating_add(bonus) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: "quota exceeded".to_string(),
            }),
        ));
    }

    let id = Uuid::now_v7().to_string();
    let outcome = run_pipeline(
        &id,
        &client.name,
        question,
        &state.config.pipeline,
        state.model.as_ref(),
    )
    .await;

    let now = now_unix();
    let record = RequestRecord {
        id: id.clone(),
        client: client.name.clone(),
        status: outcome.status,
        answer: outcome.answer.clone(),
        reason: outcome.reason.clone(),
        created_at: now,
        updated_at: now,
    };

    state
        .store
        .insert_request(&record)
        .map_err(|_| internal_err())?;
    for event in &outcome.audit_events {
        state
            .store
            .record_audit(event)
            .map_err(|_| internal_err())?;
    }

    let status_code = match outcome.status {
        RequestStatus::PendingApproval => StatusCode::ACCEPTED,
        RequestStatus::Answered | RequestStatus::Denied => StatusCode::OK,
    };

    Ok((
        status_code,
        Json(AskResponse {
            id,
            status: outcome.status,
            answer: outcome.answer,
            reason: outcome.reason,
        }),
    ))
}

async fn get_request(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<AskResponse>, (StatusCode, Json<ErrorResponse>)> {
    let client = authenticate(&headers, &state.config.clients).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "unauthorized".to_string(),
            }),
        )
    })?;

    let record = state
        .store
        .get_request_for_client(&id, &client.name)
        .map_err(|_| internal_err())?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "not found".to_string(),
                }),
            )
        })?;

    Ok(Json(AskResponse {
        id: record.id,
        status: record.status,
        answer: record.answer,
        reason: record.reason,
    }))
}

fn authenticate<'a>(headers: &HeaderMap, clients: &'a [ClientConfig]) -> Option<&'a ClientConfig> {
    let raw = headers.get("x-api-key")?.to_str().ok()?;
    let digest = Sha256::digest(raw.as_bytes());

    for client in clients {
        let Ok(expected) = hex::decode(&client.api_key_sha256) else {
            continue;
        };
        if expected.len() == 32 && bool::from(digest.as_slice().ct_eq(&expected)) {
            return Some(client);
        }
    }
    None
}

fn internal_err() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse {
            error: "internal error".to_string(),
        }),
    )
}
