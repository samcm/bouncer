pub mod everything;
pub mod webhook;

use crate::config::{ApproverConfig, Config};
use crate::pipeline::{Deps, FALLBACK_ANSWER, run_approved};
use crate::secrets::Secrets;
use crate::server::AppState;
use crate::store::{
    ApprovalKind, ApprovalRecord, ApprovalState, AuditEvent, Decision, RequestStatus, Store,
    now_unix,
};
use anyhow::bail;
use async_trait::async_trait;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub const DENY_LABEL: &str = "Deny";

/// What a person is asked to decide. Carries the held text, so it goes only to the approver.
#[derive(Debug, Clone, Serialize)]
pub struct Ticket {
    pub id: String,
    pub kind: ApprovalKind,
    pub client: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub question: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    pub approve_options: Vec<String>,
    pub expires_at: i64,
}

impl Ticket {
    pub fn decision_for_option(&self, index: usize) -> Decision {
        if index < self.approve_options.len() {
            Decision::Approve {
                grant: (self.kind == ApprovalKind::Quota).then_some(index),
            }
        } else {
            Decision::Deny
        }
    }
}

/// A human-in-the-loop surface. `submit` notifies it of a new ticket and may return an
/// external reference to `poll`; approvers that call back through the decision API
/// return `None` and never poll.
#[async_trait]
pub trait Approver: Send + Sync {
    async fn submit(&self, ticket: &Ticket) -> anyhow::Result<Option<String>>;

    async fn poll(&self, ticket: &Ticket, external_ref: &str) -> anyhow::Result<Option<Decision>>;
}

pub struct NoApprover;

#[async_trait]
impl Approver for NoApprover {
    async fn submit(&self, _ticket: &Ticket) -> anyhow::Result<Option<String>> {
        Ok(None)
    }

    async fn poll(
        &self,
        _ticket: &Ticket,
        _external_ref: &str,
    ) -> anyhow::Result<Option<Decision>> {
        Ok(None)
    }
}

pub fn approver_from_config(
    cfg: &Config,
    secrets: Arc<Secrets>,
) -> anyhow::Result<Arc<dyn Approver>> {
    Ok(match &cfg.approvals.approver {
        ApproverConfig::None => Arc::new(NoApprover),
        ApproverConfig::Webhook {
            url,
            auth,
            timeout_secs,
        } => Arc::new(webhook::WebhookApprover::new(
            url.clone(),
            auth.clone(),
            *timeout_secs,
            secrets,
        )?),
        ApproverConfig::Everything {
            hub_url,
            agent_key,
            timeout_secs,
        } => Arc::new(everything::EverythingApprover::new(
            hub_url.clone(),
            agent_key.clone(),
            *timeout_secs,
            secrets,
        )?),
    })
}

pub fn new_approval(
    cfg: &Config,
    request_id: Option<&str>,
    client: &str,
    kind: ApprovalKind,
    reason: &str,
) -> ApprovalRecord {
    let now = now_unix();
    ApprovalRecord {
        id: Uuid::now_v7().to_string(),
        request_id: request_id.map(str::to_string),
        client: client.to_string(),
        kind,
        reason: reason.to_string(),
        state: ApprovalState::Pending,
        grant: None,
        external_ref: None,
        submitted: false,
        created_at: now,
        expires_at: now.saturating_add(cfg.approvals.expires_secs as i64),
    }
}

pub fn approve_options(cfg: &Config, kind: ApprovalKind) -> Vec<String> {
    match kind {
        ApprovalKind::Run => vec!["Run".to_string()],
        ApprovalKind::Release => vec!["Release".to_string()],
        ApprovalKind::Quota => cfg.quota.grants.iter().map(|g| g.label()).collect(),
    }
}

pub fn ticket(cfg: &Config, store: &Store, approval: &ApprovalRecord) -> anyhow::Result<Ticket> {
    let request = match &approval.request_id {
        Some(id) => store.get_request(id)?,
        None => None,
    };
    let (question, answer) = request
        .map(|r| (r.question, r.held_answer))
        .unwrap_or_default();
    Ok(Ticket {
        id: approval.id.clone(),
        kind: approval.kind,
        client: approval.client.clone(),
        reason: approval.reason.clone(),
        question,
        answer,
        approve_options: approve_options(cfg, approval.kind),
        expires_at: approval.expires_at,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecideError {
    NotFound,
    AlreadySettled,
    InvalidGrant,
}

/// Records a person's decision; the server applies it on its next approvals pass.
pub fn decide(
    cfg: &Config,
    store: &Store,
    id: &str,
    decision: Decision,
) -> anyhow::Result<Result<(), DecideError>> {
    let Some(approval) = store.get_approval(id)? else {
        return Ok(Err(DecideError::NotFound));
    };
    if approval.state != ApprovalState::Pending {
        return Ok(Err(DecideError::AlreadySettled));
    }
    let valid = match (approval.kind, decision) {
        (_, Decision::Deny) => true,
        (ApprovalKind::Quota, Decision::Approve { grant: Some(g) }) => g < cfg.quota.grants.len(),
        (ApprovalKind::Run | ApprovalKind::Release, Decision::Approve { grant: None }) => true,
        _ => false,
    };
    if !valid {
        return Ok(Err(DecideError::InvalidGrant));
    }
    Ok(if store.decide_approval(id, decision)? {
        Ok(())
    } else {
        Err(DecideError::AlreadySettled)
    })
}

pub async fn run_worker(state: Arc<AppState>) {
    match state.store.deny_interrupted_requests(FALLBACK_ANSWER) {
        Ok(0) => {}
        Ok(n) => tracing::warn!(count = n, "denied requests interrupted by a restart"),
        Err(err) => tracing::error!(error = %err, "failed to deny interrupted requests"),
    }
    let interval = Duration::from_secs(state.config.approvals.poll_secs);
    loop {
        if let Err(err) = tick(&state).await {
            tracing::error!(error = %err, "approvals pass failed");
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = state.approvals_wake.notified() => {}
        }
    }
}

/// One approvals pass: notify the approver of new tickets, poll it for decisions,
/// expire overdue tickets, then act on every settled ticket.
pub async fn tick(state: &Arc<AppState>) -> anyhow::Result<()> {
    let cfg = &state.config;
    for approval in state.store.pending_approvals()? {
        let ticket = ticket(cfg, &state.store, &approval)?;
        if !approval.submitted {
            match state.approver.submit(&ticket).await {
                Ok(external_ref) => state
                    .store
                    .mark_approval_submitted(&approval.id, external_ref.as_deref())?,
                Err(err) => {
                    tracing::warn!(approval = %approval.id, error = %err, "approver submit failed")
                }
            }
        } else if let Some(external_ref) = &approval.external_ref {
            match state.approver.poll(&ticket, external_ref).await {
                Ok(Some(decision)) => {
                    let _ = decide(cfg, &state.store, &approval.id, decision)?;
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(approval = %approval.id, error = %err, "approver poll failed")
                }
            }
        }
    }
    state.store.expire_approvals()?;
    for approval in state.store.claim_settled_approvals()? {
        apply(state, approval).await?;
    }
    Ok(())
}

async fn apply(state: &Arc<AppState>, approval: ApprovalRecord) -> anyhow::Result<()> {
    let store = &state.store;
    if let Some(request_id) = &approval.request_id {
        store.record_audit(&AuditEvent {
            request_id: request_id.clone(),
            client: approval.client.clone(),
            stage: format!("approval:{}", approval.kind.as_str()),
            outcome: approval.state.as_str().to_string(),
            rule: None,
            redaction_counts: BTreeMap::new(),
            duration_ms: 0,
        })?;
    }
    let refusal = match approval.state {
        ApprovalState::Denied => "approval_denied",
        ApprovalState::Expired => "approval_expired",
        ApprovalState::Pending => bail!("pending approval cannot be applied"),
        ApprovalState::Approved => "",
    };

    match (approval.kind, approval.request_id.as_deref()) {
        (ApprovalKind::Quota, _) => {
            if approval.state == ApprovalState::Approved
                && let Some(grant) = approval
                    .grant
                    .and_then(|g| state.config.quota.grants.get(g))
            {
                store.add_quota_grant(&approval.client, grant.extra_requests, grant.ttl_secs)?;
            }
        }
        (_, None) => bail!("approval {} has no request", approval.id),
        (_, Some(id)) if approval.state != ApprovalState::Approved => {
            store.finish_request(
                id,
                RequestStatus::Denied,
                Some(FALLBACK_ANSWER),
                Some(refusal),
            )?;
        }
        (ApprovalKind::Release, Some(id)) => {
            match store.get_request(id)?.and_then(|r| r.held_answer) {
                Some(answer) => {
                    store.finish_request(id, RequestStatus::Answered, Some(&answer), None)?
                }
                None => store.finish_request(
                    id,
                    RequestStatus::Denied,
                    Some(FALLBACK_ANSWER),
                    Some("approval_missing_answer"),
                )?,
            }
        }
        (ApprovalKind::Run, Some(id)) => {
            let state = state.clone();
            let id = id.to_string();
            tokio::spawn(async move {
                if let Err(err) = run_after_approval(&state, &id, &approval.client).await {
                    tracing::error!(request = %id, error = %err, "approved run failed");
                    let _ = state.store.finish_request(
                        &id,
                        RequestStatus::Denied,
                        Some(FALLBACK_ANSWER),
                        Some("solver_error"),
                    );
                }
            });
        }
    }
    Ok(())
}

async fn run_after_approval(state: &Arc<AppState>, id: &str, client: &str) -> anyhow::Result<()> {
    let Some(question) = state.store.get_request(id)?.and_then(|r| r.question) else {
        bail!("approved request has no stored question");
    };
    let outcome = run_approved(
        id,
        client,
        &question,
        &state.config.pipeline,
        Deps {
            model: state.model.as_ref(),
            connectors: &state.connectors,
        },
    )
    .await;
    for event in &outcome.audit_events {
        state.store.record_audit(event)?;
    }
    match (outcome.approval, outcome.held_answer) {
        (Some(kind), Some(held)) => {
            let approval = new_approval(
                &state.config,
                Some(id),
                client,
                kind,
                outcome.reason.as_deref().unwrap_or("hold"),
            );
            state.store.hold_request_for_release(id, &held, &approval)?;
            state.approvals_wake.notify_one();
        }
        _ => state.store.finish_request(
            id,
            outcome.status,
            outcome.answer.as_deref(),
            outcome.reason.as_deref(),
        )?,
    }
    Ok(())
}
