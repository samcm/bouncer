pub mod everything;
pub mod standing;
pub mod webhook;

use crate::config::{ApproverConfig, Config};
use crate::pipeline::FALLBACK_ANSWER;
use crate::policy::{Disclosure, Release};
use crate::secrets::Secrets;
use crate::server::{AppState, run_request};
use crate::store::{
    ApprovalKind, ApprovalRecord, ApprovalState, AuditEvent, RequestStatus, Store, StoredPreview,
    now_unix,
};
use anyhow::{Context, bail};
use async_trait::async_trait;
use bouncer_guard::RedactKind;
use serde::{Deserialize, Serialize};
use standing::{Decided, Edit, Field, Held, Offers, Preview, Remember};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

pub const SEND_ONCE: &str = "send_once";
pub const DENY: &str = "deny";
pub const RUN: &str = "run";

pub const MAX_SUGGESTIONS: usize = 3;
pub const MAX_FIELDS: usize = 16;
pub const MAX_EDITS: i64 = 20;
pub const MAX_EDIT_CHARS: usize = 500;
pub const MAX_LABEL_CHARS: usize = 64;
pub const MAX_EFFECT_CHARS: usize = 300;
const MAX_ID_CHARS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChoiceKind {
    SendOnce,
    Remember,
    Deny,
    Run,
    Quota,
}

/// One option a person can pick, with what picking it does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Choice {
    pub id: String,
    pub kind: ChoiceKind,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends: Option<String>,
    pub effect: String,
}

/// The outcome of a custom edit as an approver sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreviewResult {
    Remember { choice: String },
    SendOnce,
    Blocked { reason: String },
}

impl From<&Preview> for PreviewResult {
    fn from(preview: &Preview) -> Self {
        match preview {
            Preview::Remember(r) => Self::Remember {
                choice: r.id.clone(),
            },
            Preview::SendOnce => Self::SendOnce,
            Preview::Blocked { reason } => Self::Blocked {
                reason: reason.clone(),
            },
        }
    }
}

/// One snapshot of an approval: what a person is asked to decide. Carries the held text,
/// so it goes only to the approver.
#[derive(Debug, Clone, Serialize)]
pub struct Ticket {
    pub id: String,
    pub kind: ApprovalKind,
    pub client: String,
    pub revision: i64,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub question: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub redactions: BTreeMap<RedactKind, usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    pub choices: Vec<Choice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<PreviewResult>,
    pub expires_at: i64,
}

impl Ticket {
    fn has_context(&self) -> bool {
        match self.kind {
            ApprovalKind::Release => self.question.is_some() && self.answer.is_some(),
            ApprovalKind::Run => self.question.is_some(),
            ApprovalKind::Quota => true,
        }
    }
}

/// A person's choice at one revision, with every choice ID they were shown, in order.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub revision: i64,
    pub choice: String,
    pub displayed: Vec<String>,
}

/// A custom-edit preview for the approver to show at `revision`.
pub struct PreviewPost {
    pub edit: String,
    pub revision: i64,
    pub result: PreviewResult,
    pub choices: Vec<Choice>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewAck {
    Landed,
    Superseded,
}

#[derive(Debug, Clone)]
pub enum Polled {
    /// No decision yet. `revision` is the approver's accepted revision, when it tracks one,
    /// and `edit` its newest custom edit still waiting for a preview.
    Waiting {
        revision: Option<i64>,
        edit: Option<Edit>,
    },
    Decided(Decision),
    /// The approver dropped the approval; it is denied without a person's choice.
    Closed,
}

/// A human-in-the-loop surface. `submit` notifies it of a new ticket and may return an
/// external reference to `poll`; approvers that call back through the decision API
/// return `None` and never poll.
#[async_trait]
pub trait Approver: Send + Sync {
    async fn submit(&self, ticket: &Ticket) -> anyhow::Result<Option<String>>;

    async fn poll(&self, ticket: &Ticket, external_ref: &str) -> anyhow::Result<Polled>;

    async fn preview(
        &self,
        _external_ref: &str,
        _post: &PreviewPost,
    ) -> anyhow::Result<PreviewAck> {
        bail!("this approver does not relay previews")
    }
}

pub struct NoApprover;

#[async_trait]
impl Approver for NoApprover {
    async fn submit(&self, _ticket: &Ticket) -> anyhow::Result<Option<String>> {
        Ok(None)
    }

    async fn poll(&self, _ticket: &Ticket, _external_ref: &str) -> anyhow::Result<Polled> {
        Ok(Polled::Waiting {
            revision: None,
            edit: None,
        })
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
    let mut approval = ApprovalRecord {
        id: Uuid::now_v7().to_string(),
        request_id: request_id.map(str::to_string),
        client: client.to_string(),
        kind,
        reason: reason.to_string(),
        state: ApprovalState::Pending,
        revision: 1,
        selected_choice: None,
        displayed: Vec::new(),
        offers: None,
        preview: None,
        pending: None,
        external_ref: None,
        submitted: false,
        created_at: now,
        expires_at: now.saturating_add(cfg.approvals.expires_secs as i64),
        decided_at: None,
    };
    if kind == ApprovalKind::Quota {
        approval.displayed = choices(cfg, &approval, None)
            .into_iter()
            .map(|c| c.id)
            .collect();
    }
    approval
}

/// True for an ID approvers may show and echo back: 1 to 64 of `[A-Za-z0-9_.-]`.
pub fn is_code(id: &str) -> bool {
    (1..=MAX_ID_CHARS).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn within(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.chars().count() <= max
}

fn valid_remember(r: &Remember) -> bool {
    is_code(&r.id)
        && r.id != SEND_ONCE
        && r.id != DENY
        && within(&r.label, MAX_LABEL_CHARS)
        && within(&r.ends, MAX_LABEL_CHARS)
        && within(&r.effect, MAX_EFFECT_CHARS)
}

fn sanitize_offers(offers: Offers) -> Offers {
    let mut ids = BTreeSet::new();
    let suggestions = offers
        .suggestions
        .into_iter()
        .filter(|r| valid_remember(r) && ids.insert(r.id.clone()))
        .take(MAX_SUGGESTIONS)
        .collect();
    let mut field_ids = BTreeSet::new();
    let fields = offers
        .fields
        .into_iter()
        .filter(|f| {
            is_code(&f.id) && within(&f.label, MAX_LABEL_CHARS) && field_ids.insert(f.id.clone())
        })
        .take(MAX_FIELDS)
        .collect();
    Offers {
        suggestions,
        fields,
    }
}

fn remember_choice(r: &Remember) -> Choice {
    Choice {
        id: r.id.clone(),
        kind: ChoiceKind::Remember,
        label: r.label.clone(),
        ends: Some(r.ends.clone()),
        effect: r.effect.clone(),
    }
}

/// The choices of `approval` with `custom` as its custom preview, in display order.
pub fn choices(
    cfg: &Config,
    approval: &ApprovalRecord,
    custom: Option<&StoredPreview>,
) -> Vec<Choice> {
    let client = &approval.client;
    let choice = |id: &str, kind, label: &str, effect: String| Choice {
        id: id.to_string(),
        kind,
        label: label.to_string(),
        ends: None,
        effect,
    };
    let mut out = match approval.kind {
        ApprovalKind::Run => vec![choice(
            RUN,
            ChoiceKind::Run,
            "Try again",
            format!(
                "Look up an answer for {client} again without screening the question. Bouncer checks the answer before sending it."
            ),
        )],
        ApprovalKind::Quota => cfg
            .quota_grants(client)
            .iter()
            .enumerate()
            .map(|(i, g)| {
                choice(
                    &format!("quota_{i}_{}_{}", g.extra_requests, g.ttl_secs),
                    ChoiceKind::Quota,
                    &g.label(),
                    format!("Raise {client}'s question limit ({}).", g.label()),
                )
            })
            .collect(),
        ApprovalKind::Release => {
            let mut out = vec![choice(
                SEND_ONCE,
                ChoiceKind::SendOnce,
                "Send once",
                format!("Send this answer to {client} once. No permission is saved."),
            )];
            if let Some(offers) = &approval.offers {
                out.extend(offers.suggestions.iter().map(remember_choice));
            }
            if let Some(StoredPreview {
                preview: Preview::Remember(r),
                ..
            }) = custom
            {
                out.push(remember_choice(r));
            }
            out
        }
    };
    let deny_effect = match approval.kind {
        ApprovalKind::Release => {
            format!("{client} gets \"{FALLBACK_ANSWER}\". No permission is saved.")
        }
        ApprovalKind::Run => format!("{client} gets \"{FALLBACK_ANSWER}\"."),
        ApprovalKind::Quota => format!("{client} stays at its question limit."),
    };
    out.push(choice(DENY, ChoiceKind::Deny, "Deny", deny_effect));
    out
}

/// Bouncer's reason for pausing, in words.
pub fn reason_text(code: &str) -> String {
    match code.split_once(':') {
        Some(("input_check", name)) => {
            format!("The {} check flagged the question.", name.replace('_', " "))
        }
        Some(("output_check", name)) => {
            format!("The {} check flagged the answer.", name.replace('_', " "))
        }
        Some(("output_check_error", name)) => {
            format!(
                "The {} check couldn't run on the answer.",
                name.replace('_', " ")
            )
        }
        _ => match code {
            "quote_verify_failed" => "The answer's quotes didn't match its sources.",
            "input_prescreen" => "The question matched the injection pre-screen.",
            "item_prescreen" => "A source matched the injection pre-screen, so Bouncer stopped.",
            "solver_error" => "Bouncer couldn't finish looking up an answer.",
            "canary_leak" => {
                "The answer repeated Bouncer's internal token, so a source may have steered it."
            }
            "review_error" => "The review of the answer couldn't run.",
            "review_uncertain" => {
                "The review couldn't tell whether the answer shares more than the question needs."
            }
            "review_overshare" => {
                "The answer still shares more than the question needs after a rewrite."
            }
            "repair_error" => {
                "The answer shares more than the question needs, and the rewrite failed."
            }
            "policy_withheld" => "The answer is empty or longer than this client may receive.",
            "request_interrupted" => "Bouncer restarted before it finished this question.",
            "source_consent" => {
                "This answer uses a protected source. No current permission covers this reply."
            }
            "review_always" => "You require approval for every answer to this client.",
            "no_covering_grant" => "No saved permission covers this answer for this client.",
            "quota" => "The client has used its question quota.",
            _ => "Bouncer's policy asks you to review this.",
        }
        .to_string(),
    }
}

pub fn ticket(cfg: &Config, store: &Store, approval: &ApprovalRecord) -> anyhow::Result<Ticket> {
    if approval.kind == ApprovalKind::Release && approval.offers.is_none() {
        bail!("approval choices are still being prepared; try again shortly");
    }
    let request = match &approval.request_id {
        Some(id) => store.get_request(id)?,
        None => None,
    };
    let (sources, redactions) = match &approval.request_id {
        Some(id) if approval.kind == ApprovalKind::Release => store.request_evidence(id)?,
        _ => Default::default(),
    };
    let (question, answer, purpose) = request
        .map(|r| (r.question, r.held_answer, r.purpose))
        .unwrap_or_default();
    Ok(Ticket {
        id: approval.id.clone(),
        kind: approval.kind,
        client: approval.client.clone(),
        revision: approval.revision,
        reason: approval.reason.clone(),
        question,
        answer,
        purpose,
        sources,
        redactions,
        fields: approval
            .offers
            .as_ref()
            .map(|o| o.fields.clone())
            .unwrap_or_default(),
        choices: choices(cfg, approval, approval.preview.as_ref()),
        preview: approval.preview.as_ref().map(|p| (&p.preview).into()),
        expires_at: approval.expires_at,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecideError {
    NotFound,
    AlreadySettled,
    Expired,
    StaleRevision,
    InvalidChoice,
    NotEditable,
    InvalidEdit,
}

fn pending_approval(
    store: &Store,
    id: &str,
) -> anyhow::Result<Result<ApprovalRecord, DecideError>> {
    let Some(approval) = store.get_approval(id)? else {
        return Ok(Err(DecideError::NotFound));
    };
    Ok(if approval.state != ApprovalState::Pending {
        Err(DecideError::AlreadySettled)
    } else if approval.expires_at <= now_unix() {
        Err(DecideError::Expired)
    } else {
        Ok(approval)
    })
}

/// Records a person's decision on the current snapshot; the server applies it on its next
/// approvals pass. The decision must name the current revision, one of its choices, and
/// exactly its choices as displayed.
pub fn decide(
    cfg: &Config,
    store: &Store,
    id: &str,
    decision: &Decision,
) -> anyhow::Result<Result<(), DecideError>> {
    let approval = match pending_approval(store, id)? {
        Ok(a) => a,
        Err(e) => return Ok(Err(e)),
    };
    if decision.revision != approval.revision
        || (approval.kind == ApprovalKind::Release && approval.offers.is_none())
    {
        return Ok(Err(DecideError::StaleRevision));
    }
    let ids: Vec<String> = choices(cfg, &approval, approval.preview.as_ref())
        .into_iter()
        .map(|c| c.id)
        .collect();
    if approval.kind == ApprovalKind::Quota && ids != approval.displayed {
        return Ok(Err(DecideError::StaleRevision));
    }
    if ids != decision.displayed || !ids.contains(&decision.choice) {
        return Ok(Err(DecideError::InvalidChoice));
    }
    let state = if decision.choice == DENY {
        ApprovalState::Denied
    } else {
        ApprovalState::Approved
    };
    Ok(
        if store.decide_approval(
            id,
            decision.revision,
            state,
            Some(&decision.choice),
            &decision.displayed,
        )? {
            Ok(())
        } else {
            Err(DecideError::AlreadySettled)
        },
    )
}

#[derive(Debug, Serialize)]
pub struct EditReply {
    pub revision: i64,
    pub result: PreviewResult,
    pub choices: Vec<Choice>,
}

/// Previews a custom edit for an approver that gets the result in its reply, so the
/// preview becomes the accepted snapshot at once.
pub async fn edit(
    state: &Arc<AppState>,
    id: &str,
    edit: &Edit,
) -> anyhow::Result<Result<EditReply, DecideError>> {
    let approval = match pending_approval(&state.store, id)? {
        Ok(a) => a,
        Err(e) => return Ok(Err(e)),
    };
    if approval.kind != ApprovalKind::Release {
        return Ok(Err(DecideError::NotEditable));
    }
    let approval = ensure_offers(state, approval).await?;
    let reply = |approval: &ApprovalRecord, preview: &StoredPreview| EditReply {
        revision: preview.revision,
        result: (&preview.preview).into(),
        choices: choices(&state.config, approval, Some(preview)),
    };
    if let Some(current) = approval.preview.as_ref().filter(|p| p.edit == edit.id) {
        return Ok(Ok(reply(&approval, current)));
    }
    if edit.revision != approval.revision {
        return Ok(Err(DecideError::StaleRevision));
    }
    if !is_code(&edit.id) {
        return Ok(Err(DecideError::InvalidEdit));
    }
    let drafted = draft(state, &approval, edit, approval.revision + 1).await?;
    if !state
        .store
        .accept_preview(&approval.id, approval.revision, &drafted)?
    {
        return Ok(Err(DecideError::StaleRevision));
    }
    Ok(Ok(reply(&approval, &drafted)))
}

struct HeldRequest {
    request_id: String,
    question: String,
    answer: String,
    purpose: Option<String>,
    proof: Option<crate::permissions::Proof>,
}

impl HeldRequest {
    fn load(store: &Store, approval: &ApprovalRecord) -> anyhow::Result<Option<Self>> {
        let Some(request_id) = &approval.request_id else {
            return Ok(None);
        };
        Ok(store
            .get_request_for_client(request_id, &approval.client)?
            .and_then(|r| {
                Some(Self {
                    request_id: r.id,
                    question: r.question?,
                    answer: r.held_answer?,
                    purpose: r.purpose,
                    proof: r.proof,
                })
            }))
    }

    fn held<'a>(&'a self, approval: &'a ApprovalRecord, revision: i64) -> Held<'a> {
        Held {
            approval_id: &approval.id,
            request_id: &self.request_id,
            client: &approval.client,
            question: &self.question,
            answer: &self.answer,
            purpose: self.purpose.as_deref(),
            proof: self.proof.as_ref(),
            revision,
        }
    }
}

async fn ensure_offers(
    state: &Arc<AppState>,
    approval: ApprovalRecord,
) -> anyhow::Result<ApprovalRecord> {
    if approval.kind != ApprovalKind::Release || approval.offers.is_some() {
        return Ok(approval);
    }
    let offers = match HeldRequest::load(&state.store, &approval)? {
        Some(held) => match state.standing.offers(&held.held(&approval, 1)).await {
            Ok(offers) => sanitize_offers(offers),
            Err(err) => {
                tracing::warn!(approval = %approval.id, error = %err, "suggestions failed");
                Offers::default()
            }
        },
        None => Offers::default(),
    };
    state.store.freeze_offers(&approval.id, &offers)?;
    state
        .store
        .get_approval(&approval.id)?
        .context("approval vanished while freezing offers")
}

async fn draft(
    state: &Arc<AppState>,
    approval: &ApprovalRecord,
    edit: &Edit,
    revision: i64,
) -> anyhow::Result<StoredPreview> {
    let offers = approval.offers.clone().unwrap_or_default();
    let known_field = |f: &String| offers.fields.iter().any(|o| &o.id == f);
    let frozen = |id: &str| offers.suggestions.iter().any(|s| s.id == id);
    let blocked = |reason: &str| Preview::Blocked {
        reason: reason.to_string(),
    };
    let preview = if offers.fields.is_empty() {
        blocked("Custom permissions aren't available for this answer.")
    } else if revision > MAX_EDITS + 1 {
        blocked("Too many edits for this approval.")
    } else if !within(&edit.text, MAX_EDIT_CHARS) {
        blocked("Describe the permission in 1 to 500 characters.")
    } else if edit.fields.len() > MAX_FIELDS || !edit.fields.iter().all(known_field) {
        blocked("Only the listed details can be selected.")
    } else {
        let held = HeldRequest::load(&state.store, approval)?
            .context("held release lost its question or answer")?;
        match state
            .standing
            .preview(&held.held(approval, revision), edit)
            .await
        {
            Ok(Preview::Remember(r)) if valid_remember(&r) && !frozen(&r.id) => {
                Preview::Remember(r)
            }
            Ok(Preview::Blocked { reason }) if within(&reason, MAX_EFFECT_CHARS) => {
                Preview::Blocked { reason }
            }
            Ok(Preview::SendOnce) => Preview::SendOnce,
            Ok(_) | Err(_) => blocked("This edit couldn't be checked."),
        }
    };
    Ok(StoredPreview {
        edit: edit.id.clone(),
        revision,
        from: edit.from.clone().filter(|f| frozen(f)),
        preview,
    })
}

pub async fn run_worker(state: Arc<AppState>) {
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

/// One approvals pass: notify the approver of new tickets, poll it for edits and decisions,
/// expire overdue tickets, then act on every settled ticket.
pub async fn tick(state: &Arc<AppState>) -> anyhow::Result<()> {
    for approval in state.store.pending_approvals()? {
        let id = approval.id.clone();
        if let Err(err) = step(state, approval).await {
            tracing::warn!(approval = %id, error = %err, "approver step failed");
        }
    }
    state.store.expire_approvals()?;
    for approval in state.store.claim_settled_approvals()? {
        apply(state, approval).await?;
    }
    Ok(())
}

async fn step(state: &Arc<AppState>, approval: ApprovalRecord) -> anyhow::Result<()> {
    let store = &state.store;
    let mut approval = ensure_offers(state, approval).await?;
    if approval.state != ApprovalState::Pending || approval.expires_at <= now_unix() {
        return Ok(());
    }
    let ticket = ticket(&state.config, store, &approval)?;
    if !ticket.has_context()
        || (approval.kind == ApprovalKind::Quota
            && ticket.choices.iter().map(|c| &c.id).ne(&approval.displayed))
    {
        store.close_approval(&approval.id)?;
        return Ok(());
    }
    if !approval.submitted {
        let external_ref = state.approver.submit(&ticket).await?;
        return store.mark_approval_submitted(&approval.id, external_ref.as_deref());
    }
    let Some(external_ref) = approval.external_ref.clone() else {
        return Ok(());
    };
    match state.approver.poll(&ticket, &external_ref).await? {
        Polled::Waiting { revision: None, .. } => {}
        Polled::Waiting {
            revision: Some(revision),
            edit,
        } => {
            if !reconcile(store, &mut approval, revision)? {
                store.close_approval(&approval.id)?;
            } else if let Some(edit) = edit {
                relay_edit(state, &approval, &external_ref, &edit).await?;
            }
        }
        Polled::Decided(decision) => {
            if !reconcile(store, &mut approval, decision.revision)?
                || decide(&state.config, store, &approval.id, &decision)?.is_err()
            {
                store.close_approval(&approval.id)?;
            }
        }
        Polled::Closed => {
            store.close_approval(&approval.id)?;
        }
    }
    Ok(())
}

fn reconcile(store: &Store, approval: &mut ApprovalRecord, revision: i64) -> anyhow::Result<bool> {
    if revision == approval.revision {
        return Ok(true);
    }
    let Some(pending) = approval.pending.clone().filter(|p| p.revision == revision) else {
        return Ok(false);
    };
    if !store.accept_preview(&approval.id, approval.revision, &pending)? {
        return Ok(false);
    }
    approval.revision = pending.revision;
    approval.preview = Some(pending);
    approval.pending = None;
    Ok(true)
}

async fn relay_edit(
    state: &Arc<AppState>,
    approval: &ApprovalRecord,
    external_ref: &str,
    edit: &Edit,
) -> anyhow::Result<()> {
    let store = &state.store;
    let landed = approval.preview.as_ref().is_some_and(|p| p.edit == edit.id);
    if landed || !is_code(&edit.id) || edit.revision > approval.revision {
        return Ok(());
    }
    let next = approval.revision + 1;
    let pending = match &approval.pending {
        Some(p) if p.edit == edit.id && p.revision == next => p.clone(),
        _ => {
            let drafted = draft(state, approval, edit, next).await?;
            if !store.set_pending_preview(&approval.id, approval.revision, Some(&drafted))? {
                return Ok(());
            }
            drafted
        }
    };
    let post = PreviewPost {
        edit: pending.edit.clone(),
        revision: pending.revision,
        result: (&pending.preview).into(),
        choices: choices(&state.config, approval, Some(&pending)),
    };
    match state.approver.preview(external_ref, &post).await? {
        PreviewAck::Landed => {
            store.accept_preview(&approval.id, approval.revision, &pending)?;
        }
        PreviewAck::Superseded => {
            store.set_pending_preview(&approval.id, approval.revision, None)?;
        }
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
    let refusal = match (approval.state, approval.selected_choice.as_deref()) {
        (ApprovalState::Denied, Some(_)) => "approval_denied",
        (ApprovalState::Denied, None) => "approval_closed",
        (ApprovalState::Expired, _) => "approval_expired",
        (ApprovalState::Pending, _) => bail!("pending approval cannot be applied"),
        (ApprovalState::Approved, _) => "",
    };

    match (approval.kind, approval.request_id.as_deref()) {
        (ApprovalKind::Quota, _) => {
            if approval.state == ApprovalState::Approved
                && let Some(index) = choices(&state.config, &approval, None)
                    .iter()
                    .position(|c| Some(&c.id) == approval.selected_choice.as_ref())
                && let Some(grant) = state.config.quota_grants(&approval.client).get(index)
            {
                store.add_quota_grant(&approval.client, grant.extra_requests, grant.ttl_secs)?;
            }
        }
        (_, None) => bail!("approval {} has no request", approval.id),
        (kind, Some(id)) if approval.state != ApprovalState::Approved => {
            if kind == ApprovalKind::Release && approval.selected_choice.as_deref() == Some(DENY) {
                notify_decided(state, &approval, id).await?;
            }
            store.finish_request(
                id,
                RequestStatus::Denied,
                Some(FALLBACK_ANSWER),
                Some(refusal),
            )?;
        }
        (ApprovalKind::Release, Some(id)) => {
            let Some(held) = HeldRequest::load(store, &approval)? else {
                return store.finish_request(
                    id,
                    RequestStatus::Denied,
                    Some(FALLBACK_ANSWER),
                    Some("approval_missing_answer"),
                );
            };
            let release = state.policy.release(&Disclosure {
                client: &approval.client,
                recipient: &approval.client,
                text: &held.answer,
                flagged: true,
                approved: true,
                granted: false,
            });
            if release != Release::Send || approval.selected_choice.is_none() {
                return store.finish_request(
                    id,
                    RequestStatus::Denied,
                    Some(FALLBACK_ANSWER),
                    Some("policy_withheld"),
                );
            }
            if let Some(proof) = held.proof
                && !state
                    .permissions
                    .verify(&proof.claim)
                    .await
                    .is_ok_and(|d| d.proof() == proof && d.text() == held.answer)
            {
                return store.finish_request(
                    id,
                    RequestStatus::Denied,
                    Some(FALLBACK_ANSWER),
                    Some("record_changed"),
                );
            }
            if !notify_decided(state, &approval, id).await? {
                return store.finish_request(
                    id,
                    RequestStatus::Denied,
                    Some(FALLBACK_ANSWER),
                    Some("confirmation_failed"),
                );
            }
            store.finish_request(id, RequestStatus::Answered, Some(&held.answer), None)?;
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

async fn notify_decided(
    state: &Arc<AppState>,
    approval: &ApprovalRecord,
    request_id: &str,
) -> anyhow::Result<bool> {
    let choice = approval
        .selected_choice
        .as_deref()
        .context("missing choice")?;
    let custom = approval
        .preview
        .as_ref()
        .filter(|p| matches!(&p.preview, Preview::Remember(r) if r.id == choice));
    let decided = Decided {
        approval_id: &approval.id,
        request_id,
        custom: custom.is_some(),
        client: &approval.client,
        revision: approval.revision,
        choice,
        displayed: &approval.displayed,
        custom_from: custom.and_then(|p| p.from.as_deref()),
        decided_at: approval.decided_at.unwrap_or_else(now_unix),
    };
    if let Err(err) = state.standing.decided(&decided).await {
        tracing::warn!(approval = %approval.id, error = %err, "recording the decision failed");
        state.store.record_audit(&AuditEvent {
            request_id: request_id.to_string(),
            client: approval.client.clone(),
            stage: "approval:decided".to_string(),
            outcome: "error".to_string(),
            rule: None,
            redaction_counts: BTreeMap::new(),
            duration_ms: 0,
        })?;
        return Ok(false);
    }
    Ok(true)
}

async fn run_after_approval(state: &Arc<AppState>, id: &str, client: &str) -> anyhow::Result<()> {
    if !state.policy.may_ask(client) {
        bail!("client no longer permitted");
    }
    let request = state
        .store
        .get_request_for_client(id, client)?
        .context("approved request no longer exists")?;
    let question = request
        .question
        .context("approved request has no stored question")?;
    run_request(state, request.id, client, &question, true).await?;
    Ok(())
}

/// Asks the owner to retry every request a restart interrupted. Returns how many.
pub fn hold_interrupted_requests(state: &AppState) -> anyhow::Result<usize> {
    let interrupted = state.store.interrupted_requests()?;
    for (id, client) in &interrupted {
        let approval = new_approval(
            &state.config,
            Some(id),
            client,
            ApprovalKind::Run,
            "request_interrupted",
        );
        state.store.hold_request(id, None, None, &approval)?;
    }
    Ok(interrupted.len())
}
