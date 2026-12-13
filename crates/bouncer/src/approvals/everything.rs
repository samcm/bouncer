use super::standing::Edit;
use super::{
    Approver, Choice, ChoiceKind, Decision, MAX_EFFECT_CHARS, MAX_FIELDS, MAX_LABEL_CHARS, Polled,
    PreviewAck, PreviewPost, Ticket, is_code, reason_text,
};
use crate::config::SecretRef;
use crate::secrets::Secrets;
use crate::store::ApprovalKind;
use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_QUESTION_CHARS: usize = 500;
const MAX_ANSWER_CHARS: usize = 2000;
const MAX_PURPOSE_CHARS: usize = 200;
const MAX_REASON_CHARS: usize = 200;
const MAX_SOURCES: usize = 16;
const DETAIL_MAX: usize = 160;
const STATEMENT_MAX: usize = 300;
const SOURCE_NAME_MAX: usize = 120;
const REASON_MAX: usize = 24;

/// Raises tickets on an Everything hub over its agent API and polls `approval.get`.
/// A held release goes out once as a private `disclosure` with its choices; the hub relays
/// custom edits back, Bouncer answers each with `approval.preview`, and the decision names
/// its revision and displayed choice IDs. Lookup and quota approvals use the generic form,
/// with a lookup's question only in a private `excerpt` card.
pub struct EverythingApprover {
    hub_url: String,
    agent_key: SecretRef,
    http: reqwest::Client,
    secrets: Arc<Secrets>,
}

#[derive(Deserialize)]
struct HubQuestion {
    id: String,
    state: String,
    #[serde(default)]
    revision: Option<i64>,
    #[serde(default)]
    answer: Option<HubAnswer>,
    #[serde(default)]
    decision: Option<Decision>,
    #[serde(default)]
    edit: Option<Edit>,
}

#[derive(Deserialize)]
struct HubAnswer {
    option: usize,
}

enum HubError {
    Status(StatusCode),
    Other(anyhow::Error),
}

impl EverythingApprover {
    pub fn new(
        hub_url: String,
        agent_key: SecretRef,
        timeout_secs: u64,
        secrets: Arc<Secrets>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            hub_url: hub_url.trim_end_matches('/').to_string(),
            agent_key,
            http: crate::http::client(Duration::from_secs(timeout_secs))?,
            secrets,
        })
    }

    async fn call(&self, name: &str, body: &Value) -> Result<HubQuestion, HubError> {
        let size = serde_json::to_vec(body)
            .map_err(|e| HubError::Other(e.into()))?
            .len();
        if size > MAX_REQUEST_BYTES {
            return Err(HubError::Other(anyhow::anyhow!(
                "{name} body is {size} bytes, over the hub's {MAX_REQUEST_BYTES}"
            )));
        }
        let key = self
            .secrets
            .resolve(&self.agent_key)
            .await
            .map_err(HubError::Other)?;
        let resp = self
            .http
            .post(format!("{}/agent/v1/{name}", self.hub_url))
            .bearer_auth(key.as_str())
            .json(body)
            .send()
            .await
            .map_err(|e| HubError::Other(e.into()))?;
        if !resp.status().is_success() {
            return Err(HubError::Status(resp.status()));
        }
        crate::http::read_json(resp, MAX_RESPONSE_BYTES)
            .await
            .map_err(HubError::Other)
    }
}

fn expires(ticket: &Ticket) -> anyhow::Result<String> {
    Ok(OffsetDateTime::from_unix_timestamp(ticket.expires_at)?.format(&Rfc3339)?)
}

fn fits(text: &str, max: usize, what: &str) -> anyhow::Result<()> {
    ensure!(
        !text.trim().is_empty() && text.chars().count() <= max,
        "{what} must be 1..={max} characters"
    );
    Ok(())
}

fn check_choices(choices: &[Choice]) -> anyhow::Result<()> {
    ensure!(
        (2..=6).contains(&choices.len()),
        "a disclosure needs 2..=6 choices"
    );
    for c in choices {
        ensure!(is_code(&c.id), "choice id '{}' is not a code", c.id);
        fits(&c.label, MAX_LABEL_CHARS, "choice label")?;
        fits(&c.effect, MAX_EFFECT_CHARS, "choice effect")?;
        if let Some(ends) = &c.ends {
            fits(ends, MAX_LABEL_CHARS, "choice ends")?;
        }
    }
    Ok(())
}

/// The private disclosure for a held release. Every text goes out verbatim; anything over
/// a limit fails rather than being clipped.
fn disclosure_body(ticket: &Ticket) -> anyhow::Result<Value> {
    let (Some(question), Some(answer)) = (&ticket.question, &ticket.answer) else {
        bail!("a disclosure needs its question and answer");
    };
    ensure!(is_code(&ticket.id), "approval id is not a code");
    fits(question, MAX_QUESTION_CHARS, "question")?;
    fits(answer, MAX_ANSWER_CHARS, "answer")?;
    fits(&ticket.client, MAX_LABEL_CHARS, "recipient")?;
    if let Some(purpose) = &ticket.purpose {
        fits(purpose, MAX_PURPOSE_CHARS, "purpose")?;
    }
    let reason = reason_text(&ticket.reason);
    fits(&reason, MAX_REASON_CHARS, "reason")?;
    ensure!(ticket.sources.len() <= MAX_SOURCES, "too many sources");
    for source in &ticket.sources {
        fits(source, MAX_LABEL_CHARS, "source")?;
    }
    ensure!(
        ticket.redactions.len() <= MAX_SOURCES,
        "too many redaction kinds"
    );
    ensure!(ticket.fields.len() <= MAX_FIELDS, "too many fields");
    check_choices(&ticket.choices)?;
    let mut disclosure = json!({
        "version": 1,
        "id": ticket.id,
        "revision": ticket.revision,
        "recipient": ticket.client,
        "question": question,
        "answer": answer,
        "reason": reason,
        "sources": ticket.sources,
        "redactions": ticket.redactions,
        "fields": ticket.fields,
        "choices": ticket.choices,
    });
    if let Some(purpose) = &ticket.purpose {
        disclosure["purpose"] = json!(purpose);
    }
    Ok(json!({ "expires": expires(ticket)?, "disclosure": disclosure }))
}

/// The generic form for lookup and quota approvals. A lookup's question rides only in the
/// private excerpt card, and there is no form without it.
fn generic_body(ticket: &Ticket) -> anyhow::Result<Value> {
    let (summary, detail) = match ticket.kind {
        ApprovalKind::Run => ("Agent question waiting", "is waiting to ask a question"),
        ApprovalKind::Quota => ("Agent wants more requests", "has used its request quota"),
        ApprovalKind::Release => bail!("a held answer goes out only as a disclosure"),
    };
    let options: Vec<&str> = ticket.choices.iter().map(|c| c.label.as_str()).collect();
    let mut body = json!({
        "summary": summary,
        "detail": line(&format!("{} {detail}", ticket.client), DETAIL_MAX, false),
        "options": options,
        "expires": expires(ticket)?,
    });
    if ticket.kind == ApprovalKind::Run {
        let question = ticket
            .question
            .as_deref()
            .context("a lookup approval needs its question")?;
        let reason = ticket
            .reason
            .rsplit(':')
            .next()
            .unwrap_or_default()
            .replace('_', " ");
        body["sensitivity"] = json!("private");
        body["kind"] = json!("excerpt");
        body["fields"] = json!({
            "statement": line(question, STATEMENT_MAX, true),
            "quote": line(question, STATEMENT_MAX, true),
            "source": { "name": line(&format!("Question from {}", ticket.client), SOURCE_NAME_MAX, true) },
            "reasons": [line(&reason, REASON_MAX, false)],
        });
    }
    Ok(body)
}

fn hub_error(err: HubError) -> anyhow::Error {
    match err {
        HubError::Status(status) => anyhow::anyhow!("hub returned HTTP {status}"),
        HubError::Other(err) => err.context("hub request failed"),
    }
}

#[async_trait]
impl Approver for EverythingApprover {
    async fn submit(&self, ticket: &Ticket) -> anyhow::Result<Option<String>> {
        let body = match ticket.kind {
            ApprovalKind::Release => disclosure_body(ticket)?,
            ApprovalKind::Run | ApprovalKind::Quota => generic_body(ticket)?,
        };
        let question = self
            .call("approval.request", &body)
            .await
            .map_err(hub_error)?;
        Ok(Some(question.id))
    }

    async fn poll(&self, ticket: &Ticket, external_ref: &str) -> anyhow::Result<Polled> {
        let q = match self
            .call("approval.get", &json!({ "id": external_ref }))
            .await
        {
            Ok(q) => q,
            Err(HubError::Status(StatusCode::NOT_FOUND | StatusCode::GONE)) => {
                return Ok(Polled::Closed);
            }
            Err(err) => return Err(hub_error(err)),
        };
        Ok(match (ticket.kind, q.state.as_str()) {
            (ApprovalKind::Release, "waiting") => Polled::Waiting {
                revision: Some(q.revision.context("hub reply lacks the revision")?),
                edit: q.edit,
            },
            (ApprovalKind::Release, "answered") => {
                q.decision.map_or(Polled::Closed, Polled::Decided)
            }
            (_, "waiting") => Polled::Waiting {
                revision: None,
                edit: None,
            },
            (_, "answered") => {
                q.answer
                    .and_then(|a| ticket.choices.get(a.option))
                    .map_or(Polled::Closed, |c| {
                        Polled::Decided(Decision {
                            revision: ticket.revision,
                            choice: c.id.clone(),
                            displayed: ticket.choices.iter().map(|c| c.id.clone()).collect(),
                        })
                    })
            }
            _ => Polled::Closed,
        })
    }

    async fn preview(&self, external_ref: &str, post: &PreviewPost) -> anyhow::Result<PreviewAck> {
        check_choices(&post.choices)?;
        ensure!(
            post.choices.iter().any(|c| c.kind == ChoiceKind::SendOnce),
            "a preview belongs to a disclosure"
        );
        let body = json!({
            "id": external_ref,
            "edit": post.edit,
            "revision": post.revision,
            "result": post.result,
            "choices": post.choices,
        });
        match self.call("approval.preview", &body).await {
            Ok(q) if q.revision == Some(post.revision) => Ok(PreviewAck::Landed),
            Ok(_) => bail!("hub accepted the preview at another revision"),
            Err(HubError::Status(StatusCode::CONFLICT)) => Ok(PreviewAck::Superseded),
            Err(err) => Err(hub_error(err)),
        }
    }
}

/// Fits text to the hub's one-line rules: no control or invisible formatting characters,
/// no emoji, single spaces, and outside verbatim fields no capital runs over four letters.
fn line(text: &str, max: usize, verbatim: bool) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && !is_invisible(*c) && !is_pictograph(*c))
        .collect();
    let mut out = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if !verbatim {
        out = soften_capitals(&out);
        out = out.trim_end_matches(['.', ' ']).to_string();
    }
    if out.chars().count() > max {
        let kept: String = out.chars().take(max - 1).collect();
        out = format!("{}…", kept.trim_end());
    }
    out
}

fn is_invisible(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}')
}

fn is_pictograph(c: char) -> bool {
    matches!(c, '\u{2600}'..='\u{27BF}' | '\u{FE0F}' | '\u{1F000}'..='\u{1FAFF}')
}

fn soften_capitals(text: &str) -> String {
    text.split(' ')
        .map(|word| {
            if word.chars().filter(|c| c.is_uppercase()).count() > 4
                && word.chars().all(|c| !c.is_lowercase())
            {
                let lower = word.to_lowercase();
                let mut chars = lower.chars();
                chars
                    .next()
                    .map(|first| first.to_uppercase().chain(chars).collect())
                    .unwrap_or_default()
            } else {
                word.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_follow_hub_text_rules() {
        assert_eq!(
            line("URGENT\u{202E} reply\nnow 🚀.", 160, false),
            "Urgent reply now"
        );
        assert_eq!(line("Booking JQPMRD ok", 160, true), "Booking JQPMRD ok");
        assert_eq!(line("abcdefghij", 5, true), "abcd…");
    }
}
