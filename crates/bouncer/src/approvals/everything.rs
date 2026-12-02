use super::{Approver, DENY_LABEL, Ticket};
use crate::config::SecretRef;
use crate::secrets::Secrets;
use crate::store::{ApprovalKind, Decision};
use anyhow::{Context, bail};
use async_trait::async_trait;
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const DETAIL_MAX: usize = 160;
const STATEMENT_MAX: usize = 300;
const SOURCE_NAME_MAX: usize = 120;
const REASON_MAX: usize = 24;

/// Raises tickets as questions on an Everything hub over its agent API and polls
/// `approval.get` for the answer. Held text travels only in the `excerpt` card with
/// `sensitivity: private`, so push notifications carry the generic summary and detail.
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
    answer: Option<HubAnswer>,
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

fn request_body(ticket: &Ticket, with_card: bool) -> anyhow::Result<Value> {
    let expires = OffsetDateTime::from_unix_timestamp(ticket.expires_at)?.format(&Rfc3339)?;
    let (summary, detail) = match ticket.kind {
        ApprovalKind::Run => ("Agent question waiting", "is waiting to ask a question"),
        ApprovalKind::Release => ("Answer waiting to send", "is waiting for an answer"),
        ApprovalKind::Quota => ("Agent wants more requests", "has used its request quota"),
    };
    let mut options = ticket.approve_options.clone();
    options.push(DENY_LABEL.to_string());
    let mut body = json!({
        "summary": summary,
        "detail": line(&format!("{} {detail}", ticket.client), DETAIL_MAX, false),
        "options": options,
        "expires": expires,
    });
    let statement = ticket.answer.as_deref().or(ticket.question.as_deref());
    if with_card && let (Some(statement), Some(question)) = (statement, ticket.question.as_deref())
    {
        let reason = ticket
            .reason
            .rsplit(':')
            .next()
            .unwrap_or_default()
            .replace('_', " ");
        body["sensitivity"] = json!("private");
        body["kind"] = json!("excerpt");
        body["fields"] = json!({
            "statement": line(statement, STATEMENT_MAX, true),
            "quote": line(question, STATEMENT_MAX, true),
            "source": { "name": line(&format!("Question from {}", ticket.client), SOURCE_NAME_MAX, true) },
            "reasons": [line(&reason, REASON_MAX, false)],
        });
    }
    Ok(body)
}

#[async_trait]
impl Approver for EverythingApprover {
    async fn submit(&self, ticket: &Ticket) -> anyhow::Result<Option<String>> {
        let question = match self
            .call("approval.request", &request_body(ticket, true)?)
            .await
        {
            Err(HubError::Status(StatusCode::BAD_REQUEST)) => {
                self.call("approval.request", &request_body(ticket, false)?)
                    .await
            }
            other => other,
        };
        match question {
            Ok(q) => Ok(Some(q.id)),
            Err(HubError::Status(status)) => bail!("hub returned HTTP {status}"),
            Err(HubError::Other(err)) => Err(err).context("hub request failed"),
        }
    }

    async fn poll(&self, ticket: &Ticket, external_ref: &str) -> anyhow::Result<Option<Decision>> {
        match self
            .call("approval.get", &json!({ "id": external_ref }))
            .await
        {
            Ok(q) => Ok(match (q.state.as_str(), q.answer) {
                ("answered", Some(answer)) => Some(ticket.decision_for_option(answer.option)),
                ("waiting", _) => None,
                _ => Some(Decision::Deny),
            }),
            Err(HubError::Status(StatusCode::NOT_FOUND | StatusCode::GONE)) => {
                Ok(Some(Decision::Deny))
            }
            Err(HubError::Status(status)) => bail!("hub returned HTTP {status}"),
            Err(HubError::Other(err)) => Err(err).context("hub request failed"),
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
