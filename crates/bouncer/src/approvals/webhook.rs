use super::{Approver, Polled, Ticket};
use crate::config::AuthConfig;
use crate::secrets::Secrets;
use anyhow::{Context, bail};
use async_trait::async_trait;
use std::sync::Arc;
use std::time::Duration;

/// Posts each ticket as JSON to a URL. The receiver previews custom edits through
/// `POST /v1/approvals/{id}/edits` and records its decision through `POST /v1/approvals/{id}`,
/// both with the configured decision key.
pub struct WebhookApprover {
    url: String,
    auth: AuthConfig,
    http: reqwest::Client,
    secrets: Arc<Secrets>,
}

impl WebhookApprover {
    pub fn new(
        url: String,
        auth: AuthConfig,
        timeout_secs: u64,
        secrets: Arc<Secrets>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            url,
            auth,
            http: crate::http::client(Duration::from_secs(timeout_secs))?,
            secrets,
        })
    }
}

#[async_trait]
impl Approver for WebhookApprover {
    async fn submit(&self, ticket: &Ticket) -> anyhow::Result<Option<String>> {
        let req = self.http.post(&self.url).json(ticket);
        let resp = self
            .secrets
            .authorize(req, &self.auth)
            .await?
            .send()
            .await
            .context("webhook request failed")?;
        if !resp.status().is_success() {
            bail!("webhook returned HTTP {}", resp.status());
        }
        Ok(None)
    }

    async fn poll(&self, _ticket: &Ticket, _external_ref: &str) -> anyhow::Result<Polled> {
        Ok(Polled::Waiting {
            revision: None,
            edit: None,
        })
    }
}
