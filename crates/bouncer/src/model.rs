use crate::config::ModelConfig;
use anyhow::{Context, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifierVerdict {
    Allow,
    Uncertain,
    Match,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub verdict: ClassifierVerdict,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolverDraft {
    pub answer: String,
    pub quotes: Vec<String>,
    pub sources: Vec<String>,
}

#[async_trait]
pub trait ModelClient: Send + Sync {
    async fn classify(
        &self,
        model_name: &str,
        system_prompt: &str,
        user_payload: &str,
    ) -> anyhow::Result<Classification>;

    async fn solve(
        &self,
        model_name: &str,
        system_prompt: &str,
        question: &str,
    ) -> anyhow::Result<SolverDraft>;
}

pub struct OpenAiModelClient {
    http: reqwest::Client,
    models: BTreeMap<String, ModelConfig>,
}

impl OpenAiModelClient {
    pub fn new(models: BTreeMap<String, ModelConfig>) -> anyhow::Result<Self> {
        let tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .context("failed to select TLS versions")?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();

        let _ = tls;
        let http = reqwest::Client::builder()
            .build()
            .context("failed to build HTTP client")?;
        Ok(Self { http, models })
    }

    fn model(&self, name: &str) -> anyhow::Result<&ModelConfig> {
        self.models
            .get(name)
            .with_context(|| format!("unknown model '{name}'"))
    }

    async fn chat_json(
        &self,
        cfg: &ModelConfig,
        system_prompt: &str,
        user_payload: &str,
        schema_name: &str,
        schema: Value,
    ) -> anyhow::Result<Value> {
        let url = format!("{}/chat/completions", cfg.base_url.trim_end_matches('/'));
        let body = json!({
            "model": cfg.model,
            "max_tokens": cfg.max_tokens,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_payload }
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name,
                    "strict": true,
                    "schema": schema
                }
            }
        });

        let mut req = self
            .http
            .post(&url)
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .json(&body);

        if let Some(env_name) = &cfg.api_key_env {
            let key = std::env::var(env_name)
                .with_context(|| format!("missing model api key env '{env_name}'"))?;
            req = req.bearer_auth(key);
        }

        let resp = req.send().await.context("model request failed")?;
        if !resp.status().is_success() {
            bail!("model returned HTTP {}", resp.status());
        }

        let parsed: ChatCompletionResponse = resp
            .json()
            .await
            .context("failed to decode model response")?;
        let content = parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .context("model returned empty choice content")?;

        serde_json::from_str(&content).context("model content is not valid JSON")
    }
}

#[derive(Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Deserialize)]
struct ChatChoice {
    message: ChatMessage,
}

#[derive(Deserialize)]
struct ChatMessage {
    content: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClassification {
    verdict: ClassifierVerdict,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSolverResponse {
    answer: String,
    #[serde(default)]
    quotes: Vec<String>,
}

#[async_trait]
impl ModelClient for OpenAiModelClient {
    async fn classify(
        &self,
        model_name: &str,
        system_prompt: &str,
        user_payload: &str,
    ) -> anyhow::Result<Classification> {
        let cfg = self.model(model_name)?;
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["verdict", "reason"],
            "properties": {
                "verdict": { "type": "string", "enum": ["allow", "uncertain", "match"] },
                "reason": { "type": "string" }
            }
        });

        let value = self
            .chat_json(cfg, system_prompt, user_payload, "bouncer_verdict", schema)
            .await?;
        let raw: RawClassification =
            serde_json::from_value(value).context("classifier output violated strict schema")?;

        Ok(Classification {
            verdict: raw.verdict,
            reason: raw.reason,
        })
    }

    async fn solve(
        &self,
        model_name: &str,
        system_prompt: &str,
        question: &str,
    ) -> anyhow::Result<SolverDraft> {
        let cfg = self.model(model_name)?;
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["answer", "quotes"],
            "properties": {
                "answer": { "type": "string" },
                "quotes": { "type": "array", "items": { "type": "string" } }
            }
        });

        let value = self
            .chat_json(cfg, system_prompt, question, "bouncer_answer", schema)
            .await?;
        let raw: RawSolverResponse =
            serde_json::from_value(value).context("solver output violated strict schema")?;

        Ok(SolverDraft {
            answer: raw.answer,
            quotes: raw.quotes,
            sources: Vec::new(),
        })
    }
}
