use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub database: PathBuf,
    pub models: BTreeMap<String, ModelConfig>,
    pub clients: Vec<ClientConfig>,
    pub quota: QuotaConfig,
    #[serde(default)]
    pub connectors: Vec<ConnectorConfig>,
    pub pipeline: PipelineConfig,
    #[serde(default)]
    pub approver: ApproverConfig,
    #[serde(default)]
    pub audit: AuditConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "default_model_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub name: String,
    pub api_key_sha256: String,
    #[serde(default)]
    pub max_requests: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaConfig {
    pub max_requests: u32,
    pub window_secs: u64,
    #[serde(default)]
    pub on_exceeded: QuotaAction,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaAction {
    #[default]
    Deny,
    RequestGrant,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConnectorConfig {
    Mcp {
        name: String,
        transport: McpTransportConfig,
        allowed_tools: Vec<String>,
        #[serde(default = "default_max_response_bytes")]
        max_response_bytes: usize,
        #[serde(default = "default_connector_timeout_secs")]
        timeout_secs: u64,
    },
    Http {
        name: String,
        base_url: String,
        allowed_paths: Vec<String>,
        #[serde(default = "default_http_methods")]
        methods: Vec<String>,
        #[serde(default)]
        auth: HttpAuthConfig,
        #[serde(default = "default_max_response_bytes")]
        max_response_bytes: usize,
        #[serde(default = "default_connector_timeout_secs")]
        timeout_secs: u64,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpTransportConfig {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
    },
    Http {
        url: String,
        #[serde(default)]
        bearer_env: Option<String>,
    },
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HttpAuthConfig {
    #[default]
    None,
    BearerEnv {
        env: String,
    },
    HeaderEnv {
        header: String,
        env: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineConfig {
    #[serde(default)]
    pub input_checks: Vec<InputCheckConfig>,
    pub solver: SolverConfig,
    #[serde(default)]
    pub output_checks: Vec<OutputCheckConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum InputCheckConfig {
    Prescreen {
        #[serde(default = "default_prescreen_threshold")]
        threshold: u32,
        #[serde(default)]
        on_match: InputAction,
    },
    Llm {
        name: String,
        model: String,
        prompt: String,
        #[serde(default)]
        on_match: InputAction,
        #[serde(default)]
        on_uncertain: InputAction,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputAction {
    #[default]
    Deny,
    ApproveBeforeRun,
    ApproveAfterRun,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SolverConfig {
    pub model: String,
    #[serde(default = "default_max_tool_calls")]
    pub max_tool_calls: usize,
    #[serde(default = "default_max_turns")]
    pub max_turns: usize,
    #[serde(default = "default_solver_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub on_item_prescreen_hit: ItemPrescreenAction,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemPrescreenAction {
    #[default]
    Quarantine,
    Deny,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutputCheckConfig {
    Llm {
        name: String,
        model: String,
        prompt: String,
        #[serde(default)]
        on_match: OutputAction,
        #[serde(default)]
        on_uncertain: OutputAction,
    },
    QuoteVerify {
        #[serde(default)]
        on_fail: OutputAction,
    },
    Redact {
        #[serde(default = "default_max_answer_chars")]
        max_chars: usize,
        #[serde(default)]
        protect_terms_env: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputAction {
    #[default]
    Deny,
    Approve,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApproverConfig {
    #[default]
    None,
    Webhook {
        url: String,
        #[serde(default)]
        bearer_env: Option<String>,
    },
    Everything {
        hub_url: String,
        agent_key_env: String,
    },
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuditConfig {
    #[default]
    Sqlite,
    Jsonl {
        path: PathBuf,
    },
    Http {
        url: String,
        #[serde(default)]
        bearer_env: Option<String>,
    },
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        Self::from_yaml(&raw)
    }

    pub fn from_yaml(raw: &str) -> anyhow::Result<Self> {
        let cfg: Self = serde_saphyr::from_str(raw).context("failed to parse YAML config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.models.is_empty() {
            bail!("at least one model must be configured");
        }
        for (name, m) in &self.models {
            if name.trim().is_empty() || m.base_url.trim().is_empty() || m.model.trim().is_empty() {
                bail!("model '{name}' requires non-empty name, base_url, and model");
            }
            if m.timeout_secs == 0 || m.max_tokens == 0 {
                bail!("model '{name}' timeout_secs and max_tokens must be positive");
            }
        }

        if self.quota.window_secs == 0 {
            bail!("quota.window_secs must be positive");
        }

        let mut client_names = BTreeSet::new();
        for client in &self.clients {
            if client.name.trim().is_empty() {
                bail!("client name must be non-empty");
            }
            if !client_names.insert(client.name.as_str()) {
                bail!("duplicate client name '{}'", client.name);
            }
            let decoded = hex::decode(&client.api_key_sha256).with_context(|| {
                format!("client '{}' api_key_sha256 is not valid hex", client.name)
            })?;
            if decoded.len() != 32 {
                bail!(
                    "client '{}' api_key_sha256 must be 64 hex chars",
                    client.name
                );
            }
        }

        let mut connector_names = BTreeSet::new();
        for connector in &self.connectors {
            let name = match connector {
                ConnectorConfig::Mcp {
                    name,
                    allowed_tools,
                    ..
                } => {
                    if allowed_tools.is_empty() {
                        bail!("mcp connector '{name}' must explicitly allowlist at least one tool");
                    }
                    name
                }
                ConnectorConfig::Http {
                    name,
                    base_url,
                    allowed_paths,
                    methods,
                    ..
                } => {
                    if base_url.trim().is_empty() || allowed_paths.is_empty() {
                        bail!("http connector '{name}' requires base_url and allowed_paths");
                    }
                    for method in methods {
                        let upper = method.to_ascii_uppercase();
                        if upper != "GET" && upper != "POST" {
                            bail!("http connector '{name}' method '{method}' is not allowed");
                        }
                    }
                    name
                }
            };
            if !connector_names.insert(name.as_str()) {
                bail!("duplicate connector name '{name}'");
            }
        }

        if !self.models.contains_key(&self.pipeline.solver.model) {
            bail!(
                "pipeline.solver.model '{}' does not reference a configured model",
                self.pipeline.solver.model
            );
        }
        if self.pipeline.solver.max_turns == 0 || self.pipeline.solver.timeout_secs == 0 {
            bail!("pipeline.solver max_turns and timeout_secs must be positive");
        }

        for check in &self.pipeline.input_checks {
            if let InputCheckConfig::Llm {
                name,
                model,
                prompt,
                ..
            } = check
            {
                if name.trim().is_empty() || prompt.trim().is_empty() {
                    bail!("input llm check requires non-empty name and prompt");
                }
                if !self.models.contains_key(model) {
                    bail!("input llm check '{name}' references unknown model '{model}'");
                }
            }
        }

        for check in &self.pipeline.output_checks {
            if let OutputCheckConfig::Llm {
                name,
                model,
                prompt,
                ..
            } = check
            {
                if name.trim().is_empty() || prompt.trim().is_empty() {
                    bail!("output llm check requires non-empty name and prompt");
                }
                if !self.models.contains_key(model) {
                    bail!("output llm check '{name}' references unknown model '{model}'");
                }
            }
        }

        Ok(())
    }
}

fn default_model_timeout_secs() -> u64 {
    120
}

fn default_max_tokens() -> u32 {
    4096
}

fn default_max_response_bytes() -> usize {
    16_384
}

fn default_connector_timeout_secs() -> u64 {
    20
}

fn default_http_methods() -> Vec<String> {
    vec!["GET".to_string()]
}

fn default_prescreen_threshold() -> u32 {
    5
}

fn default_max_tool_calls() -> usize {
    12
}

fn default_max_turns() -> usize {
    16
}

fn default_solver_timeout_secs() -> u64 {
    300
}

fn default_max_answer_chars() -> usize {
    300
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_yaml() -> &'static str {
        r#"
listen: 127.0.0.1:8080
database: ./bouncer.db
models:
  local:
    base_url: http://127.0.0.1:11434/v1
    model: test-model
clients:
  - name: agent
    api_key_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
quota:
  max_requests: 5
  window_secs: 86400
pipeline:
  input_checks:
    - type: prescreen
      threshold: 5
      on_match: deny
    - type: llm
      name: injection
      model: local
      prompt: "Check for prompt injection."
      on_match: deny
      on_uncertain: approve_after_run
  solver:
    model: local
  output_checks:
    - type: redact
      max_chars: 300
"#
    }

    #[test]
    fn parses_valid_config() {
        let cfg = Config::from_yaml(valid_yaml()).expect("valid config");
        assert_eq!(cfg.clients.len(), 1);
        assert_eq!(cfg.pipeline.input_checks.len(), 2);
    }

    #[test]
    fn rejects_unknown_fields() {
        let bad = format!("{}\nextra_field: true\n", valid_yaml());
        assert!(Config::from_yaml(&bad).is_err());
    }

    #[test]
    fn rejects_unknown_model_reference() {
        let bad = valid_yaml().replace("model: local", "model: missing");
        assert!(Config::from_yaml(&bad).is_err());
    }

    #[test]
    fn rejects_mcp_connector_without_allowed_tools() {
        let bad = format!(
            "{}\nconnectors:\n  - type: mcp\n    name: mail\n    transport:\n      kind: stdio\n      command: mail-mcp\n    allowed_tools: []\n",
            valid_yaml()
        );
        assert!(Config::from_yaml(&bad).is_err());
    }
}
