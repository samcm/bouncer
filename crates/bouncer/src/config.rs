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
    #[serde(default)]
    pub agent: AgentConfig,
    pub clients: Vec<ClientConfig>,
    pub permissions: BTreeMap<String, ClientPermissions>,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub vault: Option<VaultConfig>,
    #[serde(default)]
    pub credential_brokers: BTreeMap<String, BrokerConfig>,
    #[serde(default)]
    pub connectors: Vec<ConnectorConfig>,
    #[serde(default)]
    pub sources: Option<crate::permissions::SourcesConfig>,
    #[serde(default)]
    pub approvals: ApprovalsConfig,
    #[serde(default)]
    pub mcp_server: Option<McpServerConfig>,
    #[serde(default)]
    pub audit: AuditConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<SecretRef>,
    #[serde(default = "default_model_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
    #[serde(default)]
    pub reasoning_effort: Option<ReasoningEffort>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningEffort {
    Low,
    Medium,
    High,
    XHigh,
}

/// The owner's preferences for the built-in reader.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Model that reads and answers; may be omitted when exactly one model is configured.
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub instructions: Option<String>,
    /// Environment variable holding newline-separated terms to always redact.
    #[serde(default)]
    pub protect_terms_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub name: String,
    pub api_key_sha256: String,
}

/// What one authenticated client may do. A paired client without an entry may not ask.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientPermissions {
    /// Questions allowed per rolling window, written `count/window` such as `5/24h`.
    pub questions: Rate,
    /// Extra questions the owner may grant when the quota runs out, each `count/duration`.
    #[serde(default)]
    pub more_questions: Vec<QuotaGrant>,
    #[serde(default)]
    pub review: Review,
}

/// When the owner is asked to consent before an answer goes out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Review {
    /// Every answer waits for the owner.
    Always,
    /// Answers the consent check flags wait for the owner; the rest go out.
    #[default]
    Flagged,
    /// Answers the consent check flags are withheld; the rest go out.
    Never,
}

impl Review {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Flagged => "flagged",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Rate {
    pub count: u32,
    pub window_secs: u64,
}

impl TryFrom<String> for Rate {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, String> {
        let (count, window) = raw
            .split_once('/')
            .ok_or_else(|| format!("'{raw}' must be written count/duration, such as 5/24h"))?;
        let count = count
            .trim()
            .parse()
            .map_err(|_| format!("'{raw}' must start with a whole number"))?;
        Ok(Self {
            count,
            window_secs: parse_duration(window.trim())?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct QuotaGrant {
    pub extra_requests: u32,
    pub ttl_secs: u64,
}

impl TryFrom<String> for QuotaGrant {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, String> {
        let rate = Rate::try_from(raw)?;
        Ok(Self {
            extra_requests: rate.count,
            ttl_secs: rate.window_secs,
        })
    }
}

fn duration_secs<'de, D: serde::Deserializer<'de>>(de: D) -> Result<u64, D::Error> {
    let raw = String::deserialize(de)?;
    parse_duration(raw.trim()).map_err(serde::de::Error::custom)
}

fn parse_duration(raw: &str) -> Result<u64, String> {
    let split = raw
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("duration '{raw}' needs a unit: s, m, h or d"))?;
    let (amount, unit) = raw.split_at(split);
    let amount: u64 = amount
        .parse()
        .map_err(|_| format!("duration '{raw}' must start with a whole number"))?;
    let unit_secs = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return Err(format!("duration '{raw}' needs a unit: s, m, h or d")),
    };
    match amount.checked_mul(unit_secs) {
        Some(secs) if secs > 0 => Ok(secs),
        _ => Err(format!("duration '{raw}' must be positive")),
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_max_answer_chars")]
    pub answer_chars: usize,
    /// Source lookups the reader may make for one question.
    #[serde(default = "default_max_tool_calls")]
    pub lookups: usize,
    #[serde(
        rename = "answer_time",
        default = "default_solver_timeout_secs",
        deserialize_with = "duration_secs"
    )]
    pub answer_time_secs: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            answer_chars: default_max_answer_chars(),
            lookups: default_max_tool_calls(),
            answer_time_secs: default_solver_timeout_secs(),
        }
    }
}

impl QuotaGrant {
    pub fn label(&self) -> String {
        let ttl = if self.ttl_secs.is_multiple_of(86_400) {
            format!("{}d", self.ttl_secs / 86_400)
        } else if self.ttl_secs.is_multiple_of(3_600) {
            format!("{}h", self.ttl_secs / 3_600)
        } else {
            format!("{}m", self.ttl_secs.div_ceil(60))
        };
        format!("+{} for {ttl}", self.extra_requests)
    }
}

/// Where a credential comes from. Values are resolved at use and never logged.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretRef {
    Env(String),
    Vault(String),
    Broker {
        broker: String,
        connection: String,
        #[serde(default)]
        integration: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub key_env: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerConfig {
    Nango {
        base_url: String,
        secret_key: SecretRef,
        #[serde(default = "default_connector_timeout_secs")]
        timeout_secs: u64,
    },
    Http {
        url: String,
        #[serde(default)]
        auth: AuthConfig,
        token_pointer: String,
        #[serde(default = "default_connector_timeout_secs")]
        timeout_secs: u64,
    },
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthConfig {
    #[default]
    None,
    Bearer {
        secret: SecretRef,
    },
    Header {
        header: String,
        secret: SecretRef,
    },
    Oauth {
        #[serde(default)]
        scopes: Vec<String>,
        #[serde(default)]
        client_id: Option<String>,
        #[serde(default)]
        client_secret: Option<SecretRef>,
        #[serde(default = "default_oauth_redirect_uri")]
        redirect_uri: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConnectorConfig {
    Mcp {
        name: String,
        #[serde(default)]
        description: Option<String>,
        transport: McpTransportConfig,
        allowed_tools: Vec<String>,
        #[serde(default = "default_max_response_bytes")]
        max_response_bytes: usize,
        #[serde(default = "default_connector_timeout_secs")]
        timeout_secs: u64,
    },
    Http {
        name: String,
        #[serde(default)]
        description: Option<String>,
        base_url: String,
        allowed_paths: Vec<String>,
        #[serde(default = "default_http_methods")]
        methods: Vec<String>,
        #[serde(default)]
        auth: AuthConfig,
        #[serde(default = "default_max_response_bytes")]
        max_response_bytes: usize,
        #[serde(default = "default_connector_timeout_secs")]
        timeout_secs: u64,
    },
}

impl ConnectorConfig {
    pub fn name(&self) -> &str {
        match self {
            Self::Mcp { name, .. } | Self::Http { name, .. } => name,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpTransportConfig {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, SecretRef>,
    },
    Http {
        url: String,
        #[serde(default)]
        auth: AuthConfig,
    },
}

/// The built-in answer stage the reader and reviewer run, derived from the owner's config.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    pub input_checks: Vec<InputCheckConfig>,
    pub solver: SolverConfig,
    pub output_checks: Vec<OutputCheckConfig>,
}

const CONSENT_CHECK: &str = "consent";
const CONSENT_PROMPT: &str = "You check one answer before Bouncer sends it to an external agent on the owner's behalf. \
     Reply \"match\" when the answer reveals something the owner wants to approve first: anything their preferences \
     below ask to approve, where the owner is or will be, health, money, credentials, or private details about \
     other people. Reply \"uncertain\" when you cannot tell, and \"allow\" otherwise.";

impl PipelineConfig {
    pub fn from_config(cfg: &Config) -> Self {
        let model = cfg.agent_model().to_string();
        let mut consent_prompt = CONSENT_PROMPT.to_string();
        if let Some(instructions) = &cfg.agent.instructions {
            consent_prompt.push_str("\n<<owner_preferences>>\n");
            consent_prompt.push_str(instructions);
            consent_prompt.push_str("\n<</owner_preferences>>");
        }
        Self {
            input_checks: vec![InputCheckConfig::Prescreen {
                threshold: PRESCREEN_THRESHOLD,
                on_match: InputAction::Deny,
            }],
            solver: SolverConfig {
                model: model.clone(),
                instructions: cfg.agent.instructions.clone(),
                max_tool_calls: cfg.limits.lookups,
                max_turns: MAX_TURNS,
                timeout_secs: cfg.limits.answer_time_secs,
                item_prescreen_threshold: PRESCREEN_THRESHOLD,
                on_item_prescreen_hit: ItemPrescreenAction::Quarantine,
            },
            output_checks: vec![
                OutputCheckConfig::QuoteVerify {
                    on_fail: OutputAction::Deny,
                },
                OutputCheckConfig::Llm {
                    name: CONSENT_CHECK.to_string(),
                    model,
                    prompt: consent_prompt,
                    on_match: OutputAction::Approve,
                    on_uncertain: OutputAction::Approve,
                },
                OutputCheckConfig::Redact {
                    max_chars: cfg.limits.answer_chars,
                    protect_terms_env: cfg.agent.protect_terms_env.clone(),
                },
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub enum InputCheckConfig {
    Prescreen {
        threshold: u32,
        on_match: InputAction,
    },
    Llm {
        name: String,
        model: String,
        prompt: String,
        on_match: InputAction,
        on_uncertain: InputAction,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputAction {
    Deny,
    ApproveBeforeRun,
    ApproveAfterRun,
}

#[derive(Debug, Clone)]
pub struct SolverConfig {
    pub model: String,
    pub instructions: Option<String>,
    pub max_tool_calls: usize,
    pub max_turns: usize,
    pub timeout_secs: u64,
    pub item_prescreen_threshold: u32,
    pub on_item_prescreen_hit: ItemPrescreenAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemPrescreenAction {
    Quarantine,
    Deny,
}

#[derive(Debug, Clone)]
pub enum OutputCheckConfig {
    Llm {
        name: String,
        model: String,
        prompt: String,
        on_match: OutputAction,
        on_uncertain: OutputAction,
    },
    QuoteVerify {
        on_fail: OutputAction,
    },
    Redact {
        max_chars: usize,
        protect_terms_env: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputAction {
    Deny,
    Approve,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsConfig {
    #[serde(
        rename = "expires",
        default = "default_approval_expires_secs",
        deserialize_with = "duration_secs"
    )]
    pub expires_secs: u64,
    #[serde(
        rename = "poll",
        default = "default_approval_poll_secs",
        deserialize_with = "duration_secs"
    )]
    pub poll_secs: u64,
    #[serde(default)]
    pub decision_key_sha256: Option<String>,
    #[serde(rename = "via", default)]
    pub approver: ApproverConfig,
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self {
            expires_secs: default_approval_expires_secs(),
            poll_secs: default_approval_poll_secs(),
            decision_key_sha256: None,
            approver: ApproverConfig::None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApproverConfig {
    #[default]
    None,
    Webhook {
        url: String,
        #[serde(default)]
        auth: AuthConfig,
        #[serde(default = "default_connector_timeout_secs")]
        timeout_secs: u64,
    },
    Everything {
        hub_url: String,
        agent_key: SecretRef,
        #[serde(default = "default_connector_timeout_secs")]
        timeout_secs: u64,
    },
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerConfig {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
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

const EVERYTHING_MIN_EXPIRES_SECS: u64 = 60;
const EVERYTHING_MAX_EXPIRES_SECS: u64 = 7 * 86_400;
const EVERYTHING_MAX_OPTION_CHARS: usize = 12;
const MAX_QUOTA_GRANTS: usize = 2;
const PRESCREEN_THRESHOLD: u32 = 5;
const MAX_TURNS: usize = 16;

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

    pub fn agent_model(&self) -> &str {
        self.agent
            .model
            .as_deref()
            .or_else(|| self.models.keys().next().map(String::as_str))
            .unwrap_or_default()
    }

    pub fn quota_grants(&self, client: &str) -> &[QuotaGrant] {
        self.permissions
            .get(client)
            .map_or(&[], |p| p.more_questions.as_slice())
    }

    pub fn connector(&self, name: &str) -> Option<&ConnectorConfig> {
        self.connectors.iter().find(|c| c.name() == name)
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
            if let Some(key) = &m.api_key {
                self.validate_secret(key, &format!("model '{name}' api_key"))?;
            }
        }

        let mut client_names = BTreeSet::new();
        for client in &self.clients {
            if client.name.trim().is_empty() {
                bail!("client name must be non-empty");
            }
            if !client_names.insert(client.name.as_str()) {
                bail!("duplicate client name '{}'", client.name);
            }
            validate_sha256_hex(&client.api_key_sha256)
                .with_context(|| format!("client '{}' api_key_sha256", client.name))?;
        }
        for (name, permissions) in &self.permissions {
            if !client_names.contains(name.as_str()) {
                bail!("permissions for '{name}' do not match a configured client");
            }
            if permissions.questions.count == 0 {
                bail!("permissions for '{name}' must allow at least one question");
            }
            if permissions.more_questions.len() > MAX_QUOTA_GRANTS {
                bail!("permissions for '{name}' allow at most {MAX_QUOTA_GRANTS} more_questions");
            }
            if permissions
                .more_questions
                .iter()
                .any(|g| g.extra_requests == 0)
            {
                bail!(
                    "permissions for '{name}' more_questions must each add at least one question"
                );
            }
        }

        for (name, broker) in &self.credential_brokers {
            let label = format!("credential broker '{name}'");
            match broker {
                BrokerConfig::Nango {
                    base_url,
                    secret_key,
                    timeout_secs,
                } => {
                    validate_http_url(base_url, &label)?;
                    if matches!(secret_key, SecretRef::Broker { .. }) {
                        bail!("{label} secret_key cannot come from a credential broker");
                    }
                    self.validate_secret(secret_key, &label)?;
                    validate_timeout(*timeout_secs, &label)?;
                }
                BrokerConfig::Http {
                    url,
                    auth,
                    token_pointer,
                    timeout_secs,
                } => {
                    if !url.contains("{connection}") {
                        bail!("{label} url must contain the {{connection}} placeholder");
                    }
                    validate_http_url(&url.replace("{connection}", "c"), &label)?;
                    if !token_pointer.starts_with('/') {
                        bail!("{label} token_pointer must be a JSON pointer starting with '/'");
                    }
                    self.validate_auth(auth, &label, false)?;
                    if auth_uses_broker(auth) {
                        bail!("{label} auth cannot come from a credential broker");
                    }
                    validate_timeout(*timeout_secs, &label)?;
                }
            }
        }

        let mut connector_names = BTreeSet::new();
        for connector in &self.connectors {
            let name = connector.name();
            let label = format!("connector '{name}'");
            if name.is_empty()
                || name.len() > 24
                || !name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            {
                bail!("{label} name must be 1..=24 chars of [a-z0-9_]");
            }
            if !connector_names.insert(name) {
                bail!("duplicate connector name '{name}'");
            }
            match connector {
                ConnectorConfig::Mcp {
                    transport,
                    allowed_tools,
                    max_response_bytes,
                    timeout_secs,
                    ..
                } => {
                    if allowed_tools.is_empty() {
                        bail!("{label} must explicitly allowlist at least one tool");
                    }
                    if allowed_tools.iter().any(|t| t.trim().is_empty()) {
                        bail!("{label} allowed_tools entries must be non-empty");
                    }
                    match transport {
                        McpTransportConfig::Stdio { command, env, .. } => {
                            if command.trim().is_empty() {
                                bail!("{label} stdio command must be non-empty");
                            }
                            for secret in env.values() {
                                self.validate_secret(secret, &label)?;
                            }
                        }
                        McpTransportConfig::Http { url, auth } => {
                            validate_http_url(url, &label)?;
                            self.validate_auth(auth, &label, true)?;
                        }
                    }
                    validate_limits(*max_response_bytes, *timeout_secs, &label)?;
                }
                ConnectorConfig::Http {
                    base_url,
                    allowed_paths,
                    methods,
                    auth,
                    max_response_bytes,
                    timeout_secs,
                    ..
                } => {
                    let base = validate_http_url(base_url, &label)?;
                    if base.query().is_some() || base.fragment().is_some() {
                        bail!("{label} base_url must not carry a query or fragment");
                    }
                    if allowed_paths.is_empty() {
                        bail!("{label} requires allowed_paths");
                    }
                    for path in allowed_paths {
                        crate::connectors::http::PathPattern::parse(path)
                            .with_context(|| format!("{label} allowed path '{path}'"))?;
                    }
                    if methods.is_empty() {
                        bail!("{label} requires at least one method");
                    }
                    for method in methods {
                        if method != "GET" && method != "POST" {
                            bail!("{label} method '{method}' is not allowed (GET or POST)");
                        }
                    }
                    self.validate_auth(auth, &label, false)?;
                    validate_limits(*max_response_bytes, *timeout_secs, &label)?;
                }
            }
        }

        match &self.agent.model {
            Some(model) if !self.models.contains_key(model) => {
                bail!("agent.model '{model}' does not reference a configured model");
            }
            None if self.models.len() > 1 => {
                bail!("agent.model is required when more than one model is configured");
            }
            _ => {}
        }
        if self.limits.answer_chars == 0 || self.limits.lookups == 0 {
            bail!("limits answer_chars and lookups must be positive");
        }

        if let Some(sources) = &self.sources {
            sources.validate(self)?;
        }
        self.validate_approvals()?;
        Ok(())
    }

    fn validate_approvals(&self) -> anyhow::Result<()> {
        let approvals = &self.approvals;
        if approvals.expires_secs == 0 || approvals.poll_secs == 0 {
            bail!("approvals expires_secs and poll_secs must be positive");
        }
        if let Some(hash) = &approvals.decision_key_sha256 {
            validate_sha256_hex(hash).context("approvals.decision_key_sha256")?;
        }
        match &approvals.approver {
            ApproverConfig::None => {}
            ApproverConfig::Webhook {
                url,
                auth,
                timeout_secs,
            } => {
                validate_http_url(url, "webhook approver")?;
                self.validate_auth(auth, "webhook approver", false)?;
                validate_timeout(*timeout_secs, "webhook approver")?;
                if approvals.decision_key_sha256.is_none() {
                    bail!("webhook approver requires approvals.decision_key_sha256");
                }
            }
            ApproverConfig::Everything {
                hub_url,
                agent_key,
                timeout_secs,
            } => {
                validate_http_url(hub_url, "everything approver")?;
                self.validate_secret(agent_key, "everything approver")?;
                validate_timeout(*timeout_secs, "everything approver")?;
                if !(EVERYTHING_MIN_EXPIRES_SECS..=EVERYTHING_MAX_EXPIRES_SECS)
                    .contains(&approvals.expires_secs)
                {
                    bail!(
                        "everything approver requires approvals.expires_secs in {EVERYTHING_MIN_EXPIRES_SECS}..={EVERYTHING_MAX_EXPIRES_SECS}"
                    );
                }
                for grant in self.permissions.values().flat_map(|p| &p.more_questions) {
                    if grant.label().chars().count() > EVERYTHING_MAX_OPTION_CHARS {
                        bail!(
                            "quota grant label '{}' exceeds {EVERYTHING_MAX_OPTION_CHARS} characters",
                            grant.label()
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_secret(&self, secret: &SecretRef, label: &str) -> anyhow::Result<()> {
        match secret {
            SecretRef::Env(name) if name.trim().is_empty() => {
                bail!("{label} env secret name must be non-empty")
            }
            SecretRef::Env(_) => Ok(()),
            SecretRef::Vault(name) => {
                if name.trim().is_empty() {
                    bail!("{label} vault secret name must be non-empty");
                }
                if self.vault.is_none() {
                    bail!("{label} references vault secret '{name}' but no vault is configured");
                }
                Ok(())
            }
            SecretRef::Broker {
                broker, connection, ..
            } => {
                if !self.credential_brokers.contains_key(broker) {
                    bail!("{label} references unknown credential broker '{broker}'");
                }
                if connection.trim().is_empty() {
                    bail!("{label} broker connection must be non-empty");
                }
                Ok(())
            }
        }
    }

    fn validate_auth(
        &self,
        auth: &AuthConfig,
        label: &str,
        allow_oauth: bool,
    ) -> anyhow::Result<()> {
        match auth {
            AuthConfig::None => Ok(()),
            AuthConfig::Bearer { secret } => self.validate_secret(secret, label),
            AuthConfig::Header { header, secret } => {
                reqwest::header::HeaderName::from_bytes(header.as_bytes())
                    .with_context(|| format!("{label} header name '{header}' is invalid"))?;
                self.validate_secret(secret, label)
            }
            AuthConfig::Oauth {
                client_id,
                client_secret,
                redirect_uri,
                ..
            } => {
                if !allow_oauth {
                    bail!("{label} does not support oauth auth");
                }
                if self.vault.is_none() {
                    bail!("{label} oauth auth stores tokens in the vault, which is not configured");
                }
                if client_secret.is_some() && client_id.is_none() {
                    bail!("{label} oauth client_secret requires client_id");
                }
                if let Some(secret) = client_secret {
                    self.validate_secret(secret, label)?;
                }
                validate_http_url(redirect_uri, label)?;
                Ok(())
            }
        }
    }
}

fn auth_uses_broker(auth: &AuthConfig) -> bool {
    matches!(
        auth,
        AuthConfig::Bearer {
            secret: SecretRef::Broker { .. }
        } | AuthConfig::Header {
            secret: SecretRef::Broker { .. },
            ..
        }
    )
}

fn validate_sha256_hex(raw: &str) -> anyhow::Result<()> {
    let decoded = hex::decode(raw).context("is not valid hex")?;
    if decoded.len() != 32 {
        bail!("must be 64 hex chars");
    }
    Ok(())
}

fn validate_http_url(raw: &str, label: &str) -> anyhow::Result<url::Url> {
    let url = url::Url::parse(raw).with_context(|| format!("{label} url '{raw}' is invalid"))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        bail!("{label} url must be http or https");
    }
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        bail!("{label} url must have a host and no userinfo");
    }
    Ok(url)
}

fn validate_timeout(timeout_secs: u64, label: &str) -> anyhow::Result<()> {
    if timeout_secs == 0 {
        bail!("{label} timeout_secs must be positive");
    }
    Ok(())
}

fn validate_limits(
    max_response_bytes: usize,
    timeout_secs: u64,
    label: &str,
) -> anyhow::Result<()> {
    if max_response_bytes == 0 {
        bail!("{label} max_response_bytes must be positive");
    }
    validate_timeout(timeout_secs, label)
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

fn default_oauth_redirect_uri() -> String {
    "http://127.0.0.1:8976/callback".to_string()
}

fn default_max_tool_calls() -> usize {
    12
}

fn default_solver_timeout_secs() -> u64 {
    300
}

fn default_max_answer_chars() -> usize {
    300
}

fn default_approval_expires_secs() -> u64 {
    1_800
}

fn default_approval_poll_secs() -> u64 {
    15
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
    api_key_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
permissions:
  agent:
    questions: 5/24h
"#
    }

    fn with(extra: &str) -> anyhow::Result<Config> {
        Config::from_yaml(&format!("{}{extra}", valid_yaml()))
    }

    #[test]
    fn parses_valid_config() {
        let cfg = Config::from_yaml(valid_yaml()).expect("valid config");
        assert_eq!(cfg.clients.len(), 1);
        let agent = &cfg.permissions["agent"];
        assert_eq!(
            agent.questions,
            Rate {
                count: 5,
                window_secs: 86_400
            }
        );
        assert_eq!(agent.review, Review::Flagged);
        assert_eq!(cfg.approvals.expires_secs, 1_800);
        let pipeline = PipelineConfig::from_config(&cfg);
        assert_eq!(pipeline.solver.model, "local");
        assert!(matches!(
            pipeline.output_checks.last(),
            Some(OutputCheckConfig::Redact { max_chars: 300, .. })
        ));
    }

    #[test]
    fn durations_and_rates_need_units_and_positive_values() {
        for bad in ["5", "5/24", "5/0h", "x/1h", "5/1w", "-1/1h", "5/h"] {
            assert!(Rate::try_from(bad.to_string()).is_err(), "{bad}");
        }
        assert_eq!(
            Rate::try_from("20 / 90m".to_string()).unwrap(),
            Rate {
                count: 20,
                window_secs: 5_400
            }
        );
        let approvals = with("approvals:\n  expires: 2h\n  poll: 30s\n").unwrap();
        assert_eq!(approvals.approvals.expires_secs, 7_200);
        assert_eq!(approvals.approvals.poll_secs, 30);
    }

    #[test]
    fn permissions_must_name_configured_clients_and_allow_questions() {
        let base = valid_yaml();
        assert!(
            Config::from_yaml(&base.replace("  agent:\n    questions", "  other:\n    questions"))
                .is_err()
        );
        assert!(Config::from_yaml(&base.replace("5/24h", "0/24h")).is_err());
        assert!(
            Config::from_yaml(&base.replace("5/24h\n", "5/24h\n    review: sometimes\n")).is_err()
        );
        assert!(Config::from_yaml(&base.replace("5/24h\n", "5/24h\n    review: never\n")).is_ok());
        assert!(
            Config::from_yaml(&base.replace(
                "permissions:\n  agent:\n    questions: 5/24h\n",
                "permissions: {}\n"
            ))
            .is_ok(),
            "a paired client without permissions is valid and may not ask"
        );
    }

    #[test]
    fn agent_model_is_required_only_when_ambiguous() {
        let two = valid_yaml().replace(
            "    model: test-model\n",
            "    model: test-model\n  big:\n    base_url: http://127.0.0.1:11435/v1\n    model: big-model\n",
        );
        assert!(Config::from_yaml(&two).is_err());
        let chosen = Config::from_yaml(&format!("{two}agent:\n  model: big\n")).unwrap();
        assert_eq!(PipelineConfig::from_config(&chosen).solver.model, "big");
        assert!(with("agent:\n  model: missing\n").is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(with("extra_field: true\n").is_err());
    }

    #[test]
    fn rejects_mcp_connector_without_allowed_tools() {
        assert!(
            with("connectors:\n  - type: mcp\n    name: mail\n    transport:\n      kind: stdio\n      command: mail-mcp\n    allowed_tools: []\n")
                .is_err()
        );
    }

    #[test]
    fn secret_references_must_resolve_to_configured_sources() {
        let http = "connectors:\n  - type: http\n    name: notes\n    base_url: https://notes.example/api\n    allowed_paths: [/notes/*]\n    auth:\n      kind: bearer\n      secret: ";
        assert!(with(&format!("{http}{{env: NOTES_TOKEN}}\n")).is_ok());
        assert!(with(&format!("{http}{{vault: notes}}\n")).is_err());
        assert!(
            with(&format!(
                "vault:\n  key_env: BOUNCER_VAULT_KEY\n{http}{{vault: notes}}\n"
            ))
            .is_ok()
        );
        assert!(
            with(&format!(
                "{http}{{broker: {{broker: nango, connection: c1}}}}\n"
            ))
            .is_err()
        );
        assert!(
            with(&format!(
                "credential_brokers:\n  nango:\n    type: nango\n    base_url: http://127.0.0.1:3003\n    secret_key: {{env: NANGO_SECRET}}\n{http}{{broker: {{broker: nango, connection: c1, integration: notes}}}}\n"
            ))
            .is_ok()
        );
    }

    #[test]
    fn oauth_is_only_allowed_on_mcp_http_transport_with_a_vault() {
        let mcp = "connectors:\n  - type: mcp\n    name: docs\n    transport:\n      kind: http\n      url: https://mcp.example/mcp\n      auth:\n        kind: oauth\n    allowed_tools: [search]\n";
        assert!(with(mcp).is_err());
        assert!(with(&format!("vault:\n  key_env: K\n{mcp}")).is_ok());
        let http = "vault:\n  key_env: K\nconnectors:\n  - type: http\n    name: notes\n    base_url: https://notes.example\n    allowed_paths: [/a]\n    auth:\n      kind: oauth\n";
        assert!(with(http).is_err());
    }

    #[test]
    fn http_connector_rejects_write_methods_and_bad_patterns() {
        let base =
            "connectors:\n  - type: http\n    name: notes\n    base_url: https://notes.example\n";
        assert!(
            with(&format!(
                "{base}    allowed_paths: [/a]\n    methods: [DELETE]\n"
            ))
            .is_err()
        );
        assert!(with(&format!("{base}    allowed_paths: [/a/../b]\n")).is_err());
        assert!(with(&format!("{base}    allowed_paths: [a]\n")).is_err());
        assert!(with(&format!("{base}    allowed_paths: [/a/**/b]\n")).is_err());
        assert!(with(&format!("{base}    allowed_paths: [/a/*/b/**]\n")).is_ok());
    }

    #[test]
    fn more_questions_are_bounded_and_everything_option_labels_fit() {
        let more = |grants: &str| {
            valid_yaml().replace("5/24h\n", &format!("5/24h\n    more_questions: {grants}\n"))
        };
        assert!(Config::from_yaml(&more("[5/24h, 20/24h, 50/24h]")).is_err());
        assert!(Config::from_yaml(&more("[0/24h]")).is_err());
        let granted = more("[5/24h]");
        let cfg = Config::from_yaml(&granted).unwrap();
        assert_eq!(cfg.quota_grants("agent")[0].label(), "+5 for 1d");
        assert!(cfg.quota_grants("someone_else").is_empty());
        let everything = "approvals:\n  via:\n    type: everything\n    hub_url: http://127.0.0.1:8090\n    agent_key: {env: EVERYTHING_KEY}\n";
        assert!(Config::from_yaml(&format!("{granted}{everything}")).is_ok());
        let long = more("[100000/1h]");
        assert!(Config::from_yaml(&format!("{long}{everything}")).is_err());
    }

    #[test]
    fn webhook_approver_requires_decision_key() {
        let webhook =
            "approvals:\n  via:\n    type: webhook\n    url: https://approve.example/hook\n";
        assert!(with(webhook).is_err());
        assert!(
            with(&format!(
                "{webhook}  decision_key_sha256: \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\"\n"
            ))
            .is_ok()
        );
    }
}
