use super::{Connector, ConnectorTool, clamp_output};
use crate::config::{AuthConfig, ConnectorConfig, McpTransportConfig};
use crate::secrets::Secrets;
use crate::vault::{Vault, VaultCredentialStore};
use anyhow::{Context, bail};
use async_trait::async_trait;
use rmcp::model::{CallToolRequestParams, ContentBlock, ResourceContents};
use rmcp::service::{RoleClient, RunningService, ServiceExt};
use rmcp::transport::auth::{
    AuthClient, AuthorizationManager, AuthorizationRequest, AuthorizationSession,
};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::transport::{StreamableHttpClientTransport, TokioChildProcess};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

type Client = RunningService<RoleClient, ()>;

pub struct McpConnector {
    name: String,
    description: Option<String>,
    transport: McpTransportConfig,
    allowed: BTreeSet<String>,
    max_response_bytes: usize,
    timeout: Duration,
    secrets: Arc<Secrets>,
    client: Mutex<Option<Arc<Client>>>,
}

impl McpConnector {
    pub fn new(cfg: &ConnectorConfig, secrets: Arc<Secrets>) -> anyhow::Result<Self> {
        let ConnectorConfig::Mcp {
            name,
            description,
            transport,
            allowed_tools,
            max_response_bytes,
            timeout_secs,
        } = cfg
        else {
            bail!("not an mcp connector");
        };
        Ok(Self {
            name: name.clone(),
            description: description.clone(),
            transport: transport.clone(),
            allowed: allowed_tools.iter().cloned().collect(),
            max_response_bytes: *max_response_bytes,
            timeout: Duration::from_secs(*timeout_secs),
            secrets,
            client: Mutex::new(None),
        })
    }

    async fn client(&self) -> anyhow::Result<Arc<Client>> {
        let mut slot = self.client.lock().await;
        if let Some(client) = slot.as_ref()
            && !client.is_closed()
        {
            return Ok(client.clone());
        }
        let client = Arc::new(
            tokio::time::timeout(self.timeout, self.connect())
                .await
                .context("connect timed out")??,
        );
        *slot = Some(client.clone());
        Ok(client)
    }

    async fn reset(&self) {
        self.client.lock().await.take();
    }

    async fn connect(&self) -> anyhow::Result<Client> {
        match &self.transport {
            McpTransportConfig::Stdio { command, args, env } => {
                let mut cmd = tokio::process::Command::new(command);
                cmd.args(args).env_clear();
                if let Some(path) = std::env::var_os("PATH") {
                    cmd.env("PATH", path);
                }
                for (key, secret) in env {
                    cmd.env(key, self.secrets.resolve(secret).await?.as_str());
                }
                let (transport, _stderr) = TokioChildProcess::builder(cmd)
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .context("failed to spawn MCP server")?;
                Ok(().serve(transport).await?)
            }
            McpTransportConfig::Http { url, auth } => {
                crate::http::install_crypto_provider();
                let mut config = StreamableHttpClientTransportConfig::with_uri(url.as_str());
                let http = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()?;
                match auth {
                    AuthConfig::None => {}
                    AuthConfig::Bearer { secret } => {
                        config = config.auth_header(self.secrets.resolve(secret).await?.as_str());
                    }
                    AuthConfig::Header { header, secret } => {
                        let mut value = reqwest::header::HeaderValue::from_str(
                            &self.secrets.resolve(secret).await?,
                        )?;
                        value.set_sensitive(true);
                        config.custom_headers.insert(
                            reqwest::header::HeaderName::from_bytes(header.as_bytes())?,
                            value,
                        );
                    }
                    AuthConfig::Oauth { .. } => {
                        let vault = self.secrets.vault().context("oauth requires the vault")?;
                        let mut manager =
                            AuthorizationManager::new_allowing_private_addresses(url.as_str())
                                .await?;
                        manager.set_credential_store(VaultCredentialStore::new(
                            vault.clone(),
                            &self.name,
                        ));
                        if !manager.initialize_from_store().await? {
                            bail!(
                                "not authorized; run `bouncer connector login {}`",
                                self.name
                            );
                        }
                        let transport = StreamableHttpClientTransport::with_client(
                            AuthClient::new(http, manager),
                            config,
                        );
                        return Ok(().serve(transport).await?);
                    }
                }
                Ok(
                    ().serve(StreamableHttpClientTransport::with_client(http, config))
                        .await?,
                )
            }
        }
    }

    async fn list(&self) -> anyhow::Result<Vec<ConnectorTool>> {
        let client = self.client().await?;
        let tools = tokio::time::timeout(self.timeout, client.list_all_tools())
            .await
            .context("list tools timed out")??;
        let prefix = self
            .description
            .as_deref()
            .map(|d| format!("{d} "))
            .unwrap_or_default();
        Ok(tools
            .into_iter()
            .filter(|t| self.allowed.contains(t.name.as_ref()))
            .map(|t| ConnectorTool {
                name: t.name.to_string(),
                description: format!("{prefix}{}", t.description.as_deref().unwrap_or_default())
                    .trim()
                    .to_string(),
                parameters: Value::Object((*t.input_schema).clone()),
            })
            .collect())
    }

    async fn invoke(&self, tool: &str, arguments: Map<String, Value>) -> anyhow::Result<String> {
        let client = self.client().await?;
        let mut params = CallToolRequestParams::new(tool.to_string());
        params.arguments = Some(arguments);
        let result = tokio::time::timeout(self.timeout, client.call_tool(params))
            .await
            .context("tool call timed out")??;
        let mut text = String::new();
        for block in &result.content {
            let piece = match block {
                ContentBlock::Text(t) => t.text.clone(),
                ContentBlock::Resource(r) => match &r.resource {
                    ResourceContents::TextResourceContents { text, .. } => text.clone(),
                    _ => "[binary resource omitted]".to_string(),
                },
                ContentBlock::ResourceLink(link) => format!("[resource {}]", link.uri),
                _ => "[non-text content omitted]".to_string(),
            };
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&piece);
            if text.len() > self.max_response_bytes {
                break;
            }
        }
        if text.is_empty()
            && let Some(structured) = &result.structured_content
        {
            text = serde_json::to_string(structured)?;
        }
        let text = clamp_output(&text, self.max_response_bytes);
        if result.is_error == Some(true) {
            bail!("tool returned an error: {text}");
        }
        Ok(text)
    }
}

#[async_trait]
impl Connector for McpConnector {
    fn name(&self) -> &str {
        &self.name
    }

    async fn tools(&self) -> anyhow::Result<Vec<ConnectorTool>> {
        let result = self.list().await;
        if result.is_err() {
            self.reset().await;
        }
        result
    }

    async fn call(&self, tool: &str, arguments: Map<String, Value>) -> anyhow::Result<String> {
        if !self.allowed.contains(tool) {
            bail!("tool '{tool}' is not allowlisted");
        }
        let result = self.invoke(tool, arguments).await;
        if result
            .as_ref()
            .is_err_and(|e| e.downcast_ref::<rmcp::ServiceError>().is_some())
        {
            self.reset().await;
        }
        result
    }
}

/// Runs the OAuth 2.1 authorization-code flow for an MCP connector and stores the
/// resulting tokens in the vault. `read_redirect` receives the authorization URL and
/// returns the full redirect URL the browser landed on.
pub async fn login<F, Fut>(
    cfg: &ConnectorConfig,
    secrets: &Secrets,
    vault: Arc<Vault>,
    read_redirect: F,
) -> anyhow::Result<()>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = anyhow::Result<String>>,
{
    let ConnectorConfig::Mcp {
        name,
        transport:
            McpTransportConfig::Http {
                url,
                auth:
                    AuthConfig::Oauth {
                        scopes,
                        client_id,
                        client_secret,
                        redirect_uri,
                    },
            },
        ..
    } = cfg
    else {
        bail!(
            "connector '{}' does not use MCP over HTTP with oauth auth",
            cfg.name()
        );
    };
    crate::http::install_crypto_provider();
    let mut manager = AuthorizationManager::new_allowing_private_addresses(url.as_str()).await?;
    manager.set_credential_store(VaultCredentialStore::new(vault, name));
    let resolution = manager.resolve_metadata().await?;
    manager.set_metadata(resolution.metadata);

    let mut request = AuthorizationRequest::new(redirect_uri.as_str()).with_client_name("bouncer");
    if !scopes.is_empty() {
        request = request.with_scopes(scopes.iter().map(String::as_str));
    }
    if let Some(id) = client_id {
        request = request.with_preregistered_client(id.as_str());
    }
    if let Some(secret) = client_secret {
        request = request.with_client_secret(secrets.resolve(secret).await?.as_str());
    }
    let session = AuthorizationSession::new(manager, request)
        .await
        .map_err(|(_, e)| e)?;
    let redirect = read_redirect(session.get_authorization_url().to_string()).await?;
    session.handle_callback_url(redirect.trim()).await?;
    Ok(())
}
