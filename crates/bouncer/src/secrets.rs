use crate::config::{AuthConfig, BrokerConfig, SecretRef};
use crate::vault::Vault;
use anyhow::{Context, bail};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const BROKER_MAX_RESPONSE_BYTES: usize = 64 * 1024;

pub struct Secrets {
    vault: Option<Arc<Vault>>,
    brokers: BTreeMap<String, BrokerConfig>,
}

impl Secrets {
    pub fn new(vault: Option<Arc<Vault>>, brokers: BTreeMap<String, BrokerConfig>) -> Self {
        Self { vault, brokers }
    }

    pub fn vault(&self) -> Option<&Arc<Vault>> {
        self.vault.as_ref()
    }

    pub async fn resolve(&self, secret: &SecretRef) -> anyhow::Result<Zeroizing<String>> {
        match secret {
            SecretRef::Env(_) | SecretRef::Vault(_) => self.resolve_local(secret),
            SecretRef::Broker {
                broker,
                connection,
                integration,
            } => {
                let cfg = self
                    .brokers
                    .get(broker)
                    .with_context(|| format!("unknown credential broker '{broker}'"))?;
                self.fetch_from_broker(broker, cfg, connection, integration.as_deref())
                    .await
                    .with_context(|| format!("credential broker '{broker}' failed"))
            }
        }
    }

    fn resolve_local(&self, secret: &SecretRef) -> anyhow::Result<Zeroizing<String>> {
        match secret {
            SecretRef::Env(name) => std::env::var(name)
                .map(Zeroizing::new)
                .with_context(|| format!("secret env '{name}' is not set")),
            SecretRef::Vault(name) => self
                .vault
                .as_ref()
                .context("no vault is configured")?
                .get_string(name)?
                .with_context(|| format!("vault secret '{name}' does not exist")),
            SecretRef::Broker { .. } => bail!("broker credentials cannot authenticate a broker"),
        }
    }

    pub async fn authorize(
        &self,
        req: reqwest::RequestBuilder,
        auth: &AuthConfig,
    ) -> anyhow::Result<reqwest::RequestBuilder> {
        let secret = match auth {
            AuthConfig::None => return Ok(req),
            AuthConfig::Bearer { secret } | AuthConfig::Header { secret, .. } => {
                self.resolve(secret).await?
            }
            AuthConfig::Oauth { .. } => bail!("oauth auth is only supported by MCP connectors"),
        };
        apply_auth(req, auth, &secret)
    }

    async fn fetch_from_broker(
        &self,
        name: &str,
        cfg: &BrokerConfig,
        connection: &str,
        integration: Option<&str>,
    ) -> anyhow::Result<Zeroizing<String>> {
        let (req, pointers): (_, &[&str]) = match cfg {
            BrokerConfig::Nango {
                base_url,
                secret_key,
                timeout_secs,
            } => {
                let integration = integration
                    .with_context(|| format!("broker '{name}' needs an integration for nango"))?;
                let mut url = url::Url::parse(base_url)?;
                url.path_segments_mut()
                    .map_err(|_| anyhow::anyhow!("nango base_url cannot be a base"))?
                    .pop_if_empty()
                    .push("connection")
                    .push(connection);
                url.query_pairs_mut()
                    .append_pair("provider_config_key", integration);
                let req = crate::http::client(Duration::from_secs(*timeout_secs))?
                    .get(url)
                    .bearer_auth(self.resolve_local(secret_key)?.as_str());
                (
                    req,
                    &[
                        "/credentials/access_token",
                        "/credentials/apiKey",
                        "/credentials/api_key",
                    ],
                )
            }
            BrokerConfig::Http {
                url,
                auth,
                token_pointer,
                timeout_secs,
            } => {
                let encoded: String =
                    url::form_urlencoded::byte_serialize(connection.as_bytes()).collect();
                let req = crate::http::client(Duration::from_secs(*timeout_secs))?
                    .get(url.replace("{connection}", &encoded));
                let req = match auth {
                    AuthConfig::Bearer { secret } | AuthConfig::Header { secret, .. } => {
                        apply_auth(req, auth, &self.resolve_local(secret)?)?
                    }
                    _ => apply_auth(req, auth, "")?,
                };
                return pointer_token(req, &[token_pointer.as_str()]).await;
            }
        };
        pointer_token(req, pointers).await
    }
}

fn apply_auth(
    req: reqwest::RequestBuilder,
    auth: &AuthConfig,
    secret: &str,
) -> anyhow::Result<reqwest::RequestBuilder> {
    Ok(match auth {
        AuthConfig::None => req,
        AuthConfig::Bearer { .. } => req.bearer_auth(secret),
        AuthConfig::Header { header, .. } => {
            let mut value = reqwest::header::HeaderValue::from_str(secret)
                .context("credential is not a valid header value")?;
            value.set_sensitive(true);
            req.header(header.as_str(), value)
        }
        AuthConfig::Oauth { .. } => bail!("oauth auth is only supported by MCP connectors"),
    })
}

async fn pointer_token(
    req: reqwest::RequestBuilder,
    pointers: &[&str],
) -> anyhow::Result<Zeroizing<String>> {
    let resp = req.send().await.context("request failed")?;
    if !resp.status().is_success() {
        bail!("returned HTTP {}", resp.status());
    }
    let value: serde_json::Value = crate::http::read_json(resp, BROKER_MAX_RESPONSE_BYTES).await?;
    pointers
        .iter()
        .find_map(|p| value.pointer(p).and_then(|v| v.as_str()))
        .filter(|t| !t.is_empty())
        .map(|t| Zeroizing::new(t.to_string()))
        .context("response carried no token")
}
