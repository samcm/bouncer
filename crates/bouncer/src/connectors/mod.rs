pub mod http;
pub mod mcp;

use crate::config::{Config, ConnectorConfig};
use crate::model::ToolSpec;
use crate::secrets::Secrets;
use anyhow::{Context, bail};
use async_trait::async_trait;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

const TOOL_SEPARATOR: &str = "__";
const MAX_TOOL_NAME_CHARS: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub struct ConnectorTool {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// A read-only data source. Implementations enforce their own allowlist, byte cap, and timeout.
#[async_trait]
pub trait Connector: Send + Sync {
    fn name(&self) -> &str;

    async fn tools(&self) -> anyhow::Result<Vec<ConnectorTool>>;

    async fn call(&self, tool: &str, arguments: Map<String, Value>) -> anyhow::Result<String>;
}

#[derive(Clone, Default)]
pub struct Connectors {
    list: Vec<Arc<dyn Connector>>,
}

pub struct Unavailable {
    pub connector: String,
}

impl Connectors {
    pub fn new(list: Vec<Arc<dyn Connector>>) -> Self {
        Self { list }
    }

    pub fn from_config(cfg: &Config, secrets: Arc<Secrets>) -> anyhow::Result<Self> {
        let list = cfg
            .connectors
            .iter()
            .map(|c| -> anyhow::Result<Arc<dyn Connector>> {
                Ok(match c {
                    ConnectorConfig::Http { name, .. } => {
                        let mut connector = http::HttpConnector::new(c, secrets.clone())?;
                        for path in cfg.sources.reserved_paths(name) {
                            connector.exclude(&http::PathPattern::parse(&path)?);
                        }
                        Arc::new(connector)
                    }
                    ConnectorConfig::Mcp { .. } => {
                        Arc::new(mcp::McpConnector::new(c, secrets.clone())?)
                    }
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self { list })
    }

    /// Lists every reachable connector's tools. A connector that cannot list its tools
    /// contributes none, so the solver sees less data rather than failing open.
    pub async fn catalog(&self) -> (Catalog, Vec<Unavailable>) {
        let mut catalog = Catalog::default();
        let mut unavailable = Vec::new();
        for connector in &self.list {
            match connector.tools().await {
                Ok(tools) => {
                    for tool in tools {
                        let name = model_tool_name(connector.name(), &tool.name);
                        if catalog.routes.contains_key(&name) {
                            continue;
                        }
                        catalog.specs.push(ToolSpec {
                            name: name.clone(),
                            description: tool.description,
                            parameters: tool.parameters,
                        });
                        catalog.routes.insert(name, (connector.clone(), tool.name));
                    }
                }
                Err(err) => {
                    tracing::warn!(connector = connector.name(), error = %err, "connector unavailable");
                    unavailable.push(Unavailable {
                        connector: connector.name().to_string(),
                    });
                }
            }
        }
        (catalog, unavailable)
    }
}

#[derive(Default)]
pub struct Catalog {
    specs: Vec<ToolSpec>,
    routes: BTreeMap<String, (Arc<dyn Connector>, String)>,
}

impl Catalog {
    pub fn specs(&self) -> &[ToolSpec] {
        &self.specs
    }

    pub fn connector_of(&self, model_tool: &str) -> Option<&str> {
        self.routes.get(model_tool).map(|(c, _)| c.name())
    }

    pub async fn call(&self, model_tool: &str, arguments: &str) -> anyhow::Result<String> {
        let (connector, tool) = self
            .routes
            .get(model_tool)
            .with_context(|| format!("unknown tool '{model_tool}'"))?;
        let args = if arguments.trim().is_empty() {
            Map::new()
        } else {
            match serde_json::from_str(arguments).context("tool arguments are not JSON")? {
                Value::Object(map) => map,
                _ => bail!("tool arguments must be a JSON object"),
            }
        };
        connector.call(tool, args).await
    }
}

fn model_tool_name(connector: &str, tool: &str) -> String {
    let sanitized: String = tool
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{connector}{TOOL_SEPARATOR}{sanitized}")
        .chars()
        .take(MAX_TOOL_NAME_CHARS)
        .collect()
}

pub(crate) fn clamp_output(text: &str, max_bytes: usize) -> String {
    let (kept, truncated) = crate::http::truncate_utf8(text, max_bytes);
    if truncated {
        format!("{kept}\n[truncated]")
    } else {
        kept.to_string()
    }
}
