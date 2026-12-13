use super::{Connector, ConnectorTool, clamp_output};
use crate::config::{AuthConfig, ConnectorConfig};
use crate::secrets::Secrets;
use anyhow::{Context, bail};
use async_trait::async_trait;
use serde_json::{Map, Value, json};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

const TOOL_NAME: &str = "request";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    One,
    Rest,
}

/// An allowed request path: literal segments, `*` for exactly one segment, and a final
/// `**` for one or more trailing segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    raw: String,
    segments: Vec<Segment>,
}

impl PathPattern {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let parts = split_path(raw)?;
        let last = parts.len().saturating_sub(1);
        let segments = parts
            .iter()
            .enumerate()
            .map(|(i, part)| match *part {
                "*" => Ok(Segment::One),
                "**" if i == last => Ok(Segment::Rest),
                "**" => bail!("'**' is only allowed as the last segment"),
                literal if literal.contains('*') => bail!("'*' must be a whole segment"),
                literal => Ok(Segment::Literal(literal.to_string())),
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self {
            raw: raw.to_string(),
            segments,
        })
    }

    fn overlaps(&self, other: &Self) -> bool {
        for (left, right) in self.segments.iter().zip(&other.segments) {
            match (left, right) {
                (Segment::Rest, _) | (_, Segment::Rest) => return true,
                (Segment::Literal(a), Segment::Literal(b)) if a != b => return false,
                _ => {}
            }
        }
        self.segments.len() == other.segments.len()
    }

    fn matches(&self, parts: &[&str]) -> bool {
        let mut i = 0;
        for segment in &self.segments {
            match segment {
                Segment::Rest => return parts.len() > i,
                Segment::One if i < parts.len() => {}
                Segment::Literal(lit) if parts.get(i) == Some(&lit.as_str()) => {}
                _ => return false,
            }
            i += 1;
        }
        i == parts.len()
    }
}

fn split_path(path: &str) -> anyhow::Result<Vec<&str>> {
    let Some(rest) = path.strip_prefix('/') else {
        bail!("path must start with '/'");
    };
    if path.contains(['?', '#', '\\']) || path.chars().any(char::is_control) {
        bail!("path must not contain '?', '#', '\\', or control characters");
    }
    let lower = path.to_ascii_lowercase();
    if ["%2f", "%5c", "%2e", "%00"]
        .iter()
        .any(|e| lower.contains(e))
    {
        bail!("path must not percent-encode '/', '\\', '.', or NUL");
    }
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let parts: Vec<&str> = rest.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        bail!("path must not contain empty, '.', or '..' segments");
    }
    Ok(parts)
}

pub struct HttpConnector {
    name: String,
    description: String,
    base: Url,
    allowed: Vec<PathPattern>,
    methods: Vec<String>,
    auth: AuthConfig,
    max_response_bytes: usize,
    http: reqwest::Client,
    secrets: Arc<Secrets>,
}

impl HttpConnector {
    pub fn new(cfg: &ConnectorConfig, secrets: Arc<Secrets>) -> anyhow::Result<Self> {
        let ConnectorConfig::Http {
            name,
            description,
            base_url,
            allowed_paths,
            methods,
            auth,
            max_response_bytes,
            timeout_secs,
        } = cfg
        else {
            bail!("not an http connector");
        };
        let base = Url::parse(base_url).context("invalid base_url")?;
        let allowed = allowed_paths
            .iter()
            .map(|p| PathPattern::parse(p))
            .collect::<anyhow::Result<_>>()?;
        let description = description
            .clone()
            .unwrap_or_else(|| format!("Read-only HTTP API '{name}'."));
        Ok(Self {
            name: name.clone(),
            description,
            base,
            allowed,
            methods: methods.clone(),
            auth: auth.clone(),
            max_response_bytes: *max_response_bytes,
            http: crate::http::client(Duration::from_secs(*timeout_secs))?,
            secrets,
        })
    }

    pub(super) fn exclude(&mut self, reserved: &PathPattern) {
        self.allowed.retain(|path| !path.overlaps(reserved));
    }

    fn fenced_url(&self, path: &str, query: Option<&Map<String, Value>>) -> anyhow::Result<Url> {
        let parts = split_path(path)?;
        let Some(pattern) = self.allowed.iter().find(|p| p.matches(&parts)) else {
            bail!("path '{path}' is not allowed");
        };
        let mut url = self.base.clone();
        let full_path = format!("{}{path}", self.base.path().trim_end_matches('/'));
        url.set_path(&full_path);
        if let Some(query) = query {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                let value = match value {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => bail!("query value for '{key}' must be a string, number, or boolean"),
                };
                pairs.append_pair(key, &value);
            }
        }
        if url.scheme() != self.base.scheme()
            || url.host() != self.base.host()
            || url.port_or_known_default() != self.base.port_or_known_default()
            || url.path() != full_path
        {
            bail!("path '{path}' escapes the connector base URL");
        }
        tracing::debug!(connector = %self.name, pattern = %pattern.raw, "http connector request allowed");
        Ok(url)
    }

    /// GETs a fenced path as JSON. Fails on a non-success status, a truncated body, or
    /// anything that is not JSON.
    pub async fn get_json(&self, path: &str) -> anyhow::Result<Value> {
        if !self.methods.iter().any(|m| m == "GET") {
            bail!("method 'GET' is not allowed");
        }
        let url = self.fenced_url(path, None)?;
        let req = self
            .secrets
            .authorize(self.http.get(url), &self.auth)
            .await?;
        let resp = req.send().await.context("request failed")?;
        let status = resp.status();
        if !status.is_success() {
            bail!("HTTP {}", status.as_u16());
        }
        crate::http::read_json(resp, self.max_response_bytes).await
    }
}

#[async_trait]
impl Connector for HttpConnector {
    fn name(&self) -> &str {
        &self.name
    }

    async fn tools(&self) -> anyhow::Result<Vec<ConnectorTool>> {
        if self.allowed.is_empty() {
            return Ok(Vec::new());
        }
        let mut properties = json!({
            "path": {
                "type": "string",
                "description": format!(
                    "Path below the API base, starting with '/'. Allowed: {}",
                    self.allowed.iter().map(|p| p.raw.as_str()).collect::<Vec<_>>().join(", ")
                )
            },
            "query": {
                "type": "object",
                "description": "Query string parameters",
                "additionalProperties": { "type": ["string", "number", "boolean"] }
            }
        });
        if self.methods.len() > 1 {
            properties["method"] = json!({ "type": "string", "enum": self.methods });
        }
        if self.methods.iter().any(|m| m == "POST") {
            properties["body"] = json!({ "type": "object", "description": "JSON body for POST" });
        }
        Ok(vec![ConnectorTool {
            name: TOOL_NAME.to_string(),
            description: self.description.clone(),
            parameters: json!({
                "type": "object",
                "properties": properties,
                "required": ["path"],
                "additionalProperties": false
            }),
        }])
    }

    async fn call(&self, tool: &str, arguments: Map<String, Value>) -> anyhow::Result<String> {
        if tool != TOOL_NAME {
            bail!("unknown tool '{tool}'");
        }
        for key in arguments.keys() {
            if !["path", "query", "method", "body"].contains(&key.as_str()) {
                bail!("unexpected argument '{key}'");
            }
        }
        let path = arguments
            .get("path")
            .and_then(Value::as_str)
            .context("'path' must be a string")?;
        let query = match arguments.get("query") {
            None | Some(Value::Null) => None,
            Some(Value::Object(q)) => Some(q),
            Some(_) => bail!("'query' must be an object"),
        };
        let method = match arguments.get("method") {
            None | Some(Value::Null) => self.methods[0].as_str(),
            Some(Value::String(m)) => m.as_str(),
            Some(_) => bail!("'method' must be a string"),
        };
        if !self.methods.iter().any(|m| m == method) {
            bail!("method '{method}' is not allowed");
        }
        let url = self.fenced_url(path, query)?;
        let mut req = match method {
            "GET" => self.http.get(url),
            "POST" => self
                .http
                .post(url)
                .json(arguments.get("body").unwrap_or(&json!({}))),
            other => bail!("method '{other}' is not allowed"),
        };
        if method == "GET" && arguments.get("body").is_some_and(|b| !b.is_null()) {
            bail!("'body' is only allowed with POST");
        }
        req = self.secrets.authorize(req, &self.auth).await?;
        let resp = req.send().await.context("request failed")?;
        let status = resp.status();
        if !status.is_success() {
            bail!("HTTP {}", status.as_u16());
        }
        let body = crate::http::read_capped(resp, self.max_response_bytes).await?;
        let text = String::from_utf8_lossy(&body.bytes);
        let mut out = clamp_output(&text, self.max_response_bytes);
        if body.truncated && !out.ends_with("[truncated]") {
            out.push_str("\n[truncated]");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, path: &str) -> bool {
        PathPattern::parse(pattern)
            .expect("pattern")
            .matches(&split_path(path).expect("path"))
    }

    #[test]
    fn patterns_match_whole_segments_only() {
        assert!(matches("/notes/*", "/notes/42"));
        assert!(!matches("/notes/*", "/notes"));
        assert!(!matches("/notes/*", "/notes/42/raw"));
        assert!(!matches("/notes", "/notes-admin"));
        assert!(matches("/files/**", "/files/a/b/c"));
        assert!(!matches("/files/**", "/files"));
        assert!(matches("/", "/"));
    }

    #[test]
    fn rejects_traversal_and_encoded_separators() {
        for bad in [
            "notes",
            "/notes/../admin",
            "/notes/./x",
            "/notes//x",
            "/notes/%2e%2e/admin",
            "/notes/a%2Fb",
            "/notes/a\\b",
            "/notes?x=1",
        ] {
            assert!(split_path(bad).is_err(), "{bad} should be rejected");
        }
    }
}
