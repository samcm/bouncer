use super::Unverifiable;
use crate::config::{Config, ConnectorConfig};
use crate::connectors::http::HttpConnector;
use crate::secrets::Secrets;
use anyhow::{Context, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub(super) const RECORD_PLACEHOLDER: &str = "{record}";
pub(super) const GROUP_PLACEHOLDER: &str = "{group}";
const MAX_ID_CHARS: usize = 128;
const MAX_LABEL_CHARS: usize = 40;

/// Operator-declared sources whose records Bouncer can read and verify itself.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(transparent)]
pub struct SourcesConfig(pub BTreeMap<String, SourceConfig>);

/// How Bouncer reads one owner record through an HTTP connector and which fields of it a
/// standing grant can cover. Pointers are JSON pointers into the record.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub connector: String,
    pub record: String,
    #[serde(default)]
    pub record_label: Option<String>,
    pub owner: OwnerCheck,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub group_label: Option<String>,
    #[serde(default)]
    pub group_records: Option<GroupRecordsConfig>,
    #[serde(default)]
    pub ends_at: Option<String>,
    pub fields: Vec<FieldConfig>,
}

/// A record belongs to the owner only when the value at `pointer` equals `equals`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerCheck {
    pub pointer: String,
    pub equals: Value,
}

/// Lists a group's records: `path` contains `{group}`, and `items` points at the JSON array.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRecordsConfig {
    pub path: String,
    #[serde(default)]
    pub items: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldConfig {
    pub name: String,
    pub pointer: String,
    pub label: String,
}

impl SourcesConfig {
    pub fn validate(&self, cfg: &Config) -> anyhow::Result<()> {
        for (name, source) in &self.0 {
            source
                .validate(cfg)
                .with_context(|| format!("source '{name}'"))?;
            if !is_name(name, 24) {
                bail!("source name '{name}' must be 1..=24 chars of [a-z0-9_]");
            }
        }
        Ok(())
    }
}

impl SourceConfig {
    fn validate(&self, cfg: &Config) -> anyhow::Result<()> {
        match cfg.connector(&self.connector) {
            Some(ConnectorConfig::Http { methods, .. }) => {
                if !methods.iter().any(|m| m == "GET") {
                    bail!("connector '{}' must allow GET", self.connector);
                }
            }
            Some(ConnectorConfig::Mcp { .. }) => {
                bail!(
                    "connector '{}' is an MCP connector; only HTTP connectors return verifiable records",
                    self.connector
                )
            }
            None => bail!("unknown connector '{}'", self.connector),
        }
        validate_template(&self.record, RECORD_PLACEHOLDER).context("record")?;
        validate_pointer(&self.owner.pointer).context("owner.pointer")?;
        if !matches!(
            self.owner.equals,
            Value::String(_) | Value::Number(_) | Value::Bool(_)
        ) {
            bail!("owner.equals must be a string, number, or boolean");
        }
        if let Some(group) = &self.group {
            validate_pointer(group).context("group")?;
        }
        if let Some(ends_at) = &self.ends_at {
            validate_pointer(ends_at).context("ends_at")?;
        }
        if let Some(list) = &self.group_records {
            if self.group.is_none() || self.ends_at.is_none() {
                bail!("group_records requires group and ends_at");
            }
            validate_template(&list.path, GROUP_PLACEHOLDER).context("group_records.path")?;
            if !list.items.is_empty() {
                validate_pointer(&list.items).context("group_records.items")?;
            }
        }
        if self.group_label.is_some() && self.group.is_none() {
            bail!("group_label requires group");
        }
        for label in [&self.record_label, &self.group_label]
            .into_iter()
            .flatten()
        {
            validate_label(label)?;
        }
        if self.fields.is_empty() {
            bail!("requires at least one field");
        }
        let mut names = BTreeSet::new();
        for field in &self.fields {
            if !is_name(&field.name, 32) {
                bail!(
                    "field name '{}' must be 1..=32 chars of [a-z0-9_]",
                    field.name
                );
            }
            if !names.insert(field.name.as_str()) {
                bail!("duplicate field '{}'", field.name);
            }
            validate_pointer(&field.pointer).with_context(|| format!("field '{}'", field.name))?;
            validate_label(&field.label)?;
        }
        Ok(())
    }

    pub(super) fn field(&self, name: &str) -> Option<&FieldConfig> {
        self.fields.iter().find(|f| f.name == name)
    }

    pub(super) fn record_label(&self) -> &str {
        self.record_label.as_deref().unwrap_or("record")
    }

    pub(super) fn group_label(&self) -> &str {
        self.group_label.as_deref().unwrap_or("group")
    }
}

/// A declared source bound to its HTTP connector.
pub(super) struct Source {
    pub cfg: SourceConfig,
    connector: HttpConnector,
    base_url: String,
}

impl Source {
    pub fn new(cfg: &SourceConfig, config: &Config, secrets: Arc<Secrets>) -> anyhow::Result<Self> {
        let connector = config
            .connector(&cfg.connector)
            .with_context(|| format!("unknown connector '{}'", cfg.connector))?;
        let ConnectorConfig::Http { base_url, .. } = connector else {
            bail!("connector '{}' is not an HTTP connector", cfg.connector);
        };
        Ok(Self {
            cfg: cfg.clone(),
            connector: HttpConnector::new(connector, secrets)?,
            base_url: base_url.clone(),
        })
    }

    /// Reads a record and returns it only when the owner predicate holds.
    pub async fn fetch(&self, id: &str) -> Result<Value, Unverifiable> {
        if !is_safe_id(id) {
            return Err(Unverifiable::BadRecordId);
        }
        let doc = self
            .connector
            .get_json(&self.cfg.record.replace(RECORD_PLACEHOLDER, id))
            .await
            .map_err(|err| {
                tracing::warn!(connector = %self.cfg.connector, error = %err, "source record unavailable");
                Unverifiable::SourceUnavailable
            })?;
        if self.owns(&doc) {
            Ok(doc)
        } else {
            Err(Unverifiable::NotOwner)
        }
    }

    fn owns(&self, doc: &Value) -> bool {
        doc.pointer(&self.cfg.owner.pointer) == Some(&self.cfg.owner.equals)
    }

    pub fn group_of(&self, doc: &Value) -> Result<Option<String>, Unverifiable> {
        let Some(pointer) = &self.cfg.group else {
            return Ok(None);
        };
        let id = match doc.pointer(pointer) {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) if n.is_i64() || n.is_u64() => n.to_string(),
            Some(_) => return Err(Unverifiable::BadValue),
        };
        if is_safe_id(&id) {
            Ok(Some(id))
        } else {
            Err(Unverifiable::BadValue)
        }
    }

    pub fn ends_of(&self, doc: &Value) -> Result<Option<i64>, Unverifiable> {
        let Some(pointer) = &self.cfg.ends_at else {
            return Ok(None);
        };
        match doc.pointer(pointer) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(n)) => n.as_i64().map(Some).ok_or(Unverifiable::BadValue),
            Some(Value::String(s)) => OffsetDateTime::parse(s, &Rfc3339)
                .map(|t| Some(t.unix_timestamp()))
                .map_err(|_| Unverifiable::BadValue),
            Some(_) => Err(Unverifiable::BadValue),
        }
    }

    /// The latest end of the owner's records in a group, read from the declared listing.
    pub async fn group_end(&self, group: &str) -> Result<i64, Unverifiable> {
        let Some(list) = &self.cfg.group_records else {
            return Err(Unverifiable::SourceUnavailable);
        };
        if !is_safe_id(group) {
            return Err(Unverifiable::BadRecordId);
        }
        let doc = self
            .connector
            .get_json(&list.path.replace(GROUP_PLACEHOLDER, group))
            .await
            .map_err(|err| {
                tracing::warn!(connector = %self.cfg.connector, error = %err, "source group unavailable");
                Unverifiable::SourceUnavailable
            })?;
        let items = if list.items.is_empty() {
            Some(&doc)
        } else {
            doc.pointer(&list.items)
        };
        let Some(Value::Array(items)) = items else {
            return Err(Unverifiable::BadValue);
        };
        let mut latest = None;
        for item in items {
            if !self.owns(item) || self.group_of(item)?.as_deref() != Some(group) {
                continue;
            }
            let end = self.ends_of(item)?.ok_or(Unverifiable::BadValue)?;
            latest = Some(latest.map_or(end, |l: i64| l.max(end)));
        }
        latest.ok_or(Unverifiable::NotOwner)
    }

    /// Identifies everything that decides what a rule over `fields` reads: the connector and
    /// where it points, the record and group paths, the owner predicate, and each field's
    /// pointer. Any change makes rules saved under the old fingerprint unusable.
    pub fn fingerprint(&self, fields: &BTreeSet<String>) -> String {
        let pointers: BTreeMap<&str, Option<&str>> = fields
            .iter()
            .map(|f| (f.as_str(), self.cfg.field(f).map(|c| c.pointer.as_str())))
            .collect();
        let identity = json!({
            "connector": self.cfg.connector,
            "base_url": self.base_url,
            "record": self.cfg.record,
            "owner": [self.cfg.owner.pointer, self.cfg.owner.equals],
            "group": self.cfg.group,
            "group_records": self.cfg.group_records.as_ref().map(|g| [&g.path, &g.items]),
            "ends_at": self.cfg.ends_at,
            "fields": pointers,
        });
        hex::encode(Sha256::digest(identity.to_string().as_bytes()))
    }
}

fn is_name(name: &str, max: usize) -> bool {
    !name.is_empty()
        && name.len() <= max
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn validate_label(label: &str) -> anyhow::Result<()> {
    if label.trim().is_empty()
        || label.chars().count() > MAX_LABEL_CHARS
        || label.chars().any(char::is_control)
    {
        bail!("label '{label}' must be 1..={MAX_LABEL_CHARS} printable characters");
    }
    Ok(())
}

fn validate_pointer(pointer: &str) -> anyhow::Result<()> {
    if !pointer.starts_with('/') {
        bail!("'{pointer}' must be a JSON pointer starting with '/'");
    }
    Ok(())
}

fn validate_template(template: &str, placeholder: &str) -> anyhow::Result<()> {
    if template.matches(placeholder).count() != 1
        || !template.split('/').any(|segment| segment == placeholder)
    {
        bail!("'{template}' must contain {placeholder} once, as a whole path segment");
    }
    crate::connectors::http::PathPattern::parse(&template.replace(placeholder, "x"))
        .with_context(|| format!("'{template}' is not a valid path"))?;
    Ok(())
}

/// Ids substituted into a path: letters, digits, '.', '_', '~', '-', never '.' or '..'.
pub(super) fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_ID_CHARS
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-'))
}
