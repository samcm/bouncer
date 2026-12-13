mod grants;
mod sources;

pub use sources::{FieldConfig, GroupRecordsConfig, OwnerCheck, SourceConfig, SourcesConfig};

use crate::config::Config;
use crate::feedback::{FeedbackHistory, PermissionEnd};
use crate::secrets::Secrets;
use crate::store::{Store, now_unix};
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sources::{Source, is_safe_id};
use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

/// Static policy gate for standing grants. `false` means the client may neither hold nor use a
/// standing grant for these fields of this source.
pub trait StandingPolicy: Send + Sync {
    fn allows_standing(&self, client: &str, source: &str, fields: &BTreeSet<String>) -> bool;
}

impl StandingPolicy for crate::policy::Policy {
    fn allows_standing(&self, client: &str, source: &str, fields: &BTreeSet<String>) -> bool {
        self.allows_standing(client, source, fields)
    }
}

/// An untrusted proposal from the reader: which record of which source, and which declared
/// fields, the answer discloses. It carries no values; Bouncer reads them from the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub source: String,
    pub record: String,
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Proof {
    pub claim: Claim,
    pub owner: String,
    group: Option<String>,
}

/// A disclosure Bouncer verified by reading the owner's record from a declared source.
/// Only [`Permissions::verify`] creates one, and [`Disclosure::text`] is rendered from the
/// verified values alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disclosure {
    source: String,
    record: String,
    group: Option<String>,
    ends_at: Option<i64>,
    fields: Vec<String>,
    text: String,
    owner: String,
}

impl Disclosure {
    pub(crate) fn proof(&self) -> Proof {
        Proof {
            claim: Claim {
                source: self.source.clone(),
                record: self.record.clone(),
                fields: self.fields.clone(),
            },
            owner: self.owner.clone(),
            group: self.group.clone(),
        }
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn record(&self) -> &str {
        &self.record
    }

    pub fn group(&self) -> Option<&str> {
        self.group.as_deref()
    }

    pub fn fields(&self) -> &[String] {
        &self.fields
    }

    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Why a claim could not be verified. Every variant keeps the normal approval requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unverifiable {
    UnknownSource,
    UnknownField,
    NoFields,
    BadRecordId,
    NotOwner,
    BadValue,
    SourceUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Scope {
    Record { id: String },
    Group { id: String },
    Source,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Expiry {
    ScopeEnds,
    At { unix: i64 },
    UntilRevoked,
}

/// A standing rule: `client` may learn `fields` of the owner's records of `source` within
/// `scope` until `expiry`, without a consent prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub client: String,
    pub source: String,
    pub fields: BTreeSet<String>,
    pub scope: Scope,
    pub expiry: Expiry,
}

/// A rule the declared source can verify and static policy allows. Only
/// [`Permissions::eligible`] and [`Permissions::validate`] create one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidRule {
    rule: Rule,
    summary: String,
}

impl ValidRule {
    pub fn rule(&self) -> &Rule {
        &self.rule
    }

    /// What the owner allows, rendered from the validated rule.
    pub fn summary(&self) -> &str {
        &self.summary
    }
}

impl Borrow<Rule> for ValidRule {
    fn borrow(&self) -> &Rule {
        &self.rule
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "error", content = "detail")]
pub enum RuleError {
    UnknownClient,
    UnknownSource,
    UnknownField(String),
    NoFields,
    BadId,
    ScopeUnsupported,
    ExpiryUnsupported,
    ExpiryPast,
    PolicyForbids,
}

/// A rule frozen as one displayed choice of one approval revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Offer {
    pub id: String,
    pub approval_id: String,
    pub revision: i64,
    pub rule: ValidRule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grant {
    pub id: String,
    pub approval_id: String,
    pub rule: Rule,
    pub summary: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub ended_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmError {
    OfferNotFound,
    NotSelected,
    ClientMismatch,
    AlreadyGranted,
    SourceChanged,
    Invalid(RuleError),
}

const MAX_VALUE_CHARS: usize = 200;

/// Standing permissions: verifies disclosures against declared sources, validates rules,
/// freezes offers, creates grants from explicit confirmation, and matches later disclosures.
/// A covering grant only replaces a consent prompt; quota, mandatory review, and denials are
/// the caller's to enforce regardless.
pub struct Permissions {
    sources: BTreeMap<String, Source>,
    clients: BTreeSet<String>,
    pub(crate) store: Arc<Store>,
    pub(crate) feedback: FeedbackHistory,
    policy: Arc<dyn StandingPolicy>,
}

impl Permissions {
    pub fn new(
        config: &Config,
        store: Arc<Store>,
        secrets: Arc<Secrets>,
        policy: Arc<dyn StandingPolicy>,
    ) -> anyhow::Result<Self> {
        store
            .conn()
            .execute_batch(grants::SCHEMA)
            .context("failed to initialize standing permission tables")?;
        let sources = config
            .sources
            .iter()
            .flat_map(|s| &s.0)
            .map(|(name, cfg)| Ok((name.clone(), Source::new(cfg, config, secrets.clone())?)))
            .collect::<anyhow::Result<_>>()?;
        let mut feedback_path = config.database.clone();
        feedback_path.as_mut_os_string().push(".feedback");
        Ok(Self {
            sources,
            clients: config.clients.iter().map(|c| c.name.clone()).collect(),
            feedback: FeedbackHistory::open(&feedback_path)?,
            store,
            policy,
        })
    }

    pub(crate) fn source(&self, name: &str) -> Option<&SourceConfig> {
        self.sources.get(name).map(|s| &s.cfg)
    }

    pub(crate) fn offered_rule(
        &self,
        id: &str,
        approval: &str,
        revision: i64,
    ) -> anyhow::Result<Rule> {
        Ok(grants::offer(&self.store.conn(), id, approval, revision)?
            .context("missing permission offer")?
            .rule)
    }

    pub(crate) fn has_sources(&self) -> bool {
        !self.sources.is_empty()
    }

    pub(crate) fn requires_consent(&self, connector: &str) -> bool {
        self.sources.values().any(|s| s.cfg.connector == connector)
    }

    /// JSON schema for a [`Claim`]: one alternative per declared source, with its field names.
    /// The reader names the record to look up and the fields its answer states; it never
    /// supplies values.
    pub fn claim_schema(&self) -> Value {
        let mut alternatives: Vec<Value> = self
            .sources
            .iter()
            .map(|(name, source)| {
                let fields: Vec<&str> = source.cfg.fields.iter().map(|f| f.name.as_str()).collect();
                json!({
                    "type": "object",
                    "properties": {
                        "source": { "type": "string", "enum": [name] },
                        "record": {
                            "type": "string",
                            "description": format!("The {} ID from the question or a search result", source.cfg.record_label())
                        },
                        "fields": {
                            "type": "array",
                            "items": { "type": "string", "enum": fields },
                            "minItems": 1,
                            "uniqueItems": true
                        }
                    },
                    "required": ["source", "record", "fields"],
                    "additionalProperties": false
                })
            })
            .collect();
        if alternatives.len() == 1 {
            alternatives.remove(0)
        } else {
            json!({ "type": "object", "oneOf": alternatives })
        }
    }

    /// Reads the claimed record from its declared source and renders the disclosure from the
    /// verified values. Any failure keeps the normal approval requirement.
    pub async fn verify(&self, claim: &Claim) -> Result<Disclosure, Unverifiable> {
        let source = self
            .sources
            .get(&claim.source)
            .ok_or(Unverifiable::UnknownSource)?;
        if claim.fields.is_empty() {
            return Err(Unverifiable::NoFields);
        }
        if claim.fields.iter().any(|f| source.cfg.field(f).is_none()) {
            return Err(Unverifiable::UnknownField);
        }
        let doc = source.fetch(&claim.record).await?;
        let mut fields = Vec::new();
        let mut parts = Vec::new();
        for field in &source.cfg.fields {
            if !claim.fields.contains(&field.name) {
                continue;
            }
            let value = render_value(doc.pointer(&field.pointer))?;
            parts.push(format!("{}: {value}", field.label));
            fields.push(field.name.clone());
        }
        Ok(Disclosure {
            source: claim.source.clone(),
            record: claim.record.clone(),
            owner: source.fingerprint(&source.cfg.fields.iter().map(|f| f.name.clone()).collect()),
            group: source.group_of(&doc)?,
            ends_at: source.ends_of(&doc)?,
            fields,
            text: parts.join("; "),
        })
    }

    /// Every rule the source can verify for this disclosure, narrowest first, each covering
    /// exactly the disclosure's fields. Empty when the client or static policy rules out a
    /// standing grant.
    pub async fn eligible(&self, client: &str, disclosure: &Disclosure) -> Vec<ValidRule> {
        let Some(source) = self.sources.get(&disclosure.source) else {
            return Vec::new();
        };
        let now = now_unix();
        let mut candidates = Vec::new();
        match (&source.cfg.ends_at, disclosure.ends_at) {
            (None, _) => candidates.push((
                Scope::Record {
                    id: disclosure.record.clone(),
                },
                Expiry::UntilRevoked,
            )),
            (Some(_), Some(end)) if end > now => candidates.push((
                Scope::Record {
                    id: disclosure.record.clone(),
                },
                Expiry::ScopeEnds,
            )),
            _ => {}
        }
        if let Some(group) = &disclosure.group {
            let scope = Scope::Group { id: group.clone() };
            if source.cfg.group_records.is_none() {
                candidates.push((scope, Expiry::UntilRevoked));
            } else if source.group_end(group).await.is_ok_and(|end| end > now) {
                candidates.push((scope, Expiry::ScopeEnds));
            }
        }
        candidates.push((Scope::Source, Expiry::UntilRevoked));
        candidates
            .into_iter()
            .filter_map(|(scope, expiry)| {
                self.validate_at(
                    Rule {
                        client: client.to_string(),
                        source: disclosure.source.clone(),
                        fields: disclosure.fields.iter().cloned().collect(),
                        scope,
                        expiry,
                    },
                    now,
                )
                .ok()
            })
            .collect()
    }

    /// Validates a drafted rule, such as a custom edit, against the declared source and static
    /// policy. Never creates a grant.
    pub fn validate(&self, rule: Rule) -> Result<ValidRule, RuleError> {
        self.validate_at(rule, now_unix())
    }

    fn validate_at(&self, rule: Rule, now: i64) -> Result<ValidRule, RuleError> {
        if !self.clients.contains(&rule.client) {
            return Err(RuleError::UnknownClient);
        }
        let source = self
            .sources
            .get(&rule.source)
            .ok_or(RuleError::UnknownSource)?;
        if rule.fields.is_empty() {
            return Err(RuleError::NoFields);
        }
        if let Some(unknown) = rule.fields.iter().find(|f| source.cfg.field(f).is_none()) {
            return Err(RuleError::UnknownField(unknown.clone()));
        }
        match &rule.scope {
            Scope::Record { id } if !is_safe_id(id) => return Err(RuleError::BadId),
            Scope::Group { .. } if source.cfg.group.is_none() => {
                return Err(RuleError::ScopeUnsupported);
            }
            Scope::Group { id } if !is_safe_id(id) => return Err(RuleError::BadId),
            _ => {}
        }
        match (&rule.expiry, &rule.scope) {
            (Expiry::ScopeEnds, Scope::Record { .. }) if source.cfg.ends_at.is_some() => {}
            (Expiry::ScopeEnds, Scope::Group { .. }) if source.cfg.group_records.is_some() => {}
            (Expiry::ScopeEnds, _) => return Err(RuleError::ExpiryUnsupported),
            (Expiry::At { unix }, _) if *unix <= now => return Err(RuleError::ExpiryPast),
            _ => {}
        }
        if !self
            .policy
            .allows_standing(&rule.client, &rule.source, &rule.fields)
        {
            return Err(RuleError::PolicyForbids);
        }
        let summary = summarize(&source.cfg, &rule);
        Ok(ValidRule { rule, summary })
    }

    /// Freezes a validated rule as a choice displayed at `revision` of an approval.
    pub fn offer(
        &self,
        approval_id: &str,
        revision: i64,
        rule: &ValidRule,
    ) -> anyhow::Result<Offer> {
        let source = self
            .sources
            .get(&rule.rule.source)
            .context("offer for an unknown source")?;
        let conn = self.store.conn();
        let selection =
            grants::selection(&conn, approval_id)?.context("offer for an unknown approval")?;
        if selection.client != rule.rule.client {
            bail!("offer client does not match the approval");
        }
        let offer = Offer {
            id: Uuid::now_v7().to_string(),
            approval_id: approval_id.to_string(),
            revision,
            rule: rule.clone(),
        };
        grants::insert_offer(
            &conn,
            &offer.id,
            approval_id,
            revision,
            &rule.rule,
            &rule.summary,
            &source.fingerprint(&rule.rule.fields),
            now_unix(),
        )?;
        Ok(offer)
    }

    /// Creates a grant from the offer the owner explicitly selected. The approval must be
    /// approved at `revision` with `offer_id` as its selected choice, and the offer must have
    /// been made for that approval at or before `revision`. The rule is re-validated, and the
    /// source must still read the same way it did when the offer was made. The grant becomes
    /// usable only after `record` succeeds. `record` must not re-enter the request store.
    pub fn confirm(
        &self,
        approval_id: &str,
        revision: i64,
        offer_id: &str,
        record: impl FnOnce(&Rule) -> anyhow::Result<()>,
    ) -> anyhow::Result<Result<Grant, ConfirmError>> {
        let now = now_unix();
        let mut conn = self.store.conn();
        let tx = conn.transaction()?;
        let Some(offer) = grants::offer(&tx, offer_id, approval_id, revision)? else {
            return Ok(Err(ConfirmError::OfferNotFound));
        };
        let Some(selection) = grants::selection(&tx, approval_id)? else {
            return Ok(Err(ConfirmError::NotSelected));
        };
        if !selection.approved
            || selection.revision != revision
            || selection.selected_choice.as_deref() != Some(offer_id)
        {
            return Ok(Err(ConfirmError::NotSelected));
        }
        if selection.client != offer.rule.client {
            return Ok(Err(ConfirmError::ClientMismatch));
        }
        if grants::has_grant_for_approval(&tx, approval_id)? {
            return Ok(Err(ConfirmError::AlreadyGranted));
        }
        let valid = match self.validate_at(offer.rule, now) {
            Ok(valid) => valid,
            Err(err) => return Ok(Err(ConfirmError::Invalid(err))),
        };
        let fingerprint = self.sources[&valid.rule.source].fingerprint(&valid.rule.fields);
        if fingerprint != offer.fingerprint {
            return Ok(Err(ConfirmError::SourceChanged));
        }
        let grant = Grant {
            id: Uuid::now_v7().to_string(),
            approval_id: approval_id.to_string(),
            rule: valid.rule,
            summary: offer.summary,
            created_at: now,
            last_used_at: None,
            revoked_at: None,
            ended_at: None,
        };
        grants::insert_grant(&tx, &grant, offer_id, &fingerprint)?;
        record(&grant.rule)?;
        tx.commit()?;
        Ok(Ok(grant))
    }

    /// Returns the id of a current grant that covers this verified disclosure for `client`,
    /// recording its use. A grant covers it when its fields include every disclosed field,
    /// the record is within its scope, it is neither revoked nor expired, static policy still
    /// allows it, and the source still reads the way it did when the grant was made.
    pub async fn covering(
        &self,
        client: &str,
        disclosure: &Disclosure,
    ) -> anyhow::Result<Option<String>> {
        let Some(source) = self.sources.get(&disclosure.source) else {
            return Ok(None);
        };
        let candidates =
            grants::open_grants(&self.store.conn(), Some(client), Some(&disclosure.source))?;
        for stored in candidates {
            let rule = &stored.grant.rule;
            let in_scope = match &rule.scope {
                Scope::Record { id } => *id == disclosure.record,
                Scope::Group { id } => disclosure.group.as_ref() == Some(id),
                Scope::Source => true,
            };
            if !in_scope
                || !disclosure.fields.iter().all(|f| rule.fields.contains(f))
                || stored.fingerprint != source.fingerprint(&rule.fields)
                || !self
                    .policy
                    .allows_standing(client, &rule.source, &rule.fields)
            {
                continue;
            }
            let end = match (&rule.expiry, &rule.scope) {
                (Expiry::UntilRevoked, _) => None,
                (Expiry::At { unix }, _) => Some(*unix),
                (Expiry::ScopeEnds, Scope::Record { .. }) => match disclosure.ends_at {
                    Some(end) => Some(end),
                    None => continue,
                },
                (Expiry::ScopeEnds, Scope::Group { id }) => match source.group_end(id).await {
                    Ok(end) => Some(end),
                    Err(_) => continue,
                },
                (Expiry::ScopeEnds, Scope::Source) => continue,
            };
            let now = now_unix();
            if end.is_some_and(|end| end <= now) {
                if rule.expiry == Expiry::ScopeEnds {
                    grants::mark_ended(&self.store.conn(), &stored.grant.id, now)?;
                }
                continue;
            }
            if grants::mark_used(&self.store.conn(), &stored.grant.id, now)? {
                return Ok(Some(stored.grant.id));
            }
        }
        Ok(None)
    }

    /// Current grants: not revoked, not past a fixed expiry, and not observed ended.
    pub fn list(&self, client: Option<&str>) -> anyhow::Result<Vec<Grant>> {
        let now = now_unix();
        Ok(grants::open_grants(&self.store.conn(), client, None)?
            .into_iter()
            .map(|s| s.grant)
            .filter(|g| !matches!(g.rule.expiry, Expiry::At { unix } if unix <= now))
            .collect())
    }

    /// Revokes a grant and returns it, or `None` when it does not exist or was already revoked.
    pub fn revoke(&self, id: &str) -> anyhow::Result<Option<Grant>> {
        let conn = self.store.conn();
        let now = now_unix();
        if !grants::revoke(&conn, id, now)? {
            return Ok(None);
        }
        let grant = grants::grant(&conn, id)?
            .context("missing revoked grant")?
            .grant;
        self.feedback
            .end_permission(&grant.approval_id, PermissionEnd::Revoked, now)?;
        Ok(Some(grant))
    }
}

fn render_value(value: Option<&Value>) -> Result<String, Unverifiable> {
    match value {
        Some(Value::String(s))
            if !s.trim().is_empty()
                && s.chars().count() <= MAX_VALUE_CHARS
                && !s.chars().any(char::is_control) =>
        {
            Ok(s.clone())
        }
        Some(Value::Number(n)) => Ok(n.to_string()),
        Some(Value::Bool(b)) => Ok(if *b { "yes" } else { "no" }.to_string()),
        _ => Err(Unverifiable::BadValue),
    }
}

fn summarize(source: &SourceConfig, rule: &Rule) -> String {
    let labels: Vec<&str> = source
        .fields
        .iter()
        .filter(|f| rule.fields.contains(&f.name))
        .map(|f| f.label.as_str())
        .collect();
    let labels = match labels.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => labels.join(""),
    };
    let record = source.record_label();
    let group = source.group_label();
    let scope = match &rule.scope {
        Scope::Record { id } => format!("{record} {id}"),
        Scope::Group { id } => format!("every {record} in {group} {id}"),
        Scope::Source => format!("every {record}"),
    };
    let expiry = match (&rule.expiry, &rule.scope) {
        (Expiry::ScopeEnds, Scope::Group { .. }) => {
            format!("until the last {record} in the {group} ends")
        }
        (Expiry::ScopeEnds, _) => format!("until the {record} ends"),
        (Expiry::At { unix }, _) => OffsetDateTime::from_unix_timestamp(*unix)
            .ok()
            .and_then(|t| t.format(&Rfc3339).ok())
            .map_or_else(|| format!("until {unix}"), |t| format!("until {t}")),
        (Expiry::UntilRevoked, _) => "until you revoke access".to_string(),
    };
    format!("{} can check {labels} for {scope} {expiry}.", rule.client)
}
