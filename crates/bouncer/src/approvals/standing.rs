use super::{DENY, SEND_ONCE};
use crate::config::SolverConfig;
use crate::feedback::{self, Choice, HistoryScope, RecordedDecision};
use crate::model::ModelClient;
use crate::permissions::{Expiry, Permissions, Proof, Rule, Scope, ValidRule};
use crate::pipeline::Audit;
use crate::suggestions::{self, Request};
use anyhow::{Context, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A held release, as the person will see it.
pub struct Held<'a> {
    pub approval_id: &'a str,
    pub request_id: &'a str,
    pub client: &'a str,
    pub question: &'a str,
    pub answer: &'a str,
    pub purpose: Option<&'a str>,
    pub(crate) proof: Option<&'a Proof>,
    /// The approval revision any offer made now belongs to.
    pub revision: i64,
}

/// A detail the owner may tick explicitly in a custom edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Field {
    pub id: String,
    pub label: String,
}

/// A validated, frozen permission offer. `id` is the displayed choice ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remember {
    pub id: String,
    pub label: String,
    pub ends: String,
    pub effect: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offers {
    pub suggestions: Vec<Remember>,
    pub fields: Vec<Field>,
}

/// A custom edit typed by the owner. The text is used for one preview and never stored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub id: String,
    pub revision: i64,
    pub text: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub from: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Preview {
    Remember(Remember),
    SendOnce,
    Blocked { reason: String },
}

/// An explicit, valid decision on a release, after Bouncer applied it.
pub struct Decided<'a> {
    pub approval_id: &'a str,
    pub request_id: &'a str,
    pub custom: bool,
    pub client: &'a str,
    pub revision: i64,
    pub choice: &'a str,
    pub displayed: &'a [String],
    pub custom_from: Option<&'a str>,
    pub decided_at: i64,
}

/// Standing permissions as approvals sees them. `offers` freezes up to three suggestions
/// once per held release; `preview` turns one custom edit into a validated offer or a
/// reason it cannot be saved, and never grants; `decided` saves a selected offer and
/// records feedback.
#[async_trait]
pub trait Standing: Send + Sync {
    async fn offers(&self, held: &Held<'_>) -> anyhow::Result<Offers>;

    async fn preview(&self, held: &Held<'_>, edit: &Edit) -> anyhow::Result<Preview>;

    async fn decided(&self, decided: &Decided<'_>) -> anyhow::Result<()>;
}

pub(crate) struct StandingPermissions {
    pub permissions: Arc<Permissions>,
    pub model: Arc<dyn ModelClient>,
    pub solver: SolverConfig,
}

impl Proof {
    fn history_scope(&self, client: &str) -> HistoryScope {
        HistoryScope {
            client: client.to_string(),
            source: self.claim.source.clone(),
            owner: self.owner.clone(),
        }
    }
}

impl StandingPermissions {
    async fn eligible(&self, held: &Held<'_>, proof: &Proof) -> anyhow::Result<Vec<ValidRule>> {
        let disclosure = self
            .permissions
            .verify(&proof.claim)
            .await
            .ok()
            .context("record unavailable")?;
        ensure!(
            disclosure.proof() == *proof && disclosure.text() == held.answer,
            "record changed"
        );
        Ok(self.permissions.eligible(held.client, &disclosure).await)
    }

    fn freeze(&self, held: &Held<'_>, valid: &ValidRule) -> anyhow::Result<Remember> {
        let rule = valid.rule();
        let source = self
            .permissions
            .source(&rule.source)
            .context("unknown source")?;
        let record = source.record_label.as_deref().unwrap_or("record");
        let group = source.group_label.as_deref().unwrap_or("group");
        let label = match rule.scope {
            Scope::Record { .. } => format!("This {record}"),
            Scope::Group { .. } => format!("This {group}"),
            Scope::Source => format!("Every {record}"),
        };
        let ends = match rule.expiry {
            Expiry::ScopeEnds if matches!(rule.scope, Scope::Group { .. }) => {
                format!("When the {group} ends")
            }
            Expiry::ScopeEnds => format!("When the {record} ends"),
            Expiry::UntilRevoked => "Until revoked".to_string(),
            Expiry::At { unix } => OffsetDateTime::from_unix_timestamp(unix)?.format(&Rfc3339)?,
        };
        let offer = self
            .permissions
            .offer(held.approval_id, held.revision, valid)?;
        Ok(Remember {
            id: offer.id,
            label,
            ends,
            effect: valid.summary().to_string(),
        })
    }
}

impl From<&Rule> for feedback::Rule {
    fn from(rule: &Rule) -> Self {
        let duration = match rule.expiry {
            Expiry::ScopeEnds => "scope_ends",
            Expiry::At { .. } => "at",
            Expiry::UntilRevoked => "until_revoked",
        };
        Self {
            scope: suggestions::scope_kind(&rule.scope).to_string(),
            duration: duration.to_string(),
            fields: rule.fields.iter().cloned().collect(),
        }
    }
}

#[async_trait]
impl Standing for StandingPermissions {
    async fn offers(&self, held: &Held<'_>) -> anyhow::Result<Offers> {
        let Some(proof) = held.proof else {
            return Ok(Offers::default());
        };
        let eligible = self.eligible(held, proof).await?;
        if eligible.is_empty() {
            return Ok(Offers::default());
        }
        let source = self
            .permissions
            .source(&proof.claim.source)
            .context("unknown source")?;
        let fields = source
            .fields
            .iter()
            .map(|f| Field {
                id: f.name.clone(),
                label: f.label.clone(),
            })
            .collect();
        let session = self
            .permissions
            .feedback
            .session(&proof.history_scope(held.client), Default::default())?;
        let mut audit = Audit::new(held.request_id, held.client);
        let ranked = if session.has_decisions {
            suggestions::suggest(
                &self.solver,
                self.model.as_ref(),
                &session,
                Request {
                    client: held.client,
                    question: held.question,
                },
                eligible,
                &mut audit,
            )
            .await
        } else {
            audit.push("suggestions", "first_request", None, None);
            eligible
        };
        audit.persist(&self.permissions.store)?;
        let suggestions = ranked
            .iter()
            .map(|rule| self.freeze(held, rule))
            .collect::<anyhow::Result<_>>()?;
        Ok(Offers {
            suggestions,
            fields,
        })
    }

    async fn preview(&self, held: &Held<'_>, edit: &Edit) -> anyhow::Result<Preview> {
        let proof = held.proof.context("no verified record")?;
        let eligible = self.eligible(held, proof).await?;
        let mut audit = Audit::new(held.request_id, held.client);
        let draft = suggestions::edit(
            &self.solver,
            self.model.as_ref(),
            Request {
                client: held.client,
                question: held.question,
            },
            &eligible,
            &edit.fields.iter().cloned().collect(),
            &edit.text,
            |rule| self.permissions.validate(rule),
            &mut audit,
        )
        .await;
        audit.persist(&self.permissions.store)?;
        Ok(match draft {
            suggestions::Edit::Draft(rule) => Preview::Remember(self.freeze(held, &rule)?),
            suggestions::Edit::SendOnce => Preview::SendOnce,
            suggestions::Edit::Blocked(suggestions::Blocked::NotUnderstood) => Preview::Blocked { reason: "I couldn't match that edit to a permission. Try specifying the details, scope and duration.".to_string() },
            suggestions::Edit::Blocked(suggestions::Blocked::Rule(_)) => Preview::Blocked { reason: "Bouncer can't verify or allow that combination of details, scope and duration.".to_string() },
        })
    }

    async fn decided(&self, d: &Decided<'_>) -> anyhow::Result<()> {
        let request = self
            .permissions
            .store
            .get_request_for_client(d.request_id, d.client)?
            .context("missing request")?;
        let Some(proof) = request.proof else {
            ensure!(
                matches!(d.choice, SEND_ONCE | DENY),
                "unverified permission"
            );
            return Ok(());
        };
        let ids: Vec<_> = d
            .displayed
            .iter()
            .map(String::as_str)
            .filter(|id| !matches!(*id, SEND_ONCE | DENY) && !(d.custom && *id == d.choice))
            .collect();
        let shown = ids
            .iter()
            .map(|id| {
                let rule = self
                    .permissions
                    .offered_rule(id, d.approval_id, d.revision)?;
                Ok(feedback::Rule::from(&rule))
            })
            .collect::<anyhow::Result<_>>()?;
        let index = |id: &str| {
            ids.iter()
                .position(|&x| x == id)
                .context("option not shown")
        };
        let record = |choice| {
            self.permissions.feedback.record(&RecordedDecision {
                id: d.approval_id.to_string(),
                scope: proof.history_scope(d.client),
                decided_at: d.decided_at,
                resource: proof.claim.source,
                fields: proof.claim.fields,
                purpose: None,
                shown,
                choice,
            })
        };
        match d.choice {
            SEND_ONCE => record(Choice::SendOnce),
            DENY => record(Choice::Deny),
            id => {
                self.permissions
                    .confirm(d.approval_id, d.revision, id, |rule| {
                        record(if d.custom {
                            Choice::Custom {
                                from: d.custom_from.map(index).transpose()?,
                                rule: rule.into(),
                            }
                        } else {
                            Choice::Selected(index(id)?)
                        })
                    })?
                    .ok()
                    .context("permission no longer valid")?;
                Ok(())
            }
        }
    }
}
