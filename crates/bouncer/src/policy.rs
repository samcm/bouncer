use crate::config::{Config, Review};
use anyhow::{Context as _, bail};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;

const POLICY: &str = include_str!("policy.cedar");
const SCHEMA: &str = include_str!("policy.cedarschema");

/// What Bouncer may do with a candidate answer for its recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    Send,
    AskOwner,
    Withhold,
}

/// The known facts about one outgoing answer. `approved` means the owner consented to this
/// exact answer; `granted` means a current standing grant covers this disclosure.
#[derive(Debug, Clone, Copy)]
pub struct Disclosure<'a> {
    pub client: &'a str,
    pub recipient: &'a str,
    pub text: &'a str,
    pub flagged: bool,
    pub approved: bool,
    pub granted: bool,
}

/// Bouncer's built-in static policy, evaluated with Cedar over facts from the owner's config.
/// Every evaluation error denies.
pub struct Policy {
    policies: PolicySet,
    schema: Schema,
    reviews: BTreeMap<String, Review>,
    max_chars: i64,
}

impl Policy {
    pub fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let (schema, _) =
            Schema::from_cedarschema_str(SCHEMA).context("built-in Cedar schema is invalid")?;
        let policies = PolicySet::from_str(POLICY).context("built-in Cedar policy is invalid")?;
        let validation = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
        if !validation.validation_passed() {
            bail!("built-in Cedar policy does not match its schema");
        }
        Ok(Self {
            policies,
            schema,
            reviews: cfg
                .permissions
                .iter()
                .map(|(name, p)| (name.clone(), p.review))
                .collect(),
            max_chars: i64::try_from(cfg.limits.answer_chars).unwrap_or(i64::MAX),
        })
    }

    pub fn may_ask(&self, client: &str) -> bool {
        self.allowed(
            client,
            "ask",
            Entity::new_no_attrs(uid("Agent", "reader"), HashSet::new()),
            [],
        )
    }

    pub fn release(&self, d: &Disclosure<'_>) -> Release {
        let chars = i64::try_from(d.text.chars().count()).unwrap_or(i64::MAX);
        let answer = || {
            Entity::new(
                uid("Answer", "candidate"),
                HashMap::from([
                    (
                        "recipient".to_string(),
                        RestrictedExpression::new_entity_uid(uid("Client", d.recipient)),
                    ),
                    ("chars".to_string(), RestrictedExpression::new_long(chars)),
                    (
                        "flagged".to_string(),
                        RestrictedExpression::new_bool(d.flagged),
                    ),
                ]),
                HashSet::new(),
            )
            .ok()
        };
        let context = || {
            [
                ("approved", RestrictedExpression::new_bool(d.approved)),
                ("granted", RestrictedExpression::new_bool(d.granted)),
                ("maxChars", RestrictedExpression::new_long(self.max_chars)),
            ]
        };
        let decide = |action| {
            answer().is_some_and(|answer| self.allowed(d.client, action, answer, context()))
        };
        if decide("receive") {
            Release::Send
        } else if decide("requestConsent") {
            Release::AskOwner
        } else {
            Release::Withhold
        }
    }

    /// Whether `client` may hold or use a standing grant for `fields` of `source`.
    pub fn allows_standing(&self, client: &str, source: &str, fields: &BTreeSet<String>) -> bool {
        let fields = i64::try_from(fields.len()).unwrap_or(i64::MAX);
        self.allowed(
            client,
            "holdStanding",
            Entity::new_no_attrs(uid("Source", source), HashSet::new()),
            [("fields", RestrictedExpression::new_long(fields))],
        )
    }

    fn allowed<const N: usize>(
        &self,
        client: &str,
        action: &str,
        resource: Entity,
        context: [(&str, RestrictedExpression); N],
    ) -> bool {
        self.evaluate(client, action, resource, context)
            .unwrap_or_else(|err| {
                tracing::error!(action, error = %err, "policy evaluation failed closed");
                false
            })
    }

    fn evaluate<const N: usize>(
        &self,
        client: &str,
        action: &str,
        resource: Entity,
        context: [(&str, RestrictedExpression); N],
    ) -> anyhow::Result<bool> {
        let review = self.reviews.get(client);
        let principal = Entity::new(
            uid("Client", client),
            HashMap::from([
                (
                    "enabled".to_string(),
                    RestrictedExpression::new_bool(review.is_some()),
                ),
                (
                    "review".to_string(),
                    RestrictedExpression::new_string(
                        review
                            .copied()
                            .unwrap_or(Review::Always)
                            .as_str()
                            .to_string(),
                    ),
                ),
            ]),
            HashSet::new(),
        )?;
        let context = Context::from_pairs(context.into_iter().map(|(k, v)| (k.to_string(), v)))?;
        let request = Request::new(
            principal.uid(),
            uid("Action", action),
            resource.uid(),
            context,
            Some(&self.schema),
        )?;
        let entities = Entities::from_entities([principal, resource], Some(&self.schema))?;
        let response = Authorizer::new().is_authorized(&request, &self.policies, &entities);
        if let Some(err) = response.diagnostics().errors().next() {
            bail!("{err}");
        }
        Ok(response.decision() == Decision::Allow)
    }
}

fn uid(kind: &str, id: &str) -> EntityUid {
    EntityUid::from_type_name_and_id(
        EntityTypeName::from_str(kind).expect("built-in Cedar entity type"),
        EntityId::new(id),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        let cfg = Config::from_yaml(
            r#"
listen: 127.0.0.1:0
database: ./unused.db
models:
  local:
    base_url: http://127.0.0.1:9/v1
    model: m
clients:
  - name: flagged
    api_key_sha256: "0000000000000000000000000000000000000000000000000000000000000001"
  - name: always
    api_key_sha256: "0000000000000000000000000000000000000000000000000000000000000002"
  - name: covered
    api_key_sha256: "2d3c822d9399e7ac0eac840fa8567eb0d7a376e8235d38c96529f1c40e647697"
  - name: unlisted
    api_key_sha256: "0000000000000000000000000000000000000000000000000000000000000004"
permissions:
  flagged: {questions: 5/24h, review: flagged}
  always: {questions: 5/24h, review: always}
  covered: {questions: 5/24h, review: ask_unless_covered}
limits:
  answer_chars: 10
"#,
        )
        .unwrap();
        Policy::from_config(&cfg).unwrap()
    }

    fn release(policy: &Policy, client: &str, text: &str, facts: (bool, bool, bool)) -> Release {
        let (flagged, approved, granted) = facts;
        policy.release(&Disclosure {
            client,
            recipient: client,
            text,
            flagged,
            approved,
            granted,
        })
    }

    #[test]
    fn standing_grants_need_flagged_review_and_fields() {
        let p = policy();
        let fields = BTreeSet::from(["arrival_terminal".to_string()]);
        for client in ["flagged", "covered"] {
            assert!(p.allows_standing(client, "flights", &fields), "{client}");
            assert!(
                !p.allows_standing(client, "flights", &BTreeSet::new()),
                "{client}"
            );
        }
        for client in ["always", "unlisted", "nobody"] {
            assert!(!p.allows_standing(client, "flights", &fields), "{client}");
        }
    }

    #[test]
    fn hard_limits_override_consent_and_grants() {
        let p = policy();
        assert!(p.may_ask("flagged") && !p.may_ask("unlisted"));
        let approved_and_granted = (true, true, true);
        assert_eq!(
            release(&p, "flagged", "", approved_and_granted),
            Release::Withhold
        );
        for client in ["flagged", "always", "covered"] {
            assert_eq!(
                release(&p, client, "eleven char", approved_and_granted),
                Release::Withhold,
                "{client}"
            );
        }
        assert_eq!(
            release(&p, "unlisted", "ok", approved_and_granted),
            Release::Withhold
        );
        assert_eq!(
            p.release(&Disclosure {
                client: "flagged",
                recipient: "always",
                text: "ok",
                flagged: false,
                approved: true,
                granted: true,
            }),
            Release::Withhold
        );
    }

    #[test]
    fn only_a_grant_or_the_owner_releases_under_ask_unless_covered() {
        let p = policy();
        for (facts, release_as) in [
            ((false, false, false), Release::AskOwner),
            ((true, false, false), Release::AskOwner),
            ((false, false, true), Release::Send),
            ((true, false, true), Release::Send),
            ((true, true, false), Release::Send),
        ] {
            assert_eq!(release(&p, "covered", "ok", facts), release_as, "{facts:?}");
        }
        assert_eq!(
            release(&p, "flagged", "ok", (false, false, false)),
            Release::Send
        );
    }

    #[test]
    fn grants_replace_only_the_consent_prompt_of_flagged_review() {
        let p = policy();
        assert_eq!(
            release(&p, "flagged", "ok", (true, false, true)),
            Release::Send
        );
        assert_eq!(
            release(&p, "always", "ok", (true, false, true)),
            Release::AskOwner
        );
        assert_eq!(
            release(&p, "always", "ok", (true, true, false)),
            Release::Send
        );
    }
}
