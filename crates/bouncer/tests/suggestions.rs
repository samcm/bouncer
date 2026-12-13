use async_trait::async_trait;
use bouncer::config::{ItemPrescreenAction, SolverConfig};
use bouncer::feedback::{FeedbackHistory, FeedbackSession, HistoryScope, QueryLimits};
use bouncer::model::{
    AssistantTurn, ChatMessage, Classification, ModelClient, SolverAnswer, ToolCall, ToolSpec,
};
use bouncer::permissions::{Expiry, Rule, RuleError, Scope};
use bouncer::pipeline::Audit;
use bouncer::suggestions::{Blocked, Edit, Request, edit, suggest};
use serde_json::json;
use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;

struct ScriptedModel {
    turns: Mutex<VecDeque<Vec<(&'static str, String)>>>,
    seen: Mutex<Vec<(Vec<ChatMessage>, Vec<String>)>>,
}

impl ScriptedModel {
    fn new(turns: Vec<Vec<(&'static str, String)>>) -> Self {
        Self {
            turns: Mutex::new(turns.into()),
            seen: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<(Vec<ChatMessage>, Vec<String>)> {
        self.seen.lock().unwrap().clone()
    }

    fn tool_results(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.last()
            .map(|(messages, _)| {
                messages
                    .iter()
                    .filter_map(|m| match m {
                        ChatMessage::Tool { content, .. } => Some(content.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[async_trait]
impl ModelClient for ScriptedModel {
    async fn classify(&self, _: &str, _: &str, _: &str) -> anyhow::Result<Classification> {
        anyhow::bail!("not used")
    }

    async fn chat(
        &self,
        _model_name: &str,
        messages: &[ChatMessage],
        tools: &[ToolSpec],
    ) -> anyhow::Result<AssistantTurn> {
        self.seen.lock().unwrap().push((
            messages.to_vec(),
            tools.iter().map(|t| t.name.clone()).collect(),
        ));
        let Some(calls) = self.turns.lock().unwrap().pop_front() else {
            anyhow::bail!("script exhausted");
        };
        Ok(AssistantTurn {
            content: calls.is_empty().then(|| "thinking".to_string()),
            tool_calls: calls
                .into_iter()
                .enumerate()
                .map(|(i, (name, arguments))| ToolCall {
                    id: format!("call_{i}"),
                    name: name.to_string(),
                    arguments,
                })
                .collect(),
        })
    }

    async fn answer(&self, _: &str, _: &[ChatMessage]) -> anyhow::Result<SolverAnswer> {
        anyhow::bail!("not used")
    }

    async fn review(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> anyhow::Result<bouncer::model::RelevanceVerdict> {
        anyhow::bail!("not used")
    }
}

fn cfg(max_tool_calls: usize, max_turns: usize) -> SolverConfig {
    SolverConfig {
        model: "local".to_string(),
        instructions: Some("Ask before revealing where I'll be.".to_string()),
        max_tool_calls,
        max_turns,
        timeout_secs: 30,
        item_prescreen_threshold: 1,
        on_item_prescreen_hit: ItemPrescreenAction::Quarantine,
    }
}

fn rule(scope: Scope, expiry: Expiry) -> Rule {
    Rule {
        client: "instinct".to_string(),
        source: "flights".to_string(),
        fields: ["arrival_terminal", "arrival_time"]
            .map(String::from)
            .into(),
        scope,
        expiry,
    }
}

fn eligible() -> Vec<Rule> {
    vec![
        rule(
            Scope::Record {
                id: "QF1".to_string(),
            },
            Expiry::ScopeEnds,
        ),
        rule(
            Scope::Group {
                id: "trip-7".to_string(),
            },
            Expiry::ScopeEnds,
        ),
        rule(Scope::Source, Expiry::UntilRevoked),
        rule(
            Scope::Source,
            Expiry::At {
                unix: 1_900_000_000,
            },
        ),
    ]
}

fn session(dir: &TempDir) -> FeedbackSession {
    FeedbackHistory::open(&dir.path().join("feedback.sqlite"))
        .unwrap()
        .session(
            &HistoryScope {
                owner: "owner".into(),
                client: "instinct".into(),
                source: "flights".into(),
            },
            QueryLimits::default(),
        )
        .unwrap()
}

const REQUEST: Request<'static> = Request {
    client: "instinct",
    question: "What time do you land and at which terminal?",
};

fn offer(options: &str) -> (&'static str, String) {
    ("offer_permissions", format!(r#"{{"options":{options}}}"#))
}

fn draft(json: &str) -> (&'static str, String) {
    ("draft_permission", json.to_string())
}

const HISTORY_SQL: &str =
    "SELECT o.scope, d.choice FROM options o JOIN decisions d ON d.id = o.decision_id";

#[tokio::test]
async fn suggest_returns_ranked_picks_from_eligible_after_querying_history() {
    let dir = TempDir::new().unwrap();
    let feedback = session(&dir);
    let model = ScriptedModel::new(vec![
        vec![("query_feedback", json!({ "sql": HISTORY_SQL }).to_string())],
        vec![offer("[3, 1]")],
    ]);
    let mut audit = Audit::new("req", "instinct");

    let picks = suggest(
        &cfg(4, 6),
        &model,
        &feedback,
        REQUEST,
        eligible(),
        &mut audit,
    )
    .await;

    assert_eq!(picks, vec![eligible()[2].clone(), eligible()[0].clone()]);
    let calls = model.calls();
    assert_eq!(calls[0].1, ["offer_permissions", "query_feedback"]);
    let ChatMessage::System(system) = &calls[0].0[0] else {
        panic!("first message is not the system prompt");
    };
    assert!(system.ends_with("Ask before revealing where I'll be."));
    let ChatMessage::User(options) = &calls[0].0[1] else {
        panic!("second message is not the request");
    };
    assert!(
        options
            .contains("1. scope=record duration=scope_ends fields=arrival_terminal,arrival_time")
    );
    assert!(options.contains("4. scope=source duration=at until=2030-03-17T17:46:40Z"));
    assert!(!options.contains("QF1") && !options.contains("trip-7"));
    assert_eq!(model.tool_results(), [feedback.query(HISTORY_SQL).unwrap()]);
}

#[tokio::test]
async fn suggest_rejects_invalid_picks_and_dedupes_before_accepting() {
    let dir = TempDir::new().unwrap();
    let model = ScriptedModel::new(vec![
        vec![offer("[5]")],
        vec![offer("[1, 2, 3, 4]")],
        vec![offer("[2, 2]")],
    ]);

    let picks = suggest(
        &cfg(4, 6),
        &model,
        &session(&dir),
        REQUEST,
        eligible(),
        &mut Audit::new("req", "instinct"),
    )
    .await;

    assert_eq!(picks, vec![eligible()[1].clone()]);
    assert_eq!(
        model.tool_results(),
        [
            "error: option 5 does not exist",
            "error: offer at most 3 options"
        ]
    );
}

#[tokio::test]
async fn suggest_offers_nothing_when_the_model_never_submits() {
    let dir = TempDir::new().unwrap();
    let feedback = session(&dir);

    let prose = ScriptedModel::new(vec![vec![], vec![], vec![offer("[1]")]]);
    let picks = suggest(
        &cfg(4, 2),
        &prose,
        &feedback,
        REQUEST,
        eligible(),
        &mut Audit::new("req", "instinct"),
    )
    .await;
    assert!(picks.is_empty());

    let failing = ScriptedModel::new(vec![vec![offer("[9]")]]);
    let picks = suggest(
        &cfg(4, 6),
        &failing,
        &feedback,
        REQUEST,
        eligible(),
        &mut Audit::new("req", "instinct"),
    )
    .await;
    assert!(picks.is_empty());

    let untouched = ScriptedModel::new(vec![]);
    let picks = suggest(
        &cfg(4, 6),
        &untouched,
        &feedback,
        REQUEST,
        Vec::<Rule>::new(),
        &mut Audit::new("req", "instinct"),
    )
    .await;
    assert!(picks.is_empty());
    assert!(untouched.calls().is_empty());
}

#[tokio::test]
async fn suggest_withdraws_query_feedback_once_its_budget_is_spent() {
    let dir = TempDir::new().unwrap();
    let query = ("query_feedback", r#"{"sql":"SELECT 1"}"#.to_string());
    let model = ScriptedModel::new(vec![vec![query.clone()], vec![query], vec![offer("[]")]]);

    let picks = suggest(
        &cfg(1, 6),
        &model,
        &session(&dir),
        REQUEST,
        eligible(),
        &mut Audit::new("req", "instinct"),
    )
    .await;

    assert!(picks.is_empty());
    let calls = model.calls();
    assert_eq!(calls[0].1, ["offer_permissions", "query_feedback"]);
    assert_eq!(calls[1].1, ["offer_permissions"]);
    assert_eq!(model.tool_results()[1], "error: budget_exhausted");
}

#[tokio::test]
async fn edit_drafts_from_eligible_scope_and_returns_the_validated_rule() {
    let model = ScriptedModel::new(vec![vec![draft(
        r#"{"kind":"rule","scope":"group","expiry":"days","days":30,"fields":["arrival_terminal"]}"#,
    )]]);
    let before = bouncer::store::now_unix();

    let result = edit(
        &cfg(4, 6),
        &model,
        REQUEST,
        &eligible(),
        &BTreeSet::new(),
        "Just the arrival terminal on this trip for 30 days",
        |rule: Rule| Ok::<_, RuleError>(rule),
        &mut Audit::new("req", "instinct"),
    )
    .await;

    let Edit::Draft(rule) = result else {
        panic!("expected a draft, got {result:?}");
    };
    assert_eq!(rule.client, "instinct");
    assert_eq!(rule.source, "flights");
    assert_eq!(
        rule.scope,
        Scope::Group {
            id: "trip-7".to_string()
        }
    );
    assert_eq!(
        rule.fields,
        BTreeSet::from(["arrival_terminal".to_string()])
    );
    let Expiry::At { unix } = rule.expiry else {
        panic!("expected a fixed expiry, got {:?}", rule.expiry);
    };
    let thirty_days = 30 * 86_400;
    assert!((before + thirty_days..=bouncer::store::now_unix() + thirty_days).contains(&unix));
}

#[tokio::test]
async fn edit_adds_new_fields_only_when_the_owner_selected_them() {
    let departure = r#"{"kind":"rule","scope":"record","expiry":"scope_ends","fields":["arrival_terminal","departure_terminal"]}"#;

    let unselected = ScriptedModel::new(vec![
        vec![draft(departure)],
        vec![draft(
            r#"{"kind":"rule","scope":"record","expiry":"scope_ends","fields":["arrival_terminal"]}"#,
        )],
    ]);
    let result = edit(
        &cfg(4, 6),
        &unselected,
        REQUEST,
        &eligible(),
        &BTreeSet::new(),
        "All my terminal updates for this flight",
        |rule: Rule| Ok::<_, RuleError>(rule.fields),
        &mut Audit::new("req", "instinct"),
    )
    .await;
    assert_eq!(
        result,
        Edit::Draft(BTreeSet::from(["arrival_terminal".to_string()]))
    );
    assert_eq!(
        unselected.tool_results(),
        [r#"error: field "departure_terminal" is not listed"#]
    );

    let selected = ScriptedModel::new(vec![vec![draft(departure)]]);
    let result = edit(
        &cfg(4, 6),
        &selected,
        REQUEST,
        &eligible(),
        &BTreeSet::from(["departure_terminal".to_string()]),
        "All my terminal updates for this flight",
        |rule: Rule| Ok::<_, RuleError>(rule.fields),
        &mut Audit::new("req", "instinct"),
    )
    .await;
    assert_eq!(
        result,
        Edit::Draft(BTreeSet::from([
            "arrival_terminal".to_string(),
            "departure_terminal".to_string()
        ]))
    );
}

#[tokio::test]
async fn edit_blocks_or_sends_once_without_saving_anything_it_cannot_verify() {
    let validated = AtomicUsize::new(0);
    let record_only = &eligible()[..1];
    let cases: [(&[Rule], &str, Edit<()>); 5] = [
        (
            &eligible(),
            r#"{"kind":"rule","scope":"unsupported","expiry":"days","days":30,"fields":["arrival_terminal"]}"#,
            Edit::Blocked(Blocked::Rule(RuleError::ScopeUnsupported)),
        ),
        (
            &eligible(),
            r#"{"kind":"rule","scope":"record","expiry":"unsupported","fields":["arrival_terminal"]}"#,
            Edit::Blocked(Blocked::Rule(RuleError::ExpiryUnsupported)),
        ),
        (&eligible(), r#"{"kind":"send_once"}"#, Edit::SendOnce),
        (
            record_only,
            r#"{"kind":"rule","scope":"group","expiry":"scope_ends","fields":["arrival_terminal"]}"#,
            Edit::Blocked(Blocked::NotUnderstood),
        ),
        (
            &eligible(),
            r#"{"kind":"rule","scope":"source","expiry":"until_revoked","fields":["arrival_terminal"]}"#,
            Edit::Blocked(Blocked::Rule(RuleError::PolicyForbids)),
        ),
    ];

    for (rules, output, expected) in cases {
        let model = ScriptedModel::new(vec![vec![draft(output)]]);
        let result = edit(
            &cfg(4, 6),
            &model,
            REQUEST,
            rules,
            &BTreeSet::new(),
            "Just arrival terminals on my work flights for 30 days",
            |_rule: Rule| {
                validated.fetch_add(1, Ordering::SeqCst);
                Err(RuleError::PolicyForbids)
            },
            &mut Audit::new("req", "instinct"),
        )
        .await;
        assert_eq!(result, expected, "model output {output}");
    }
    assert_eq!(validated.load(Ordering::SeqCst), 1);
}
