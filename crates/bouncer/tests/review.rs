mod common;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use bouncer::config::Config;
use bouncer::model::{ModelClient, OpenAiModelClient};
use bouncer::secrets::Secrets;
use bouncer::server::{AppState, AskResponse, router};
use bouncer::store::{RequestStatus, Store};
use common::*;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const QUESTION: &str = "What time is my dentist appointment?";
const NOTE: &str = "Dentist appointment Tuesday 3pm with Dr Kim at 12 Smith St";
const QUOTE: &str = "Dentist appointment Tuesday 3pm";

#[derive(Default)]
struct FakeModel {
    answers: VecDeque<String>,
    reviews: VecDeque<String>,
    requests: Vec<Value>,
}

type Shared = Arc<Mutex<FakeModel>>;

async fn completions(State(fake): State<Shared>, Json(body): Json<Value>) -> Json<Value> {
    let mut fake = fake.lock().unwrap();
    fake.requests.push(body.clone());
    let system = body["messages"][0]["content"].as_str().unwrap_or_default();
    let canary = system.find("CANARY-").map_or("", |at| &system[at..at + 23]);
    let message = match body["response_format"]["json_schema"]["name"].as_str() {
        Some("bouncer_answer") => {
            let scripted = fake.answers.pop_front().unwrap_or_default();
            json!({ "content": scripted.replace("{canary}", canary) })
        }
        Some("bouncer_review") => json!({ "content": fake.reviews.pop_front() }),
        Some(_) => json!({ "content": r#"{"verdict":"allow","reason":"fake"}"# }),
        None if role_count(&body, "tool") > 0 => json!({ "content": "done" }),
        None => json!({
            "content": null,
            "tool_calls": [{
                "id": "call_0",
                "type": "function",
                "function": { "name": "notes__request", "arguments": r#"{"path":"/notes/1"}"# }
            }]
        }),
    };
    Json(json!({ "choices": [{ "message": message }] }))
}

fn role_count(body: &Value, role: &str) -> usize {
    body["messages"]
        .as_array()
        .map_or(0, |m| m.iter().filter(|m| m["role"] == role).count())
}

struct Run {
    resp: AskResponse,
    requests: Vec<Value>,
    stages: Vec<(String, String)>,
    _dir: TempDir,
}

impl Run {
    fn of_kind(&self, kind: &str) -> Vec<&Value> {
        self.requests
            .iter()
            .filter(|r| r["response_format"]["json_schema"]["name"] == kind)
            .collect()
    }

    fn reviewed_replies(&self) -> Vec<String> {
        self.of_kind("bouncer_review")
            .iter()
            .map(|r| user_json(r)["reply"].as_str().unwrap().to_string())
            .collect()
    }
}

fn user_json(request: &Value) -> Value {
    serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap()
}

fn answer(answer: &str, quotes: &[&str]) -> String {
    json!({ "answer": answer, "quotes": quotes }).to_string()
}

fn verdict(v: &str) -> String {
    json!({ "verdict": v }).to_string()
}

async fn ask_with(answers: &[String], reviews: &[String]) -> Run {
    let fake = Shared::new(Mutex::new(FakeModel {
        answers: answers.iter().cloned().collect(),
        reviews: reviews.iter().cloned().collect(),
        requests: Vec::new(),
    }));
    let base = spawn_server(
        Router::new()
            .route("/v1/chat/completions", post(completions))
            .route("/api/notes/1", get(|| async { NOTE }))
            .with_state(fake.clone()),
    )
    .await;

    let dir = TempDir::new().unwrap();
    let yaml = format!(
        r#"
listen: 127.0.0.1:0
database: {db}
models:
  local:
    base_url: {base}/v1
    model: test-model
    reasoning_effort: xhigh
clients:
  - name: client_a
    api_key_sha256: "{key}"
permissions:
  client_a: {{ questions: 20/1h }}
connectors:
  - type: http
    name: notes
    base_url: {base}/api
    allowed_paths: [/notes/*]
limits:
  answer_chars: 300
"#,
        db = dir.path().join("bouncer.db").display(),
        key = sha256_hex(KEY_A),
    );
    let config = Config::from_yaml(&yaml).unwrap();
    let store = Arc::new(Store::open(&config.database).unwrap());
    let secrets = Arc::new(Secrets::new(None, config.credential_brokers.clone()));
    let model = OpenAiModelClient::new(config.models.clone(), secrets.clone()).unwrap();
    let state = Arc::new(
        AppState::new(
            config,
            store,
            secrets,
            Arc::new(model) as Arc<dyn ModelClient>,
        )
        .unwrap(),
    );

    let (_, resp) = ask(&router(state.clone()), KEY_A, QUESTION).await;
    let requests = fake.lock().unwrap().requests.clone();
    assert!(
        requests
            .iter()
            .all(|call| call["reasoning_effort"] == "xhigh")
    );
    Run {
        stages: state.store.audit_stages(&resp.id).unwrap(),
        resp,
        requests,
        _dir: dir,
    }
}

#[tokio::test]
async fn the_reviewer_sees_only_the_question_and_the_exact_outgoing_reply() {
    let run = ask_with(
        &[answer(
            "Tuesday at 3pm, booking token ghp_1234567890abcdefghij123456",
            &[QUOTE],
        )],
        &[verdict("minimal")],
    )
    .await;

    assert_eq!(run.resp.status, RequestStatus::Answered, "{:?}", run.resp);
    let released = run.resp.answer.as_deref().unwrap();
    assert_eq!(released, "Tuesday at 3pm, booking token [secret]");

    let reviews = run.of_kind("bouncer_review");
    assert_eq!(reviews.len(), 1);
    let review = reviews[0];
    assert!(review.get("tools").is_none());
    assert_eq!(review["messages"].as_array().unwrap().len(), 2);
    assert_eq!(
        user_json(review),
        json!({ "question": QUESTION, "reply": released })
    );
    let wire = review.to_string();
    for private in [QUOTE, "Dr Kim", "CANARY-", "ghp_"] {
        assert!(!wire.contains(private), "reviewer saw {private}: {wire}");
    }
}

#[tokio::test]
async fn an_oversharing_reply_gets_one_fresh_tool_free_repair_that_is_checked_again() {
    let run = ask_with(
        &[
            answer("Tuesday at 3pm with Dr Kim", &[QUOTE]),
            answer(
                "Tuesday at 3pm, token ghp_1234567890abcdefghij123456",
                &[QUOTE],
            ),
        ],
        &[verdict("overshares"), verdict("minimal")],
    )
    .await;

    assert_eq!(run.resp.status, RequestStatus::Answered, "{:?}", run.resp);
    assert_eq!(
        run.resp.answer.as_deref(),
        Some("Tuesday at 3pm, token [secret]")
    );
    assert_eq!(
        run.reviewed_replies(),
        [
            "Tuesday at 3pm with Dr Kim",
            "Tuesday at 3pm, token [secret]"
        ]
    );

    let repair = run.of_kind("bouncer_answer")[1];
    assert!(repair.get("tools").is_none());
    assert_eq!(repair["messages"][0]["role"], "system");
    assert_eq!(repair["messages"].as_array().unwrap().len(), 2);
    assert_eq!(
        user_json(repair),
        json!({ "question": QUESTION, "reply": "Tuesday at 3pm with Dr Kim", "quotes": [QUOTE] })
    );
    assert!(!repair.to_string().contains("Smith St"));
    let lookups = run
        .requests
        .iter()
        .filter(|r| r.get("tools").is_some())
        .count();
    assert_eq!(lookups, 2, "the repair triggered another lookup turn");

    let review_outcomes: Vec<&str> = run
        .stages
        .iter()
        .filter(|(stage, _)| stage == "output_review" || stage == "repair")
        .map(|(_, outcome)| outcome.as_str())
        .collect();
    assert_eq!(review_outcomes, ["overshares", "ok", "minimal"]);
    assert_eq!(
        run.stages
            .iter()
            .filter(|(stage, _)| stage == "output_quote_verify")
            .count(),
        2
    );
}

#[tokio::test]
async fn release_fails_closed_on_any_unresolved_review() {
    let overshare = answer("Tuesday at 3pm with Dr Kim", &[QUOTE]);
    let cases = [
        (
            vec![
                overshare.clone(),
                answer("Tuesday at 3pm, Dr Kim", &[QUOTE]),
            ],
            vec![verdict("overshares"), verdict("overshares")],
            "review_overshare",
            2,
        ),
        (
            vec![overshare.clone()],
            vec![verdict("uncertain")],
            "review_uncertain",
            1,
        ),
        (
            vec![overshare.clone()],
            vec![verdict("allow")],
            "review_error",
            1,
        ),
        (
            vec![overshare.clone()],
            vec![json!({ "verdict": "minimal", "reason": "fine" }).to_string()],
            "review_error",
            1,
        ),
        (
            vec![overshare.clone()],
            vec!["minimal".to_string()],
            "review_error",
            1,
        ),
        (vec![overshare.clone()], vec![], "review_error", 1),
        (
            vec![
                overshare.clone(),
                answer("Tuesday at 3pm", &["Kim's address is 12 Smith St"]),
            ],
            vec![verdict("overshares"), verdict("minimal")],
            "quote_verify_failed",
            1,
        ),
        (
            vec![overshare.clone(), answer("Tuesday {canary}", &[QUOTE])],
            vec![verdict("overshares"), verdict("minimal")],
            "canary_leak",
            1,
        ),
        (
            vec![
                overshare.clone(),
                json!({ "answer": "Tuesday", "quotes": [], "note": "x" }).to_string(),
            ],
            vec![verdict("overshares")],
            "repair_error",
            1,
        ),
    ];

    for (answers, reviews, reason, review_calls) in cases {
        let run = ask_with(&answers, &reviews).await;
        assert_eq!(run.resp.status, RequestStatus::Denied, "{reason}");
        assert_eq!(run.resp.reason.as_deref(), Some(reason));
        assert_eq!(run.resp.answer.as_deref(), Some("Dunno"), "{reason}");
        assert_eq!(
            run.of_kind("bouncer_review").len(),
            review_calls,
            "{reason}"
        );
        assert!(
            run.of_kind("bouncer_answer").len() <= 2,
            "{reason}: more than one repair"
        );
    }
}
