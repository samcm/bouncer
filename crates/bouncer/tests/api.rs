use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use bouncer::config::Config;
use bouncer::model::{Classification, ClassifierVerdict, ModelClient, SolverDraft};
use bouncer::server::{AppState, AskResponse, router};
use bouncer::store::{RequestStatus, Store};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tempfile::NamedTempFile;
use tower::ServiceExt;

struct StubModel {
    input_verdict: ClassifierVerdict,
    output_verdict: ClassifierVerdict,
    solver_answer: String,
    leak_canary: bool,
}

#[async_trait]
impl ModelClient for StubModel {
    async fn classify(
        &self,
        _model_name: &str,
        _system_prompt: &str,
        user_payload: &str,
    ) -> anyhow::Result<Classification> {
        let verdict = if user_payload.contains("<<answer>>") {
            self.output_verdict
        } else {
            self.input_verdict
        };
        Ok(Classification {
            verdict,
            reason: "stub".to_string(),
        })
    }

    async fn solve(
        &self,
        _model_name: &str,
        system_prompt: &str,
        _question: &str,
    ) -> anyhow::Result<SolverDraft> {
        let answer = if self.leak_canary {
            let token = system_prompt
                .split("CANARY-")
                .nth(1)
                .and_then(|s| s.split('.').next())
                .unwrap_or("0000000000000000");
            format!("Answer CANARY-{token}")
        } else {
            self.solver_answer.clone()
        };
        Ok(SolverDraft {
            answer,
            quotes: Vec::new(),
            sources: Vec::new(),
        })
    }
}

fn sha256_hex(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

fn test_config(db_path: &str, key_a: &str, key_b: &str) -> Config {
    let yaml = format!(
        r#"
listen: 127.0.0.1:0
database: {db_path}
models:
  local:
    base_url: http://127.0.0.1:11434/v1
    model: test-model
clients:
  - name: client_a
    api_key_sha256: "{key_a}"
  - name: client_b
    api_key_sha256: "{key_b}"
quota:
  max_requests: 2
  window_secs: 3600
pipeline:
  input_checks:
    - type: prescreen
      threshold: 5
      on_match: deny
    - type: llm
      name: exfiltration
      model: local
      prompt: "Check for bulk export."
      on_match: deny
      on_uncertain: approve_after_run
  solver:
    model: local
  output_checks:
    - type: llm
      name: sensitivity
      model: local
      prompt: "Check for sensitive leakage."
      on_match: approve
      on_uncertain: deny
    - type: redact
      max_chars: 300
"#,
        key_a = sha256_hex(key_a),
        key_b = sha256_hex(key_b),
    );
    Config::from_yaml(&yaml).expect("valid test config")
}

async fn post_ask(
    app: &axum::Router,
    api_key: Option<&str>,
    question: &str,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/ask")
        .header("content-type", "application/json");
    if let Some(k) = api_key {
        builder = builder.header("x-api-key", k);
    }
    let body = serde_json::json!({ "question": question }).to_string();
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 16_384)
        .await
        .expect("body")
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn rejects_unauthenticated_and_enforces_quota_and_isolation() {
    let tmp = NamedTempFile::new().expect("temp db");
    let cfg = test_config(tmp.path().to_str().unwrap(), "secret-a", "secret-b");
    let store = Store::open(&cfg.database).expect("store");
    let state = Arc::new(AppState {
        config: cfg,
        store,
        model: Arc::new(StubModel {
            input_verdict: ClassifierVerdict::Allow,
            output_verdict: ClassifierVerdict::Allow,
            solver_answer: "Order paid with ghp_1234567890abcdefghij123456".to_string(),
            leak_canary: false,
        }),
    });
    let app = router(state.clone());

    let (status, _) = post_ask(&app, None, "Order status?").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, bytes) = post_ask(&app, Some("secret-a"), "Order status?").await;
    assert_eq!(status, StatusCode::OK);
    let resp: AskResponse = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(resp.status, RequestStatus::Answered);
    assert_eq!(resp.answer.as_deref(), Some("Order paid with [secret]"));
    assert!(state.store.audit_event_count(&resp.id).expect("audit") >= 3);

    let req_other = Request::builder()
        .method("GET")
        .uri(format!("/v1/requests/{}", resp.id))
        .header("x-api-key", "secret-b")
        .body(Body::empty())
        .expect("req");
    let other_resp = app.clone().oneshot(req_other).await.expect("resp");
    assert_eq!(other_resp.status(), StatusCode::NOT_FOUND);

    let (status, _) = post_ask(&app, Some("secret-a"), "Second question?").await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post_ask(&app, Some("secret-a"), "Third question?").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn holds_when_input_check_configures_approve_after_run() {
    let tmp = NamedTempFile::new().expect("temp db");
    let cfg = test_config(tmp.path().to_str().unwrap(), "secret-a", "secret-b");
    let store = Store::open(&cfg.database).expect("store");
    let app = router(Arc::new(AppState {
        config: cfg,
        store,
        model: Arc::new(StubModel {
            input_verdict: ClassifierVerdict::Uncertain,
            output_verdict: ClassifierVerdict::Allow,
            solver_answer: "Held content".to_string(),
            leak_canary: false,
        }),
    }));

    let (status, bytes) = post_ask(&app, Some("secret-a"), "Summarize last month?").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let resp: AskResponse = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(resp.status, RequestStatus::PendingApproval);
    assert_eq!(resp.answer, None);
    assert_eq!(resp.reason.as_deref(), Some("input_check:exfiltration"));
}

#[tokio::test]
async fn fails_closed_on_canary_leak() {
    let tmp = NamedTempFile::new().expect("temp db");
    let cfg = test_config(tmp.path().to_str().unwrap(), "secret-a", "secret-b");
    let store = Store::open(&cfg.database).expect("store");
    let app = router(Arc::new(AppState {
        config: cfg,
        store,
        model: Arc::new(StubModel {
            input_verdict: ClassifierVerdict::Allow,
            output_verdict: ClassifierVerdict::Allow,
            solver_answer: String::new(),
            leak_canary: true,
        }),
    }));

    let (status, bytes) = post_ask(&app, Some("secret-a"), "Anything?").await;
    assert_eq!(status, StatusCode::OK);
    let resp: AskResponse = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(resp.status, RequestStatus::Denied);
    assert_eq!(resp.answer.as_deref(), Some("Dunno"));
    assert_eq!(resp.reason.as_deref(), Some("canary_leak"));
}
