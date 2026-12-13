#![allow(dead_code)]

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use bouncer::approvals::standing::{
    Decided, Edit, Field, Held, Offers, Preview, Remember, Standing,
};
use bouncer::config::Config;
use bouncer::model::{
    AssistantTurn, ChatMessage, Classification, ClassifierVerdict, ModelClient, RelevanceVerdict,
    SolverAnswer, ToolCall, ToolSpec,
};
use bouncer::secrets::Secrets;
use bouncer::server::{AppState, AskResponse, router};
use bouncer::store::Store;
use bouncer::vault::Vault;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

pub const KEY_A: &str = "secret-a";
pub const KEY_B: &str = "secret-b";
pub const DECISION_KEY: &str = "decision-key";

pub struct StubModel {
    pub input_verdict: ClassifierVerdict,
    pub output_verdict: ClassifierVerdict,
    pub tool_plan: Vec<(String, String)>,
    pub answer: String,
    pub quotes: Vec<String>,
    pub leak_canary: bool,
    pub offered_tools: Mutex<Vec<String>>,
    pub tool_results: Mutex<Vec<String>>,
    pub answers: AtomicUsize,
}

impl StubModel {
    pub fn answering(answer: &str) -> Self {
        Self {
            input_verdict: ClassifierVerdict::Allow,
            output_verdict: ClassifierVerdict::Allow,
            tool_plan: Vec::new(),
            answer: answer.to_string(),
            quotes: Vec::new(),
            leak_canary: false,
            offered_tools: Mutex::new(Vec::new()),
            tool_results: Mutex::new(Vec::new()),
            answers: AtomicUsize::new(0),
        }
    }

    pub fn answer_calls(&self) -> usize {
        self.answers.load(Ordering::SeqCst)
    }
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

    async fn chat(
        &self,
        _model_name: &str,
        messages: &[ChatMessage],
        tools: &[ToolSpec],
    ) -> anyhow::Result<AssistantTurn> {
        *self.offered_tools.lock().unwrap() = tools.iter().map(|t| t.name.clone()).collect();
        let called = messages
            .iter()
            .any(|m| matches!(m, ChatMessage::Tool { .. }));
        let tool_calls = if called {
            Vec::new()
        } else {
            self.tool_plan
                .iter()
                .enumerate()
                .map(|(i, (name, arguments))| ToolCall {
                    id: format!("call_{i}"),
                    name: name.clone(),
                    arguments: arguments.clone(),
                })
                .collect()
        };
        Ok(AssistantTurn {
            content: None,
            tool_calls,
        })
    }

    async fn answer(
        &self,
        _model_name: &str,
        messages: &[ChatMessage],
    ) -> anyhow::Result<SolverAnswer> {
        self.answers.fetch_add(1, Ordering::SeqCst);
        *self.tool_results.lock().unwrap() = messages
            .iter()
            .filter_map(|m| match m {
                ChatMessage::Tool { content, .. } => Some(content.clone()),
                _ => None,
            })
            .collect();
        let answer = if self.leak_canary {
            let ChatMessage::System(system) = &messages[0] else {
                panic!("first message is the system prompt");
            };
            let token = system
                .split("CANARY-")
                .nth(1)
                .and_then(|s| s.split('.').next())
                .expect("canary in system prompt");
            format!("Answer CANARY-{token}")
        } else {
            self.answer.clone()
        };
        Ok(SolverAnswer {
            answer,
            quotes: self.quotes.clone(),
        })
    }

    async fn review(
        &self,
        _model_name: &str,
        _question: &str,
        _reply: &str,
    ) -> anyhow::Result<RelevanceVerdict> {
        Ok(RelevanceVerdict::Minimal)
    }
}

pub fn sha256_hex(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

pub fn base_yaml(db: &str) -> String {
    format!(
        r#"
listen: 127.0.0.1:0
database: {db}
models:
  local:
    base_url: http://127.0.0.1:9/v1
    model: test-model
clients:
  - name: client_a
    api_key_sha256: "{a}"
  - name: client_b
    api_key_sha256: "{b}"
vault:
  key_env: BOUNCER_TEST_UNUSED_KEY
"#,
        a = sha256_hex(KEY_A),
        b = sha256_hex(KEY_B),
    )
}

pub const DEFAULT_PERMISSIONS: &str =
    "permissions:\n  client_a:\n    questions: 20/1h\n  client_b:\n    questions: 20/1h\n";

pub struct Harness {
    pub state: Arc<AppState>,
    pub app: axum::Router,
    pub model: Arc<StubModel>,
    pub vault: Arc<Vault>,
    _dir: TempDir,
}

pub fn decision_key_yaml() -> String {
    format!(
        "approvals:\n  decision_key_sha256: \"{}\"\n",
        sha256_hex(DECISION_KEY)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecidedCall {
    pub revision: i64,
    pub choice: String,
    pub displayed: Vec<String>,
    pub custom_from: Option<String>,
}

/// Offers fixed suggestions and fields; edits mentioning "work" are blocked, edits
/// mentioning "once" mean send once, and others become a custom offer at their revision.
pub struct StubStanding {
    pub offers: Offers,
    pub previews: Mutex<Vec<(i64, String, Vec<String>)>>,
    pub decided: Mutex<Vec<DecidedCall>>,
}

pub fn remember(id: &str, label: &str) -> Remember {
    Remember {
        id: id.to_string(),
        label: label.to_string(),
        ends: "When it lands".to_string(),
        effect: format!("client_a can check arrival details for {label}."),
    }
}

impl StubStanding {
    pub fn flights() -> Self {
        Self {
            offers: Offers {
                suggestions: vec![
                    remember("offer_1", "This flight"),
                    remember("send_once", "Reserved ID"),
                    remember("offer_2", "Every flight on this trip"),
                    remember("offer_2", "Duplicate ID"),
                    remember("offer_3", "All my flights"),
                    remember("offer_4", "A fourth suggestion"),
                ],
                fields: vec![
                    Field {
                        id: "arrival_time".to_string(),
                        label: "Arrival time".to_string(),
                    },
                    Field {
                        id: "arrival_terminal".to_string(),
                        label: "Arrival terminal".to_string(),
                    },
                ],
            },
            previews: Mutex::default(),
            decided: Mutex::default(),
        }
    }

    pub fn decided(&self) -> Vec<DecidedCall> {
        self.decided.lock().unwrap().clone()
    }
}

#[async_trait]
impl Standing for StubStanding {
    async fn offers(&self, _held: &Held<'_>) -> anyhow::Result<Offers> {
        Ok(self.offers.clone())
    }

    async fn preview(&self, held: &Held<'_>, edit: &Edit) -> anyhow::Result<Preview> {
        self.previews
            .lock()
            .unwrap()
            .push((held.revision, edit.text.clone(), edit.fields.clone()));
        Ok(if edit.text.contains("work") {
            Preview::Blocked {
                reason: "This source can't tell which flights are work flights.".to_string(),
            }
        } else if edit.text.contains("once") {
            Preview::SendOnce
        } else {
            Preview::Remember(Remember {
                id: format!("custom_r{}", held.revision),
                label: "Arrival terminal".to_string(),
                ends: "In 30 days".to_string(),
                effect: format!("{} can check arrival terminals for 30 days.", held.client),
            })
        })
    }

    async fn decided(&self, decided: &Decided<'_>) -> anyhow::Result<()> {
        self.decided.lock().unwrap().push(DecidedCall {
            revision: decided.revision,
            choice: decided.choice.to_string(),
            displayed: decided.displayed.to_vec(),
            custom_from: decided.custom_from.map(str::to_string),
        });
        Ok(())
    }
}

/// Builds the server from `sections` (YAML after the clients and vault), seeding the vault first.
pub fn harness(sections: &str, model: StubModel, vault_secrets: &[(&str, &str)]) -> Harness {
    build(sections, model, vault_secrets, None)
}

pub fn harness_with(
    sections: &str,
    model: StubModel,
    vault_secrets: &[(&str, &str)],
    standing: Arc<dyn Standing>,
) -> Harness {
    build(sections, model, vault_secrets, Some(standing))
}

fn build(
    sections: &str,
    model: StubModel,
    vault_secrets: &[(&str, &str)],
    standing: Option<Arc<dyn Standing>>,
) -> Harness {
    let dir = TempDir::new().expect("tempdir");
    let db = dir.path().join("bouncer.db");
    let yaml = format!("{}{sections}", base_yaml(db.to_str().unwrap()));
    let config = Config::from_yaml(&yaml).expect("valid test config");
    let store = Arc::new(Store::open(&config.database).expect("store"));
    let vault = Arc::new(Vault::new(store.clone(), &Vault::generate_key()).expect("vault"));
    for (name, value) in vault_secrets {
        vault.put(name, value.as_bytes()).expect("seed vault");
    }
    let secrets = Arc::new(Secrets::new(
        Some(vault.clone()),
        config.credential_brokers.clone(),
    ));
    let model = Arc::new(model);
    let mut state = AppState::new(
        config,
        store,
        secrets,
        model.clone() as Arc<dyn ModelClient>,
    )
    .expect("state");
    if let Some(standing) = standing {
        state.standing = standing;
    }
    let state = Arc::new(state);
    Harness {
        app: router(state.clone()),
        state,
        model,
        vault,
        _dir: dir,
    }
}

pub async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    api_key: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(k) = api_key {
        builder = builder.header("x-api-key", k);
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let resp = app
        .clone()
        .oneshot(builder.body(body).expect("request"))
        .await
        .expect("response");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("body")
        .to_vec();
    (status, bytes)
}

pub async fn ask(app: &axum::Router, api_key: &str, question: &str) -> (StatusCode, AskResponse) {
    ask_body(app, api_key, serde_json::json!({ "question": question })).await
}

pub async fn ask_body(
    app: &axum::Router,
    api_key: &str,
    body: serde_json::Value,
) -> (StatusCode, AskResponse) {
    let (status, bytes) = send(app, "POST", "/v1/ask", Some(api_key), Some(body)).await;
    let resp = serde_json::from_slice(&bytes).unwrap_or_else(|_| AskResponse {
        id: String::new(),
        status: bouncer::store::RequestStatus::Denied,
        answer: None,
        reason: Some(String::from_utf8_lossy(&bytes).to_string()),
    });
    (status, resp)
}

pub async fn get_request(app: &axum::Router, api_key: &str, id: &str) -> AskResponse {
    let (status, bytes) = send(
        app,
        "GET",
        &format!("/v1/requests/{id}"),
        Some(api_key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&bytes).expect("json")
}

pub async fn wait_for_status(
    app: &axum::Router,
    api_key: &str,
    id: &str,
    status: bouncer::store::RequestStatus,
) -> AskResponse {
    for _ in 0..200 {
        let resp = get_request(app, api_key, id).await;
        if resp.status == status {
            return resp;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("request {id} never reached {status:?}");
}

/// Serves `router` on an ephemeral loopback port and returns its base URL.
pub async fn spawn_server(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    format!("http://{addr}")
}

pub type Hits = Arc<Mutex<Vec<String>>>;

pub fn record(hits: &Hits, entry: impl Into<String>) {
    hits.lock().unwrap().push(entry.into());
}

pub fn audit_stages(h: &Harness, id: &str) -> BTreeMap<String, String> {
    h.state
        .store
        .audit_stages(id)
        .expect("audit")
        .into_iter()
        .collect()
}
