mod common;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use bouncer::approvals::tick;
use bouncer::model::ClassifierVerdict;
use bouncer::store::{ApprovalKind, RequestStatus};
use common::*;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

fn pipeline_with(input_action: &str) -> String {
    DEFAULT_PIPELINE.replace(
        "on_uncertain: approve_after_run",
        &format!("on_uncertain: {input_action}"),
    )
}

#[tokio::test]
async fn rejects_unauthenticated_and_enforces_quota_and_isolation() {
    let quota = "quota:\n  max_requests: 2\n  window_secs: 3600\n";
    let h = harness(
        &format!("{quota}{DEFAULT_PIPELINE}"),
        StubModel::answering("Order paid with ghp_1234567890abcdefghij123456"),
        &[],
    );

    let (status, _) = send(
        &h.app,
        "POST",
        "/v1/ask",
        None,
        Some(json!({"question": "Order?"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, resp) = ask(&h.app, KEY_A, "Order status?").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp.status, RequestStatus::Answered);
    assert_eq!(resp.answer.as_deref(), Some("Order paid with [secret]"));

    let (status, _) = send(
        &h.app,
        "GET",
        &format!("/v1/requests/{}", resp.id),
        Some(KEY_B),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    assert_eq!(
        ask(&h.app, KEY_A, "Second question?").await.0,
        StatusCode::OK
    );
    assert_eq!(
        ask(&h.app, KEY_A, "Third question?").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(h.state.store.pending_approvals().unwrap().is_empty());
}

#[tokio::test]
async fn fails_closed_on_canary_leak() {
    let mut model = StubModel::answering("");
    model.leak_canary = true;
    let h = harness(&format!("{DEFAULT_QUOTA}{DEFAULT_PIPELINE}"), model, &[]);

    let (status, resp) = ask(&h.app, KEY_A, "Anything?").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp.status, RequestStatus::Denied);
    assert_eq!(resp.answer.as_deref(), Some("Dunno"));
    assert_eq!(resp.reason.as_deref(), Some("canary_leak"));
}

#[tokio::test]
async fn approve_after_run_releases_the_held_answer_only_after_approval() {
    let hits: Arc<Mutex<Vec<Value>>> = Arc::default();
    let hook = Router::new()
        .route(
            "/hook",
            post(
                |State(hits): State<Arc<Mutex<Vec<Value>>>>,
                 headers: HeaderMap,
                 body: axum::Json<Value>| async move {
                    let mut ticket = body.0;
                    ticket["auth"] =
                        json!(headers.get("authorization").and_then(|v| v.to_str().ok()));
                    hits.lock().unwrap().push(ticket);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(hits.clone());
    let hook_url = spawn_server(hook).await;
    let approvals = format!(
        "{}  approver:\n    type: webhook\n    url: {hook_url}/hook\n    auth:\n      kind: bearer\n      secret: {{vault: hook_token}}\n",
        decision_key_yaml()
    );
    let mut model = StubModel::answering("Your dentist visit is Tuesday at 3pm");
    model.input_verdict = ClassifierVerdict::Uncertain;
    let h = harness(
        &format!("{DEFAULT_QUOTA}{DEFAULT_PIPELINE}{approvals}"),
        model,
        &[("hook_token", "hook-secret")],
    );

    let (status, resp) = ask(&h.app, KEY_A, "When is my dentist visit?").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(resp.status, RequestStatus::PendingApproval);
    assert_eq!(resp.answer, None);
    assert_eq!(resp.reason.as_deref(), Some("input_check:exfiltration"));
    assert_eq!(get_request(&h.app, KEY_A, &resp.id).await.answer, None);

    tick(&h.state).await.unwrap();
    let ticket = hits
        .lock()
        .unwrap()
        .pop()
        .expect("webhook received the ticket");
    assert_eq!(ticket["kind"], "release");
    assert_eq!(ticket["answer"], "Your dentist visit is Tuesday at 3pm");
    assert_eq!(ticket["question"], "When is my dentist visit?");
    assert_eq!(ticket["auth"], "Bearer hook-secret");
    let approval_id = ticket["id"].as_str().unwrap().to_string();

    let decide = |key: &'static str, body: Value| {
        let app = h.app.clone();
        let uri = format!("/v1/approvals/{approval_id}");
        async move { send(&app, "POST", &uri, Some(key), Some(body)).await.0 }
    };
    assert_eq!(
        decide(KEY_A, json!({"decision": "approve"})).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        decide(DECISION_KEY, json!({"decision": "approve", "grant": 0})).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        decide(DECISION_KEY, json!({"decision": "approve"})).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        decide(DECISION_KEY, json!({"decision": "deny"})).await,
        StatusCode::CONFLICT
    );

    tick(&h.state).await.unwrap();
    let released = get_request(&h.app, KEY_A, &resp.id).await;
    assert_eq!(released.status, RequestStatus::Answered);
    assert_eq!(
        released.answer.as_deref(),
        Some("Your dentist visit is Tuesday at 3pm")
    );
    assert_eq!(released.reason, None);
    assert_eq!(
        audit_stages(&h, &resp.id)
            .get("approval:release")
            .map(String::as_str),
        Some("approved")
    );
}

#[tokio::test]
async fn denied_hold_answers_dunno() {
    let mut model = StubModel::answering("held");
    model.input_verdict = ClassifierVerdict::Uncertain;
    let h = harness(&format!("{DEFAULT_QUOTA}{DEFAULT_PIPELINE}"), model, &[]);

    let (_, denied) = ask(&h.app, KEY_A, "First?").await;
    let pending = h.state.store.pending_approvals().unwrap();
    let id = &pending[0].id;
    bouncer::approvals::decide(
        &h.state.config,
        &h.state.store,
        id,
        bouncer::store::Decision::Deny,
    )
    .unwrap()
    .unwrap();
    tick(&h.state).await.unwrap();
    let resp = get_request(&h.app, KEY_A, &denied.id).await;
    assert_eq!(resp.status, RequestStatus::Denied);
    assert_eq!(resp.answer.as_deref(), Some("Dunno"));
    assert_eq!(resp.reason.as_deref(), Some("approval_denied"));
}

#[tokio::test]
async fn approve_before_run_runs_the_solver_only_after_approval() {
    let mut model = StubModel::answering("Three invoices are unpaid");
    model.input_verdict = ClassifierVerdict::Uncertain;
    let h = harness(
        &format!("{DEFAULT_QUOTA}{}", pipeline_with("approve_before_run")),
        model,
        &[],
    );

    let (status, resp) = ask(&h.app, KEY_A, "How many invoices are unpaid?").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(resp.reason.as_deref(), Some("input_check:exfiltration"));
    assert_eq!(h.model.answer_calls(), 0);
    let pending = h.state.store.pending_approvals().unwrap();
    assert_eq!(pending[0].kind, ApprovalKind::Run);
    let ticket = bouncer::approvals::ticket(&h.state.config, &h.state.store, &pending[0]).unwrap();
    assert_eq!(
        ticket.question.as_deref(),
        Some("How many invoices are unpaid?")
    );
    assert_eq!(ticket.answer, None);

    bouncer::approvals::decide(
        &h.state.config,
        &h.state.store,
        &pending[0].id,
        bouncer::store::Decision::Approve { grant: None },
    )
    .unwrap()
    .unwrap();
    tick(&h.state).await.unwrap();
    let done = wait_for_status(&h.app, KEY_A, &resp.id, RequestStatus::Answered).await;
    assert_eq!(done.answer.as_deref(), Some("Three invoices are unpaid"));
    assert_eq!(h.model.answer_calls(), 1);
}

#[tokio::test]
async fn quota_request_grant_raises_the_limit_after_approval() {
    let quota = "quota:\n  max_requests: 1\n  window_secs: 3600\n  on_exceeded: request_grant\n  grants:\n    - {extra_requests: 2, ttl_secs: 3600}\n    - {extra_requests: 10, ttl_secs: 86400}\n";
    let h = harness(
        &format!("{quota}{DEFAULT_PIPELINE}"),
        StubModel::answering("ok"),
        &[],
    );

    assert_eq!(ask(&h.app, KEY_A, "One?").await.0, StatusCode::OK);
    assert_eq!(
        ask(&h.app, KEY_A, "Two?").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        ask(&h.app, KEY_A, "Two again?").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let pending = h.state.store.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1, "one open quota request per client");
    assert_eq!(pending[0].kind, ApprovalKind::Quota);
    let ticket = bouncer::approvals::ticket(&h.state.config, &h.state.store, &pending[0]).unwrap();
    assert_eq!(ticket.approve_options, vec!["+2 for 1h", "+10 for 1d"]);

    assert_eq!(
        bouncer::approvals::decide(
            &h.state.config,
            &h.state.store,
            &pending[0].id,
            bouncer::store::Decision::Approve { grant: Some(2) },
        )
        .unwrap(),
        Err(bouncer::approvals::DecideError::InvalidGrant)
    );
    bouncer::approvals::decide(
        &h.state.config,
        &h.state.store,
        &pending[0].id,
        bouncer::store::Decision::Approve { grant: Some(0) },
    )
    .unwrap()
    .unwrap();
    tick(&h.state).await.unwrap();

    assert_eq!(ask(&h.app, KEY_A, "Three?").await.0, StatusCode::OK);
    assert_eq!(ask(&h.app, KEY_A, "Four?").await.0, StatusCode::OK);
    assert_eq!(
        ask(&h.app, KEY_A, "Five?").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(ask(&h.app, KEY_B, "Other client?").await.0, StatusCode::OK);
}

#[tokio::test]
async fn everything_approver_raises_a_private_card_and_applies_the_answer() {
    #[derive(Default)]
    struct Hub {
        requests: Vec<(String, Value)>,
        answered: Option<usize>,
    }
    let hub: Arc<Mutex<Hub>> = Arc::default();
    let routes = Router::new()
        .route(
            "/agent/v1/{call}",
            post(
                |State(hub): State<Arc<Mutex<Hub>>>,
                 axum::extract::Path(call): axum::extract::Path<String>,
                 headers: HeaderMap,
                 body: axum::Json<Value>| async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer hub-key") {
                        return (StatusCode::UNAUTHORIZED, axum::Json(json!({})));
                    }
                    let mut hub = hub.lock().unwrap();
                    hub.requests.push((call.clone(), body.0));
                    let reply = match (call.as_str(), hub.answered) {
                        ("approval.get", Some(option)) => {
                            json!({"id": "q1", "state": "answered", "answer": {"option": option, "label": "x"}})
                        }
                        _ => json!({"id": "q1", "state": "waiting"}),
                    };
                    (StatusCode::OK, axum::Json(reply))
                },
            ),
        )
        .with_state(hub.clone());
    let hub_url = spawn_server(routes).await;
    let approvals = format!(
        "approvals:\n  approver:\n    type: everything\n    hub_url: {hub_url}\n    agent_key: {{vault: hub_key}}\n"
    );
    let mut model = StubModel::answering("Flight QF511 departs 7:05am");
    model.output_verdict = ClassifierVerdict::Match;
    let h = harness(
        &format!("{DEFAULT_QUOTA}{DEFAULT_PIPELINE}{approvals}"),
        model,
        &[("hub_key", "hub-key")],
    );

    let (status, resp) = ask(&h.app, KEY_A, "When does my flight leave?").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(resp.reason.as_deref(), Some("output_check:sensitivity"));

    tick(&h.state).await.unwrap();
    let (call, body) = hub.lock().unwrap().requests[0].clone();
    assert_eq!(call, "approval.request");
    assert_eq!(body["options"], json!(["Release", "Deny"]));
    assert_eq!(body["sensitivity"], "private");
    assert_eq!(body["kind"], "excerpt");
    assert_eq!(body["fields"]["statement"], "Flight QF511 departs 7:05am");
    assert_eq!(body["fields"]["quote"], "When does my flight leave?");
    assert_eq!(body["fields"]["reasons"], json!(["sensitivity"]));
    for public in ["summary", "detail"] {
        let text = body[public].as_str().unwrap();
        assert!(
            !text.contains("QF511") && !text.contains("flight"),
            "{public} leaks held text: {text}"
        );
    }

    tick(&h.state).await.unwrap();
    assert_eq!(
        get_request(&h.app, KEY_A, &resp.id).await.status,
        RequestStatus::PendingApproval
    );

    hub.lock().unwrap().answered = Some(0);
    tick(&h.state).await.unwrap();
    let released = get_request(&h.app, KEY_A, &resp.id).await;
    assert_eq!(released.status, RequestStatus::Answered);
    assert_eq!(
        released.answer.as_deref(),
        Some("Flight QF511 departs 7:05am")
    );
    let calls: Vec<String> = hub
        .lock()
        .unwrap()
        .requests
        .iter()
        .map(|(c, _)| c.clone())
        .collect();
    assert_eq!(calls, ["approval.request", "approval.get", "approval.get"]);
}
