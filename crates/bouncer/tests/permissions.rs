mod common;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bouncer::approvals::{new_approval, tick, ticket};
use bouncer::config::Config;
use bouncer::model::OpenAiModelClient;
use bouncer::permissions::{
    Claim, ConfirmError, Disclosure, Expiry, Grant, Permissions, Rule, RuleError, Scope,
    StandingPolicy, Unverifiable, ValidRule,
};
use bouncer::server::{AppState, router};
use bouncer::store::{ApprovalKind, RequestStatus, Store, now_unix};
use common::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

type Flights = Arc<Mutex<BTreeMap<String, Value>>>;

struct Switch(AtomicBool);

impl StandingPolicy for Switch {
    fn allows_standing(&self, _client: &str, _source: &str, _fields: &BTreeSet<String>) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

fn flight(own: bool, trip: &str, time: &str, terminal: Value, ends: Value) -> Value {
    json!({
        "passenger": { "self": own },
        "trip_id": trip,
        "arrival": { "time": time, "terminal": terminal, "ends": ends },
        "booking_ref": "ABC123"
    })
}

fn rfc3339(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

async fn travel_api(flights: Flights) -> String {
    let app = Router::new()
        .route(
            "/api/search",
            get(|| async { Json(json!([{"id":"QF1", "terminal":"Terminal 2"}])) }),
        )
        .route(
            "/api/flights/{id}",
            get(
                |State(f): State<Flights>, Path(id): Path<String>| async move {
                    match f.lock().unwrap().get(&id) {
                        Some(v) => axum::Json(v.clone()).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .route(
            "/api/trips/{trip}/flights",
            get(
                |State(f): State<Flights>, Path(trip): Path<String>| async move {
                    let items: Vec<Value> = f
                        .lock()
                        .unwrap()
                        .values()
                        .filter(|v| v["trip_id"] == trip.as_str())
                        .cloned()
                        .collect();
                    axum::Json(json!({ "flights": items })).into_response()
                },
            ),
        )
        .route(
            "/api/stays/{id}",
            get(|Path(id): Path<String>| async move {
                match id.as_str() {
                    "HB1" => Json(
                        json!({"guest": {"self": true}, "hotel": "Harbour Inn", "checkin": "3 pm"}),
                    )
                    .into_response(),
                    "HB2" => Json(
                        json!({"guest": {"self": true}, "hotel": "Ridge Lodge", "checkin": "noon"}),
                    )
                    .into_response(),
                    _ => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            "/api/huge/{id}",
            get(|| async {
                Response::new(axum::body::Body::from(format!(
                    "{{\"x\":\"{}\"}}",
                    "y".repeat(10_000)
                )))
            }),
        )
        .with_state(flights);
    spawn_server(app).await
}

fn sources_yaml(base: &str, terminal_pointer: &str, owner_pointer: &str) -> String {
    format!(
        r#"connectors:
  - type: http
    name: travel
    base_url: {base}/api
    allowed_paths: [/flights/*, /trips/*/flights, /stays/*, /huge/*]
    max_response_bytes: 4096
sources:
  flights:
    connector: travel
    record: /flights/{{record}}
    record_label: flight
    owner: {{pointer: {owner_pointer}, equals: true}}
    group: /trip_id
    group_label: trip
    group_records:
      path: /trips/{{group}}/flights
      items: /flights
    ends_at: /arrival/ends
    fields:
      - {{name: arrival_time, pointer: /arrival/time, label: Arrival time}}
      - {{name: arrival_terminal, pointer: {terminal_pointer}, label: Arrival terminal}}
  stays:
    connector: travel
    record: /stays/{{record}}
    record_label: stay
    owner: {{pointer: /guest/self, equals: true}}
    fields:
      - {{name: hotel, pointer: /hotel, label: Hotel}}
      - {{name: checkin, pointer: /checkin, label: Check-in}}
  huge:
    connector: travel
    record: /huge/{{record}}
    owner: {{pointer: /x, equals: true}}
    fields:
      - {{name: x, pointer: /x, label: X}}
"#
    )
}

fn sections(sources: &str) -> String {
    format!("{DEFAULT_PERMISSIONS}{}{sources}", decision_key_yaml())
}

struct World {
    h: Harness,
    flights: Flights,
    policy: Arc<Switch>,
    perms: Permissions,
    base: String,
}

impl World {
    fn permissions_with(&self, sources: &str) -> Permissions {
        let yaml = format!(
            "{}{}",
            base_yaml(self.h.state.config.database.to_str().unwrap()),
            sections(sources)
        );
        let config = Config::from_yaml(&yaml).expect("config");
        Permissions::new(
            &config,
            self.h.state.store.clone(),
            self.h.state.secrets.clone(),
            self.policy.clone(),
        )
        .expect("permissions")
    }

    fn approval(&self, client: &str) -> String {
        let approval = new_approval(
            &self.h.state.config,
            None,
            client,
            ApprovalKind::Release,
            "consent",
        );
        self.h.state.store.insert_approval(&approval).unwrap();
        approval.id
    }

    fn decide(&self, approval_id: &str, state: &str, revision: i64, choice: &str) {
        let conn = rusqlite::Connection::open(&self.h.state.config.database).unwrap();
        conn.execute(
            "UPDATE approvals SET state = ?2, revision = ?3, selected_choice = ?4 WHERE id = ?1",
            rusqlite::params![approval_id, state, revision, choice],
        )
        .unwrap();
    }

    async fn grant(&self, rule: &ValidRule) -> Grant {
        save_grant(&self.h, &self.perms, rule)
    }

    async fn verify(&self, record: &str, fields: &[&str]) -> Result<Disclosure, Unverifiable> {
        self.perms
            .verify(&Claim {
                source: "flights".to_string(),
                record: record.to_string(),
                fields: fields.iter().map(|f| f.to_string()).collect(),
            })
            .await
    }

    fn set(&self, id: &str, pointer: &str, value: Value) {
        let mut flights = self.flights.lock().unwrap();
        *flights.get_mut(id).unwrap().pointer_mut(pointer).unwrap() = value;
    }
}

async fn world() -> World {
    let now = now_unix();
    let flights: Flights = Arc::new(Mutex::new(BTreeMap::from([
        (
            "QF1".to_string(),
            flight(
                true,
                "T1",
                "6:40 pm",
                json!("Terminal 2"),
                json!(now + 3_600),
            ),
        ),
        (
            "QF2".to_string(),
            flight(
                true,
                "T1",
                "9:15 am",
                json!("Terminal 3"),
                json!(rfc3339(now + 86_400)),
            ),
        ),
        (
            "QF9".to_string(),
            flight(
                true,
                "T9",
                "1:00 pm",
                json!("Terminal 1"),
                json!(now + 3_600),
            ),
        ),
        (
            "FAM1".to_string(),
            flight(
                false,
                "T1",
                "7:00 pm",
                json!("Terminal 4"),
                json!(now + 30 * 86_400),
            ),
        ),
        (
            "ODD".to_string(),
            flight(
                true,
                "T5",
                "noon",
                json!({"name": "T2"}),
                json!(now + 3_600),
            ),
        ),
    ])));
    let base = travel_api(flights.clone()).await;
    let h = harness(
        &sections(&sources_yaml(&base, "/arrival/terminal", "/passenger/self")),
        StubModel::answering("unused"),
        &[],
    );
    let policy = Arc::new(Switch(AtomicBool::new(true)));
    let perms = Permissions::new(
        &h.state.config,
        h.state.store.clone(),
        h.state.secrets.clone(),
        policy.clone(),
    )
    .expect("permissions");
    World {
        h,
        flights,
        policy,
        perms,
        base,
    }
}

fn save_grant(h: &Harness, perms: &Permissions, rule: &ValidRule) -> Grant {
    let approval = new_approval(
        &h.state.config,
        None,
        &rule.rule().client,
        ApprovalKind::Release,
        "consent",
    );
    h.state.store.insert_approval(&approval).unwrap();
    let offer = perms.offer(&approval.id, 1, rule).unwrap();
    let db = rusqlite::Connection::open(&h.state.config.database).unwrap();
    db.execute(
        "UPDATE approvals SET state = 'approved', revision = 1, selected_choice = ?2 WHERE id = ?1",
        rusqlite::params![approval.id, offer.id],
    )
    .unwrap();
    let grant = perms
        .confirm(&approval.id, 1, &offer.id, |_| Ok(()))
        .unwrap()
        .expect("grant");
    db.execute(
        "UPDATE approvals SET applied = 1 WHERE id = ?1",
        [&approval.id],
    )
    .unwrap();
    grant
}

fn rule(fields: &[&str], scope: Scope, expiry: Expiry) -> Rule {
    Rule {
        client: "client_a".to_string(),
        source: "flights".to_string(),
        fields: fields.iter().map(|f| f.to_string()).collect(),
        scope,
        expiry,
    }
}

fn record(id: &str) -> Scope {
    Scope::Record { id: id.to_string() }
}

fn group(id: &str) -> Scope {
    Scope::Group { id: id.to_string() }
}

async fn completions(State(history): State<Hits>, Json(body): Json<Value>) -> Json<Value> {
    assert_eq!(body["reasoning_effort"], "xhigh");
    let call = |name, args: Value| {
        json!({"tool_calls": [{"id": name, "type": "function",
        "function": {"name": name, "arguments": args.to_string()}}]})
    };
    let message = match body["response_format"]["json_schema"]["name"].as_str() {
        Some("bouncer_verdict") => json!({"content": r#"{"verdict":"allow","reason":"minimal"}"#}),
        Some("bouncer_review") => json!({"content": r#"{"verdict":"minimal"}"#}),
        None => match body["tools"][0]["function"]["name"].as_str() {
            Some("offer_permissions") => {
                let last = body["messages"].as_array().unwrap().last().unwrap();
                if last["role"] == "tool" {
                    common::record(&history, last["content"].as_str().unwrap());
                    call("offer_permissions", json!({"options":[1,2,3]}))
                } else {
                    call(
                        "query_feedback",
                        json!({"sql":"SELECT d.choice, d.edited_from, o.scope, p.scope, p.fields, p.ended FROM decisions d JOIN options o ON d.id=o.decision_id AND d.edited_from=o.id JOIN permissions p ON d.id=p.decision_id"}),
                    )
                }
            }
            Some("draft_permission") => call(
                "draft_permission",
                json!({"kind":"rule", "scope":"record", "expiry":"scope_ends", "fields":["arrival_terminal"]}),
            ),
            _ => {
                let mut fields = vec!["arrival_terminal"];
                if body["messages"][1]["content"]
                    .as_str()
                    .unwrap()
                    .contains("time")
                {
                    fields.push("arrival_time");
                }
                call(
                    "answer_fields",
                    json!({"source":"flights", "record":"QF1", "fields":fields}),
                )
            }
        },
        other => panic!("unexpected model call: {other:?}"),
    };
    Json(json!({"choices":[{"message":message}]}))
}

#[tokio::test]
async fn free_text_from_a_permissioned_connector_always_needs_consent() {
    let w = world().await;
    let sources = sources_yaml(&w.base, "/arrival/terminal", "/passenger/self").replace(
        "/huge/*]",
        "/huge/*, /search, /flights/QF1, /trips/**, /**]",
    );
    let mut model = StubModel::answering("Terminal 2");
    model.quotes.push("Terminal 2".into());
    for path in ["/search", "/flights/QF1", "/trips/T1/flights"] {
        model
            .tool_plan
            .push(("travel__request".into(), json!({"path":path}).to_string()));
    }
    let h = harness(&sections(&sources), model, &[]);
    let (status, held) = ask(&h.app, KEY_A, "Arrival terminal?").await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(held.answer, None);
    {
        let results = h.model.tool_results.lock().unwrap();
        assert!(results[0].contains("Terminal 2"));
        assert!(results[1].contains("not allowed"));
        assert!(results[2].contains("not allowed"));
    }
    tick(&h.state).await.unwrap();
    let approval = h.state.store.pending_approvals().unwrap().remove(0);
    let snapshot = ticket(&h.state.config, &h.state.store, &approval).unwrap();
    assert_eq!(snapshot.sources, ["travel"]);
    assert_eq!(snapshot.reason, "source_consent");
    assert_eq!(snapshot.choices.len(), 2);
}

#[tokio::test]
async fn a_failed_confirmation_cannot_leave_an_active_permission() {
    let w = world().await;
    let mut model = StubModel::answering("unused");
    model.tool_plan.push((
        "answer_fields".into(),
        json!({"source":"flights", "record":"QF1", "fields":["arrival_terminal"]}).to_string(),
    ));
    let h = harness(
        &sections(&sources_yaml(
            &w.base,
            "/arrival/terminal",
            "/passenger/self",
        )),
        model,
        &[],
    );
    let question = "Arrival terminal?";
    let (_, held) = ask(&h.app, KEY_A, question).await;
    assert_eq!(*h.model.offered_tools.lock().unwrap(), ["answer_fields"]);
    let state = &h.state;
    tick(state).await.unwrap();
    let approval = state.store.pending_approvals().unwrap().remove(0);
    let snapshot = ticket(&state.config, &state.store, &approval).unwrap();
    let displayed: Vec<_> = snapshot.choices.iter().map(|c| &c.id).collect();
    assert_eq!(displayed.len(), 5);
    let feedback =
        rusqlite::Connection::open(format!("{}.feedback", state.config.database.display()))
            .unwrap();
    feedback.execute_batch("CREATE TRIGGER reject_decisions BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'write failed'); END;").unwrap();
    let (status, _) = send(
        &h.app,
        "POST",
        &format!("/v1/approvals/{}", approval.id),
        Some(DECISION_KEY),
        Some(json!({"revision":1,"choice":displayed[1],"displayed":displayed})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    tick(state).await.unwrap();
    let denied = get_request(&h.app, KEY_A, &held.id).await;
    assert_eq!(denied.reason.as_deref(), Some("confirmation_failed"));
    assert!(state.permissions.list(None).unwrap().is_empty());
    assert_eq!(ask(&h.app, KEY_A, question).await.0, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn edited_permission_and_feedback_survive_restart_until_revoked() {
    let w = world().await;
    let history = Hits::default();
    let base = spawn_server(
        Router::new()
            .route("/v1/chat/completions", post(completions))
            .with_state(history.clone()),
    )
    .await;
    let yaml = base_yaml(w.h.state.config.database.to_str().unwrap()).replace(
        "http://127.0.0.1:9/v1",
        &format!("{base}/v1\n    reasoning_effort: xhigh"),
    );
    let config = Config::from_yaml(&format!(
        "{yaml}{}",
        sections(&sources_yaml(
            &w.base,
            "/arrival/terminal",
            "/passenger/self"
        ))
    ))
    .unwrap();
    let open = || {
        let store = Arc::new(Store::open(&config.database).unwrap());
        let secrets = w.h.state.secrets.clone();
        let model = OpenAiModelClient::new(config.models.clone(), secrets.clone()).unwrap();
        let state =
            Arc::new(AppState::new(config.clone(), store, secrets, Arc::new(model)).unwrap());
        (router(state.clone()), state)
    };
    let both = "Arrival time and terminal?";
    let terminal = "Arrival terminal?";
    {
        let (app, state) = open();
        let (status, held) = ask(&app, KEY_A, both).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{held:?}");
        assert_eq!(held.answer, None);
        let preparing = state.store.pending_approvals().unwrap().remove(0);
        assert!(ticket(&config, &state.store, &preparing).is_err());
        let (status, _) = send(
            &app,
            "POST",
            &format!("/v1/approvals/{}", preparing.id),
            Some(DECISION_KEY),
            Some(json!({"revision":1,"choice":"send_once","displayed":["send_once","deny"]})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        tick(&state).await.unwrap();
        let approval = state.store.pending_approvals().unwrap().remove(0);
        let snapshot = ticket(&config, &state.store, &approval).unwrap();
        assert_eq!(snapshot.sources, ["flights"]);
        assert_eq!(snapshot.choices.len(), 5);
        assert_eq!(snapshot.choices[2].label, "This trip");
        let path = format!("/v1/approvals/{}", approval.id);
        let edit = json!({"id":"edit1", "revision":1, "from":snapshot.choices[2].id, "text":"Just the terminal for this flight until it lands"});
        let (status, bytes) = send(
            &app,
            "POST",
            &format!("{path}/edits"),
            Some(DECISION_KEY),
            Some(edit),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let preview: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            preview["choices"][4]["effect"],
            "client_a can check Arrival terminal for flight QF1 until the flight ends."
        );
        assert!(state.permissions.list(None).unwrap().is_empty());
        let displayed: Vec<_> = preview["choices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| &c["id"])
            .collect();
        let decision =
            json!({"revision":2, "choice":preview["result"]["choice"], "displayed":displayed});
        assert_eq!(
            send(&app, "POST", &path, Some(DECISION_KEY), Some(decision))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
        tick(&state).await.unwrap();
        assert_eq!(
            get_request(&app, KEY_A, &held.id).await.answer.as_deref(),
            Some("Arrival time: 6:40 pm; Arrival terminal: Terminal 2")
        );
    }
    w.set("QF1", "/arrival/terminal", json!("Terminal 5"));
    let (app, state) = open();
    assert_eq!(
        ask(&app, KEY_A, terminal).await.1.answer.as_deref(),
        Some("Arrival terminal: Terminal 5")
    );
    let (_, held) = ask(&app, KEY_A, both).await;
    assert_eq!(held.status, RequestStatus::PendingApproval);
    tick(&state).await.unwrap();
    let approval = state.store.pending_approvals().unwrap().remove(0);
    let snapshot = ticket(&config, &state.store, &approval).unwrap();
    let displayed: Vec<_> = snapshot.choices.iter().map(|c| &c.id).collect();
    let decision = json!({"revision":1,"choice":displayed[1],"displayed":displayed});
    w.set("QF1", "/arrival/time", json!("8 pm"));
    assert_eq!(
        send(
            &app,
            "POST",
            &format!("/v1/approvals/{}", approval.id),
            Some(DECISION_KEY),
            Some(decision)
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    tick(&state).await.unwrap();
    assert_eq!(
        get_request(&app, KEY_A, &held.id).await.reason.as_deref(),
        Some("record_changed")
    );
    let grants = state.permissions.list(None).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(
        send(
            &app,
            "DELETE",
            &format!("/v1/permissions/{}", grants[0].id),
            Some(DECISION_KEY),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(ask(&app, KEY_A, terminal).await.0, StatusCode::ACCEPTED);
    tick(&state).await.unwrap();
    let rows: Vec<_> = history
        .lock()
        .unwrap()
        .iter()
        .map(|s| serde_json::from_str::<Value>(s).unwrap()["rows"].clone())
        .collect();
    assert_eq!(
        rows,
        [
            json!([["custom", 2, "group", "record", "arrival_terminal", null]]),
            json!([[
                "custom",
                2,
                "group",
                "record",
                "arrival_terminal",
                "revoked"
            ]])
        ]
    );
}

#[tokio::test]
async fn disclosure_is_rendered_from_the_owners_record_only() {
    let w = world().await;
    let d = w
        .verify("QF1", &["arrival_terminal", "arrival_time"])
        .await
        .unwrap();
    assert_eq!(
        d.text(),
        "Arrival time: 6:40 pm; Arrival terminal: Terminal 2"
    );
    assert_eq!(d.fields(), ["arrival_time", "arrival_terminal"]);
    assert_eq!(d.group(), Some("T1"));

    let terminal = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    assert_eq!(terminal.text(), "Arrival terminal: Terminal 2");

    assert_eq!(
        w.verify("FAM1", &["arrival_terminal"]).await,
        Err(Unverifiable::NotOwner)
    );
    assert_eq!(
        w.verify("QF1", &["booking_ref"]).await,
        Err(Unverifiable::UnknownField)
    );
    assert_eq!(w.verify("QF1", &[]).await, Err(Unverifiable::NoFields));
    for bad in ["../trips", "QF1/x", "QF1%2f", "", "."] {
        assert_eq!(
            w.verify(bad, &["arrival_time"]).await,
            Err(Unverifiable::BadRecordId),
            "{bad}"
        );
    }
    assert_eq!(
        w.verify("NOPE", &["arrival_time"]).await,
        Err(Unverifiable::SourceUnavailable)
    );
    assert_eq!(
        w.verify("ODD", &["arrival_terminal"]).await,
        Err(Unverifiable::BadValue)
    );
    let truncated = w
        .perms
        .verify(&Claim {
            source: "huge".to_string(),
            record: "1".to_string(),
            fields: vec!["x".to_string()],
        })
        .await;
    assert_eq!(truncated, Err(Unverifiable::SourceUnavailable));
    let unknown = w
        .perms
        .verify(&Claim {
            source: "email".to_string(),
            record: "1".to_string(),
            fields: vec!["x".to_string()],
        })
        .await;
    assert_eq!(unknown, Err(Unverifiable::UnknownSource));
}

#[tokio::test]
async fn eligible_offers_only_scopes_the_source_can_verify() {
    let w = world().await;
    let d = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    let eligible = w.perms.eligible("client_a", &d).await;
    let rules: Vec<&Rule> = eligible.iter().map(|r| r.rule()).collect();
    assert_eq!(
        rules,
        [
            &rule(&["arrival_terminal"], record("QF1"), Expiry::ScopeEnds),
            &rule(&["arrival_terminal"], group("T1"), Expiry::ScopeEnds),
            &rule(&["arrival_terminal"], Scope::Source, Expiry::UntilRevoked),
        ]
    );
    assert_eq!(
        eligible[1].summary(),
        "client_a can check Arrival terminal for every flight in trip T1 until the last flight in the trip ends."
    );

    let now = now_unix();
    w.set("QF1", "/arrival/ends", json!(now - 60));
    w.set("QF2", "/arrival/ends", json!(rfc3339(now - 60)));
    let d = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    let rules: Vec<Rule> = w
        .perms
        .eligible("client_a", &d)
        .await
        .into_iter()
        .map(|r| r.rule().clone())
        .collect();
    assert_eq!(
        rules,
        [rule(
            &["arrival_terminal"],
            Scope::Source,
            Expiry::UntilRevoked
        )],
        "a family member's later flight in the same trip must not keep the trip open"
    );

    assert!(w.perms.eligible("nobody", &d).await.is_empty());
    w.policy.0.store(false, Ordering::SeqCst);
    assert!(w.perms.eligible("client_a", &d).await.is_empty());
}

#[tokio::test]
async fn validate_rejects_what_the_source_cannot_verify() {
    let w = world().await;
    let ok = |r: Rule| w.perms.validate(r).map(|v| v.rule().clone());
    let custom = rule(
        &["arrival_terminal"],
        Scope::Source,
        Expiry::At {
            unix: now_unix() + 30 * 86_400,
        },
    );
    assert_eq!(ok(custom.clone()), Ok(custom));
    assert_eq!(
        ok(rule(
            &["arrival_terminal"],
            Scope::Source,
            Expiry::ScopeEnds
        )),
        Err(RuleError::ExpiryUnsupported)
    );
    assert_eq!(
        ok(rule(
            &["arrival_terminal"],
            Scope::Source,
            Expiry::At { unix: now_unix() }
        )),
        Err(RuleError::ExpiryPast)
    );
    assert_eq!(
        ok(rule(
            &["departure_terminal"],
            Scope::Source,
            Expiry::UntilRevoked
        )),
        Err(RuleError::UnknownField("departure_terminal".to_string()))
    );
    assert_eq!(
        ok(rule(&[], Scope::Source, Expiry::UntilRevoked)),
        Err(RuleError::NoFields)
    );
    assert_eq!(
        ok(rule(
            &["arrival_time"],
            record("../x"),
            Expiry::UntilRevoked
        )),
        Err(RuleError::BadId)
    );
    assert_eq!(
        ok(Rule {
            client: "nobody".to_string(),
            ..rule(&["arrival_time"], Scope::Source, Expiry::UntilRevoked)
        }),
        Err(RuleError::UnknownClient)
    );
    let huge_group = Rule {
        source: "huge".to_string(),
        ..rule(&["x"], group("T1"), Expiry::UntilRevoked)
    };
    assert_eq!(ok(huge_group), Err(RuleError::ScopeUnsupported));
    let huge_ends = Rule {
        source: "huge".to_string(),
        ..rule(&["x"], record("1"), Expiry::ScopeEnds)
    };
    assert_eq!(ok(huge_ends), Err(RuleError::ExpiryUnsupported));
    w.policy.0.store(false, Ordering::SeqCst);
    assert_eq!(
        ok(rule(&["arrival_time"], Scope::Source, Expiry::UntilRevoked)),
        Err(RuleError::PolicyForbids)
    );
}

#[tokio::test]
async fn only_the_selected_offer_at_the_decided_revision_creates_a_grant() {
    let w = world().await;
    let valid = w
        .perms
        .validate(rule(
            &["arrival_terminal"],
            record("QF1"),
            Expiry::ScopeEnds,
        ))
        .unwrap();
    let approval = w.approval("client_a");
    let suggested = w.perms.offer(&approval, 1, &valid).unwrap();
    let custom = w.perms.offer(&approval, 3, &valid).unwrap();

    let confirm = |approval: &str, revision, offer: &str| {
        w.perms
            .confirm(approval, revision, offer, |_| Ok(()))
            .unwrap()
    };
    let pending = confirm(&approval, 1, &suggested.id);
    assert_eq!(pending, Err(ConfirmError::NotSelected));

    w.decide(&approval, "approved", 2, "send_once");
    assert_eq!(
        confirm(&approval, 2, &suggested.id),
        Err(ConfirmError::NotSelected)
    );

    w.decide(&approval, "denied", 2, &suggested.id);
    assert_eq!(
        confirm(&approval, 2, &suggested.id),
        Err(ConfirmError::NotSelected)
    );

    w.decide(&approval, "approved", 2, &custom.id);
    assert_eq!(
        confirm(&approval, 2, &custom.id),
        Err(ConfirmError::OfferNotFound),
        "an offer frozen at a later revision was never displayed at revision 2"
    );

    w.decide(&approval, "approved", 2, &suggested.id);
    assert_eq!(
        confirm(&approval, 1, &suggested.id),
        Err(ConfirmError::NotSelected)
    );
    let other = w.approval("client_a");
    assert_eq!(
        confirm(&other, 2, &suggested.id),
        Err(ConfirmError::OfferNotFound)
    );
    let grant = confirm(&approval, 2, &suggested.id)
        .expect("suggestion frozen at revision 1 and selected at revision 2");
    assert_eq!(grant.approval_id, approval);
    assert_eq!(&grant.rule, valid.rule());
    assert_eq!(
        confirm(&approval, 2, &suggested.id),
        Err(ConfirmError::AlreadyGranted)
    );

    let b = w.approval("client_b");
    assert!(w.perms.offer(&b, 1, &valid).is_err());

    let gated = w.approval("client_a");
    let offer = w.perms.offer(&gated, 1, &valid).unwrap();
    w.decide(&gated, "approved", 1, &offer.id);
    w.policy.0.store(false, Ordering::SeqCst);
    assert_eq!(
        confirm(&gated, 1, &offer.id),
        Err(ConfirmError::Invalid(RuleError::PolicyForbids))
    );
}

#[tokio::test]
async fn grants_cover_only_verified_disclosures_within_scope() {
    let w = world().await;
    let terminal_now = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    assert_eq!(
        w.perms.covering("client_a", &terminal_now).await.unwrap(),
        None
    );

    let by_flight = w
        .grant(
            &w.perms
                .validate(rule(
                    &["arrival_terminal"],
                    record("QF1"),
                    Expiry::ScopeEnds,
                ))
                .unwrap(),
        )
        .await;
    let terminal = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    assert_eq!(
        w.perms.covering("client_a", &terminal).await.unwrap(),
        Some(by_flight.id.clone())
    );
    let both = w
        .verify("QF1", &["arrival_terminal", "arrival_time"])
        .await
        .unwrap();
    assert_eq!(w.perms.covering("client_a", &both).await.unwrap(), None);
    let other_flight = w.verify("QF2", &["arrival_terminal"]).await.unwrap();
    assert_eq!(
        w.perms.covering("client_a", &other_flight).await.unwrap(),
        None
    );
    assert_eq!(w.perms.covering("client_b", &terminal).await.unwrap(), None);

    let by_trip = w
        .grant(
            &w.perms
                .validate(rule(&["arrival_terminal"], group("T1"), Expiry::ScopeEnds))
                .unwrap(),
        )
        .await;
    assert_eq!(
        w.perms.covering("client_a", &other_flight).await.unwrap(),
        Some(by_trip.id.clone())
    );
    let other_trip = w.verify("QF9", &["arrival_terminal"]).await.unwrap();
    assert_eq!(
        w.perms.covering("client_a", &other_trip).await.unwrap(),
        None
    );

    w.policy.0.store(false, Ordering::SeqCst);
    assert_eq!(w.perms.covering("client_a", &terminal).await.unwrap(), None);
    w.policy.0.store(true, Ordering::SeqCst);

    let listed = w.perms.list(Some("client_a")).unwrap();
    let used = listed.iter().find(|g| g.id == by_flight.id).unwrap();
    assert!(used.last_used_at.is_some());
}

#[tokio::test]
async fn scope_end_follows_the_source_and_never_revives() {
    let w = world().await;
    let grant = w
        .grant(
            &w.perms
                .validate(rule(
                    &["arrival_terminal"],
                    record("QF1"),
                    Expiry::ScopeEnds,
                ))
                .unwrap(),
        )
        .await;
    let now = now_unix();
    w.set("QF1", "/arrival/ends", json!(now + 7_200));
    let delayed = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    assert_eq!(
        w.perms.covering("client_a", &delayed).await.unwrap(),
        Some(grant.id.clone())
    );

    w.set("QF1", "/arrival/ends", json!(now - 1));
    let landed = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    assert_eq!(w.perms.covering("client_a", &landed).await.unwrap(), None);
    w.set("QF1", "/arrival/ends", json!(now + 7_200));
    let reopened = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    assert_eq!(w.perms.covering("client_a", &reopened).await.unwrap(), None);
    assert!(w.perms.list(None).unwrap().is_empty());

    let trip = w
        .grant(
            &w.perms
                .validate(rule(&["arrival_terminal"], group("T1"), Expiry::ScopeEnds))
                .unwrap(),
        )
        .await;
    let qf2 = w.verify("QF2", &["arrival_terminal"]).await.unwrap();
    assert_eq!(
        w.perms.covering("client_a", &qf2).await.unwrap(),
        Some(trip.id.clone())
    );
    w.set("QF1", "/arrival/ends", json!(now - 1));
    w.set("QF2", "/arrival/ends", json!(now - 1));
    assert_eq!(
        w.perms.covering("client_a", &qf2).await.unwrap(),
        None,
        "the trip ended even though a family member's flight in it has not"
    );

    let fixed = w
        .grant(
            &w.perms
                .validate(rule(
                    &["arrival_time"],
                    Scope::Source,
                    Expiry::At { unix: now + 2 },
                ))
                .unwrap(),
        )
        .await;
    let time = w.verify("QF9", &["arrival_time"]).await.unwrap();
    assert_eq!(
        w.perms.covering("client_a", &time).await.unwrap(),
        Some(fixed.id.clone())
    );
    tokio::time::sleep(std::time::Duration::from_millis(3_100)).await;
    assert_eq!(w.perms.covering("client_a", &time).await.unwrap(), None);
    assert!(w.perms.list(None).unwrap().is_empty());
}

async fn covers_qf9(p: &Permissions) -> Option<String> {
    let claim = Claim {
        source: "flights".to_string(),
        record: "QF9".to_string(),
        fields: vec!["arrival_terminal".to_string()],
    };
    let d = p.verify(&claim).await.expect("verified");
    p.covering("client_a", &d).await.unwrap()
}

#[tokio::test]
async fn changing_how_the_source_reads_a_field_invalidates_its_grants() {
    let w = world().await;
    let valid = w
        .perms
        .validate(rule(
            &["arrival_terminal"],
            Scope::Source,
            Expiry::UntilRevoked,
        ))
        .unwrap();
    let grant = w.grant(&valid).await;
    let relabelled = w.permissions_with(
        &sources_yaml(&w.base, "/arrival/terminal", "/passenger/self")
            .replace("label: Arrival time", "label: Lands at")
            .replace("pointer: /arrival/time", "pointer: /arrival/ends"),
    );
    assert_eq!(covers_qf9(&relabelled).await, Some(grant.id.clone()));

    let remapped = w.permissions_with(&sources_yaml(&w.base, "/trip_id", "/passenger/self"));
    assert_eq!(covers_qf9(&remapped).await, None);

    {
        let mut flights = w.flights.lock().unwrap();
        let qf9 = flights.get_mut("QF9").unwrap();
        qf9["holder"] = json!(true);
    }
    let reowned = w.permissions_with(&sources_yaml(&w.base, "/arrival/terminal", "/holder"));
    assert_eq!(covers_qf9(&reowned).await, None);

    let elsewhere = w.permissions_with(
        &sources_yaml(&w.base, "/arrival/terminal", "/passenger/self")
            .replace("name: travel\n", "name: travel2\n")
            .replace("connector: travel\n", "connector: travel2\n"),
    );
    assert_eq!(covers_qf9(&elsewhere).await, None);

    assert_eq!(covers_qf9(&w.perms).await, Some(grant.id));

    let approval = w.approval("client_a");
    let offer = w.perms.offer(&approval, 1, &valid).unwrap();
    w.decide(&approval, "approved", 1, &offer.id);
    assert_eq!(
        remapped
            .confirm(&approval, 1, &offer.id, |_| Ok(()))
            .unwrap(),
        Err(ConfirmError::SourceChanged)
    );
}

#[tokio::test]
async fn owner_lists_and_revokes_grants_over_the_api() {
    let w = world().await;
    let grant = w
        .grant(
            &w.perms
                .validate(rule(
                    &["arrival_terminal"],
                    record("QF1"),
                    Expiry::ScopeEnds,
                ))
                .unwrap(),
        )
        .await;

    let (status, _) = send(&w.h.app, "GET", "/v1/permissions", Some(KEY_A), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = send(&w.h.app, "GET", "/v1/permissions", Some(DECISION_KEY), None).await;
    assert_eq!(status, StatusCode::OK);
    let listed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(listed[0]["id"], grant.id);
    assert_eq!(
        listed[0]["summary"],
        "client_a can check Arrival terminal for flight QF1 until the flight ends."
    );
    assert_eq!(
        listed[0]["rule"]["scope"],
        json!({"kind": "record", "id": "QF1"})
    );

    let uri = format!("/v1/permissions/{}", grant.id);
    let (status, _) = send(&w.h.app, "DELETE", &uri, Some(KEY_A), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(&w.h.app, "DELETE", &uri, Some(DECISION_KEY), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = send(&w.h.app, "DELETE", &uri, Some(DECISION_KEY), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let d = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    assert_eq!(w.perms.covering("client_a", &d).await.unwrap(), None);
    let (_, body) = send(&w.h.app, "GET", "/v1/permissions", Some(DECISION_KEY), None).await;
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!([]));
}

#[tokio::test]
async fn mandatory_review_overrides_a_previously_saved_grant() {
    let w = world().await;
    w.grant(
        &w.perms
            .validate(rule(
                &["arrival_terminal"],
                Scope::Source,
                Expiry::UntilRevoked,
            ))
            .unwrap(),
    )
    .await;
    let d = w.verify("QF1", &["arrival_terminal"]).await.unwrap();
    assert!(
        w.h.state
            .permissions
            .covering("client_a", &d)
            .await
            .unwrap()
            .is_some()
    );
    let mut config = w.h.state.config.clone();
    config.permissions.get_mut("client_a").unwrap().review = bouncer::config::Review::Always;
    let restarted = bouncer::server::AppState::new(
        config,
        w.h.state.store.clone(),
        w.h.state.secrets.clone(),
        w.h.model.clone(),
    )
    .unwrap();
    assert_eq!(
        restarted
            .permissions
            .covering("client_a", &d)
            .await
            .unwrap(),
        None
    );
    assert!(
        restarted
            .permissions
            .eligible("client_a", &d)
            .await
            .is_empty()
    );
}

#[test]
fn sources_must_be_verifiable_http_records() {
    let base = format!("{}{DEFAULT_PERMISSIONS}", base_yaml("/tmp/x.db"));
    let http = "connectors:\n  - type: http\n    name: travel\n    base_url: https://travel.example/api\n    allowed_paths: [/flights/*]\n";
    let mcp = "connectors:\n  - type: mcp\n    name: travel\n    transport: {kind: stdio, command: travel-mcp}\n    allowed_tools: [get_flight]\n";
    let source = |body: &str| {
        format!(
            "sources:\n  flights:\n    connector: travel\n    owner: {{pointer: /passenger/self, equals: true}}\n    fields:\n      - {{name: arrival_time, pointer: /arrival/time, label: Arrival time}}\n{body}"
        )
    };
    let load = |connectors: &str, body: &str| {
        Config::from_yaml(&format!("{base}{connectors}{}", source(body)))
    };
    assert!(load(http, "    record: /flights/{record}\n").is_ok());
    let valid = format!("{base}{http}{}", source("    record: /flights/{record}\n"));
    assert!(Config::from_yaml(&valid.replace("flights:", "2flights:")).is_err());
    assert!(Config::from_yaml(&valid.replace("arrival_time", "_time")).is_err());
    assert!(load(mcp, "    record: /flights/{record}\n").is_err());
    assert!(load("", "    record: /flights/{record}\n").is_err());
    assert!(load(http, "    record: /flights/x{record}\n").is_err());
    assert!(load(http, "    record: /flights/{record}/{record}\n").is_err());
    assert!(load(http, "    record: /flights\n").is_err());
    assert!(
        load(
            http,
            "    record: /flights/{record}\n    group: /trip\n    group_records:\n      path: /trips/{group}\n"
        )
        .is_err(),
        "a group listing needs an end pointer"
    );
    let no_owner = format!(
        "{base}{http}sources:\n  flights:\n    connector: travel\n    record: /flights/{{record}}\n    fields:\n      - {{name: a, pointer: /a, label: A}}\n"
    );
    assert!(Config::from_yaml(&no_owner).is_err());
}

struct Coverage {
    case: &'static str,
    review: &'static str,
    limits: &'static str,
    claim: (&'static str, &'static str, &'static [&'static str]),
    grants: Vec<(&'static str, Rule)>,
    revoke: bool,
    end_flights: bool,
    key: &'static str,
    released: Option<&'static str>,
    reason: &'static str,
}

#[tokio::test]
async fn ask_unless_covered_skips_the_owner_only_for_a_covering_grant() {
    let w = world().await;
    let on = |source: &str, fields: &[&str], scope: Scope, expiry: Expiry| Rule {
        source: source.to_string(),
        ..rule(fields, scope, expiry)
    };
    let terminal_qf1 = || {
        on(
            "flights",
            &["arrival_terminal"],
            record("QF1"),
            Expiry::ScopeEnds,
        )
    };
    let hotels = || on("stays", &["hotel"], Scope::Source, Expiry::UntilRevoked);
    let case = |case, claim, grants, released, reason| Coverage {
        case,
        review: "ask_unless_covered",
        limits: "",
        claim,
        grants,
        revoke: false,
        end_flights: false,
        key: KEY_A,
        released,
        reason,
    };
    let cases = [
        case(
            "covered flight",
            ("flights", "QF1", &["arrival_terminal"]),
            vec![("client_a", terminal_qf1())],
            Some("Arrival terminal: Terminal 2"),
            "",
        ),
        case(
            "covered stay",
            ("stays", "HB1", &["hotel"]),
            vec![("client_a", hotels())],
            Some("Hotel: Harbour Inn"),
            "",
        ),
        case(
            "no grant",
            ("stays", "HB1", &["hotel"]),
            vec![],
            None,
            "source_consent",
        ),
        case(
            "grant on another source",
            ("stays", "HB1", &["hotel"]),
            vec![("client_a", terminal_qf1())],
            None,
            "source_consent",
        ),
        case(
            "unexpected field",
            ("flights", "QF1", &["arrival_terminal", "arrival_time"]),
            vec![("client_a", terminal_qf1())],
            None,
            "source_consent",
        ),
        case(
            "unexpected record",
            ("stays", "HB2", &["hotel"]),
            vec![(
                "client_a",
                on("stays", &["hotel"], record("HB1"), Expiry::UntilRevoked),
            )],
            None,
            "source_consent",
        ),
        case(
            "unexpected field on the same record",
            ("stays", "HB1", &["checkin"]),
            vec![("client_a", hotels())],
            None,
            "source_consent",
        ),
        Coverage {
            key: KEY_B,
            ..case(
                "another recipient",
                ("stays", "HB1", &["hotel"]),
                vec![("client_a", hotels())],
                None,
                "source_consent",
            )
        },
        Coverage {
            revoke: true,
            ..case(
                "revoked",
                ("stays", "HB1", &["hotel"]),
                vec![("client_a", hotels())],
                None,
                "source_consent",
            )
        },
        Coverage {
            end_flights: true,
            ..case(
                "expired",
                ("flights", "QF1", &["arrival_terminal"]),
                vec![("client_a", terminal_qf1())],
                None,
                "source_consent",
            )
        },
        Coverage {
            review: "always",
            ..case(
                "explicit review",
                ("stays", "HB1", &["hotel"]),
                vec![("client_a", hotels())],
                None,
                "source_consent",
            )
        },
        Coverage {
            limits: "limits:\n  answer_chars: 10\n",
            ..case(
                "cut to the size limit",
                ("stays", "HB1", &["hotel"]),
                vec![("client_a", hotels())],
                None,
                "source_consent",
            )
        },
    ];

    for c in cases {
        let case = c.case;
        let (source, record_id, fields) = c.claim;
        let mut model = StubModel::answering("unused");
        model.tool_plan.push((
            "answer_fields".into(),
            json!({"source": source, "record": record_id, "fields": fields}).to_string(),
        ));
        let h = harness(
            &format!(
                "permissions:\n  client_a: {{questions: 20/1h, review: {}}}\n  client_b: {{questions: 20/1h}}\n{}{}{}",
                c.review,
                c.limits,
                decision_key_yaml(),
                sources_yaml(&w.base, "/arrival/terminal", "/passenger/self"),
            ),
            model,
            &[],
        );
        let saving = Permissions::new(
            &h.state.config,
            h.state.store.clone(),
            h.state.secrets.clone(),
            Arc::new(Switch(AtomicBool::new(true))),
        )
        .unwrap();
        for (client, rule) in c.grants {
            let rule = Rule {
                client: client.to_string(),
                ..rule
            };
            let grant = save_grant(&h, &saving, &saving.validate(rule).unwrap());
            if c.revoke {
                h.state.permissions.revoke(&grant.id).unwrap().unwrap();
            }
        }
        let ends = w.flights.lock().unwrap()["QF1"]["arrival"]["ends"].clone();
        if c.end_flights {
            w.set("QF1", "/arrival/ends", json!(now_unix() - 1));
        }
        let saved = saving.list(None).unwrap().len();

        let (_, resp) = ask(&h.app, c.key, "Which one?").await;
        w.set("QF1", "/arrival/ends", ends);
        let pending = h.state.store.pending_approvals().unwrap();
        match c.released {
            Some(answer) => {
                assert_eq!(resp.status, RequestStatus::Answered, "{case}: {resp:?}");
                assert_eq!(resp.answer.as_deref(), Some(answer), "{case}");
                assert!(pending.is_empty(), "{case}");
                assert_eq!(
                    audit_stages(&h, &resp.id)
                        .get("policy_release")
                        .map(String::as_str),
                    Some("granted"),
                    "{case}"
                );
            }
            None => {
                assert_eq!(
                    resp.status,
                    RequestStatus::PendingApproval,
                    "{case}: {resp:?}"
                );
                assert_eq!(resp.answer, None, "{case}");
                assert_eq!(resp.reason.as_deref(), Some(c.reason), "{case}");
                assert_eq!(pending.len(), 1, "{case}");
            }
        }
        if case == "no grant" || case == "explicit review" {
            tick(&h.state).await.unwrap();
            let approval = h.state.store.pending_approvals().unwrap().remove(0);
            let choices = ticket(&h.state.config, &h.state.store, &approval)
                .unwrap()
                .choices;
            let remembered = choices.len() > 2;
            assert_eq!(remembered, case == "no grant", "{case}: {choices:?}");
        }
        assert!(
            saving.list(None).unwrap().len() <= saved,
            "{case}: a grant appeared"
        );
    }
}
