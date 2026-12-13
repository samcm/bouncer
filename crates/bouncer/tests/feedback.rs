use bouncer::feedback::{
    Choice, FeedbackHistory, FeedbackSession, HistoryScope, PermissionEnd, QueryLimits,
    RecordedDecision, Rule,
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const T0: i64 = 1_796_000_000;

fn scope(owner: &str, client: &str, source: &str) -> HistoryScope {
    HistoryScope {
        owner: owner.into(),
        client: client.into(),
        source: source.into(),
    }
}

fn rule(scope: &str, duration: &str, fields: &[&str]) -> Rule {
    Rule {
        scope: scope.into(),
        duration: duration.into(),
        fields: fields.iter().map(|f| f.to_string()).collect(),
    }
}

fn flight_options() -> Vec<Rule> {
    vec![
        rule(
            "record",
            "scope_ends",
            &["arrival_time", "arrival_terminal"],
        ),
        rule("group", "scope_ends", &["arrival_terminal", "arrival_time"]),
        rule(
            "source",
            "until_revoked",
            &["arrival_time", "arrival_terminal"],
        ),
    ]
}

fn decision(id: &str, at: i64, scope: HistoryScope, choice: Choice) -> RecordedDecision {
    RecordedDecision {
        id: id.into(),
        scope,
        decided_at: at,
        resource: "flights".into(),
        fields: vec!["arrival_time".into(), "arrival_terminal".into()],
        purpose: Some("travel_logistics".into()),
        shown: flight_options(),
        choice,
    }
}

fn open() -> (TempDir, FeedbackHistory) {
    let dir = TempDir::new().unwrap();
    let history = FeedbackHistory::open(&dir.path().join("feedback.db")).unwrap();
    (dir, history)
}

fn session(history: &FeedbackHistory, scope: &HistoryScope) -> FeedbackSession {
    history.session(scope, QueryLimits::default()).unwrap()
}

fn rows(session: &FeedbackSession, sql: &str) -> Vec<Value> {
    let page: Value = serde_json::from_str(&session.query(sql).unwrap()).unwrap();
    assert_eq!(page["truncated"], false, "{sql}");
    page["rows"].as_array().unwrap().clone()
}

fn rejected(session: &FeedbackSession, sql: &str) -> String {
    match session.query(sql) {
        Ok(page) => panic!("{sql} was allowed: {page}"),
        Err(err) => err.to_string(),
    }
}

#[test]
fn projection_shows_choices_options_and_saved_rules_as_decided() {
    let (dir, history) = open();
    let mine = scope("owner-a", "travel-agent", "tripit");
    history
        .record(&decision(
            "approval-edit",
            T0,
            mine.clone(),
            Choice::Custom {
                from: Some(1),
                rule: rule("group", "scope_ends", &["arrival_terminal"]),
            },
        ))
        .unwrap();
    history
        .record(&decision(
            "approval-pick",
            T0 + 60,
            mine.clone(),
            Choice::Selected(2),
        ))
        .unwrap();
    history
        .record(&decision(
            "approval-once",
            T0 + 120,
            mine.clone(),
            Choice::SendOnce,
        ))
        .unwrap();
    history
        .record(&RecordedDecision {
            purpose: None,
            shown: vec![],
            ..decision(
                "approval-blank",
                T0 + 180,
                mine.clone(),
                Choice::Custom {
                    from: None,
                    rule: rule("record", "at", &["departure_time"]),
                },
            )
        })
        .unwrap();
    assert!(
        history
            .end_permission("approval-pick", PermissionEnd::Revoked, T0 + 3600)
            .unwrap()
    );
    assert!(
        !history
            .end_permission("approval-pick", PermissionEnd::Replaced, T0 + 7200)
            .unwrap()
    );
    assert!(
        !history
            .end_permission("approval-once", PermissionEnd::Revoked, T0)
            .unwrap()
    );
    drop(history);

    let history = FeedbackHistory::open(&dir.path().join("feedback.db")).unwrap();
    let s = session(&history, &mine);
    assert_eq!(
        rows(
            &s,
            "SELECT id, client, decided_at, resource, fields, purpose, choice, selected_id, edited_from
             FROM decisions ORDER BY decided_at DESC"
        ),
        vec![
            json!([4, "travel-agent", "2026-11-30T00:56:20Z", "flights", "arrival_terminal,arrival_time", null, "custom", null, null]),
            json!([3, "travel-agent", "2026-11-30T00:55:20Z", "flights", "arrival_terminal,arrival_time", "travel_logistics", "send_once", null, null]),
            json!([2, "travel-agent", "2026-11-30T00:54:20Z", "flights", "arrival_terminal,arrival_time", "travel_logistics", "selected", 3, null]),
            json!([1, "travel-agent", "2026-11-30T00:53:20Z", "flights", "arrival_terminal,arrival_time", "travel_logistics", "custom", null, 2]),
        ]
    );
    assert_eq!(
        rows(
            &s,
            "SELECT id, scope, duration, fields FROM options WHERE decision_id = 1 ORDER BY id"
        ),
        vec![
            json!([1, "record", "scope_ends", "arrival_terminal,arrival_time"]),
            json!([2, "group", "scope_ends", "arrival_terminal,arrival_time"]),
            json!([
                3,
                "source",
                "until_revoked",
                "arrival_terminal,arrival_time"
            ]),
        ]
    );
    assert_eq!(
        rows(&s, "SELECT COUNT(*) FROM options WHERE decision_id = 4"),
        vec![json!([0])]
    );
    assert_eq!(
        rows(
            &s,
            "SELECT decision_id, scope, duration, fields, revoked_at, ended FROM permissions ORDER BY decision_id"
        ),
        vec![
            json!([1, "group", "scope_ends", "arrival_terminal", null, null]),
            json!([
                2,
                "source",
                "until_revoked",
                "arrival_terminal,arrival_time",
                "2026-11-30T01:53:20Z",
                "revoked"
            ]),
            json!([4, "record", "at", "departure_time", null, null]),
        ]
    );
}

#[test]
fn session_can_be_shared_across_tasks() {
    fn shareable<T: Send + Sync>() {}
    shareable::<FeedbackSession>();
    shareable::<FeedbackHistory>();
}

#[test]
fn session_holds_only_the_requested_owner_client_and_source() {
    let (_dir, history) = open();
    let mine = scope("owner-a", "travel-agent", "tripit");
    let others = [
        scope("owner-b", "travel-agent", "tripit"),
        scope("owner-a", "other-agent", "tripit"),
        scope("owner-a", "travel-agent", "calendar"),
    ];
    history
        .record(&decision("mine", T0, mine.clone(), Choice::Selected(0)))
        .unwrap();
    for (i, other) in others.iter().enumerate() {
        history
            .record(&decision(
                &format!("other-{i}"),
                T0 + 1,
                other.clone(),
                Choice::Selected(2),
            ))
            .unwrap();
    }

    let s = session(&history, &mine);
    assert_eq!(
        rows(
            &s,
            "SELECT (SELECT COUNT(*) FROM decisions), (SELECT COUNT(*) FROM options), (SELECT COUNT(*) FROM permissions), (SELECT group_concat(client) FROM decisions)"
        ),
        vec![json!([1, 3, 1, "travel-agent"])]
    );
    let empty = session(&history, &scope("owner-c", "travel-agent", "tripit"));
    assert_eq!(
        rows(&empty, "SELECT COUNT(*) FROM decisions"),
        vec![json!([0])]
    );
}

#[test]
fn only_controlled_codes_and_consistent_choices_are_recorded() {
    let (_dir, history) = open();
    let mine = scope("owner-a", "travel-agent", "tripit");
    let bad = [
        RecordedDecision {
            purpose: Some("finding a slot for a call".into()),
            ..decision("bad-purpose", T0, mine.clone(), Choice::Deny)
        },
        RecordedDecision {
            fields: vec!["QF12 lands 7:40pm".into()],
            ..decision("bad-field", T0, mine.clone(), Choice::Deny)
        },
        RecordedDecision {
            fields: vec!["arrival_time,arrival_terminal".into()],
            ..decision("comma-field", T0, mine.clone(), Choice::Deny)
        },
        RecordedDecision {
            shown: vec![rule("this trip", "scope_ends", &["arrival_time"])],
            ..decision("bad-scope", T0, mine.clone(), Choice::Deny)
        },
        decision("out-of-range", T0, mine.clone(), Choice::Selected(3)),
        decision(
            "bad-edit",
            T0,
            mine.clone(),
            Choice::Custom {
                from: Some(5),
                rule: rule("group", "scope_ends", &["arrival_time"]),
            },
        ),
        decision(
            "empty-custom",
            T0,
            mine.clone(),
            Choice::Custom {
                from: None,
                rule: rule("group", "scope_ends", &[]),
            },
        ),
    ];
    for d in &bad {
        let err = history.record(d).unwrap_err().to_string();
        assert!(!err.contains("slot") && !err.contains("QF12"), "{err}");
    }
    history
        .record(&decision("dup", T0, mine.clone(), Choice::Deny))
        .unwrap();
    assert!(
        history
            .record(&decision("dup", T0 + 1, mine.clone(), Choice::SendOnce))
            .is_err()
    );

    let s = session(&history, &mine);
    assert_eq!(
        rows(
            &s,
            "SELECT choice, (SELECT COUNT(*) FROM options), (SELECT COUNT(*) FROM permissions) FROM decisions"
        ),
        vec![json!(["deny", 3, 0])]
    );
}

#[test]
fn queries_cannot_write_escape_or_call_unlisted_functions() {
    let (dir, history) = open();
    let mine = scope("owner-a", "travel-agent", "tripit");
    history
        .record(&decision("mine", T0, mine.clone(), Choice::Selected(0)))
        .unwrap();
    history
        .record(&decision(
            "theirs",
            T0,
            scope("owner-b", "travel-agent", "tripit"),
            Choice::Deny,
        ))
        .unwrap();
    let s = session(&history, &mine);
    let db = dir.path().join("feedback.db");

    for sql in [
        "DELETE FROM decisions".to_string(),
        "INSERT INTO decisions (id) VALUES (9)".to_string(),
        "CREATE TABLE x (a)".to_string(),
        "PRAGMA query_only = OFF".to_string(),
        format!("ATTACH DATABASE '{}' AS broker", db.display()),
        "SELECT name FROM sqlite_master".to_string(),
        "SELECT * FROM temp.sqlite_master".to_string(),
        "SELECT load_extension('x')".to_string(),
        "SELECT randomblob(10)".to_string(),
        "SELECT sqlite_version()".to_string(),
        "SELECT 1; DELETE FROM decisions".to_string(),
        "WITH gone AS (DELETE FROM decisions RETURNING id) SELECT * FROM gone".to_string(),
        format!("SELECT '{}'", "x".repeat(5000)),
    ] {
        let err = rejected(&s, &sql);
        assert!(err.starts_with("invalid_sql: "), "{sql}: {err}");
    }

    assert_eq!(
        rows(
            &s,
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3)
             SELECT COUNT(*), UPPER(d.choice), j.value
             FROM n, decisions d, json_each('[\"x\"]') j
             WHERE d.fields LIKE '%arrival%' GROUP BY d.id"
        ),
        vec![json!([3, "SELECTED", "x"])]
    );
    assert_eq!(rows(&s, "SELECT COUNT(*) FROM decisions"), vec![json!([1])]);
}

#[test]
fn query_time_and_page_size_are_bounded() {
    let (_dir, history) = open();
    let mine = scope("owner-a", "travel-agent", "tripit");
    for i in 0..200 {
        history
            .record(&decision(
                &format!("d{i:03}"),
                T0 + i,
                mine.clone(),
                Choice::Selected(1),
            ))
            .unwrap();
    }
    let limits = QueryLimits {
        page_bytes: 2048,
        ..QueryLimits::default()
    };
    let s = history.session(&mine, limits).unwrap();

    let started = Instant::now();
    let err = rejected(
        &s,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT MAX(i) FROM n",
    );
    assert!(err.starts_with("query_timeout: "), "{err}");
    assert!(started.elapsed() < Duration::from_secs(2));

    let text = s
        .query("SELECT id, decided_at, fields FROM decisions ORDER BY id")
        .unwrap();
    assert!(text.len() <= 2048, "{}", text.len());
    let page: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(page["truncated"], true);
    let first = page["rows"].as_array().unwrap();
    assert!(first.len() > 10 && first.len() < 200);
    assert!(first.iter().all(|r| r.as_array().unwrap().len() == 3));

    let next = rows(
        &s,
        &format!(
            "SELECT id FROM decisions ORDER BY id LIMIT 10 OFFSET {}",
            first.len()
        ),
    );
    assert_eq!(next[0], json!([first.len() + 1]));

    let err = rejected(&s, "SELECT printf('%.3000c', 'x')");
    assert!(err.starts_with("row_too_large: "), "{err}");
    assert!(
        s.schema()
            .contains("permissions(decision_id, scope, duration, fields, revoked_at, ended)")
    );
}
