use anyhow::Context;
use bouncer_guard::RedactKind;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    Answered,
    Denied,
    PendingApproval,
}

impl RequestStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::Denied => "denied",
            Self::PendingApproval => "pending_approval",
        }
    }

    fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "answered" => Ok(Self::Answered),
            "denied" => Ok(Self::Denied),
            "pending_approval" => Ok(Self::PendingApproval),
            other => anyhow::bail!("unknown request status '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRecord {
    pub id: String,
    pub client: String,
    pub status: RequestStatus,
    pub answer: Option<String>,
    pub reason: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub request_id: String,
    pub client: String,
    pub stage: String,
    pub outcome: String,
    pub rule: Option<String>,
    pub redaction_counts: BTreeMap<RedactKind, usize>,
    pub duration_ms: u64,
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open sqlite database {}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS requests (
                 id TEXT PRIMARY KEY,
                 client TEXT NOT NULL,
                 status TEXT NOT NULL,
                 answer TEXT,
                 reason TEXT,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_requests_client_created
                 ON requests(client, created_at);
             CREATE TABLE IF NOT EXISTS quota_grants (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 client TEXT NOT NULL,
                 extra_requests INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 request_id TEXT NOT NULL,
                 client TEXT NOT NULL,
                 stage TEXT NOT NULL,
                 outcome TEXT NOT NULL,
                 rule TEXT,
                 redaction_counts_json TEXT NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 created_at INTEGER NOT NULL
             );",
        )
        .context("failed to initialize sqlite schema")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn count_recent_requests(&self, client: &str, window_secs: u64) -> anyhow::Result<u32> {
        let now = now_unix();
        let cutoff = now.saturating_sub(window_secs as i64);
        let conn = self.conn.lock().expect("store lock");
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM requests WHERE client = ?1 AND created_at >= ?2",
            params![client, cutoff],
            |row| row.get(0),
        )?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    pub fn active_quota_bonus(&self, client: &str) -> anyhow::Result<u32> {
        let now = now_unix();
        let conn = self.conn.lock().expect("store lock");
        let bonus: i64 = conn.query_row(
            "SELECT COALESCE(SUM(extra_requests), 0) FROM quota_grants WHERE client = ?1 AND expires_at > ?2",
            params![client, now],
            |row| row.get(0),
        )?;
        Ok(u32::try_from(bonus).unwrap_or(0))
    }

    pub fn insert_request(&self, rec: &RequestRecord) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store lock");
        conn.execute(
            "INSERT INTO requests (id, client, status, answer, reason, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.id,
                rec.client,
                rec.status.as_str(),
                rec.answer,
                rec.reason,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_request_for_client(
        &self,
        id: &str,
        client: &str,
    ) -> anyhow::Result<Option<RequestRecord>> {
        let conn = self.conn.lock().expect("store lock");
        conn.query_row(
            "SELECT id, client, status, answer, reason, created_at, updated_at
             FROM requests WHERE id = ?1 AND client = ?2",
            params![id, client],
            |row| {
                let status_str: String = row.get(2)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    status_str,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()?
        .map(
            |(id, client, status_str, answer, reason, created_at, updated_at)| {
                Ok(RequestRecord {
                    id,
                    client,
                    status: RequestStatus::parse(&status_str)?,
                    answer,
                    reason,
                    created_at,
                    updated_at,
                })
            },
        )
        .transpose()
    }

    pub fn record_audit(&self, event: &AuditEvent) -> anyhow::Result<()> {
        let conn = self.conn.lock().expect("store lock");
        let redactions = serde_json::to_string(&event.redaction_counts)?;
        conn.execute(
            "INSERT INTO audit_events (request_id, client, stage, outcome, rule, redaction_counts_json, duration_ms, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event.request_id,
                event.client,
                event.stage,
                event.outcome,
                event.rule,
                redactions,
                event.duration_ms as i64,
                now_unix(),
            ],
        )?;
        Ok(())
    }

    pub fn audit_event_count(&self, request_id: &str) -> anyhow::Result<u64> {
        let conn = self.conn.lock().expect("store lock");
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_events WHERE request_id = ?1",
            params![request_id],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(count).unwrap_or(0))
    }
}

pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
