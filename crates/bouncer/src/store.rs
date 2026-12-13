use anyhow::{Context, bail};
use bouncer_guard::RedactKind;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use time::OffsetDateTime;

const SCHEMA_VERSION: i64 = 1;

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
            other => bail!("unknown request status '{other}'"),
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
    pub question: Option<String>,
    pub held_answer: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    Run,
    Release,
    Quota,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Expired,
}

macro_rules! text_enum {
    ($ty:ty { $($variant:ident => $text:literal),+ $(,)? }) => {
        impl $ty {
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            fn parse(raw: &str) -> anyhow::Result<Self> {
                match raw {
                    $($text => Ok(Self::$variant),)+
                    other => bail!("unknown {} '{other}'", stringify!($ty)),
                }
            }
        }
    };
}

text_enum!(ApprovalKind { Run => "run", Release => "release", Quota => "quota" });
text_enum!(ApprovalState { Pending => "pending", Approved => "approved", Denied => "denied", Expired => "expired" });

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub request_id: Option<String>,
    pub client: String,
    pub kind: ApprovalKind,
    pub reason: String,
    pub state: ApprovalState,
    pub grant: Option<usize>,
    #[serde(skip)]
    pub external_ref: Option<String>,
    #[serde(skip)]
    pub submitted: bool,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve { grant: Option<usize> },
    Deny,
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

pub struct SealedSecret {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub struct Store {
    conn: Mutex<Connection>,
}

const APPROVAL_COLUMNS: &str = "id, request_id, client, kind, reason, state, grant_index, external_ref, submitted, created_at, expires_at";

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open sqlite database {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        let has_tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |row| row.get(0),
        )?;
        if version != SCHEMA_VERSION && (version != 0 || has_tables > 0) {
            bail!(
                "database {} has schema version {version}; this build needs {SCHEMA_VERSION}",
                path.display()
            );
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS requests (
                 id TEXT PRIMARY KEY,
                 client TEXT NOT NULL,
                 status TEXT NOT NULL,
                 answer TEXT,
                 reason TEXT,
                 question TEXT,
                 held_answer TEXT,
                 created_at INTEGER NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_requests_client_created
                 ON requests(client, created_at);
             CREATE TABLE IF NOT EXISTS approvals (
                 id TEXT PRIMARY KEY,
                 request_id TEXT REFERENCES requests(id),
                 client TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 state TEXT NOT NULL,
                 grant_index INTEGER,
                 external_ref TEXT,
                 submitted INTEGER NOT NULL DEFAULT 0,
                 applied INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL,
                 decided_at INTEGER,
                 revision INTEGER NOT NULL DEFAULT 1,
                 selected_choice TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_approvals_open
                 ON approvals(applied, state);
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
             );
             CREATE TABLE IF NOT EXISTS vault_secrets (
                 name TEXT PRIMARY KEY,
                 nonce BLOB NOT NULL,
                 ciphertext BLOB NOT NULL,
                 updated_at INTEGER NOT NULL
             );",
        )
        .context("failed to initialize sqlite schema")?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(crate) fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn count_recent_requests(&self, client: &str, window_secs: u64) -> anyhow::Result<u32> {
        let cutoff = now_unix().saturating_sub(window_secs as i64);
        let count: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM requests WHERE client = ?1 AND created_at >= ?2",
            params![client, cutoff],
            |row| row.get(0),
        )?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    pub fn active_quota_bonus(&self, client: &str) -> anyhow::Result<u32> {
        let bonus: i64 = self.conn().query_row(
            "SELECT COALESCE(SUM(extra_requests), 0) FROM quota_grants WHERE client = ?1 AND expires_at > ?2",
            params![client, now_unix()],
            |row| row.get(0),
        )?;
        Ok(u32::try_from(bonus).unwrap_or(0))
    }

    pub fn insert_request(
        &self,
        rec: &RequestRecord,
        approval: Option<&ApprovalRecord>,
    ) -> anyhow::Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO requests (id, client, status, answer, reason, question, held_answer, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.id,
                rec.client,
                rec.status.as_str(),
                rec.answer,
                rec.reason,
                rec.question,
                rec.held_answer,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        if let Some(approval) = approval {
            insert_approval(&tx, approval)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_request(&self, id: &str) -> anyhow::Result<Option<RequestRecord>> {
        self.conn()
            .query_row(
                "SELECT id, client, status, answer, reason, question, held_answer, created_at, updated_at
                 FROM requests WHERE id = ?1",
                params![id],
                request_from_row,
            )
            .optional()?
            .transpose()
    }

    pub fn get_request_for_client(
        &self,
        id: &str,
        client: &str,
    ) -> anyhow::Result<Option<RequestRecord>> {
        Ok(self.get_request(id)?.filter(|r| r.client == client))
    }

    pub fn finish_request(
        &self,
        id: &str,
        status: RequestStatus,
        answer: Option<&str>,
        reason: Option<&str>,
    ) -> anyhow::Result<()> {
        self.conn().execute(
            "UPDATE requests SET status = ?2, answer = ?3, reason = ?4, question = NULL, held_answer = NULL, updated_at = ?5
             WHERE id = ?1",
            params![id, status.as_str(), answer, reason, now_unix()],
        )?;
        Ok(())
    }

    pub fn hold_request_for_release(
        &self,
        id: &str,
        held_answer: &str,
        approval: &ApprovalRecord,
    ) -> anyhow::Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE requests SET status = 'pending_approval', answer = NULL, reason = ?2, held_answer = ?3, updated_at = ?4
             WHERE id = ?1",
            params![id, approval.reason, held_answer, now_unix()],
        )?;
        insert_approval(&tx, approval)?;
        tx.commit()?;
        Ok(())
    }

    pub fn deny_interrupted_requests(&self, answer: &str) -> anyhow::Result<usize> {
        Ok(self.conn().execute(
            "UPDATE requests SET status = 'denied', answer = ?1, reason = 'approval_interrupted', question = NULL, held_answer = NULL, updated_at = ?2
             WHERE status = 'pending_approval'
               AND id NOT IN (SELECT request_id FROM approvals WHERE request_id IS NOT NULL AND applied = 0)",
            params![answer, now_unix()],
        )?)
    }

    pub fn insert_approval(&self, approval: &ApprovalRecord) -> anyhow::Result<()> {
        insert_approval(&self.conn(), approval)
    }

    pub fn has_open_quota_approval(&self, client: &str) -> anyhow::Result<bool> {
        let count: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM approvals WHERE client = ?1 AND kind = 'quota' AND applied = 0",
            params![client],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn get_approval(&self, id: &str) -> anyhow::Result<Option<ApprovalRecord>> {
        self.conn()
            .query_row(
                &format!("SELECT {APPROVAL_COLUMNS} FROM approvals WHERE id = ?1"),
                params![id],
                approval_from_row,
            )
            .optional()?
            .transpose()
    }

    pub fn pending_approvals(&self) -> anyhow::Result<Vec<ApprovalRecord>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE state = 'pending' ORDER BY created_at"
        ))?;
        let rows = stmt.query_map([], approval_from_row)?;
        rows.map(|r| r?).collect()
    }

    pub fn mark_approval_submitted(
        &self,
        id: &str,
        external_ref: Option<&str>,
    ) -> anyhow::Result<()> {
        self.conn().execute(
            "UPDATE approvals SET submitted = 1, external_ref = ?2 WHERE id = ?1",
            params![id, external_ref],
        )?;
        Ok(())
    }

    /// Records a decision on a pending approval. Returns false when it was already settled.
    pub fn decide_approval(&self, id: &str, decision: Decision) -> anyhow::Result<bool> {
        let (state, grant) = match decision {
            Decision::Approve { grant } => (ApprovalState::Approved, grant.map(|g| g as i64)),
            Decision::Deny => (ApprovalState::Denied, None),
        };
        let changed = self.conn().execute(
            "UPDATE approvals SET state = ?2, grant_index = ?3, decided_at = ?4 WHERE id = ?1 AND state = 'pending'",
            params![id, state.as_str(), grant, now_unix()],
        )?;
        Ok(changed == 1)
    }

    pub fn expire_approvals(&self) -> anyhow::Result<usize> {
        Ok(self.conn().execute(
            "UPDATE approvals SET state = 'expired', decided_at = ?1 WHERE state = 'pending' AND expires_at <= ?1",
            params![now_unix()],
        )?)
    }

    /// Returns settled approvals that have not been acted on, marking them as acted on.
    pub fn claim_settled_approvals(&self) -> anyhow::Result<Vec<ApprovalRecord>> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let claimed = {
            let mut stmt = tx.prepare(&format!(
                "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE state != 'pending' AND applied = 0 ORDER BY created_at"
            ))?;
            let rows = stmt.query_map([], approval_from_row)?;
            rows.map(|r| r?).collect::<anyhow::Result<Vec<_>>>()?
        };
        tx.execute(
            "UPDATE approvals SET applied = 1 WHERE state != 'pending' AND applied = 0",
            [],
        )?;
        tx.commit()?;
        Ok(claimed)
    }

    pub fn add_quota_grant(
        &self,
        client: &str,
        extra_requests: u32,
        ttl_secs: u64,
    ) -> anyhow::Result<()> {
        self.conn().execute(
            "INSERT INTO quota_grants (client, extra_requests, expires_at) VALUES (?1, ?2, ?3)",
            params![
                client,
                extra_requests,
                now_unix().saturating_add(ttl_secs as i64)
            ],
        )?;
        Ok(())
    }

    pub fn record_audit(&self, event: &AuditEvent) -> anyhow::Result<()> {
        let redactions = serde_json::to_string(&event.redaction_counts)?;
        self.conn().execute(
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

    pub fn audit_stages(&self, request_id: &str) -> anyhow::Result<Vec<(String, String)>> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT stage, outcome FROM audit_events WHERE request_id = ?1 ORDER BY id")?;
        let rows = stmt.query_map(params![request_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn put_secret(&self, name: &str, sealed: &SealedSecret) -> anyhow::Result<()> {
        self.conn().execute(
            "INSERT INTO vault_secrets (name, nonce, ciphertext, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
            params![name, sealed.nonce, sealed.ciphertext, now_unix()],
        )?;
        Ok(())
    }

    pub fn get_secret(&self, name: &str) -> anyhow::Result<Option<SealedSecret>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT nonce, ciphertext FROM vault_secrets WHERE name = ?1",
                params![name],
                |row| {
                    Ok(SealedSecret {
                        nonce: row.get(0)?,
                        ciphertext: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn delete_secret(&self, name: &str) -> anyhow::Result<bool> {
        Ok(self
            .conn()
            .execute("DELETE FROM vault_secrets WHERE name = ?1", params![name])?
            == 1)
    }

    pub fn secret_names(&self) -> anyhow::Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT name FROM vault_secrets ORDER BY name")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

fn insert_approval(conn: &Connection, a: &ApprovalRecord) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO approvals (id, request_id, client, kind, reason, state, grant_index, external_ref, submitted, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            a.id,
            a.request_id,
            a.client,
            a.kind.as_str(),
            a.reason,
            a.state.as_str(),
            a.grant.map(|g| g as i64),
            a.external_ref,
            a.submitted,
            a.created_at,
            a.expires_at,
        ],
    )?;
    Ok(())
}

fn request_from_row(row: &Row<'_>) -> rusqlite::Result<anyhow::Result<RequestRecord>> {
    let status: String = row.get(2)?;
    let rec = RequestRecord {
        id: row.get(0)?,
        client: row.get(1)?,
        status: RequestStatus::Answered,
        answer: row.get(3)?,
        reason: row.get(4)?,
        question: row.get(5)?,
        held_answer: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    };
    Ok(RequestStatus::parse(&status).map(|status| RequestRecord { status, ..rec }))
}

fn approval_from_row(row: &Row<'_>) -> rusqlite::Result<anyhow::Result<ApprovalRecord>> {
    let kind: String = row.get(3)?;
    let state: String = row.get(5)?;
    let grant: Option<i64> = row.get(6)?;
    let id: String = row.get(0)?;
    let request_id: Option<String> = row.get(1)?;
    let client: String = row.get(2)?;
    let reason: String = row.get(4)?;
    let external_ref: Option<String> = row.get(7)?;
    let submitted: bool = row.get(8)?;
    let created_at: i64 = row.get(9)?;
    let expires_at: i64 = row.get(10)?;
    Ok((|| {
        Ok(ApprovalRecord {
            id,
            request_id,
            client,
            kind: ApprovalKind::parse(&kind)?,
            reason,
            state: ApprovalState::parse(&state)?,
            grant: grant.map(usize::try_from).transpose()?,
            external_ref,
            submitted,
            created_at,
            expires_at,
        })
    })())
}

pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
