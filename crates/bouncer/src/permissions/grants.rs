use super::{Grant, Rule};
use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, Row, params};

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS permission_offers (
    id TEXT PRIMARY KEY,
    approval_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    rule_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS standing_grants (
    id TEXT PRIMARY KEY,
    approval_id TEXT NOT NULL UNIQUE,
    offer_id TEXT NOT NULL,
    client TEXT NOT NULL,
    source TEXT NOT NULL,
    rule_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at INTEGER,
    ended_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_standing_grants_client ON standing_grants(client, source);
";

pub(super) struct StoredOffer {
    pub rule: Rule,
    pub summary: String,
    pub fingerprint: String,
}

pub(super) struct Selection {
    pub client: String,
    pub approved: bool,
    pub revision: i64,
    pub selected_choice: Option<String>,
}

pub(super) struct StoredGrant {
    pub grant: Grant,
    pub fingerprint: String,
}

const GRANT_COLUMNS: &str = "id, approval_id, rule_json, summary, created_at, last_used_at, revoked_at, ended_at, fingerprint";

#[allow(clippy::too_many_arguments)]
pub(super) fn insert_offer(
    conn: &Connection,
    id: &str,
    approval_id: &str,
    revision: i64,
    rule: &Rule,
    summary: &str,
    fingerprint: &str,
    now: i64,
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO permission_offers (id, approval_id, revision, rule_json, summary, fingerprint, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, approval_id, revision, serde_json::to_string(rule)?, summary, fingerprint, now],
    )?;
    Ok(())
}

pub(super) fn offer(
    conn: &Connection,
    id: &str,
    approval_id: &str,
    revision: i64,
) -> anyhow::Result<Option<StoredOffer>> {
    conn.query_row(
        "SELECT rule_json, summary, fingerprint FROM permission_offers
         WHERE id = ?1 AND approval_id = ?2 AND revision <= ?3",
        params![id, approval_id, revision],
        |row| Ok((row.get::<_, String>(0)?, row.get(1)?, row.get(2)?)),
    )
    .optional()?
    .map(|(rule, summary, fingerprint)| {
        Ok(StoredOffer {
            rule: serde_json::from_str(&rule).context("stored offer rule")?,
            summary,
            fingerprint,
        })
    })
    .transpose()
}

pub(super) fn selection(conn: &Connection, approval_id: &str) -> anyhow::Result<Option<Selection>> {
    Ok(conn
        .query_row(
            "SELECT client, state, revision, selected_choice FROM approvals WHERE id = ?1",
            params![approval_id],
            |row| {
                Ok(Selection {
                    client: row.get(0)?,
                    approved: row.get::<_, String>(1)? == "approved",
                    revision: row.get(2)?,
                    selected_choice: row.get(3)?,
                })
            },
        )
        .optional()?)
}

pub(super) fn has_grant_for_approval(conn: &Connection, approval_id: &str) -> anyhow::Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM standing_grants WHERE approval_id = ?1",
        params![approval_id],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

pub(super) fn insert_grant(
    conn: &Connection,
    grant: &Grant,
    offer_id: &str,
    fingerprint: &str,
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO standing_grants (id, approval_id, offer_id, client, source, rule_json, summary, fingerprint, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            grant.id,
            grant.approval_id,
            offer_id,
            grant.rule.client,
            grant.rule.source,
            serde_json::to_string(&grant.rule)?,
            grant.summary,
            fingerprint,
            grant.created_at,
        ],
    )?;
    Ok(())
}

/// Grants that are neither revoked nor observed ended, optionally for one client and source.
pub(super) fn open_grants(
    conn: &Connection,
    client: Option<&str>,
    source: Option<&str>,
) -> anyhow::Result<Vec<StoredGrant>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {GRANT_COLUMNS} FROM standing_grants
         WHERE revoked_at IS NULL AND ended_at IS NULL
           AND (?1 IS NULL OR client = ?1) AND (?2 IS NULL OR source = ?2)
         ORDER BY created_at, id"
    ))?;
    let rows = stmt.query_map(params![client, source], grant_from_row)?;
    rows.map(|r| r?).collect()
}

pub(super) fn grant(conn: &Connection, id: &str) -> anyhow::Result<Option<StoredGrant>> {
    conn.query_row(
        &format!("SELECT {GRANT_COLUMNS} FROM standing_grants WHERE id = ?1"),
        params![id],
        grant_from_row,
    )
    .optional()?
    .transpose()
}

pub(super) fn mark_used(conn: &Connection, id: &str, now: i64) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE standing_grants SET last_used_at = ?2 WHERE id = ?1",
        params![id, now],
    )?;
    Ok(())
}

pub(super) fn mark_ended(conn: &Connection, id: &str, now: i64) -> anyhow::Result<()> {
    conn.execute(
        "UPDATE standing_grants SET ended_at = ?2 WHERE id = ?1 AND ended_at IS NULL",
        params![id, now],
    )?;
    Ok(())
}

pub(super) fn revoke(conn: &Connection, id: &str, now: i64) -> anyhow::Result<bool> {
    Ok(conn.execute(
        "UPDATE standing_grants SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
        params![id, now],
    )? == 1)
}

fn grant_from_row(row: &Row<'_>) -> rusqlite::Result<anyhow::Result<StoredGrant>> {
    let rule: String = row.get(2)?;
    let grant = Grant {
        id: row.get(0)?,
        approval_id: row.get(1)?,
        rule: Rule {
            client: String::new(),
            source: String::new(),
            fields: Default::default(),
            scope: super::Scope::Source,
            expiry: super::Expiry::UntilRevoked,
        },
        summary: row.get(3)?,
        created_at: row.get(4)?,
        last_used_at: row.get(5)?,
        revoked_at: row.get(6)?,
        ended_at: row.get(7)?,
    };
    let fingerprint: String = row.get(8)?;
    Ok(serde_json::from_str(&rule)
        .context("stored grant rule")
        .map(|rule| StoredGrant {
            grant: Grant { rule, ..grant },
            fingerprint,
        }))
}
