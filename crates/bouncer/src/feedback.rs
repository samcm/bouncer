use anyhow::{Context, anyhow, bail, ensure};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::limits::Limit;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, Transaction, params};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const SCHEMA_VERSION: i64 = 1;
const LABEL_MAX: usize = 64;
const VALUE_MAX_BYTES: i32 = 1 << 20;
const PROGRESS_OPS: i32 = 1000;

const PROJECTION_TABLES: [&str; 3] = ["decisions", "options", "permissions"];

const ALLOWED_FUNCTIONS: &[&str] = &[
    "abs",
    "avg",
    "coalesce",
    "concat",
    "concat_ws",
    "count",
    "cume_dist",
    "date",
    "datetime",
    "dense_rank",
    "first_value",
    "format",
    "glob",
    "group_concat",
    "ifnull",
    "iif",
    "if",
    "instr",
    "json",
    "json_array",
    "json_array_length",
    "json_each",
    "json_extract",
    "json_group_array",
    "json_group_object",
    "json_object",
    "json_tree",
    "json_type",
    "json_valid",
    "julianday",
    "lag",
    "last_value",
    "lead",
    "length",
    "like",
    "lower",
    "ltrim",
    "max",
    "min",
    "nth_value",
    "ntile",
    "nullif",
    "percent_rank",
    "printf",
    "rank",
    "replace",
    "round",
    "row_number",
    "rtrim",
    "sign",
    "strftime",
    "string_agg",
    "substr",
    "substring",
    "sum",
    "time",
    "timediff",
    "total",
    "trim",
    "typeof",
    "unixepoch",
    "upper",
    "->",
    "->>",
];

const TABLE_VALUED_FUNCTIONS: [&str; 2] = ["json_each", "json_tree"];

/// Whose history a session may see. Every field is matched exactly before any query runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryScope {
    pub owner: String,
    pub client: String,
    pub source: String,
}

/// A reusable permission rule, described only by controlled codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub scope: String,
    pub duration: String,
    pub fields: Vec<String>,
}

/// What the owner confirmed. Option indexes are positions in `RecordedDecision::shown`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    Selected(usize),
    Custom { from: Option<usize>, rule: Rule },
    SendOnce,
    Deny,
}

/// One explicit release decision. `id` is the approval ID that the saved grant is keyed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedDecision {
    pub id: String,
    pub scope: HistoryScope,
    pub decided_at: i64,
    pub resource: String,
    pub fields: Vec<String>,
    pub purpose: Option<String>,
    pub shown: Vec<Rule>,
    pub choice: Choice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionEnd {
    Revoked,
    Replaced,
}

impl PermissionEnd {
    fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Replaced => "replaced",
        }
    }
}

/// Per-query limits on what `query_feedback` can read. The caller caps the number of calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryLimits {
    pub page_bytes: usize,
    pub sql_bytes: usize,
    pub query_time: Duration,
}

impl Default for QueryLimits {
    fn default() -> Self {
        Self {
            page_bytes: 8192,
            sql_bytes: 4096,
            query_time: Duration::from_millis(250),
        }
    }
}

/// The owner's private decision history, kept in its own SQLite file apart from the broker DB.
pub struct FeedbackHistory {
    conn: Mutex<Connection>,
}

impl FeedbackHistory {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open feedback database {}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        let has_tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |row| row.get(0),
        )?;
        if version != SCHEMA_VERSION && (version != 0 || has_tables > 0) {
            bail!(
                "feedback database {} has schema version {version}; this build needs {SCHEMA_VERSION}",
                path.display()
            );
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS decisions (
                 id TEXT PRIMARY KEY,
                 owner TEXT NOT NULL,
                 client TEXT NOT NULL,
                 source TEXT NOT NULL,
                 decided_at INTEGER NOT NULL,
                 resource TEXT NOT NULL,
                 fields TEXT NOT NULL,
                 purpose TEXT,
                 choice TEXT NOT NULL,
                 selected_id INTEGER,
                 edited_from INTEGER
             );
             CREATE INDEX IF NOT EXISTS idx_decisions_scope
                 ON decisions(owner, client, source, decided_at);
             CREATE TABLE IF NOT EXISTS options (
                 decision_id TEXT NOT NULL REFERENCES decisions(id) ON DELETE CASCADE,
                 id INTEGER NOT NULL,
                 scope TEXT NOT NULL,
                 duration TEXT NOT NULL,
                 fields TEXT NOT NULL,
                 PRIMARY KEY (decision_id, id)
             );
             CREATE TABLE IF NOT EXISTS permissions (
                 decision_id TEXT PRIMARY KEY REFERENCES decisions(id) ON DELETE CASCADE,
                 scope TEXT NOT NULL,
                 duration TEXT NOT NULL,
                 fields TEXT NOT NULL,
                 ended TEXT,
                 ended_at INTEGER
             );",
        )
        .context("failed to initialize feedback schema")?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records one explicit decision and the rule it saved, if any. Rejects free text,
    /// option references outside `shown`, and an ID that is already recorded.
    pub fn record(&self, decision: &RecordedDecision) -> anyhow::Result<()> {
        ensure!(!decision.id.is_empty(), "decision id is empty");
        let resource = label("resource", &decision.resource)?;
        let fields = field_list(&decision.fields)?;
        let purpose = decision
            .purpose
            .as_deref()
            .map(|p| label("purpose", p))
            .transpose()?;
        let shown = decision
            .shown
            .iter()
            .map(CanonicalRule::new)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let option = |index: usize| -> anyhow::Result<&CanonicalRule> {
            shown
                .get(index)
                .context("choice refers to an option that was not shown")
        };
        let (choice, selected_id, edited_from, saved) = match &decision.choice {
            Choice::Selected(i) => ("selected", Some(i + 1), None, Some(option(*i)?.clone())),
            Choice::Custom { from, rule } => {
                if let Some(i) = from {
                    option(*i)?;
                }
                (
                    "custom",
                    None,
                    from.map(|i| i + 1),
                    Some(CanonicalRule::new(rule)?),
                )
            }
            Choice::SendOnce => ("send_once", None, None, None),
            Choice::Deny => ("deny", None, None, None),
        };

        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO decisions (id, owner, client, source, decided_at, resource, fields, purpose, choice, selected_id, edited_from)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                decision.id,
                decision.scope.owner,
                decision.scope.client,
                decision.scope.source,
                decision.decided_at,
                resource,
                fields,
                purpose,
                choice,
                selected_id.map(|i| i as i64),
                edited_from.map(|i| i as i64),
            ],
        )
        .context("failed to record decision")?;
        for (i, rule) in shown.iter().enumerate() {
            tx.execute(
                "INSERT INTO options (decision_id, id, scope, duration, fields) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![decision.id, (i + 1) as i64, rule.scope, rule.duration, rule.fields],
            )?;
        }
        if let Some(rule) = saved {
            tx.execute(
                "INSERT INTO permissions (decision_id, scope, duration, fields) VALUES (?1, ?2, ?3, ?4)",
                params![decision.id, rule.scope, rule.duration, rule.fields],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Marks the rule saved by `decision_id` as manually ended. Natural expiry is not an end.
    /// Returns false when there is no such rule or it already ended.
    pub fn end_permission(
        &self,
        decision_id: &str,
        end: PermissionEnd,
        at: i64,
    ) -> anyhow::Result<bool> {
        Ok(self.conn().execute(
            "UPDATE permissions SET ended = ?2, ended_at = ?3 WHERE decision_id = ?1 AND ended IS NULL",
            params![decision_id, end.as_str(), at],
        )? == 1)
    }

    /// Copies the history of one owner, client and source into a private in-memory database
    /// and locks it down for `query_feedback`. Nothing outside that scope is ever in it.
    pub fn session(
        &self,
        scope: &HistoryScope,
        limits: QueryLimits,
    ) -> anyhow::Result<FeedbackSession> {
        let mut projection = Connection::open_in_memory()?;
        projection.execute_batch(
            "CREATE TABLE decisions (
                 id INTEGER PRIMARY KEY,
                 client TEXT NOT NULL,
                 decided_at TEXT NOT NULL,
                 resource TEXT NOT NULL,
                 fields TEXT NOT NULL,
                 purpose TEXT,
                 choice TEXT NOT NULL,
                 selected_id INTEGER,
                 edited_from INTEGER
             );
             CREATE TABLE options (
                 decision_id INTEGER NOT NULL,
                 id INTEGER NOT NULL,
                 scope TEXT NOT NULL,
                 duration TEXT NOT NULL,
                 fields TEXT NOT NULL,
                 PRIMARY KEY (decision_id, id)
             );
             CREATE TABLE permissions (
                 decision_id INTEGER PRIMARY KEY,
                 scope TEXT NOT NULL,
                 duration TEXT NOT NULL,
                 fields TEXT NOT NULL,
                 revoked_at TEXT,
                 ended TEXT
             );",
        )?;
        {
            let mut conn = self.conn();
            let source = conn.transaction()?;
            let target = projection.transaction()?;
            copy_scope(&source, &target, scope)?;
            target.commit()?;
        }
        lock_down(&mut projection)?;
        Ok(FeedbackSession {
            has_decisions: projection.total_changes() > 0,
            conn: Mutex::new(projection),
            schema: schema_description(&limits),
            limits,
        })
    }
}

fn copy_scope(
    source: &Transaction<'_>,
    target: &Transaction<'_>,
    scope: &HistoryScope,
) -> anyhow::Result<()> {
    let scoped = "FROM decisions d WHERE d.owner = ?1 AND d.client = ?2 AND d.source = ?3";
    let scope_params = params![scope.owner, scope.client, scope.source];
    target.execute_batch(
        "CREATE TEMP TABLE ids (stored TEXT PRIMARY KEY, projected INTEGER NOT NULL)",
    )?;
    {
        let mut read = source.prepare(&format!(
            "SELECT d.id, d.client, d.decided_at, d.resource, d.fields, d.purpose, d.choice, d.selected_id, d.edited_from
             {scoped} ORDER BY d.decided_at, d.rowid"
        ))?;
        let mut rows = read.query(scope_params)?;
        let mut projected: i64 = 0;
        while let Some(row) = rows.next()? {
            projected += 1;
            let stored: String = row.get(0)?;
            target.execute(
                "INSERT INTO temp.ids (stored, projected) VALUES (?1, ?2)",
                params![stored, projected],
            )?;
            target.execute(
                "INSERT INTO decisions VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    projected,
                    row.get::<_, String>(1)?,
                    rfc3339(row.get(2)?)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                ],
            )?;
        }
    }
    {
        let mut read = source.prepare(&format!(
            "SELECT o.decision_id, o.id, o.scope, o.duration, o.fields
             FROM options o WHERE o.decision_id IN (SELECT d.id {scoped})"
        ))?;
        let mut rows = read.query(scope_params)?;
        while let Some(row) = rows.next()? {
            target.execute(
                "INSERT INTO options SELECT projected, ?2, ?3, ?4, ?5 FROM temp.ids WHERE stored = ?1",
                params![
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ],
            )?;
        }
    }
    {
        let mut read = source.prepare(&format!(
            "SELECT p.decision_id, p.scope, p.duration, p.fields, p.ended_at, p.ended
             FROM permissions p WHERE p.decision_id IN (SELECT d.id {scoped})"
        ))?;
        let mut rows = read.query(scope_params)?;
        while let Some(row) = rows.next()? {
            let ended_at = row.get::<_, Option<i64>>(4)?.map(rfc3339).transpose()?;
            target.execute(
                "INSERT INTO permissions SELECT projected, ?2, ?3, ?4, ?5, ?6 FROM temp.ids WHERE stored = ?1",
                params![
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    ended_at,
                    row.get::<_, Option<String>>(5)?,
                ],
            )?;
        }
    }
    target.execute_batch("DROP TABLE temp.ids")?;
    Ok(())
}

fn lock_down(conn: &mut Connection) -> anyhow::Result<()> {
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;")?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, VALUE_MAX_BYTES)?;
    conn.authorizer(Some(authorize))?;
    Ok(())
}

fn authorize(ctx: AuthContext<'_>) -> Authorization {
    let allowed = match ctx.action {
        AuthAction::Select | AuthAction::Recursive => true,
        AuthAction::Read { table_name, .. } => match ctx.database_name {
            _ if table_name.starts_with("sqlite_") => false,
            Some("main") => {
                PROJECTION_TABLES.contains(&table_name)
                    || TABLE_VALUED_FUNCTIONS.contains(&table_name)
            }
            Some(_) => false,
            None => true,
        },
        AuthAction::Function { function_name } => ALLOWED_FUNCTIONS.contains(&function_name),
        _ => false,
    };
    if allowed {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}

/// One suggestion conversation's read-only view of its scoped history.
pub struct FeedbackSession {
    pub(crate) has_decisions: bool,
    conn: Mutex<Connection>,
    limits: QueryLimits,
    schema: String,
}

impl FeedbackSession {
    /// Describes the tables for the suggestion model, as the `query_feedback` tool description.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Runs one read-only statement and returns one page of whole rows as JSON. Error text is
    /// for the suggestion model only.
    pub fn query(&self, sql: &str) -> anyhow::Result<String> {
        ensure!(
            sql.len() <= self.limits.sql_bytes,
            "invalid_sql: statement exceeds {} bytes",
            self.limits.sql_bytes
        );
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let deadline = Instant::now() + self.limits.query_time;
        conn.progress_handler(PROGRESS_OPS, Some(move || Instant::now() >= deadline))?;
        let page = read_page(&conn, sql, self.limits.page_bytes);
        conn.progress_handler(0, None::<fn() -> bool>)?;
        page
    }
}

fn read_page(conn: &Connection, sql: &str, page_bytes: usize) -> anyhow::Result<String> {
    let invalid = |err: rusqlite::Error| match err.sqlite_error_code() {
        Some(ErrorCode::OperationInterrupted) => {
            anyhow!("query_timeout: the query ran past its time limit")
        }
        _ => anyhow!("invalid_sql: {err}"),
    };
    let mut stmt = conn.prepare(sql).map_err(invalid)?;
    ensure!(
        stmt.readonly(),
        "invalid_sql: only SELECT statements are allowed"
    );
    let columns: Vec<String> = stmt.column_names().map(String::from).collect();
    let width = columns.len();
    let mut used = json!({ "columns": columns, "rows": [], "truncated": false })
        .to_string()
        .len();
    let mut rows = Vec::new();
    let mut truncated = false;
    let mut cursor = stmt.query([]).map_err(invalid)?;
    while let Some(row) = cursor.next().map_err(invalid)? {
        let cells = (0..width)
            .map(|i| row.get_ref(i).map(cell))
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(invalid)?;
        let encoded = Value::Array(cells);
        let size = encoded.to_string().len() + usize::from(!rows.is_empty());
        if used + size > page_bytes {
            truncated = true;
            break;
        }
        used += size;
        rows.push(encoded);
    }
    ensure!(
        !(truncated && rows.is_empty()),
        "row_too_large: one row exceeds {page_bytes} bytes; select fewer or shorter columns"
    );
    Ok(json!({ "columns": columns, "rows": rows, "truncated": truncated }).to_string())
}

fn schema_description(limits: &QueryLimits) -> String {
    let QueryLimits {
        page_bytes,
        sql_bytes,
        ..
    } = limits;
    format!(
        "Runs one read-only SQLite SELECT over the owner's past approval decisions for this client and source. Use it to see what the owner chose before; nothing it returns grants access.\n\n\
         Tables:\n\
         - decisions(id, client, decided_at, resource, fields, purpose, choice, selected_id, edited_from): one row per explicit decision. decided_at is RFC 3339 UTC. resource, fields and purpose describe the data that was requested. choice is selected, custom, send_once or deny. selected_id is the option chosen when choice is selected. edited_from is the option the owner edited into a custom rule, or null when they started from blank.\n\
         - options(decision_id, id, scope, duration, fields): the reusable options shown for that decision, numbered from 1 in display order. Send once and Deny were always available and are not listed. An option the owner did not pick is not a denial.\n\
         - permissions(decision_id, scope, duration, fields, revoked_at, ended): the rule actually saved when choice is selected or custom. ended is revoked or replaced when the owner manually ended it at revoked_at; both are null while it stands and after it expires on its own.\n\n\
         Every fields column holds comma-separated field codes in alphabetical order, so equal sets compare equal. Rows have no order without ORDER BY. The result is {{\"columns\": [...], \"rows\": [[...]], \"truncated\": bool}} with at most {page_bytes} bytes of whole rows; when truncated is true, narrow the query or page with LIMIT and OFFSET. SQL may be at most {sql_bytes} bytes."
    )
}

fn cell(value: ValueRef<'_>) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(hex::encode(b)),
    }
}

#[derive(Clone)]
struct CanonicalRule {
    scope: String,
    duration: String,
    fields: String,
}

impl CanonicalRule {
    fn new(rule: &Rule) -> anyhow::Result<Self> {
        Ok(Self {
            scope: label("scope", &rule.scope)?,
            duration: label("duration", &rule.duration)?,
            fields: field_list(&rule.fields)?,
        })
    }
}

fn label(kind: &str, value: &str) -> anyhow::Result<String> {
    let mut chars = value.chars();
    let valid = value.len() <= LABEL_MAX
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    ensure!(valid, "{kind} is not a controlled code");
    Ok(value.to_string())
}

fn field_list(fields: &[String]) -> anyhow::Result<String> {
    ensure!(!fields.is_empty(), "fields are empty");
    let mut codes = fields
        .iter()
        .map(|f| label("field", f))
        .collect::<anyhow::Result<Vec<_>>>()?;
    codes.sort();
    codes.dedup();
    Ok(codes.join(","))
}

fn rfc3339(unix: i64) -> anyhow::Result<String> {
    Ok(OffsetDateTime::from_unix_timestamp(unix)?.format(&Rfc3339)?)
}
