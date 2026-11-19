//! SQLite persistence and append-only event log for Deadhand.

pub mod schema;

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use dh_core::ids::*;
use dh_core::types::*;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("decode error: {0}")]
    Decode(String),

    #[error("not found: {0}")]
    NotFound(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone)]
pub struct StoredEvent {
    pub seq: i64,
    pub engagement_id: String,
    pub ts: DateTime<Utc>,
    pub agent: String,
    pub kind: String,
    pub payload: Value,
}

#[derive(Debug, Clone)]
pub struct AgentSession {
    pub id: AgentSessionId,
    pub engagement_id: EngagementId,
    pub agent: String,
    pub role: String,
    pub mission: String,
    pub status: String,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_usd: f64,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub seq: i64,
    pub role: String,
    pub content: String,
    pub tool_calls: Option<Value>,
    pub tokens: u32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct Store {
    conn: Mutex<Connection>,
    path: PathBuf,
    event_log: Option<Mutex<File>>,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::open_inner(path.as_ref(), None)
    }

    pub fn open_with_event_log(
        path: impl AsRef<Path>,
        event_log: impl AsRef<Path>,
    ) -> StoreResult<Self> {
        Self::open_inner(path.as_ref(), Some(event_log.as_ref()))
    }

    fn open_inner(path: &Path, event_log: Option<&Path>) -> StoreResult<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(schema::SCHEMA)?;
        let event_log = match event_log {
            Some(log_path) => {
                if let Some(parent) = log_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                Some(Mutex::new(
                    OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(log_path)?,
                ))
            }
            None => None,
        };
        Ok(Self {
            conn: Mutex::new(conn),
            path: path.to_path_buf(),
            event_log,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    // ------------------------------------------------------------------
    // Engagements
    // ------------------------------------------------------------------

    pub fn insert_engagement(&self, engagement: &Engagement) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO engagements
             (id, name, target, scope, mode, phase, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                engagement.id.to_string(),
                engagement.name,
                engagement.target,
                json(&engagement.scope),
                json(&engagement.mode),
                json(&engagement.phase),
                json(&engagement.status),
                ts(&engagement.created_at),
                ts(&engagement.updated_at),
            ],
        )?;
        Ok(())
    }

    pub fn get_engagement(&self, id: EngagementId) -> StoreResult<Engagement> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT * FROM engagements WHERE id = ?1",
            params![id.to_string()],
            row_to_engagement,
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("engagement {id}")))
    }

    pub fn set_engagement_phase(
        &self,
        id: EngagementId,
        phase: Phase,
        status: RunStatus,
    ) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE engagements SET phase = ?2, status = ?3, updated_at = ?4 WHERE id = ?1",
            params![id.to_string(), json(&phase), json(&status), ts(&Utc::now())],
        )?;
        Ok(())
    }

    pub fn list_engagements(&self) -> StoreResult<Vec<Engagement>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT * FROM engagements ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], row_to_engagement)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    // ------------------------------------------------------------------
    // Assets and endpoints
    // ------------------------------------------------------------------

    pub fn upsert_asset(
        &self,
        engagement_id: EngagementId,
        kind: AssetKind,
        value: &str,
        attrs: &Value,
    ) -> StoreResult<Asset> {
        let now = Utc::now();
        let conn = self.conn.lock();
        let id = AssetId::new();
        conn.query_row(
            "INSERT INTO assets (id, engagement_id, kind, value, attrs, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
             ON CONFLICT(engagement_id, kind, value) DO UPDATE SET
                attrs = excluded.attrs,
                last_seen = excluded.last_seen
             RETURNING *",
            params![
                id.to_string(),
                engagement_id.to_string(),
                json(&kind),
                value,
                json(attrs),
                ts(&now)
            ],
            row_to_asset,
        )
        .map_err(Into::into)
    }

    pub fn list_assets(&self, engagement_id: EngagementId) -> StoreResult<Vec<Asset>> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare("SELECT * FROM assets WHERE engagement_id = ?1 ORDER BY first_seen")?;
        let rows = stmt.query_map(params![engagement_id.to_string()], row_to_asset)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_endpoint(
        &self,
        engagement_id: EngagementId,
        asset_id: AssetId,
        method: &str,
        path: &str,
        params_list: &[Param],
        auth_required: Option<bool>,
        tech: &[String],
        status_code: Option<u16>,
        content_type: Option<&str>,
    ) -> StoreResult<Endpoint> {
        let now = Utc::now();
        let id = EndpointId::new();
        let method = method.to_ascii_uppercase();
        let conn = self.conn.lock();
        conn.query_row(
            "INSERT INTO endpoints
                (id, engagement_id, asset_id, method, path, params, auth_required, tech,
                 status_code, content_type, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
             ON CONFLICT(engagement_id, asset_id, method, path) DO UPDATE SET
                params = CASE WHEN excluded.params = '[]' THEN params ELSE excluded.params END,
                auth_required = COALESCE(excluded.auth_required, auth_required),
                tech = CASE WHEN excluded.tech = '[]' THEN tech ELSE excluded.tech END,
                status_code = COALESCE(excluded.status_code, status_code),
                content_type = COALESCE(excluded.content_type, content_type),
                updated_at = excluded.updated_at
             RETURNING *",
            params![
                id.to_string(),
                engagement_id.to_string(),
                asset_id.to_string(),
                method,
                path,
                json(&params_list),
                auth_required.map(|v| v as i64),
                json(&tech),
                status_code.map(|v| v as i64),
                content_type,
                ts(&now),
            ],
            row_to_endpoint,
        )
        .map_err(Into::into)
    }

    pub fn list_endpoints(&self, engagement_id: EngagementId) -> StoreResult<Vec<Endpoint>> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare("SELECT * FROM endpoints WHERE engagement_id = ?1 ORDER BY path, method")?;
        let rows = stmt.query_map(params![engagement_id.to_string()], row_to_endpoint)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_endpoint(&self, id: EndpointId) -> StoreResult<Endpoint> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT * FROM endpoints WHERE id = ?1",
            params![id.to_string()],
            row_to_endpoint,
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("endpoint {id}")))
    }

    // ------------------------------------------------------------------
    // Findings and evidence
    // ------------------------------------------------------------------

    pub fn insert_finding(&self, finding: &Finding) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO findings
             (id, engagement_id, title, class, cwe, endpoint_id, param, severity,
              cvss_vector, cvss_score, confidence, status, impact, remediation,
              created_by, validated_by, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                finding.id.to_string(),
                finding.engagement_id.to_string(),
                finding.title,
                json(&finding.class),
                finding.cwe,
                finding.endpoint_id.map(|v| v.to_string()),
                finding.param,
                json(&finding.severity),
                finding.cvss_vector,
                finding.cvss_score.map(|v| v as f64),
                finding.confidence as f64,
                json(&finding.status),
                finding.impact,
                finding.remediation,
                finding.created_by,
                finding.validated_by,
                ts(&finding.created_at),
                ts(&finding.updated_at),
            ],
        )?;
        Ok(())
    }

    pub fn insert_evidence(&self, evidence: &Evidence) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO evidence (id, finding_id, kind, path, sha256, meta, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                evidence.id.to_string(),
                evidence.finding_id.map(|v| v.to_string()),
                json(&evidence.kind),
                evidence.path,
                evidence.sha256,
                json(&evidence.meta),
                ts(&evidence.created_at),
            ],
        )?;
        Ok(())
    }

    pub fn update_finding_status(
        &self,
        id: FindingId,
        status: FindingStatus,
        validated_by: Option<&str>,
    ) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE findings SET status = ?2, validated_by = COALESCE(?3, validated_by),
                    updated_at = ?4 WHERE id = ?1",
            params![id.to_string(), json(&status), validated_by, ts(&Utc::now())],
        )?;
        Ok(())
    }

    pub fn update_finding_confidence(&self, id: FindingId, confidence: f32) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE findings SET confidence = ?2, updated_at = ?3 WHERE id = ?1",
            params![id.to_string(), confidence as f64, ts(&Utc::now())],
        )?;
        Ok(())
    }

    pub fn update_finding_scoring(
        &self,
        id: FindingId,
        severity: Severity,
        cvss_vector: Option<&str>,
        cvss_score: Option<f32>,
    ) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE findings SET severity = ?2, cvss_vector = ?3, cvss_score = ?4,
                    updated_at = ?5 WHERE id = ?1",
            params![
                id.to_string(),
                json(&severity),
                cvss_vector,
                cvss_score.map(|v| v as f64),
                ts(&Utc::now())
            ],
        )?;
        Ok(())
    }

    pub fn get_finding(&self, id: FindingId) -> StoreResult<Finding> {
        let conn = self.conn.lock();
        let mut finding = conn
            .query_row(
                "SELECT * FROM findings WHERE id = ?1",
                params![id.to_string()],
                row_to_finding,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("finding {id}")))?;
        drop(conn);
        finding.evidence = self.list_evidence(Some(id))?;
        Ok(finding)
    }

    pub fn list_findings(&self, engagement_id: EngagementId) -> StoreResult<Vec<Finding>> {
        let mut findings = {
            let conn = self.conn.lock();
            let mut stmt = conn.prepare(
                "SELECT * FROM findings WHERE engagement_id = ?1 ORDER BY created_at DESC",
            )?;
            let rows = stmt.query_map(params![engagement_id.to_string()], row_to_finding)?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for finding in &mut findings {
            finding.evidence = self.list_evidence(Some(finding.id))?;
        }
        Ok(findings)
    }

    pub fn list_evidence(&self, finding_id: Option<FindingId>) -> StoreResult<Vec<Evidence>> {
        let conn = self.conn.lock();
        let (sql, param): (&str, Option<String>) = match finding_id {
            Some(id) => (
                "SELECT * FROM evidence WHERE finding_id = ?1 ORDER BY created_at",
                Some(id.to_string()),
            ),
            None => ("SELECT * FROM evidence ORDER BY created_at", None),
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = match param {
            Some(id) => stmt.query_map(params![id], row_to_evidence)?,
            None => stmt.query_map([], row_to_evidence)?,
        };
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    // ------------------------------------------------------------------
    // Events
    // ------------------------------------------------------------------

    pub fn append_event(
        &self,
        engagement_id: EngagementId,
        agent: &str,
        kind: &str,
        payload: &Value,
    ) -> StoreResult<i64> {
        let now = Utc::now();
        let payload_text = serde_json::to_string(payload)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO events (engagement_id, ts, agent, kind, payload)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                engagement_id.to_string(),
                ts(&now),
                agent,
                kind,
                payload_text
            ],
        )?;
        let seq = conn.last_insert_rowid();
        drop(conn);

        if let Some(log) = &self.event_log {
            let line = serde_json::json!({
                "seq": seq,
                "engagement_id": engagement_id.to_string(),
                "ts": ts(&now),
                "agent": agent,
                "kind": kind,
                "payload": payload,
            });
            let mut file = log.lock();
            writeln!(file, "{line}")?;
            file.flush()?;
        }
        Ok(seq)
    }

    pub fn count_events(&self, engagement_id: EngagementId) -> StoreResult<u64> {
        let conn = self.conn.lock();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE engagement_id = ?1",
            params![engagement_id.to_string()],
            |row| row.get(0),
        )?;
        Ok(count as u64)
    }

    pub fn list_events(
        &self,
        engagement_id: EngagementId,
        after_seq: i64,
        limit: usize,
    ) -> StoreResult<Vec<StoredEvent>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT seq, engagement_id, ts, agent, kind, payload
             FROM events WHERE engagement_id = ?1 AND seq > ?2
             ORDER BY seq LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![engagement_id.to_string(), after_seq, limit as i64],
            |row| {
                Ok(StoredEvent {
                    seq: row.get("seq")?,
                    engagement_id: row.get("engagement_id")?,
                    ts: parse_ts_col(&row.get::<_, String>("ts")?)?,
                    agent: row.get("agent")?,
                    kind: row.get("kind")?,
                    payload: parse_json_col(&row.get::<_, String>("payload")?)?,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    // ------------------------------------------------------------------
    // Agent sessions and messages
    // ------------------------------------------------------------------

    pub fn create_agent_session(
        &self,
        engagement_id: EngagementId,
        agent: &str,
        role: &str,
        mission: &str,
    ) -> StoreResult<AgentSessionId> {
        let id = AgentSessionId::new();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO agent_sessions
             (id, engagement_id, agent, role, mission, status, started_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'running', ?6)",
            params![
                id.to_string(),
                engagement_id.to_string(),
                agent,
                role,
                mission,
                ts(&Utc::now())
            ],
        )?;
        Ok(id)
    }

    pub fn finish_agent_session(
        &self,
        id: AgentSessionId,
        status: &str,
        tokens_in: u64,
        tokens_out: u64,
        cost_usd: f64,
    ) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE agent_sessions SET status = ?2, tokens_in = ?3, tokens_out = ?4,
                    cost_usd = ?5, ended_at = ?6 WHERE id = ?1",
            params![
                id.to_string(),
                status,
                tokens_in as i64,
                tokens_out as i64,
                cost_usd,
                ts(&Utc::now())
            ],
        )?;
        Ok(())
    }

    pub fn append_message(
        &self,
        session_id: AgentSessionId,
        role: &str,
        content: &str,
        tool_calls: Option<&Value>,
        tokens: u32,
    ) -> StoreResult<i64> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO messages (session_id, role, content, tool_calls, tokens, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                session_id.to_string(),
                role,
                content,
                tool_calls.map(serde_json::to_string).transpose()?,
                tokens,
                ts(&Utc::now())
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_messages(&self, session_id: AgentSessionId) -> StoreResult<Vec<StoredMessage>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT seq, role, content, tool_calls, tokens, created_at
             FROM messages WHERE session_id = ?1 ORDER BY seq",
        )?;
        let rows = stmt.query_map(params![session_id.to_string()], |row| {
            let tool_calls: Option<String> = row.get("tool_calls")?;
            Ok(StoredMessage {
                seq: row.get("seq")?,
                role: row.get("role")?,
                content: row.get("content")?,
                tool_calls: tool_calls.as_deref().map(parse_json_col).transpose()?,
                tokens: row.get::<_, i64>("tokens")? as u32,
                created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    // ------------------------------------------------------------------
    // Chain candidates
    // ------------------------------------------------------------------

    pub fn insert_chain(&self, chain: &ChainCandidate) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO chain_candidates
             (id, engagement_id, title, steps, confidence, impact, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                chain.id.to_string(),
                chain.engagement_id.to_string(),
                chain.title,
                json(&chain.steps),
                chain.confidence as f64,
                chain.impact,
                json(&chain.status),
                ts(&chain.created_at),
            ],
        )?;
        Ok(())
    }

    pub fn list_chains(&self, engagement_id: EngagementId) -> StoreResult<Vec<ChainCandidate>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM chain_candidates WHERE engagement_id = ?1
             ORDER BY confidence DESC, created_at",
        )?;
        let rows = stmt.query_map(params![engagement_id.to_string()], |row| {
            Ok(ChainCandidate {
                id: parse_id(row.get::<_, String>("id")?)?,
                engagement_id: parse_id(row.get::<_, String>("engagement_id")?)?,
                title: row.get("title")?,
                steps: parse_json_col(&row.get::<_, String>("steps")?)?,
                confidence: row.get::<_, f64>("confidence")? as f32,
                impact: row.get("impact")?,
                status: parse_json_col(&row.get::<_, String>("status")?)?,
                created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    // ------------------------------------------------------------------
    // Approvals
    // ------------------------------------------------------------------

    pub fn request_approval(
        &self,
        engagement_id: EngagementId,
        agent: &str,
        action: &str,
        reason: &str,
    ) -> StoreResult<ApprovalId> {
        let id = ApprovalId::new();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO approvals (id, engagement_id, agent, action, reason, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id.to_string(),
                engagement_id.to_string(),
                agent,
                action,
                reason,
                json(&ApprovalStatus::Pending),
                ts(&Utc::now())
            ],
        )?;
        Ok(id)
    }

    pub fn decide_approval(&self, id: ApprovalId, approved: bool) -> StoreResult<()> {
        let conn = self.conn.lock();
        let status = if approved {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Denied
        };
        conn.execute(
            "UPDATE approvals SET status = ?2, decided_at = ?3 WHERE id = ?1",
            params![id.to_string(), json(&status), ts(&Utc::now())],
        )?;
        Ok(())
    }

    pub fn get_approval(&self, id: ApprovalId) -> StoreResult<Approval> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT * FROM approvals WHERE id = ?1",
            params![id.to_string()],
            |row| {
                let decided: Option<String> = row.get("decided_at")?;
                Ok(Approval {
                    id: parse_id(row.get::<_, String>("id")?)?,
                    engagement_id: parse_id(row.get::<_, String>("engagement_id")?)?,
                    agent: row.get("agent")?,
                    action: row.get("action")?,
                    reason: row.get("reason")?,
                    status: parse_json_col(&row.get::<_, String>("status")?)?,
                    created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
                    decided_at: decided.map(|s| parse_ts_col(&s)).transpose()?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("approval {id}")))
    }

    pub fn list_pending_approvals(
        &self,
        engagement_id: EngagementId,
    ) -> StoreResult<Vec<Approval>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM approvals WHERE engagement_id = ?1 AND status = ?2
             ORDER BY created_at",
        )?;
        let rows = stmt.query_map(
            params![engagement_id.to_string(), json(&ApprovalStatus::Pending)],
            |row| {
                Ok(Approval {
                    id: parse_id(row.get::<_, String>("id")?)?,
                    engagement_id: parse_id(row.get::<_, String>("engagement_id")?)?,
                    agent: row.get("agent")?,
                    action: row.get("action")?,
                    reason: row.get("reason")?,
                    status: parse_json_col(&row.get::<_, String>("status")?)?,
                    created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
                    decided_at: None,
                })
            },
        )?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    // ------------------------------------------------------------------
    // Work queue
    // ------------------------------------------------------------------

    pub fn offer_work_item(
        &self,
        engagement_id: EngagementId,
        endpoint_id: EndpointId,
        class: VulnClass,
    ) -> StoreResult<WorkItem> {
        let id = WorkItemId::new();
        let now = ts(&Utc::now());
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR IGNORE INTO work_items
             (id, engagement_id, endpoint_id, class, status, attempts, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?6)",
            params![
                id.to_string(),
                engagement_id.to_string(),
                endpoint_id.to_string(),
                json(&class),
                json(&WorkStatus::Pending),
                now
            ],
        )?;
        conn.query_row(
            "SELECT * FROM work_items WHERE engagement_id = ?1 AND endpoint_id = ?2 AND class = ?3",
            params![
                engagement_id.to_string(),
                endpoint_id.to_string(),
                json(&class)
            ],
            row_to_work_item,
        )
        .map_err(Into::into)
    }

    pub fn claim_work_item(
        &self,
        engagement_id: EngagementId,
        agent: &str,
    ) -> StoreResult<Option<WorkItem>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let candidate: Option<WorkItem> = tx
            .query_row(
                "SELECT * FROM work_items
                 WHERE engagement_id = ?1 AND status = ?2
                 ORDER BY created_at LIMIT 1",
                params![engagement_id.to_string(), json(&WorkStatus::Pending)],
                row_to_work_item,
            )
            .optional()?;
        let Some(mut item) = candidate else {
            tx.commit()?;
            return Ok(None);
        };
        tx.execute(
            "UPDATE work_items SET status = ?2, assigned_agent = ?3, attempts = attempts + 1,
                    updated_at = ?4 WHERE id = ?1",
            params![
                item.id.to_string(),
                json(&WorkStatus::Running),
                agent,
                ts(&Utc::now())
            ],
        )?;
        tx.commit()?;
        item.status = WorkStatus::Running;
        item.assigned_agent = Some(agent.to_string());
        item.attempts += 1;
        Ok(Some(item))
    }

    pub fn set_work_item_status(&self, id: WorkItemId, status: WorkStatus) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE work_items SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![id.to_string(), json(&status), ts(&Utc::now())],
        )?;
        Ok(())
    }

    pub fn count_work_items(
        &self,
        engagement_id: EngagementId,
        status: WorkStatus,
    ) -> StoreResult<u64> {
        let conn = self.conn.lock();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM work_items WHERE engagement_id = ?1 AND status = ?2",
            params![engagement_id.to_string(), json(&status)],
            |row| row.get(0),
        )?;
        Ok(count as u64)
    }

    // ------------------------------------------------------------------
    // Leads
    // ------------------------------------------------------------------

    pub fn insert_lead(&self, lead: &Lead) -> StoreResult<bool> {
        let conn = self.conn.lock();
        let changed = conn.execute(
            "INSERT OR IGNORE INTO leads
             (id, engagement_id, kind, value, location, confidence, dedupe_hash, attrs, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                lead.id.to_string(),
                lead.engagement_id.to_string(),
                json(&lead.kind),
                lead.value,
                lead.location.as_ref().map(json),
                lead.confidence as f64,
                lead.dedupe_hash,
                json(&lead.attrs),
                ts(&lead.created_at),
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn list_leads(&self, engagement_id: EngagementId, limit: usize) -> StoreResult<Vec<Lead>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM leads WHERE engagement_id = ?1
             ORDER BY confidence DESC, created_at LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![engagement_id.to_string(), limit as i64], |row| {
            let location: Option<String> = row.get("location")?;
            Ok(Lead {
                id: parse_id(row.get::<_, String>("id")?)?,
                engagement_id: parse_id(row.get::<_, String>("engagement_id")?)?,
                kind: parse_json_col(&row.get::<_, String>("kind")?)?,
                value: row.get("value")?,
                location: location.as_deref().map(parse_json_col).transpose()?,
                confidence: row.get::<_, f64>("confidence")? as f32,
                dedupe_hash: row.get("dedupe_hash")?,
                attrs: parse_json_col(&row.get::<_, String>("attrs")?)?,
                created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    // ------------------------------------------------------------------
    // Budget ledger
    // ------------------------------------------------------------------

    pub fn record_budget(
        &self,
        engagement_id: EngagementId,
        kind: &str,
        amount: f64,
        note: &str,
    ) -> StoreResult<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO budget_ledger (engagement_id, ts, kind, amount, note)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                engagement_id.to_string(),
                ts(&Utc::now()),
                kind,
                amount,
                note
            ],
        )?;
        Ok(())
    }
}

// ----------------------------------------------------------------------
// Row mapping helpers
// ----------------------------------------------------------------------

fn json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("domain types are serializable")
}

fn ts(value: &DateTime<Utc>) -> String {
    value.to_rfc3339()
}

fn conv<E>(error: E) -> rusqlite::Error
where
    E: std::error::Error + Send + Sync + 'static,
{
    rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(error))
}

fn parse_json_col<T: DeserializeOwned>(value: &str) -> rusqlite::Result<T> {
    serde_json::from_str(value).map_err(conv)
}

fn parse_ts_col(value: &str) -> rusqlite::Result<DateTime<Utc>> {
    Ok(DateTime::parse_from_rfc3339(value)
        .map_err(conv)?
        .with_timezone(&Utc))
}

fn parse_id<T>(value: String) -> rusqlite::Result<T>
where
    T: FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    value.parse::<T>().map_err(conv)
}

fn row_to_engagement(row: &Row<'_>) -> rusqlite::Result<Engagement> {
    Ok(Engagement {
        id: parse_id(row.get::<_, String>("id")?)?,
        name: row.get("name")?,
        target: row.get("target")?,
        scope: parse_json_col(&row.get::<_, String>("scope")?)?,
        mode: parse_json_col(&row.get::<_, String>("mode")?)?,
        phase: parse_json_col(&row.get::<_, String>("phase")?)?,
        status: parse_json_col(&row.get::<_, String>("status")?)?,
        created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
        updated_at: parse_ts_col(&row.get::<_, String>("updated_at")?)?,
    })
}

fn row_to_asset(row: &Row<'_>) -> rusqlite::Result<Asset> {
    Ok(Asset {
        id: parse_id(row.get::<_, String>("id")?)?,
        engagement_id: parse_id(row.get::<_, String>("engagement_id")?)?,
        kind: parse_json_col(&row.get::<_, String>("kind")?)?,
        value: row.get("value")?,
        attrs: parse_json_col(&row.get::<_, String>("attrs")?)?,
        first_seen: parse_ts_col(&row.get::<_, String>("first_seen")?)?,
        last_seen: parse_ts_col(&row.get::<_, String>("last_seen")?)?,
    })
}

fn row_to_endpoint(row: &Row<'_>) -> rusqlite::Result<Endpoint> {
    let auth_required: Option<i64> = row.get("auth_required")?;
    let status_code: Option<i64> = row.get("status_code")?;
    Ok(Endpoint {
        id: parse_id(row.get::<_, String>("id")?)?,
        engagement_id: parse_id(row.get::<_, String>("engagement_id")?)?,
        asset_id: parse_id(row.get::<_, String>("asset_id")?)?,
        method: row.get("method")?,
        path: row.get("path")?,
        params: parse_json_col(&row.get::<_, String>("params")?)?,
        auth_required: auth_required.map(|v| v != 0),
        tech: parse_json_col(&row.get::<_, String>("tech")?)?,
        status_code: status_code.map(|v| v as u16),
        content_type: row.get("content_type")?,
        created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
        updated_at: parse_ts_col(&row.get::<_, String>("updated_at")?)?,
    })
}

fn row_to_finding(row: &Row<'_>) -> rusqlite::Result<Finding> {
    let endpoint_id: Option<String> = row.get("endpoint_id")?;
    let cvss_score: Option<f64> = row.get("cvss_score")?;
    Ok(Finding {
        id: parse_id(row.get::<_, String>("id")?)?,
        engagement_id: parse_id(row.get::<_, String>("engagement_id")?)?,
        title: row.get("title")?,
        class: parse_json_col(&row.get::<_, String>("class")?)?,
        cwe: row.get("cwe")?,
        endpoint_id: endpoint_id.map(parse_id).transpose()?,
        param: row.get("param")?,
        severity: parse_json_col(&row.get::<_, String>("severity")?)?,
        cvss_vector: row.get("cvss_vector")?,
        cvss_score: cvss_score.map(|v| v as f32),
        confidence: row.get::<_, f64>("confidence")? as f32,
        status: parse_json_col(&row.get::<_, String>("status")?)?,
        impact: row.get("impact")?,
        remediation: row.get("remediation")?,
        evidence: Vec::new(),
        created_by: row.get("created_by")?,
        validated_by: row.get("validated_by")?,
        created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
        updated_at: parse_ts_col(&row.get::<_, String>("updated_at")?)?,
    })
}

fn row_to_evidence(row: &Row<'_>) -> rusqlite::Result<Evidence> {
    let finding_id: Option<String> = row.get("finding_id")?;
    Ok(Evidence {
        id: parse_id(row.get::<_, String>("id")?)?,
        finding_id: finding_id.map(parse_id).transpose()?,
        kind: parse_json_col(&row.get::<_, String>("kind")?)?,
        path: row.get("path")?,
        sha256: row.get("sha256")?,
        meta: parse_json_col(&row.get::<_, String>("meta")?)?,
        created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
    })
}

fn row_to_work_item(row: &Row<'_>) -> rusqlite::Result<WorkItem> {
    Ok(WorkItem {
        id: parse_id(row.get::<_, String>("id")?)?,
        engagement_id: parse_id(row.get::<_, String>("engagement_id")?)?,
        endpoint_id: parse_id(row.get::<_, String>("endpoint_id")?)?,
        class: parse_json_col(&row.get::<_, String>("class")?)?,
        status: parse_json_col(&row.get::<_, String>("status")?)?,
        assigned_agent: row.get("assigned_agent")?,
        attempts: row.get::<_, i64>("attempts")? as u32,
        created_at: parse_ts_col(&row.get::<_, String>("created_at")?)?,
        updated_at: parse_ts_col(&row.get::<_, String>("updated_at")?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dh_core::scope::Scope;

    fn temp_store() -> (Store, PathBuf) {
        let path = std::env::temp_dir().join(format!("deadhand-test-{}.db", uuid::Uuid::new_v4()));
        let store = Store::open(&path).expect("open store");
        (store, path)
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    fn engagement() -> Engagement {
        let now = Utc::now();
        Engagement {
            id: EngagementId::new(),
            name: "test".to_string(),
            target: "http://127.0.0.1:8088".to_string(),
            scope: Scope::from_strings(&["http://127.0.0.1:8088"]).unwrap(),
            mode: RunMode::Auto,
            phase: Phase::Recon,
            status: RunStatus::Running,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn engagement_and_asset_roundtrip() {
        let (store, path) = temp_store();
        let engagement = engagement();
        store.insert_engagement(&engagement).unwrap();
        let loaded = store.get_engagement(engagement.id).unwrap();
        assert_eq!(loaded.name, "test");
        assert_eq!(loaded.mode, RunMode::Auto);

        let asset = store
            .upsert_asset(
                engagement.id,
                AssetKind::Url,
                "http://127.0.0.1:8088",
                &serde_json::json!({"tech": ["axum"]}),
            )
            .unwrap();
        let again = store
            .upsert_asset(
                engagement.id,
                AssetKind::Url,
                "http://127.0.0.1:8088",
                &serde_json::json!({"tech": ["axum", "sqlite"]}),
            )
            .unwrap();
        assert_eq!(asset.id, again.id);
        assert_eq!(store.list_assets(engagement.id).unwrap().len(), 1);
        cleanup(&path);
    }

    #[test]
    fn endpoint_and_finding_roundtrip() {
        let (store, path) = temp_store();
        let engagement = engagement();
        store.insert_engagement(&engagement).unwrap();
        let asset = store
            .upsert_asset(
                engagement.id,
                AssetKind::Url,
                "http://127.0.0.1:8088",
                &Value::Null,
            )
            .unwrap();
        let endpoint = store
            .upsert_endpoint(
                engagement.id,
                asset.id,
                "get",
                "/search",
                &[Param {
                    name: "q".to_string(),
                    location: ParamLocation::Query,
                    sample: Some("test".to_string()),
                }],
                Some(false),
                &["axum".to_string()],
                Some(200),
                Some("text/html"),
            )
            .unwrap();
        let endpoint2 = store
            .upsert_endpoint(
                engagement.id,
                asset.id,
                "GET",
                "/search",
                &[],
                None,
                &[],
                Some(500),
                None,
            )
            .unwrap();
        assert_eq!(endpoint.id, endpoint2.id);
        assert_eq!(store.list_endpoints(engagement.id).unwrap().len(), 1);

        let now = Utc::now();
        let finding = Finding {
            id: FindingId::new(),
            engagement_id: engagement.id,
            title: "SQL injection".to_string(),
            class: VulnClass::SqlInjection,
            cwe: Some("CWE-89".to_string()),
            endpoint_id: Some(endpoint.id),
            param: Some("q".to_string()),
            severity: Severity::High,
            cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".to_string()),
            cvss_score: Some(7.5),
            confidence: 0.98,
            status: FindingStatus::Validated,
            impact: Some("data exposure".to_string()),
            remediation: Some("parameterized queries".to_string()),
            evidence: Vec::new(),
            created_by: "sqli".to_string(),
            validated_by: Some("validator".to_string()),
            created_at: now,
            updated_at: now,
        };
        store.insert_finding(&finding).unwrap();
        store
            .insert_evidence(&Evidence {
                id: EvidenceId::new(),
                finding_id: Some(finding.id),
                kind: EvidenceKind::HttpTranscript,
                path: "evidence/t.json".to_string(),
                sha256: "abc".to_string(),
                meta: serde_json::json!({"status": 500}),
                created_at: now,
            })
            .unwrap();
        let loaded = store.get_finding(finding.id).unwrap();
        assert_eq!(loaded.evidence.len(), 1);
        assert_eq!(loaded.class, VulnClass::SqlInjection);
        cleanup(&path);
    }

    #[test]
    fn events_are_ordered_and_durable() {
        let (store, path) = temp_store();
        let engagement = engagement();
        store.insert_engagement(&engagement).unwrap();
        let seq1 = store
            .append_event(engagement.id, "recon", "tool", &serde_json::json!({"n": 1}))
            .unwrap();
        let seq2 = store
            .append_event(engagement.id, "recon", "tool", &serde_json::json!({"n": 2}))
            .unwrap();
        assert!(seq2 > seq1);
        let events = store.list_events(engagement.id, 0, 10).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].payload["n"], 2);
        cleanup(&path);
    }

    #[test]
    fn work_item_is_claimed_once() {
        let (store, path) = temp_store();
        let engagement = engagement();
        store.insert_engagement(&engagement).unwrap();
        let asset = store
            .upsert_asset(
                engagement.id,
                AssetKind::Url,
                "http://127.0.0.1:8088",
                &Value::Null,
            )
            .unwrap();
        let endpoint = store
            .upsert_endpoint(
                engagement.id,
                asset.id,
                "GET",
                "/search",
                &[],
                None,
                &[],
                None,
                None,
            )
            .unwrap();
        let item = store
            .offer_work_item(engagement.id, endpoint.id, VulnClass::SqlInjection)
            .unwrap();
        let claimed = store
            .claim_work_item(engagement.id, "sqli-1")
            .unwrap()
            .expect("claim");
        assert_eq!(claimed.id, item.id);
        assert!(store
            .claim_work_item(engagement.id, "sqli-2")
            .unwrap()
            .is_none());
        cleanup(&path);
    }

    #[test]
    fn approval_flow() {
        let (store, path) = temp_store();
        let engagement = engagement();
        store.insert_engagement(&engagement).unwrap();
        let id = store
            .request_approval(engagement.id, "sqli", "extract rows", "high impact")
            .unwrap();
        assert_eq!(
            store.list_pending_approvals(engagement.id).unwrap().len(),
            1
        );
        store.decide_approval(id, true).unwrap();
        assert!(store
            .list_pending_approvals(engagement.id)
            .unwrap()
            .is_empty());
        assert_eq!(
            store.get_approval(id).unwrap().status,
            dh_core::types::ApprovalStatus::Approved
        );
        cleanup(&path);
    }
}
