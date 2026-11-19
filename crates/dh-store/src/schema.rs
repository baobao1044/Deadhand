pub const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    scope TEXT NOT NULL,
    mode TEXT NOT NULL,
    phase TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    attrs TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(engagement_id, kind, value)
);

CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    params TEXT NOT NULL DEFAULT '[]',
    auth_required INTEGER,
    tech TEXT NOT NULL DEFAULT '[]',
    status_code INTEGER,
    content_type TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(engagement_id, asset_id, method, path)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    class TEXT NOT NULL,
    cwe TEXT,
    endpoint_id TEXT,
    param TEXT,
    severity TEXT NOT NULL,
    cvss_vector TEXT,
    cvss_score REAL,
    confidence REAL NOT NULL,
    status TEXT NOT NULL,
    impact TEXT,
    remediation TEXT,
    created_by TEXT NOT NULL,
    validated_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY NOT NULL,
    finding_id TEXT REFERENCES findings(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    agent TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_sessions (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    agent TEXT NOT NULL,
    role TEXT NOT NULL,
    mission TEXT NOT NULL,
    status TEXT NOT NULL,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES agent_sessions(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    tool_calls TEXT,
    tokens INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    agent TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS work_items (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    class TEXT NOT NULL,
    status TEXT NOT NULL,
    assigned_agent TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(engagement_id, endpoint_id, class)
);

CREATE TABLE IF NOT EXISTS budget_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    amount REAL NOT NULL,
    note TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS leads (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    location TEXT,
    confidence REAL NOT NULL,
    dedupe_hash TEXT NOT NULL,
    attrs TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, dedupe_hash)
);

CREATE TABLE IF NOT EXISTS probe_runs (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    endpoint_id TEXT NOT NULL,
    class TEXT NOT NULL,
    spec TEXT NOT NULL,
    summary TEXT,
    latency_ms INTEGER,
    evidence_id TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS probe_variants (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    probe_run_id TEXT NOT NULL REFERENCES probe_runs(id) ON DELETE CASCADE,
    payload_id TEXT NOT NULL,
    status INTEGER,
    length INTEGER,
    time_ms REAL,
    simhash INTEGER,
    reflection TEXT,
    error_sig TEXT,
    repeat_ok INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oob_tokens (
    token TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL,
    probe_run_id TEXT,
    kind TEXT NOT NULL,
    created_at TEXT NOT NULL,
    hit_at TEXT
);

CREATE TABLE IF NOT EXISTS oob_hits (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT NOT NULL REFERENCES oob_tokens(token) ON DELETE CASCADE,
    proto TEXT NOT NULL,
    remote_addr TEXT NOT NULL,
    request TEXT NOT NULL,
    ts TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chain_candidates (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    steps TEXT NOT NULL,
    confidence REAL NOT NULL,
    impact TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS race_runs (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    mode TEXT NOT NULL,
    spec TEXT NOT NULL,
    summary TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS race_trials (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    race_run_id TEXT NOT NULL REFERENCES race_runs(id) ON DELETE CASCADE,
    trial INTEGER NOT NULL,
    request_count INTEGER NOT NULL,
    jitter_us INTEGER,
    invariant_ok INTEGER NOT NULL,
    witness TEXT
);

CREATE TABLE IF NOT EXISTS fsm_models (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL,
    name TEXT NOT NULL,
    model TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fsm_violations (
    id TEXT PRIMARY KEY NOT NULL,
    fsm_model_id TEXT NOT NULL REFERENCES fsm_models(id) ON DELETE CASCADE,
    invariant TEXT NOT NULL,
    witness TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS native_targets (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL,
    name TEXT NOT NULL,
    binary_path TEXT NOT NULL,
    harness_path TEXT,
    kind TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fuzz_campaigns (
    id TEXT PRIMARY KEY NOT NULL,
    native_target_id TEXT NOT NULL REFERENCES native_targets(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    execs INTEGER NOT NULL DEFAULT 0,
    execs_per_sec REAL NOT NULL DEFAULT 0,
    crashes INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE TABLE IF NOT EXISTS crashes (
    id TEXT PRIMARY KEY NOT NULL,
    campaign_id TEXT NOT NULL REFERENCES fuzz_campaigns(id) ON DELETE CASCADE,
    signal TEXT NOT NULL,
    class TEXT NOT NULL,
    stack_hash TEXT NOT NULL,
    input_path TEXT NOT NULL,
    trace_path TEXT,
    minimized INTEGER NOT NULL DEFAULT 0,
    reproducible INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(campaign_id, stack_hash)
);

CREATE TABLE IF NOT EXISTS smt_queries (
    id TEXT PRIMARY KEY NOT NULL,
    engagement_id TEXT NOT NULL,
    source TEXT NOT NULL,
    smtlib TEXT NOT NULL,
    model TEXT,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS smt_models (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    query_id TEXT NOT NULL REFERENCES smt_queries(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assets_engagement ON assets(engagement_id);
CREATE INDEX IF NOT EXISTS idx_endpoints_engagement ON endpoints(engagement_id);
CREATE INDEX IF NOT EXISTS idx_findings_engagement_status ON findings(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_events_engagement_seq ON events(engagement_id, seq);
CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, seq);
CREATE INDEX IF NOT EXISTS idx_work_items_status ON work_items(engagement_id, status);
CREATE INDEX IF NOT EXISTS idx_leads_engagement ON leads(engagement_id);
"#;
