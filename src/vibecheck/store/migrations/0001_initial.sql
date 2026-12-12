-- SPDX-License-Identifier: Apache-2.0
-- VibeCheckHarness Z1 metadata schema (docs/08 §7.2; T-06; #164).
-- Compatible with PostgreSQL and SQLite. Never creates or alters LangGraph checkpointer tables.

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    status TEXT NOT NULL,
    run_kind TEXT NOT NULL,
    initiator TEXT,
    manifest_json TEXT NOT NULL,
    redaction_map_ref TEXT,
    key_registry_ref TEXT NOT NULL,
    resume_deadline TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run_audit_anchors (
    run_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    line_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS gate_records (
    gate_record_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    gate_id TEXT NOT NULL,
    jcs_body TEXT NOT NULL,
    detached_signature TEXT NOT NULL,
    approval_hash TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gate_spot_checks (
    spot_check_id TEXT PRIMARY KEY,
    gate_record_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    deadline TEXT NOT NULL,
    result TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blackboard_index (
    entry_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    ref TEXT NOT NULL,
    schema_id TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_cache (
    cache_key TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    response_ref TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    cost_usd REAL NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sandbox_jobs (
    job_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    spec_sha256 TEXT NOT NULL,
    result_ref TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS budget_ledger (
    ledger_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    entry_kind TEXT NOT NULL,
    amount_usd REAL NOT NULL,
    model_key TEXT,
    node_name TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS key_registry_state (
    registry_id TEXT PRIMARY KEY,
    last_version INTEGER NOT NULL,
    last_sha256 TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
