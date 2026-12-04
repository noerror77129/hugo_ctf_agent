"""SQLite connection and schema for the authoritative blackboard."""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from urllib.parse import quote


def open_readonly(db_path: str | Path) -> sqlite3.Connection:
    """Open an existing SQLite blackboard in strict read-only mode.

    Never creates files, alters tables, sets PRAGMAs, or changes permissions.
    When no active ``-wal`` sidecar exists, opens with ``immutable=1`` so
    SQLite does not create ``-wal``/``-shm`` files for quiescent WAL-mode DBs.
    """
    resolved = Path(db_path).expanduser().resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"database not found: {resolved}")
    has_wal = Path(str(resolved) + "-wal").exists()
    params = "mode=ro" if has_wal else "mode=ro&immutable=1"
    uri = f"file:{quote(str(resolved))}?{params}"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    challenge_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    platform TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL,
    target TEXT,
    status TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    budget_json TEXT NOT NULL,
    baseline_correct_flag_count INTEGER NOT NULL DEFAULT 0,
    official_flag_count INTEGER NOT NULL DEFAULT 0,
    official_correct_flag_count INTEGER NOT NULL DEFAULT 0,
    official_is_completed INTEGER NOT NULL DEFAULT 0,
    carryover_run_id TEXT,
    carryover_refs_json TEXT NOT NULL DEFAULT '[]',
    config_path TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    started_at TEXT,
    paused_at TEXT,
    paused_seconds REAL NOT NULL DEFAULT 0,
    finished_at TEXT,
    stop_reason TEXT
);

CREATE TABLE IF NOT EXISTS events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(run_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id, seq);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    decision_id TEXT NOT NULL,
    decision_json TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT,
    stop_reason TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_tasks_run ON tasks(run_id, created_at);

CREATE TABLE IF NOT EXISTS task_contracts (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_contracts_run
    ON task_contracts(run_id, created_at);

CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    tool_id TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    arguments_json TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT,
    failure_class TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_actions_run ON actions(run_id, created_at);
CREATE INDEX IF NOT EXISTS idx_actions_task ON actions(task_id, created_at);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    source_action_id TEXT,
    observation_source TEXT NOT NULL,
    parent_artifact_id TEXT,
    raw_complete INTEGER NOT NULL,
    truncated INTEGER NOT NULL,
    truncation_reason TEXT,
    collected_at TEXT NOT NULL,
    tainted_values_json TEXT NOT NULL DEFAULT '[]',
    UNIQUE(run_id, relative_path)
);
CREATE INDEX IF NOT EXISTS idx_artifacts_run ON artifacts(run_id, collected_at);

CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    task_id TEXT,
    action_id TEXT,
    claim_type TEXT NOT NULL,
    text TEXT NOT NULL,
    status TEXT NOT NULL,
    observation_source TEXT NOT NULL,
    strength TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL,
    target_ref TEXT,
    verification_basis TEXT,
    quoted_value TEXT,
    claim_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(run_id, claim_hash)
);
CREATE INDEX IF NOT EXISTS idx_claims_run ON claims(run_id, status);

CREATE TABLE IF NOT EXISTS facts (
    fact_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    observation_source TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    source_action_id TEXT,
    source_intent_id TEXT,
    verified_by TEXT,
    verification_basis TEXT,
    fact_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(run_id, fact_hash)
);
CREATE INDEX IF NOT EXISTS idx_facts_run ON facts(run_id, kind, status);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    address TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    service TEXT NOT NULL DEFAULT '',
    identity TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    observation_source TEXT NOT NULL,
    container_id TEXT NOT NULL DEFAULT '',
    reachable_via TEXT NOT NULL DEFAULT '',
    harvest_state TEXT NOT NULL DEFAULT 'unexplored',
    evidence_refs_json TEXT NOT NULL DEFAULT '[]',
    action_id TEXT,
    data_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    UNIQUE(run_id, kind, address, port, identity)
);
CREATE INDEX IF NOT EXISTS idx_assets_run
    ON assets(run_id, kind, status, last_seen_at);

CREATE TABLE IF NOT EXISTS intents (
    intent_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    task_id TEXT,
    from_fact_ids_json TEXT NOT NULL DEFAULT '[]',
    expected_fact_kind TEXT,
    direction TEXT NOT NULL DEFAULT 'other',
    objective TEXT NOT NULL DEFAULT '',
    hypothesis TEXT,
    expected_observation TEXT,
    timebox_seconds INTEGER,
    status TEXT NOT NULL,
    produced_fact_id TEXT,
    failure_reason TEXT,
    deviations_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_intents_run ON intents(run_id, status, created_at);

CREATE TABLE IF NOT EXISTS experiment_checkpoints (
    intent_id TEXT PRIMARY KEY REFERENCES intents(intent_id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    instance_id TEXT NOT NULL,
    checkpoint_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_experiments_run ON experiment_checkpoints(run_id);

CREATE TABLE IF NOT EXISTS flag_candidates (
    candidate_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    challenge_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    value_sha256 TEXT NOT NULL,
    raw_ref TEXT,
    offset_bytes INTEGER NOT NULL,
    length INTEGER NOT NULL,
    source_class TEXT NOT NULL,
    strong INTEGER NOT NULL,
    action_id TEXT,
    evidence_ref TEXT,
    status TEXT NOT NULL,
    suppressed_reason TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(run_id, normalized_value)
);
CREATE INDEX IF NOT EXISTS idx_candidates_run ON flag_candidates(run_id, created_at);

CREATE TABLE IF NOT EXISTS submissions (
    submission_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    candidate_id TEXT,
    platform TEXT NOT NULL,
    challenge_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    status TEXT NOT NULL,
    official_correct_before INTEGER NOT NULL DEFAULT 0,
    new_flag_count INTEGER NOT NULL DEFAULT 0,
    attempted_at TEXT,
    submitted_at TEXT,
    request_id TEXT,
    awarded REAL,
    cumulative_score REAL,
    correct_flag_count INTEGER,
    total_flag_count INTEGER,
    matched_flag_index INTEGER,
    raw_ref TEXT,
    raw_status_code INTEGER,
    error_code TEXT,
    error_message TEXT,
    receipt_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(platform, challenge_id, instance_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_submissions_run ON submissions(run_id, created_at);

CREATE TABLE IF NOT EXISTS platform_progress (
    platform TEXT NOT NULL,
    session_key TEXT NOT NULL DEFAULT '',
    challenge_id TEXT NOT NULL,
    last_run_id TEXT NOT NULL DEFAULT '',
    flag_count INTEGER NOT NULL DEFAULT 0,
    correct_flag_count INTEGER NOT NULL DEFAULT 0,
    is_completed INTEGER NOT NULL DEFAULT 0,
    container_status TEXT,
    addresses_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL,
    raw_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY(platform, session_key, challenge_id)
);

CREATE TABLE IF NOT EXISTS run_flag_clock (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    high_water INTEGER NOT NULL,
    last_progress_at TEXT NOT NULL,
    last_progress_elapsed REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_entries (
    memory_id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK(status IN ('quarantined', 'published', 'rejected', 'retired')),
    revision INTEGER NOT NULL DEFAULT 1,
    method_json TEXT NOT NULL,
    validation_errors_json TEXT NOT NULL DEFAULT '[]',
    reviewed_by TEXT,
    review_note TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memory_sources (
    memory_id TEXT NOT NULL REFERENCES memory_entries(memory_id),
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    evidence_id TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    PRIMARY KEY(memory_id, run_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS memory_decisions (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    decision_id TEXT NOT NULL,
    memory_id TEXT NOT NULL REFERENCES memory_entries(memory_id),
    disposition TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(run_id, decision_id)
);
CREATE TABLE IF NOT EXISTS memory_trials (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    memory_id TEXT NOT NULL REFERENCES memory_entries(memory_id),
    tool_calls INTEGER NOT NULL,
    elapsed_seconds REAL NOT NULL,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(run_id, task_id)
);

CREATE TABLE IF NOT EXISTS usage (
    usage_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    task_id TEXT,
    role TEXT NOT NULL,
    alias TEXT NOT NULL,
    provider TEXT NOT NULL,
    key_id TEXT,
    request_id TEXT,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    total_tokens INTEGER,
    latency_ms INTEGER,
    cost_estimate REAL,
    cost_known INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL,
    error_code TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_run ON usage(run_id, created_at);

CREATE TABLE IF NOT EXISTS run_control (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    pause_requested_at TEXT,
    resume_requested_at TEXT,
    stop_requested_at TEXT
);

CREATE TABLE IF NOT EXISTS tainted_inputs (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    value_sha256 TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    first_action_id TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY(run_id, value_sha256)
);

CREATE TABLE IF NOT EXISTS hints (
    hint_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    challenge_id TEXT NOT NULL,
    hint_sha256 TEXT,
    cost_ratio REAL,
    raw_ref TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS competition_runs (
    competition_id TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    session_key TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    summary_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT,
    stop_reason TEXT
);

CREATE TABLE IF NOT EXISTS instance_leases (
    competition_id TEXT NOT NULL REFERENCES competition_runs(competition_id) ON DELETE CASCADE,
    challenge_id TEXT NOT NULL,
    state TEXT NOT NULL,
    instance_id TEXT,
    run_id TEXT,
    worker_slot INTEGER,
    attempt_number INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(competition_id, challenge_id)
);
CREATE INDEX IF NOT EXISTS idx_instance_leases_state
    ON instance_leases(competition_id, state);

CREATE TABLE IF NOT EXISTS schedule_decisions (
    decision_id TEXT PRIMARY KEY,
    competition_id TEXT NOT NULL REFERENCES competition_runs(competition_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    challenge_id TEXT,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    priority REAL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    outcome TEXT NOT NULL DEFAULT 'recorded',
    created_at TEXT NOT NULL,
    UNIQUE(competition_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_schedule_decisions_comp
    ON schedule_decisions(competition_id, seq);

CREATE TABLE IF NOT EXISTS campaign_playbooks (
    playbook_id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    source_run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    source_challenge_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(campaign_id, source_challenge_id)
);
CREATE INDEX IF NOT EXISTS idx_campaign_playbooks_campaign
    ON campaign_playbooks(campaign_id, created_at);

CREATE TABLE IF NOT EXISTS challenge_handoffs (
    scope_key TEXT NOT NULL,
    challenge_id TEXT NOT NULL,
    source_run_id TEXT NOT NULL,
    handoff_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(scope_key, challenge_id)
);

CREATE TABLE IF NOT EXISTS world_states (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    stage TEXT NOT NULL DEFAULT '',
    state_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(run_id, version)
);
CREATE INDEX IF NOT EXISTS idx_world_states_run
    ON world_states(run_id, version DESC);

CREATE TABLE IF NOT EXISTS attack_graphs (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    phase TEXT NOT NULL DEFAULT '',
    graph_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(run_id, version)
);
CREATE INDEX IF NOT EXISTS idx_attack_graphs_run
    ON attack_graphs(run_id, version DESC);
"""


class Database:
    def __init__(self, db_path: str | Path):
        self.path = Path(db_path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        self.conn = sqlite3.connect(
            self.path, isolation_level=None, check_same_thread=False
        )
        # One shared connection serves the single-threaded runner and the
        # multi-threaded competition scheduler, so transactions must be
        # serialized: a second ``BEGIN`` on the same connection fails with
        # "cannot start a transaction within a transaction".  RLock keeps a
        # same-thread nested ``tx()`` from deadlocking; the depth counter makes
        # that nested block join the outer transaction instead of re-beginning.
        self._tx_lock = threading.RLock()
        self._tx_depth = threading.local()
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.executescript(SCHEMA)
        # Additive asset-topology columns for existing blackboards.
        existing = {
            row[1] for row in self.conn.execute("PRAGMA table_info(assets)")
        }
        for column, ddl in (
            ("container_id", "ALTER TABLE assets ADD COLUMN container_id TEXT NOT NULL DEFAULT ''"),
            ("reachable_via", "ALTER TABLE assets ADD COLUMN reachable_via TEXT NOT NULL DEFAULT ''"),
            ("harvest_state", "ALTER TABLE assets ADD COLUMN harvest_state TEXT NOT NULL DEFAULT 'unexplored'"),
        ):
            if column not in existing:
                self.conn.execute(ddl)
        # Upgrade legacy platform_progress (PK: platform, challenge_id) to include
        # session_key and last_run_id so different tokens/sessions never share cache.
        pp_cols = {
            row[1] for row in self.conn.execute("PRAGMA table_info(platform_progress)")
        }
        if "session_key" not in pp_cols or "last_run_id" not in pp_cols:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute(
                    """
                    CREATE TABLE platform_progress_v2 (
                        platform TEXT NOT NULL,
                        session_key TEXT NOT NULL DEFAULT '',
                        challenge_id TEXT NOT NULL,
                        last_run_id TEXT NOT NULL DEFAULT '',
                        flag_count INTEGER NOT NULL DEFAULT 0,
                        correct_flag_count INTEGER NOT NULL DEFAULT 0,
                        is_completed INTEGER NOT NULL DEFAULT 0,
                        container_status TEXT,
                        addresses_json TEXT NOT NULL DEFAULT '[]',
                        updated_at TEXT NOT NULL,
                        raw_json TEXT NOT NULL DEFAULT '{}',
                        PRIMARY KEY(platform, session_key, challenge_id)
                    )
                    """
                )
                sel_session = "session_key" if "session_key" in pp_cols else "''"
                sel_run = "last_run_id" if "last_run_id" in pp_cols else "''"
                self.conn.execute(
                    f"""
                    INSERT INTO platform_progress_v2 (
                        platform, session_key, challenge_id, last_run_id,
                        flag_count, correct_flag_count, is_completed,
                        container_status, addresses_json, updated_at, raw_json
                    )
                    SELECT platform, {sel_session}, challenge_id, {sel_run},
                           flag_count, correct_flag_count, is_completed,
                           container_status, addresses_json, updated_at, raw_json
                    FROM platform_progress
                    """
                )
                self.conn.execute("DROP TABLE platform_progress")
                self.conn.execute("ALTER TABLE platform_progress_v2 RENAME TO platform_progress")
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
        self.conn.execute("PRAGMA user_version=1")
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(self.path) + suffix)
            if candidate.exists():
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._tx_lock:
            depth = int(getattr(self._tx_depth, "value", 0))
            if depth:
                # Nested call on the same thread: join the open transaction.
                self._tx_depth.value = depth + 1
                try:
                    yield self.conn
                finally:
                    self._tx_depth.value = depth
                return
            self.conn.execute("BEGIN IMMEDIATE")
            self._tx_depth.value = 1
            try:
                yield self.conn
            except BaseException:
                self._tx_depth.value = 0
                self.conn.execute("ROLLBACK")
                raise
            else:
                self.conn.execute("COMMIT")
                self._tx_depth.value = 0

    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass
