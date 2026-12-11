"""SQLite persistence for monitoring state, checks, incidents, and outbox."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 2


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class SQLiteStorage:
    """Thread-safe SQLite store with WAL. DB errors are logged by callers."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self.initialize()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _cursor(self) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            cursor = self._conn.cursor()
            try:
                yield cursor
            finally:
                cursor.close()

    def initialize(self) -> None:
        with self._cursor() as cur:
            cur.execute("BEGIN")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS endpoints (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    type TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    config_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS endpoint_health (
                    endpoint_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    consecutive_failures INTEGER NOT NULL,
                    consecutive_successes INTEGER NOT NULL,
                    total_checks INTEGER NOT NULL,
                    total_successes INTEGER NOT NULL,
                    total_failures INTEGER NOT NULL,
                    avg_response_time_ms REAL,
                    min_response_time_ms REAL,
                    max_response_time_ms REAL,
                    response_time_sum_ms REAL NOT NULL DEFAULT 0,
                    last_check_json TEXT,
                    last_success_at TEXT,
                    last_failure_at TEXT,
                    outage_started_at TEXT,
                    recovered_at TEXT,
                    active_incident_id INTEGER,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS health_checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint_id TEXT NOT NULL,
                    success INTEGER NOT NULL,
                    status_code INTEGER,
                    response_time_ms REAL,
                    error_type TEXT,
                    error_message TEXT,
                    checked_at TEXT NOT NULL,
                    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id)
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_health_checks_endpoint_time
                ON health_checks(endpoint_id, checked_at)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    confirmed_down_at TEXT,
                    failure_type TEXT,
                    failure_count INTEGER NOT NULL DEFAULT 1,
                    first_error TEXT,
                    last_error TEXT,
                    monitoring_gap_seconds REAL NOT NULL DEFAULT 0,
                    close_reason TEXT,
                    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id)
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_incidents_endpoint_status
                ON incidents(endpoint_id, status)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS ssl_certificates (
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    fingerprint_sha256 TEXT,
                    issuer TEXT,
                    subject TEXT,
                    not_before TEXT,
                    not_after TEXT,
                    days_remaining INTEGER,
                    hostname_valid INTEGER,
                    trust_valid INTEGER,
                    last_checked_at TEXT,
                    last_error TEXT,
                    warned_thresholds_json TEXT NOT NULL DEFAULT '[]',
                    previous_fingerprint TEXT,
                    PRIMARY KEY(host, port)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedupe_key TEXT NOT NULL UNIQUE,
                    notification_type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body_text TEXT NOT NULL,
                    body_html TEXT NOT NULL,
                    recipients_json TEXT NOT NULL,
                    payload_json TEXT,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 8,
                    next_attempt_at TEXT NOT NULL,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    sent_at TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedupe_key TEXT NOT NULL,
                    notification_type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    recipients_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at TEXT NOT NULL,
                    sent_at TEXT,
                    payload_json TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_notification_history_dedupe
                ON notification_history(dedupe_key)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS daily_reports (
                    report_id TEXT PRIMARY KEY,
                    period_start TEXT NOT NULL,
                    period_end TEXT NOT NULL,
                    timezone TEXT NOT NULL,
                    sent_at TEXT NOT NULL,
                    summary_json TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS systemd_service_state (
                    unit_name TEXT PRIMARY KEY,
                    active_state TEXT,
                    sub_state TEXT,
                    load_state TEXT,
                    unit_file_state TEXT,
                    classification TEXT,
                    is_failed INTEGER NOT NULL DEFAULT 0,
                    consecutive_unhealthy INTEGER NOT NULL DEFAULT 0,
                    active_incident_id INTEGER,
                    last_checked_at TEXT,
                    failure_started_at TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS systemd_checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    unit_name TEXT NOT NULL,
                    healthy INTEGER NOT NULL,
                    classification TEXT,
                    active_state TEXT,
                    sub_state TEXT,
                    load_state TEXT,
                    unit_file_state TEXT,
                    checked_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_systemd_checks_time
                ON systemd_checks(checked_at)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS systemd_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    unit_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    failure_type TEXT,
                    failure_count INTEGER NOT NULL DEFAULT 1,
                    first_error TEXT,
                    last_error TEXT,
                    close_reason TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_systemd_incidents_status
                ON systemd_incidents(unit_name, status)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS daily_endpoint_aggregates (
                    report_day TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL,
                    timezone TEXT NOT NULL,
                    checks INTEGER NOT NULL,
                    successes INTEGER NOT NULL,
                    failures INTEGER NOT NULL,
                    downtime_seconds REAL NOT NULL,
                    monitoring_gap_seconds REAL NOT NULL,
                    avg_response_time_ms REAL,
                    p95_response_time_ms REAL,
                    estimated_availability_pct REAL,
                    payload_json TEXT,
                    PRIMARY KEY(report_day, endpoint_id, timezone)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS daily_systemd_aggregates (
                    report_day TEXT NOT NULL,
                    unit_name TEXT NOT NULL,
                    timezone TEXT NOT NULL,
                    checks INTEGER NOT NULL,
                    unhealthy_checks INTEGER NOT NULL,
                    downtime_seconds REAL NOT NULL,
                    payload_json TEXT,
                    PRIMARY KEY(report_day, unit_name, timezone)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS app_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._ensure_column(
                cur, "systemd_service_state", "load_state", "TEXT"
            )
            self._ensure_column(
                cur, "systemd_service_state", "unit_file_state", "TEXT"
            )
            self._ensure_column(
                cur, "systemd_service_state", "classification", "TEXT"
            )
            self._ensure_column(
                cur,
                "systemd_service_state",
                "consecutive_unhealthy",
                "INTEGER NOT NULL DEFAULT 0",
            )
            self._ensure_column(
                cur, "systemd_service_state", "active_incident_id", "INTEGER"
            )
            cur.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES (?, ?)",
                ("version", str(SCHEMA_VERSION)),
            )
            cur.execute("COMMIT")
        logger.info("SQLite storage ready at %s", self.db_path)

    @staticmethod
    def _ensure_column(
        cur: sqlite3.Cursor, table: str, column: str, ddl_type: str
    ) -> None:
        cur.execute(f"PRAGMA table_info({table})")
        existing = {row[1] for row in cur.fetchall()}
        if column not in existing:
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_type}")

    # ----- endpoints / health -----

    def upsert_endpoint(self, endpoint: Any) -> None:
        now = _iso(_utc_now())
        config = {
            "check_interval": endpoint.check_interval,
            "timeout": endpoint.timeout,
            "expected_status_codes": list(endpoint.expected_status_codes),
            "expected_json": endpoint.expected_json,
            "expected_content": getattr(endpoint, "expected_content", None),
            "follow_redirects": endpoint.follow_redirects,
            "failure_threshold": endpoint.failure_threshold,
            "recovery_threshold": getattr(endpoint, "recovery_threshold", 1),
            "max_response_time_ms": getattr(
                endpoint, "max_response_time_ms", None
            ),
            "monitor_ssl": getattr(endpoint, "monitor_ssl", True),
            "notifications_enabled": getattr(
                endpoint, "notifications_enabled", True
            ),
        }
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO endpoints(id, name, url, type, enabled, config_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    url=excluded.url,
                    type=excluded.type,
                    enabled=excluded.enabled,
                    config_json=excluded.config_json,
                    updated_at=excluded.updated_at
                """,
                (
                    endpoint.id,
                    endpoint.name,
                    endpoint.url,
                    endpoint.type,
                    1 if endpoint.enabled else 0,
                    json.dumps(config),
                    now,
                ),
            )

    def delete_endpoint(self, endpoint_id: str) -> None:
        with self._cursor() as cur:
            cur.execute("DELETE FROM endpoint_health WHERE endpoint_id = ?", (endpoint_id,))
            cur.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))

    def save_endpoint_health(self, health: Any) -> None:
        now = _iso(_utc_now())
        last_check = (
            json.dumps(health.last_check.to_dict())
            if health.last_check is not None
            else None
        )
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO endpoint_health(
                    endpoint_id, state, consecutive_failures, consecutive_successes,
                    total_checks, total_successes, total_failures,
                    avg_response_time_ms, min_response_time_ms, max_response_time_ms,
                    response_time_sum_ms, last_check_json, last_success_at,
                    last_failure_at, outage_started_at, recovered_at,
                    active_incident_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id) DO UPDATE SET
                    state=excluded.state,
                    consecutive_failures=excluded.consecutive_failures,
                    consecutive_successes=excluded.consecutive_successes,
                    total_checks=excluded.total_checks,
                    total_successes=excluded.total_successes,
                    total_failures=excluded.total_failures,
                    avg_response_time_ms=excluded.avg_response_time_ms,
                    min_response_time_ms=excluded.min_response_time_ms,
                    max_response_time_ms=excluded.max_response_time_ms,
                    response_time_sum_ms=excluded.response_time_sum_ms,
                    last_check_json=excluded.last_check_json,
                    last_success_at=excluded.last_success_at,
                    last_failure_at=excluded.last_failure_at,
                    outage_started_at=excluded.outage_started_at,
                    recovered_at=excluded.recovered_at,
                    active_incident_id=excluded.active_incident_id,
                    updated_at=excluded.updated_at
                """,
                (
                    health.endpoint_id,
                    health.state.value if hasattr(health.state, "value") else str(health.state),
                    health.consecutive_failures,
                    health.consecutive_successes,
                    health.total_checks,
                    health.total_successes,
                    health.total_failures,
                    health.avg_response_time_ms,
                    health.min_response_time_ms,
                    health.max_response_time_ms,
                    getattr(health, "_response_time_sum_ms", 0.0),
                    last_check,
                    _iso(health.last_success_at),
                    _iso(health.last_failure_at),
                    _iso(health.outage_started_at),
                    _iso(health.recovered_at),
                    getattr(health, "active_incident_id", None),
                    now,
                ),
            )

    def load_endpoint_health_rows(self) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM endpoint_health")
            return list(cur.fetchall())

    def record_health_check(
        self,
        endpoint_id: str,
        success: bool,
        status_code: Optional[int],
        response_time_ms: Optional[float],
        error_type: Optional[str],
        error_message: Optional[str],
        checked_at: datetime,
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO health_checks(
                    endpoint_id, success, status_code, response_time_ms,
                    error_type, error_message, checked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    endpoint_id,
                    1 if success else 0,
                    status_code,
                    response_time_ms,
                    error_type,
                    error_message,
                    _iso(checked_at),
                ),
            )
            return int(cur.lastrowid)

    def get_health_checks(
        self,
        endpoint_id: Optional[str],
        start: datetime,
        end: datetime,
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            if endpoint_id is None:
                cur.execute(
                    """
                    SELECT * FROM health_checks
                    WHERE checked_at >= ? AND checked_at < ?
                    ORDER BY checked_at ASC
                    """,
                    (_iso(start), _iso(end)),
                )
            else:
                cur.execute(
                    """
                    SELECT * FROM health_checks
                    WHERE endpoint_id = ? AND checked_at >= ? AND checked_at < ?
                    ORDER BY checked_at ASC
                    """,
                    (endpoint_id, _iso(start), _iso(end)),
                )
            return list(cur.fetchall())

    # ----- incidents -----

    def open_incident(
        self,
        endpoint_id: str,
        started_at: datetime,
        failure_type: Optional[str],
        error_message: Optional[str],
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT id FROM incidents
                WHERE endpoint_id = ? AND status = 'active'
                LIMIT 1
                """,
                (endpoint_id,),
            )
            existing = cur.fetchone()
            if existing:
                return int(existing["id"])
            cur.execute(
                """
                INSERT INTO incidents(
                    endpoint_id, status, started_at, failure_type,
                    failure_count, first_error, last_error
                ) VALUES (?, 'active', ?, ?, 1, ?, ?)
                """,
                (
                    endpoint_id,
                    _iso(started_at),
                    failure_type,
                    error_message,
                    error_message,
                ),
            )
            return int(cur.lastrowid)

    def update_incident(
        self,
        incident_id: int,
        *,
        failure_count: Optional[int] = None,
        failure_type: Optional[str] = None,
        last_error: Optional[str] = None,
        confirmed_down_at: Optional[datetime] = None,
        monitoring_gap_seconds: Optional[float] = None,
    ) -> None:
        fields: list[str] = []
        values: list[Any] = []
        if failure_count is not None:
            fields.append("failure_count = ?")
            values.append(failure_count)
        if failure_type is not None:
            fields.append("failure_type = ?")
            values.append(failure_type)
        if last_error is not None:
            fields.append("last_error = ?")
            values.append(last_error)
        if confirmed_down_at is not None:
            fields.append("confirmed_down_at = ?")
            values.append(_iso(confirmed_down_at))
        if monitoring_gap_seconds is not None:
            fields.append("monitoring_gap_seconds = ?")
            values.append(monitoring_gap_seconds)
        if not fields:
            return
        values.append(incident_id)
        with self._cursor() as cur:
            cur.execute(
                f"UPDATE incidents SET {', '.join(fields)} WHERE id = ?",
                tuple(values),
            )

    def close_incident(
        self,
        incident_id: int,
        ended_at: datetime,
        close_reason: str,
    ) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                UPDATE incidents
                SET status = ?, ended_at = ?, close_reason = ?
                WHERE id = ? AND status = 'active'
                """,
                (close_reason, _iso(ended_at), close_reason, incident_id),
            )

    def get_active_incident(self, endpoint_id: str) -> Optional[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT * FROM incidents
                WHERE endpoint_id = ? AND status = 'active'
                ORDER BY id DESC LIMIT 1
                """,
                (endpoint_id,),
            )
            return cur.fetchone()

    def get_active_incidents(self) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM incidents WHERE status = 'active' ORDER BY started_at"
            )
            return list(cur.fetchall())

    def get_incidents_overlapping(
        self, start: datetime, end: datetime
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT * FROM incidents
                WHERE started_at < ?
                  AND (ended_at IS NULL OR ended_at > ?)
                ORDER BY started_at ASC
                """,
                (_iso(end), _iso(start)),
            )
            return list(cur.fetchall())

    # ----- SSL -----

    def upsert_certificate(self, record: dict[str, Any]) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO ssl_certificates(
                    host, port, fingerprint_sha256, issuer, subject,
                    not_before, not_after, days_remaining, hostname_valid,
                    trust_valid, last_checked_at, last_error,
                    warned_thresholds_json, previous_fingerprint
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(host, port) DO UPDATE SET
                    fingerprint_sha256=excluded.fingerprint_sha256,
                    issuer=excluded.issuer,
                    subject=excluded.subject,
                    not_before=excluded.not_before,
                    not_after=excluded.not_after,
                    days_remaining=excluded.days_remaining,
                    hostname_valid=excluded.hostname_valid,
                    trust_valid=excluded.trust_valid,
                    last_checked_at=excluded.last_checked_at,
                    last_error=excluded.last_error,
                    warned_thresholds_json=excluded.warned_thresholds_json,
                    previous_fingerprint=excluded.previous_fingerprint
                """,
                (
                    record["host"],
                    record["port"],
                    record.get("fingerprint_sha256"),
                    record.get("issuer"),
                    record.get("subject"),
                    _iso(record.get("not_before")),
                    _iso(record.get("not_after")),
                    record.get("days_remaining"),
                    (
                        None
                        if record.get("hostname_valid") is None
                        else (1 if record["hostname_valid"] else 0)
                    ),
                    (
                        None
                        if record.get("trust_valid") is None
                        else (1 if record["trust_valid"] else 0)
                    ),
                    _iso(record.get("last_checked_at")),
                    record.get("last_error"),
                    json.dumps(record.get("warned_thresholds") or []),
                    record.get("previous_fingerprint"),
                ),
            )

    def get_certificate(self, host: str, port: int) -> Optional[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM ssl_certificates WHERE host = ? AND port = ?",
                (host, port),
            )
            return cur.fetchone()

    def list_certificates(self) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM ssl_certificates ORDER BY host, port")
            return list(cur.fetchall())

    # ----- notifications -----

    def enqueue_notification(
        self,
        *,
        dedupe_key: str,
        notification_type: str,
        subject: str,
        body_text: str,
        body_html: str,
        recipients: list[str],
        payload: Optional[dict[str, Any]] = None,
        max_attempts: int = 8,
    ) -> Optional[int]:
        now = _utc_now()
        with self._cursor() as cur:
            cur.execute(
                "SELECT id FROM notification_outbox WHERE dedupe_key = ?",
                (dedupe_key,),
            )
            if cur.fetchone():
                return None
            cur.execute(
                "SELECT id FROM notification_history WHERE dedupe_key = ? AND status = 'sent'",
                (dedupe_key,),
            )
            if cur.fetchone():
                return None
            cur.execute(
                """
                INSERT INTO notification_outbox(
                    dedupe_key, notification_type, subject, body_text, body_html,
                    recipients_json, payload_json, status, attempts, max_attempts,
                    next_attempt_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)
                """,
                (
                    dedupe_key,
                    notification_type,
                    subject,
                    body_text,
                    body_html,
                    json.dumps(recipients),
                    json.dumps(payload) if payload else None,
                    max_attempts,
                    _iso(now),
                    _iso(now),
                ),
            )
            return int(cur.lastrowid)

    def claim_pending_notifications(
        self, limit: int = 10
    ) -> list[sqlite3.Row]:
        now = _iso(_utc_now())
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT * FROM notification_outbox
                WHERE status IN ('pending', 'failed')
                  AND attempts < max_attempts
                  AND next_attempt_at <= ?
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (now, limit),
            )
            return list(cur.fetchall())

    def mark_notification_sent(self, outbox_id: int) -> None:
        now = _utc_now()
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM notification_outbox WHERE id = ?", (outbox_id,)
            )
            row = cur.fetchone()
            if row is None:
                return
            cur.execute(
                """
                UPDATE notification_outbox
                SET status = 'sent', sent_at = ?, last_error = NULL
                WHERE id = ?
                """,
                (_iso(now), outbox_id),
            )
            cur.execute(
                """
                INSERT INTO notification_history(
                    dedupe_key, notification_type, subject, recipients_json,
                    status, attempts, last_error, created_at, sent_at, payload_json
                ) VALUES (?, ?, ?, ?, 'sent', ?, NULL, ?, ?, ?)
                """,
                (
                    row["dedupe_key"],
                    row["notification_type"],
                    row["subject"],
                    row["recipients_json"],
                    row["attempts"] + 1,
                    row["created_at"],
                    _iso(now),
                    row["payload_json"],
                ),
            )

    def mark_notification_failed(
        self, outbox_id: int, error: str, retry_delay_seconds: int
    ) -> None:
        now = _utc_now()
        next_at = now + timedelta(seconds=retry_delay_seconds)
        with self._cursor() as cur:
            cur.execute(
                """
                UPDATE notification_outbox
                SET status = 'failed',
                    attempts = attempts + 1,
                    last_error = ?,
                    next_attempt_at = ?
                WHERE id = ?
                """,
                (error[:1000], _iso(next_at), outbox_id),
            )
            cur.execute(
                "SELECT * FROM notification_outbox WHERE id = ?", (outbox_id,)
            )
            row = cur.fetchone()
            if row and row["attempts"] >= row["max_attempts"]:
                cur.execute(
                    """
                    INSERT INTO notification_history(
                        dedupe_key, notification_type, subject, recipients_json,
                        status, attempts, last_error, created_at, sent_at, payload_json
                    ) VALUES (?, ?, ?, ?, 'failed', ?, ?, ?, NULL, ?)
                    """,
                    (
                        row["dedupe_key"],
                        row["notification_type"],
                        row["subject"],
                        row["recipients_json"],
                        row["attempts"],
                        error[:1000],
                        row["created_at"],
                        row["payload_json"],
                    ),
                )

    def notification_already_sent(self, dedupe_key: str) -> bool:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT 1 FROM notification_history
                WHERE dedupe_key = ? AND status = 'sent'
                LIMIT 1
                """,
                (dedupe_key,),
            )
            if cur.fetchone():
                return True
            cur.execute(
                """
                SELECT 1 FROM notification_outbox
                WHERE dedupe_key = ? AND status IN ('pending', 'failed', 'sent')
                LIMIT 1
                """,
                (dedupe_key,),
            )
            return cur.fetchone() is not None

    # ----- reports -----

    def report_already_sent(self, report_id: str) -> bool:
        with self._cursor() as cur:
            cur.execute(
                "SELECT 1 FROM daily_reports WHERE report_id = ? LIMIT 1",
                (report_id,),
            )
            return cur.fetchone() is not None

    def save_daily_report(
        self,
        report_id: str,
        period_start: datetime,
        period_end: datetime,
        tz_name: str,
        summary: dict[str, Any],
    ) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT OR IGNORE INTO daily_reports(
                    report_id, period_start, period_end, timezone, sent_at, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    _iso(period_start),
                    _iso(period_end),
                    tz_name,
                    _iso(_utc_now()),
                    json.dumps(summary),
                ),
            )

    # ----- systemd -----

    def get_systemd_state(self, unit_name: str) -> Optional[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM systemd_service_state WHERE unit_name = ?",
                (unit_name,),
            )
            return cur.fetchone()

    def list_systemd_states(self) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM systemd_service_state ORDER BY unit_name"
            )
            return list(cur.fetchall())

    def save_systemd_state(
        self,
        unit_name: str,
        active_state: str,
        sub_state: str,
        is_failed: bool,
        failure_started_at: Optional[datetime],
        load_state: Optional[str] = None,
        unit_file_state: Optional[str] = None,
        classification: Optional[str] = None,
        active_incident_id: Optional[int] = None,
        consecutive_unhealthy: int = 0,
    ) -> None:
        with self._cursor() as cur:
            previous = None
            cur.execute(
                "SELECT failure_started_at FROM systemd_service_state WHERE unit_name = ?",
                (unit_name,),
            )
            previous = cur.fetchone()
            started = _iso(failure_started_at)
            if is_failed and started is None and previous and previous["failure_started_at"]:
                started = previous["failure_started_at"]
            if not is_failed:
                started = None
            cur.execute(
                """
                INSERT INTO systemd_service_state(
                    unit_name, active_state, sub_state, load_state, unit_file_state,
                    classification, is_failed, consecutive_unhealthy,
                    active_incident_id, last_checked_at, failure_started_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(unit_name) DO UPDATE SET
                    active_state=excluded.active_state,
                    sub_state=excluded.sub_state,
                    load_state=excluded.load_state,
                    unit_file_state=excluded.unit_file_state,
                    classification=excluded.classification,
                    is_failed=excluded.is_failed,
                    consecutive_unhealthy=excluded.consecutive_unhealthy,
                    active_incident_id=excluded.active_incident_id,
                    last_checked_at=excluded.last_checked_at,
                    failure_started_at=excluded.failure_started_at
                """,
                (
                    unit_name,
                    active_state,
                    sub_state,
                    load_state,
                    unit_file_state,
                    classification,
                    1 if is_failed else 0,
                    consecutive_unhealthy,
                    active_incident_id,
                    _iso(_utc_now()),
                    started,
                ),
            )

    def record_systemd_check(
        self,
        *,
        unit_name: str,
        healthy: bool,
        classification: str,
        active_state: str,
        sub_state: str,
        load_state: str,
        unit_file_state: str,
        checked_at: datetime,
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO systemd_checks(
                    unit_name, healthy, classification, active_state, sub_state,
                    load_state, unit_file_state, checked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    unit_name,
                    1 if healthy else 0,
                    classification,
                    active_state,
                    sub_state,
                    load_state,
                    unit_file_state,
                    _iso(checked_at),
                ),
            )
            return int(cur.lastrowid)

    def get_systemd_checks(
        self, start: datetime, end: datetime, unit_name: Optional[str] = None
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            if unit_name is None:
                cur.execute(
                    """
                    SELECT * FROM systemd_checks
                    WHERE checked_at >= ? AND checked_at < ?
                    ORDER BY checked_at ASC
                    """,
                    (_iso(start), _iso(end)),
                )
            else:
                cur.execute(
                    """
                    SELECT * FROM systemd_checks
                    WHERE unit_name = ? AND checked_at >= ? AND checked_at < ?
                    ORDER BY checked_at ASC
                    """,
                    (unit_name, _iso(start), _iso(end)),
                )
            return list(cur.fetchall())

    def open_systemd_incident(
        self,
        unit_name: str,
        started_at: datetime,
        failure_type: Optional[str],
        error_message: Optional[str],
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT id FROM systemd_incidents
                WHERE unit_name = ? AND status = 'active'
                LIMIT 1
                """,
                (unit_name,),
            )
            existing = cur.fetchone()
            if existing:
                return int(existing["id"])
            cur.execute(
                """
                INSERT INTO systemd_incidents(
                    unit_name, status, started_at, failure_type,
                    failure_count, first_error, last_error
                ) VALUES (?, 'active', ?, ?, 1, ?, ?)
                """,
                (
                    unit_name,
                    _iso(started_at),
                    failure_type,
                    error_message,
                    error_message,
                ),
            )
            return int(cur.lastrowid)

    def update_systemd_incident(
        self,
        incident_id: int,
        *,
        failure_count: Optional[int] = None,
        failure_type: Optional[str] = None,
        last_error: Optional[str] = None,
    ) -> None:
        fields: list[str] = []
        values: list[Any] = []
        if failure_count is not None:
            fields.append("failure_count = ?")
            values.append(failure_count)
        if failure_type is not None:
            fields.append("failure_type = ?")
            values.append(failure_type)
        if last_error is not None:
            fields.append("last_error = ?")
            values.append(last_error)
        if not fields:
            return
        values.append(incident_id)
        with self._cursor() as cur:
            cur.execute(
                f"UPDATE systemd_incidents SET {', '.join(fields)} WHERE id = ?",
                tuple(values),
            )

    def close_systemd_incident(
        self, incident_id: int, ended_at: datetime, close_reason: str
    ) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                UPDATE systemd_incidents
                SET status = ?, ended_at = ?, close_reason = ?
                WHERE id = ? AND status = 'active'
                """,
                (close_reason, _iso(ended_at), close_reason, incident_id),
            )

    def get_systemd_incidents_overlapping(
        self, start: datetime, end: datetime
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT * FROM systemd_incidents
                WHERE started_at < ?
                  AND (ended_at IS NULL OR ended_at > ?)
                ORDER BY started_at ASC
                """,
                (_iso(end), _iso(start)),
            )
            return list(cur.fetchall())

    # ----- daily aggregates / meta -----

    def save_daily_endpoint_aggregates(
        self,
        report_day: str,
        timezone_name: str,
        rows: list[dict[str, Any]],
    ) -> None:
        with self._cursor() as cur:
            for row in rows:
                cur.execute(
                    """
                    INSERT INTO daily_endpoint_aggregates(
                        report_day, endpoint_id, timezone, checks, successes,
                        failures, downtime_seconds, monitoring_gap_seconds,
                        avg_response_time_ms, p95_response_time_ms,
                        estimated_availability_pct, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(report_day, endpoint_id, timezone) DO UPDATE SET
                        checks=excluded.checks,
                        successes=excluded.successes,
                        failures=excluded.failures,
                        downtime_seconds=excluded.downtime_seconds,
                        monitoring_gap_seconds=excluded.monitoring_gap_seconds,
                        avg_response_time_ms=excluded.avg_response_time_ms,
                        p95_response_time_ms=excluded.p95_response_time_ms,
                        estimated_availability_pct=excluded.estimated_availability_pct,
                        payload_json=excluded.payload_json
                    """,
                    (
                        report_day,
                        row["endpoint_id"],
                        timezone_name,
                        row["checks"],
                        row["successes"],
                        row["failures"],
                        row["downtime_seconds"],
                        row["monitoring_gap_seconds"],
                        row.get("avg_response_time_ms"),
                        row.get("p95_response_time_ms"),
                        row.get("estimated_availability_pct"),
                        json.dumps(row),
                    ),
                )

    def save_daily_systemd_aggregates(
        self,
        report_day: str,
        timezone_name: str,
        rows: list[dict[str, Any]],
    ) -> None:
        with self._cursor() as cur:
            for row in rows:
                cur.execute(
                    """
                    INSERT INTO daily_systemd_aggregates(
                        report_day, unit_name, timezone, checks,
                        unhealthy_checks, downtime_seconds, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(report_day, unit_name, timezone) DO UPDATE SET
                        checks=excluded.checks,
                        unhealthy_checks=excluded.unhealthy_checks,
                        downtime_seconds=excluded.downtime_seconds,
                        payload_json=excluded.payload_json
                    """,
                    (
                        report_day,
                        row["unit_name"],
                        timezone_name,
                        row["checks"],
                        row["unhealthy_checks"],
                        row["downtime_seconds"],
                        json.dumps(row),
                    ),
                )

    def set_meta(self, key: str, value: str) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO app_meta(key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value=excluded.value,
                    updated_at=excluded.updated_at
                """,
                (key, value, _iso(_utc_now())),
            )

    def get_meta(self, key: str) -> Optional[str]:
        with self._cursor() as cur:
            cur.execute("SELECT value FROM app_meta WHERE key = ?", (key,))
            row = cur.fetchone()
            return None if row is None else str(row["value"])

    # ----- retention -----

    def cleanup_old_health_checks(
        self, retention_days: int, now: Optional[datetime] = None
    ) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (now or _utc_now()) - timedelta(days=retention_days)
        with self._cursor() as cur:
            cur.execute(
                "DELETE FROM health_checks WHERE checked_at < ?",
                (_iso(cutoff),),
            )
            return cur.rowcount

    def cleanup_old_systemd_checks(
        self, retention_days: int, now: Optional[datetime] = None
    ) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (now or _utc_now()) - timedelta(days=retention_days)
        with self._cursor() as cur:
            cur.execute(
                "DELETE FROM systemd_checks WHERE checked_at < ?",
                (_iso(cutoff),),
            )
            return cur.rowcount

    def cleanup_old_incidents(
        self, retention_days: Optional[int], now: Optional[datetime] = None
    ) -> int:
        """Delete closed incidents older than retention. Never deletes active."""

        if retention_days is None or retention_days <= 0:
            return 0
        cutoff = (now or _utc_now()) - timedelta(days=retention_days)
        with self._cursor() as cur:
            cur.execute(
                """
                DELETE FROM incidents
                WHERE status != 'active'
                  AND ended_at IS NOT NULL
                  AND ended_at < ?
                """,
                (_iso(cutoff),),
            )
            deleted = cur.rowcount
            cur.execute(
                """
                DELETE FROM systemd_incidents
                WHERE status != 'active'
                  AND ended_at IS NOT NULL
                  AND ended_at < ?
                """,
                (_iso(cutoff),),
            )
            return deleted + cur.rowcount
