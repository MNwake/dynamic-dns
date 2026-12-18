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

SCHEMA_VERSION = 5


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

    def __init__(self, db_path: str | Path, *, read_only: bool = False):
        self.db_path = Path(db_path)
        self.read_only = read_only
        self._lock = threading.RLock()
        if read_only:
            if not self.db_path.exists():
                raise FileNotFoundError(f"Database not found: {self.db_path}")
            uri = f"file:{self.db_path.as_posix()}?mode=ro"
            self._conn = sqlite3.connect(
                uri,
                uri=True,
                check_same_thread=False,
                isolation_level=None,
            )
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                str(self.db_path),
                check_same_thread=False,
                isolation_level=None,
            )
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        if not read_only:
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
                    updated_at TEXT NOT NULL,
                    retired_at TEXT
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
                    retired_at TEXT,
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
                    failure_started_at TEXT,
                    retired_at TEXT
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
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS server_metric_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_group TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    collected_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_server_metric_samples_group_time
                ON server_metric_samples(metric_group, collected_at)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS server_metric_aggregates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_group TEXT NOT NULL,
                    period_start TEXT NOT NULL,
                    period_end TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    UNIQUE(metric_group, period_start, period_end)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS server_snapshots (
                    snapshot_key TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    collected_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS docker_container_snapshots (
                    container_id TEXT PRIMARY KEY,
                    name TEXT,
                    state TEXT,
                    health TEXT,
                    cpu_percent REAL,
                    memory_usage_mb REAL,
                    memory_limit_mb REAL,
                    uptime_seconds REAL,
                    restart_count INTEGER,
                    payload_json TEXT NOT NULL,
                    collected_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS infrastructure_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_infrastructure_events_time
                ON infrastructure_events(id, created_at)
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
            self._ensure_column(cur, "endpoints", "retired_at", "TEXT")
            self._ensure_column(cur, "ssl_certificates", "retired_at", "TEXT")
            self._ensure_column(
                cur, "systemd_service_state", "retired_at", "TEXT"
            )
            # Reliability v5 columns
            for table_col in (
                ("endpoint_health", "total_cycles", "INTEGER NOT NULL DEFAULT 0"),
                ("endpoint_health", "total_cycle_successes", "INTEGER NOT NULL DEFAULT 0"),
                ("endpoint_health", "total_cycle_failures", "INTEGER NOT NULL DEFAULT 0"),
                ("endpoint_health", "total_transient_failures", "INTEGER NOT NULL DEFAULT 0"),
                ("endpoint_health", "total_retries", "INTEGER NOT NULL DEFAULT 0"),
                ("endpoint_health", "first_failure_at", "TEXT"),
                ("endpoint_health", "confirmed_down_at", "TEXT"),
                ("endpoint_health", "last_cycle_json", "TEXT"),
                ("endpoint_health", "dns_diagnostic_json", "TEXT"),
                ("endpoint_health", "outage_notification_delivered", "INTEGER NOT NULL DEFAULT 0"),
                ("health_checks", "cycle_id", "TEXT"),
                ("health_checks", "attempt_number", "INTEGER"),
                ("health_checks", "is_cycle_result", "INTEGER NOT NULL DEFAULT 0"),
                ("health_checks", "classification", "TEXT"),
                ("health_checks", "monitoring_side_failure", "INTEGER NOT NULL DEFAULT 0"),
                ("incidents", "severity", "TEXT NOT NULL DEFAULT 'confirmed'"),
                ("incidents", "first_failure_at", "TEXT"),
                ("incidents", "classification", "TEXT"),
                ("incidents", "shared_infra_event_id", "INTEGER"),
                ("incidents", "outage_notification_delivered", "INTEGER NOT NULL DEFAULT 0"),
            ):
                self._ensure_column(cur, table_col[0], table_col[1], table_col[2])

            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS transient_failures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint_id TEXT NOT NULL,
                    failed_at TEXT NOT NULL,
                    error_type TEXT,
                    error_message TEXT,
                    classification TEXT,
                    consecutive_failures INTEGER NOT NULL DEFAULT 1,
                    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id)
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_transient_failures_endpoint_time
                ON transient_failures(endpoint_id, failed_at)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS shared_infra_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    window_seconds INTEGER,
                    endpoint_ids_json TEXT NOT NULL,
                    related_services_json TEXT NOT NULL DEFAULT '[]',
                    classification TEXT,
                    summary TEXT,
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS repair_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    dry_run INTEGER NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS notification_state (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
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
            "recovery_threshold": getattr(endpoint, "recovery_threshold", 2),
            "retry_count": getattr(endpoint, "retry_count", 2),
            "retry_delays_seconds": list(
                getattr(endpoint, "retry_delays_seconds", (5, 15))
            ),
            "related_services": list(
                getattr(endpoint, "related_services", ())
            ),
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
                INSERT INTO endpoints(
                    id, name, url, type, enabled, config_json, updated_at, retired_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    url=excluded.url,
                    type=excluded.type,
                    enabled=excluded.enabled,
                    config_json=excluded.config_json,
                    updated_at=excluded.updated_at,
                    retired_at=NULL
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

    def retire_endpoint(self, endpoint_id: str, *, retired_at: Optional[datetime] = None) -> bool:
        """Soft-retire an endpoint. Preserves health_checks / incidents / aggregates."""

        stamp = _iso(retired_at or _utc_now())
        with self._cursor() as cur:
            cur.execute(
                """
                UPDATE endpoints
                SET retired_at = ?, updated_at = ?
                WHERE id = ? AND retired_at IS NULL
                """,
                (stamp, stamp, endpoint_id),
            )
            return cur.rowcount > 0

    def delete_endpoint(self, endpoint_id: str) -> None:
        """Deprecated hard-delete path; prefer retire_endpoint / reconcile_endpoints."""

        self.retire_endpoint(endpoint_id)

    def reconcile_endpoints(
        self, configured_ids: set[str] | list[str] | tuple[str, ...]
    ) -> dict[str, int]:
        """Retire endpoints missing from config; reactivate rows present in config.

        Transactional and idempotent. Does not delete historical check/incident rows.
        Newly retired endpoints have active incidents closed with reason ``removed``.
        """

        active = {str(item) for item in configured_ids}
        now = _iso(_utc_now())
        retired = 0
        reactivated = 0
        with self._cursor() as cur:
            cur.execute("BEGIN")
            try:
                cur.execute("SELECT id, retired_at FROM endpoints")
                rows = list(cur.fetchall())
                for row in rows:
                    endpoint_id = row["id"]
                    if endpoint_id in active:
                        if row["retired_at"] is not None:
                            cur.execute(
                                """
                                UPDATE endpoints
                                SET retired_at = NULL, updated_at = ?
                                WHERE id = ?
                                """,
                                (now, endpoint_id),
                            )
                            reactivated += cur.rowcount
                    elif row["retired_at"] is None:
                        cur.execute(
                            """
                            UPDATE endpoints
                            SET retired_at = ?, updated_at = ?
                            WHERE id = ? AND retired_at IS NULL
                            """,
                            (now, now, endpoint_id),
                        )
                        if cur.rowcount:
                            retired += cur.rowcount
                            cur.execute(
                                """
                                UPDATE incidents
                                SET status = ?, ended_at = ?, close_reason = ?
                                WHERE endpoint_id = ? AND status = 'active'
                                """,
                                ("removed", now, "removed", endpoint_id),
                            )
                            cur.execute(
                                """
                                UPDATE endpoint_health
                                SET active_incident_id = NULL, updated_at = ?
                                WHERE endpoint_id = ?
                                """,
                                (now, endpoint_id),
                            )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return {"retired": retired, "reactivated": reactivated}

    def save_endpoint_health(self, health: Any) -> None:
        now = _iso(_utc_now())
        last_check = (
            json.dumps(health.last_check.to_dict())
            if health.last_check is not None
            else None
        )
        last_cycle = None
        if getattr(health, "last_cycle", None) is not None:
            last_cycle = json.dumps(health.last_cycle.to_dict())
        dns_diag = getattr(health, "dns_diagnostic", None)
        dns_diag_json = json.dumps(dns_diag) if dns_diag is not None else None
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO endpoint_health(
                    endpoint_id, state, consecutive_failures, consecutive_successes,
                    total_checks, total_successes, total_failures,
                    avg_response_time_ms, min_response_time_ms, max_response_time_ms,
                    response_time_sum_ms, last_check_json, last_success_at,
                    last_failure_at, outage_started_at, recovered_at,
                    active_incident_id, updated_at,
                    total_cycles, total_cycle_successes, total_cycle_failures,
                    total_transient_failures, total_retries,
                    first_failure_at, confirmed_down_at, last_cycle_json,
                    dns_diagnostic_json, outage_notification_delivered
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                          ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    updated_at=excluded.updated_at,
                    total_cycles=excluded.total_cycles,
                    total_cycle_successes=excluded.total_cycle_successes,
                    total_cycle_failures=excluded.total_cycle_failures,
                    total_transient_failures=excluded.total_transient_failures,
                    total_retries=excluded.total_retries,
                    first_failure_at=excluded.first_failure_at,
                    confirmed_down_at=excluded.confirmed_down_at,
                    last_cycle_json=excluded.last_cycle_json,
                    dns_diagnostic_json=excluded.dns_diagnostic_json,
                    outage_notification_delivered=excluded.outage_notification_delivered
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
                    int(getattr(health, "total_cycles", 0) or 0),
                    int(getattr(health, "total_cycle_successes", 0) or 0),
                    int(getattr(health, "total_cycle_failures", 0) or 0),
                    int(getattr(health, "total_transient_failures", 0) or 0),
                    int(getattr(health, "total_retries", 0) or 0),
                    _iso(getattr(health, "first_failure_at", None)),
                    _iso(getattr(health, "confirmed_down_at", None)),
                    last_cycle,
                    dns_diag_json,
                    1 if getattr(health, "outage_notification_delivered", False) else 0,
                ),
            )

    def load_endpoint_health_rows(self) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM endpoint_health")
            return list(cur.fetchall())

    def list_endpoints(self, *, include_retired: bool = False) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            if include_retired:
                cur.execute("SELECT * FROM endpoints ORDER BY name")
            else:
                cur.execute(
                    """
                    SELECT * FROM endpoints
                    WHERE retired_at IS NULL
                    ORDER BY name
                    """
                )
            return list(cur.fetchall())

    def get_endpoint(
        self, endpoint_id: str, *, include_retired: bool = True
    ) -> Optional[sqlite3.Row]:
        with self._cursor() as cur:
            if include_retired:
                cur.execute("SELECT * FROM endpoints WHERE id = ?", (endpoint_id,))
            else:
                cur.execute(
                    """
                    SELECT * FROM endpoints
                    WHERE id = ? AND retired_at IS NULL
                    """,
                    (endpoint_id,),
                )
            return cur.fetchone()

    def get_endpoint_health(self, endpoint_id: str) -> Optional[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM endpoint_health WHERE endpoint_id = ?",
                (endpoint_id,),
            )
            return cur.fetchone()

    def list_endpoint_health(self) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM endpoint_health ORDER BY endpoint_id")
            return list(cur.fetchall())

    def list_incidents(
        self,
        *,
        status: Optional[str] = None,
        endpoint_id: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[sqlite3.Row]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if endpoint_id:
            clauses.append("endpoint_id = ?")
            params.append(endpoint_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._cursor() as cur:
            cur.execute(
                f"""
                SELECT * FROM incidents
                {where}
                ORDER BY started_at DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            )
            return list(cur.fetchall())

    def get_incident(self, incident_id: int) -> Optional[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
            return cur.fetchone()

    def list_notification_history(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        notification_type: Optional[str] = None,
    ) -> list[sqlite3.Row]:
        if notification_type:
            with self._cursor() as cur:
                cur.execute(
                    """
                    SELECT id, dedupe_key, notification_type, subject,
                           recipients_json, status, attempts, last_error,
                           created_at, sent_at
                    FROM notification_history
                    WHERE notification_type = ?
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                    """,
                    (notification_type, limit, offset),
                )
                return list(cur.fetchall())
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT id, dedupe_key, notification_type, subject,
                       recipients_json, status, attempts, last_error,
                       created_at, sent_at
                FROM notification_history
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
            return list(cur.fetchall())

    def list_notification_outbox(
        self, *, limit: int = 50, status: Optional[str] = None
    ) -> list[sqlite3.Row]:
        if status:
            with self._cursor() as cur:
                cur.execute(
                    """
                    SELECT id, dedupe_key, notification_type, subject,
                           recipients_json, status, attempts, max_attempts,
                           next_attempt_at, last_error, created_at, sent_at
                    FROM notification_outbox
                    WHERE status = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (status, limit),
                )
                return list(cur.fetchall())
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT id, dedupe_key, notification_type, subject,
                       recipients_json, status, attempts, max_attempts,
                       next_attempt_at, last_error, created_at, sent_at
                FROM notification_outbox
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            )
            return list(cur.fetchall())

    def list_daily_reports(
        self, *, limit: int = 30, offset: int = 0
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT * FROM daily_reports
                ORDER BY period_start DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
            return list(cur.fetchall())

    def get_daily_report(self, report_id: str) -> Optional[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM daily_reports WHERE report_id = ?",
                (report_id,),
            )
            return cur.fetchone()

    def list_server_snapshots(self) -> dict[str, Any]:
        with self._cursor() as cur:
            cur.execute("SELECT snapshot_key, payload_json, collected_at FROM server_snapshots")
            result: dict[str, Any] = {}
            for row in cur.fetchall():
                payload = json.loads(row["payload_json"])
                payload["_collected_at"] = row["collected_at"]
                result[row["snapshot_key"]] = payload
            return result

    def record_health_check(
        self,
        endpoint_id: str,
        success: bool,
        status_code: Optional[int],
        response_time_ms: Optional[float],
        error_type: Optional[str],
        error_message: Optional[str],
        checked_at: datetime,
        *,
        cycle_id: Optional[str] = None,
        attempt_number: Optional[int] = None,
        is_cycle_result: bool = False,
        classification: Optional[str] = None,
        monitoring_side_failure: bool = False,
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO health_checks(
                    endpoint_id, success, status_code, response_time_ms,
                    error_type, error_message, checked_at,
                    cycle_id, attempt_number, is_cycle_result,
                    classification, monitoring_side_failure
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    endpoint_id,
                    1 if success else 0,
                    status_code,
                    response_time_ms,
                    error_type,
                    error_message,
                    _iso(checked_at),
                    cycle_id,
                    attempt_number,
                    1 if is_cycle_result else 0,
                    classification,
                    1 if monitoring_side_failure else 0,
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
        *,
        severity: str = "confirmed",
        first_failure_at: Optional[datetime] = None,
        confirmed_down_at: Optional[datetime] = None,
        classification: Optional[str] = None,
        shared_infra_event_id: Optional[int] = None,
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
                    failure_count, first_error, last_error,
                    severity, first_failure_at, confirmed_down_at,
                    classification, shared_infra_event_id
                ) VALUES (?, 'active', ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    endpoint_id,
                    _iso(started_at),
                    failure_type,
                    error_message,
                    error_message,
                    severity,
                    _iso(first_failure_at or started_at),
                    _iso(confirmed_down_at),
                    classification,
                    shared_infra_event_id,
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
                """
                SELECT incidents.* FROM incidents
                LEFT JOIN endpoints ON endpoints.id = incidents.endpoint_id
                WHERE incidents.status = 'active'
                  AND (endpoints.id IS NULL OR endpoints.retired_at IS NULL)
                ORDER BY incidents.started_at
                """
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
                    warned_thresholds_json, previous_fingerprint, retired_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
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
                    previous_fingerprint=excluded.previous_fingerprint,
                    retired_at=NULL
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

    def list_certificates(
        self, *, include_retired: bool = False
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            if include_retired:
                cur.execute("SELECT * FROM ssl_certificates ORDER BY host, port")
            else:
                cur.execute(
                    """
                    SELECT * FROM ssl_certificates
                    WHERE retired_at IS NULL
                    ORDER BY host, port
                    """
                )
            return list(cur.fetchall())

    def reconcile_certificates(
        self,
        configured: set[tuple[str, int]]
        | list[tuple[str, int]]
        | tuple[tuple[str, int], ...],
    ) -> dict[str, int]:
        """Retire certificates not in configured (host, port) set; reactivate matches."""

        active = {(str(host), int(port)) for host, port in configured}
        now = _iso(_utc_now())
        retired = 0
        reactivated = 0
        with self._cursor() as cur:
            cur.execute("BEGIN")
            try:
                cur.execute("SELECT host, port, retired_at FROM ssl_certificates")
                rows = list(cur.fetchall())
                for row in rows:
                    key = (row["host"], int(row["port"]))
                    if key in active:
                        if row["retired_at"] is not None:
                            cur.execute(
                                """
                                UPDATE ssl_certificates
                                SET retired_at = NULL
                                WHERE host = ? AND port = ?
                                """,
                                key,
                            )
                            reactivated += cur.rowcount
                    elif row["retired_at"] is None:
                        cur.execute(
                            """
                            UPDATE ssl_certificates
                            SET retired_at = ?
                            WHERE host = ? AND port = ? AND retired_at IS NULL
                            """,
                            (now, key[0], key[1]),
                        )
                        retired += cur.rowcount
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return {"retired": retired, "reactivated": reactivated}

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

    def list_systemd_states(
        self, *, include_retired: bool = False
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            if include_retired:
                cur.execute(
                    "SELECT * FROM systemd_service_state ORDER BY unit_name"
                )
            else:
                cur.execute(
                    """
                    SELECT * FROM systemd_service_state
                    WHERE retired_at IS NULL
                    ORDER BY unit_name
                    """
                )
            return list(cur.fetchall())

    def reconcile_systemd_units(
        self, configured_units: set[str] | list[str] | tuple[str, ...]
    ) -> dict[str, int]:
        """Retire systemd state rows not in configured unit list; reactivate matches."""

        active = {str(item) for item in configured_units}
        now = _iso(_utc_now())
        retired = 0
        reactivated = 0
        with self._cursor() as cur:
            cur.execute("BEGIN")
            try:
                cur.execute(
                    "SELECT unit_name, retired_at FROM systemd_service_state"
                )
                rows = list(cur.fetchall())
                for row in rows:
                    unit_name = row["unit_name"]
                    if unit_name in active:
                        if row["retired_at"] is not None:
                            cur.execute(
                                """
                                UPDATE systemd_service_state
                                SET retired_at = NULL
                                WHERE unit_name = ?
                                """,
                                (unit_name,),
                            )
                            reactivated += cur.rowcount
                    elif row["retired_at"] is None:
                        cur.execute(
                            """
                            UPDATE systemd_service_state
                            SET retired_at = ?, active_incident_id = NULL
                            WHERE unit_name = ? AND retired_at IS NULL
                            """,
                            (now, unit_name),
                        )
                        if cur.rowcount:
                            retired += cur.rowcount
                            cur.execute(
                                """
                                UPDATE systemd_incidents
                                SET status = ?, ended_at = ?, close_reason = ?
                                WHERE unit_name = ? AND status = 'active'
                                """,
                                ("removed", now, "removed", unit_name),
                            )
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return {"retired": retired, "reactivated": reactivated}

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
                    active_incident_id, last_checked_at, failure_started_at, retired_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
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
                    failure_started_at=excluded.failure_started_at,
                    retired_at=NULL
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

    # ----- server / docker / events -----

    def save_server_snapshot(self, snapshot_key: str, payload: dict[str, Any]) -> None:
        now = _utc_now()
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO server_snapshots(snapshot_key, payload_json, collected_at)
                VALUES (?, ?, ?)
                ON CONFLICT(snapshot_key) DO UPDATE SET
                    payload_json=excluded.payload_json,
                    collected_at=excluded.collected_at
                """,
                (snapshot_key, json.dumps(payload), _iso(now)),
            )

    def get_server_snapshot(self, snapshot_key: str) -> Optional[dict[str, Any]]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT payload_json, collected_at FROM server_snapshots WHERE snapshot_key = ?",
                (snapshot_key,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            payload = json.loads(row["payload_json"])
            payload["_collected_at"] = row["collected_at"]
            return payload

    def record_server_metric_sample(
        self, metric_group: str, payload: dict[str, Any], collected_at: Optional[datetime] = None
    ) -> int:
        collected_at = collected_at or _utc_now()
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO server_metric_samples(metric_group, payload_json, collected_at)
                VALUES (?, ?, ?)
                """,
                (metric_group, json.dumps(payload), _iso(collected_at)),
            )
            return int(cur.lastrowid)

    def get_server_metric_samples(
        self,
        metric_group: str,
        start: datetime,
        end: datetime,
        limit: int = 1000,
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT * FROM server_metric_samples
                WHERE metric_group = ?
                  AND collected_at >= ? AND collected_at < ?
                ORDER BY collected_at DESC
                LIMIT ?
                """,
                (metric_group, _iso(start), _iso(end), limit),
            )
            return list(cur.fetchall())

    def save_server_metric_aggregate(
        self,
        metric_group: str,
        period_start: datetime,
        period_end: datetime,
        payload: dict[str, Any],
    ) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO server_metric_aggregates(
                    metric_group, period_start, period_end, payload_json
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(metric_group, period_start, period_end) DO UPDATE SET
                    payload_json=excluded.payload_json
                """,
                (
                    metric_group,
                    _iso(period_start),
                    _iso(period_end),
                    json.dumps(payload),
                ),
            )

    def get_server_metric_aggregates(
        self,
        metric_group: str,
        start: datetime,
        end: datetime,
        limit: int = 500,
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            cur.execute(
                """
                SELECT * FROM server_metric_aggregates
                WHERE metric_group = ?
                  AND period_start >= ? AND period_start < ?
                ORDER BY period_start DESC
                LIMIT ?
                """,
                (metric_group, _iso(start), _iso(end), limit),
            )
            return list(cur.fetchall())

    def replace_docker_snapshots(
        self, containers: list[dict[str, Any]], collected_at: Optional[datetime] = None
    ) -> None:
        collected_at = collected_at or _utc_now()
        with self._cursor() as cur:
            cur.execute("DELETE FROM docker_container_snapshots")
            for item in containers:
                cur.execute(
                    """
                    INSERT INTO docker_container_snapshots(
                        container_id, name, state, health, cpu_percent,
                        memory_usage_mb, memory_limit_mb, uptime_seconds,
                        restart_count, payload_json, collected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item.get("id") or item.get("container_id"),
                        item.get("name"),
                        item.get("state"),
                        item.get("health"),
                        item.get("cpu_percent"),
                        item.get("memory_usage_mb"),
                        item.get("memory_limit_mb"),
                        item.get("uptime_seconds"),
                        item.get("restart_count"),
                        json.dumps(item),
                        _iso(collected_at),
                    ),
                )

    def list_docker_snapshots(self) -> list[dict[str, Any]]:
        with self._cursor() as cur:
            cur.execute(
                "SELECT payload_json, collected_at FROM docker_container_snapshots ORDER BY name"
            )
            rows = []
            for row in cur.fetchall():
                payload = json.loads(row["payload_json"])
                payload["_collected_at"] = row["collected_at"]
                rows.append(payload)
            return rows

    def record_infrastructure_event(
        self, event_type: str, payload: dict[str, Any]
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO infrastructure_events(event_type, payload_json, created_at)
                VALUES (?, ?, ?)
                """,
                (event_type, json.dumps(payload), _iso(_utc_now())),
            )
            return int(cur.lastrowid)

    def get_infrastructure_events(
        self,
        *,
        after_id: int = 0,
        event_types: Optional[list[str]] = None,
        limit: int = 100,
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            if event_types:
                placeholders = ",".join("?" for _ in event_types)
                cur.execute(
                    f"""
                    SELECT * FROM infrastructure_events
                    WHERE id > ? AND event_type IN ({placeholders})
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (after_id, *event_types, limit),
                )
            else:
                cur.execute(
                    """
                    SELECT * FROM infrastructure_events
                    WHERE id > ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (after_id, limit),
                )
            return list(cur.fetchall())

    def cleanup_old_server_metric_samples(
        self, retention_days: int, now: Optional[datetime] = None
    ) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (now or _utc_now()) - timedelta(days=retention_days)
        with self._cursor() as cur:
            cur.execute(
                "DELETE FROM server_metric_samples WHERE collected_at < ?",
                (_iso(cutoff),),
            )
            return cur.rowcount

    def cleanup_old_server_metric_aggregates(
        self, retention_days: int, now: Optional[datetime] = None
    ) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (now or _utc_now()) - timedelta(days=retention_days)
        with self._cursor() as cur:
            cur.execute(
                "DELETE FROM server_metric_aggregates WHERE period_end < ?",
                (_iso(cutoff),),
            )
            return cur.rowcount

    def cleanup_old_infrastructure_events(
        self, retention_days: int, now: Optional[datetime] = None
    ) -> int:
        if retention_days <= 0:
            return 0
        cutoff = (now or _utc_now()) - timedelta(days=retention_days)
        with self._cursor() as cur:
            cur.execute(
                "DELETE FROM infrastructure_events WHERE created_at < ?",
                (_iso(cutoff),),
            )
            return cur.rowcount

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

    def cleanup_server_and_events(
        self,
        sample_days: int,
        event_days: Optional[int] = None,
        aggregate_days: Optional[int] = None,
        now: Optional[datetime] = None,
    ) -> tuple[int, int, int]:
        events = event_days if event_days is not None else sample_days
        aggregates = aggregate_days if aggregate_days is not None else 90
        return (
            self.cleanup_old_server_metric_samples(sample_days, now=now),
            self.cleanup_old_infrastructure_events(events, now=now),
            self.cleanup_old_server_metric_aggregates(aggregates, now=now),
        )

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

    # ----- reliability: transients, shared infra, repair -----

    def record_transient_failure(
        self,
        endpoint_id: str,
        failed_at: datetime,
        error_type: Optional[str],
        error_message: Optional[str],
        *,
        classification: Optional[str] = None,
        consecutive_failures: int = 1,
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO transient_failures(
                    endpoint_id, failed_at, error_type, error_message,
                    classification, consecutive_failures
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    endpoint_id,
                    _iso(failed_at),
                    error_type,
                    error_message,
                    classification,
                    consecutive_failures,
                ),
            )
            return int(cur.lastrowid)

    def open_shared_infra_event(
        self,
        *,
        event_type: str,
        started_at: datetime,
        endpoint_ids: list[str],
        related_services: list[str],
        classification: Optional[str],
        summary: str,
        payload: Optional[dict[str, Any]] = None,
        window_seconds: Optional[int] = None,
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO shared_infra_events(
                    event_type, status, started_at, ended_at, window_seconds,
                    endpoint_ids_json, related_services_json, classification,
                    summary, payload_json, created_at
                ) VALUES (?, 'active', ?, NULL, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_type,
                    _iso(started_at),
                    window_seconds,
                    json.dumps(list(endpoint_ids)),
                    json.dumps(list(related_services)),
                    classification,
                    summary,
                    json.dumps(payload or {}),
                    _iso(_utc_now()),
                ),
            )
            return int(cur.lastrowid)

    def update_shared_infra_event(
        self,
        event_id: int,
        *,
        endpoint_ids: Optional[list[str]] = None,
        related_services: Optional[list[str]] = None,
        summary: Optional[str] = None,
        payload: Optional[dict[str, Any]] = None,
    ) -> None:
        fields: list[str] = []
        values: list[Any] = []
        if endpoint_ids is not None:
            fields.append("endpoint_ids_json = ?")
            values.append(json.dumps(list(endpoint_ids)))
        if related_services is not None:
            fields.append("related_services_json = ?")
            values.append(json.dumps(list(related_services)))
        if summary is not None:
            fields.append("summary = ?")
            values.append(summary)
        if payload is not None:
            fields.append("payload_json = ?")
            values.append(json.dumps(payload))
        if not fields:
            return
        values.append(event_id)
        with self._cursor() as cur:
            cur.execute(
                f"UPDATE shared_infra_events SET {', '.join(fields)} WHERE id = ?",
                tuple(values),
            )

    def resolve_shared_infra_event(
        self, event_id: int, *, ended_at: Optional[datetime] = None
    ) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                UPDATE shared_infra_events
                SET status = 'resolved', ended_at = ?
                WHERE id = ?
                """,
                (_iso(ended_at or _utc_now()), event_id),
            )

    def list_shared_infra_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        active_only: bool = False,
    ) -> list[sqlite3.Row]:
        with self._cursor() as cur:
            if active_only:
                cur.execute(
                    """
                    SELECT * FROM shared_infra_events
                    WHERE status = 'active'
                    ORDER BY started_at DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                )
            else:
                cur.execute(
                    """
                    SELECT * FROM shared_infra_events
                    ORDER BY started_at DESC
                    LIMIT ? OFFSET ?
                    """,
                    (limit, offset),
                )
            return list(cur.fetchall())

    def mark_incident_outage_notified(self, incident_id: int) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                UPDATE incidents
                SET outage_notification_delivered = 1
                WHERE id = ?
                """,
                (incident_id,),
            )

    def set_notification_state(self, key: str, value: Any) -> None:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO notification_state(key, value_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json=excluded.value_json,
                    updated_at=excluded.updated_at
                """,
                (key, json.dumps(value), _iso(_utc_now())),
            )

    def get_notification_state(self, key: str) -> Any:
        with self._cursor() as cur:
            cur.execute(
                "SELECT value_json FROM notification_state WHERE key = ?",
                (key,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            try:
                return json.loads(row["value_json"])
            except (TypeError, json.JSONDecodeError):
                return None

    def record_repair_audit(
        self, action: str, *, dry_run: bool, details: dict[str, Any]
    ) -> int:
        with self._cursor() as cur:
            cur.execute(
                """
                INSERT INTO repair_audit(action, dry_run, details_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    action,
                    1 if dry_run else 0,
                    json.dumps(details),
                    _iso(_utc_now()),
                ),
            )
            return int(cur.lastrowid)
