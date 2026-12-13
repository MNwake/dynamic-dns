"""Hot-reloadable monitoring settings (notifications, SSL, reports, retention)."""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Optional

logger = logging.getLogger(__name__)


class MonitoringConfigError(ValueError):
    pass


@dataclass
class NotificationPrefs:
    enabled: bool = True
    degradation_alerts: bool = False
    ip_change_alerts: bool = True
    cert_alerts: bool = True
    systemd_alerts: bool = True
    resource_alerts: bool = True
    daily_report: bool = True


@dataclass
class ReportPrefs:
    enabled: bool = True
    hour: int = 7
    minute: int = 0
    timezone: str = "America/New_York"
    catch_up_days: int = 3


@dataclass
class RetentionPrefs:
    health_checks_days: int = 7
    metric_samples_days: int = 7
    metric_aggregates_days: int = 90
    events_days: int = 7
    incidents_days: Optional[int] = None  # None = keep indefinitely


@dataclass
class ResourceAlertPrefs:
    enabled: bool = True
    cpu_percent: float = 90.0
    memory_percent: float = 90.0
    disk_percent: float = 90.0
    temperature_c: float = 80.0
    clear_delta: float = 5.0
    breach_samples: int = 3


@dataclass
class JournalLogPrefs:
    enabled: bool = True
    units: tuple[str, ...] = (
        "dynamic-dns.service",
        "infrastructure-api.service",
        "nginx.service",
        "websites.service",
    )
    include_syslog: bool = True
    include_kernel: bool = False
    max_lines: int = 500


@dataclass
class DockerLogPrefs:
    enabled: bool = False
    containers: tuple[str, ...] = ()
    max_lines: int = 200


@dataclass
class NginxLogPrefs:
    enabled: bool = True
    access_paths: tuple[str, ...] = ("/var/log/nginx/access.log",)
    error_paths: tuple[str, ...] = ("/var/log/nginx/error.log",)
    discover: bool = True
    max_lines: int = 500


@dataclass
class LoggingPrefs:
    """On-demand log API settings (backwards-compatible optional section)."""

    enabled: bool = True
    default_limit: int = 100
    max_limit: int = 500
    query_timeout_seconds: float = 5.0
    stream_poll_seconds: float = 2.0
    stream_heartbeat_seconds: float = 15.0
    redaction_enabled: bool = True
    discovery_cache_seconds: int = 5
    allow_roots: tuple[str, ...] = ("/var/log", "/opt", "/home", "/srv")
    journal: JournalLogPrefs = field(default_factory=JournalLogPrefs)
    docker: DockerLogPrefs = field(default_factory=DockerLogPrefs)
    nginx: NginxLogPrefs = field(default_factory=NginxLogPrefs)
    # Each file: {id, name, category, path, app?}
    files: tuple[dict, ...] = field(default_factory=tuple)


@dataclass
class MonitoringSettings:
    notifications: NotificationPrefs = field(default_factory=NotificationPrefs)
    certificate_thresholds_days: tuple[int, ...] = (30, 14, 7, 3, 1)
    notify_on_cert_renewal: bool = True
    report: ReportPrefs = field(default_factory=ReportPrefs)
    retention: RetentionPrefs = field(default_factory=RetentionPrefs)
    resource_alerts: ResourceAlertPrefs = field(default_factory=ResourceAlertPrefs)
    logging: LoggingPrefs = field(default_factory=LoggingPrefs)
    ssl_check_interval: int = 43200  # 12 hours
    systemd_check_interval: int = 60
    systemd_failure_threshold: int = 1
    notification_worker_interval: int = 15
    cleanup_interval: int = 3600
    # Independent schedules (seconds)
    server_collect_interval: int = 5
    server_persist_interval: int = 60
    server_disk_interval: int = 60
    docker_interval: int = 30
    software_interval: int = 86400
    backup_interval: int = 300
    heartbeat_interval: int = 30


def _as_bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    raise MonitoringConfigError(f"{name} must be a boolean")


def _as_int(value: Any, name: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise MonitoringConfigError(f"{name} must be an integer")
    if value < minimum:
        raise MonitoringConfigError(f"{name} must be >= {minimum}")
    return value


def parse_monitoring_settings(raw: Any) -> MonitoringSettings:
    if not isinstance(raw, dict):
        raise MonitoringConfigError("Monitoring config root must be an object")

    n_raw = raw.get("notifications") or {}
    if not isinstance(n_raw, dict):
        raise MonitoringConfigError("notifications must be an object")
    notifications = NotificationPrefs(
        enabled=_as_bool(n_raw.get("enabled", True), "notifications.enabled"),
        degradation_alerts=_as_bool(
            n_raw.get("degradation_alerts", False),
            "notifications.degradation_alerts",
        ),
        ip_change_alerts=_as_bool(
            n_raw.get("ip_change_alerts", True),
            "notifications.ip_change_alerts",
        ),
        cert_alerts=_as_bool(
            n_raw.get("cert_alerts", True), "notifications.cert_alerts"
        ),
        systemd_alerts=_as_bool(
            n_raw.get("systemd_alerts", True), "notifications.systemd_alerts"
        ),
        resource_alerts=_as_bool(
            n_raw.get("resource_alerts", True), "notifications.resource_alerts"
        ),
        daily_report=_as_bool(
            n_raw.get("daily_report", True), "notifications.daily_report"
        ),
    )

    thresholds = raw.get("certificate_thresholds_days", [30, 14, 7, 3, 1])
    if not isinstance(thresholds, list) or not thresholds:
        raise MonitoringConfigError(
            "certificate_thresholds_days must be a non-empty list"
        )
    threshold_vals = tuple(
        _as_int(item, "certificate_thresholds_days[]", minimum=0)
        for item in thresholds
    )

    r_raw = raw.get("report") or {}
    if not isinstance(r_raw, dict):
        raise MonitoringConfigError("report must be an object")
    report = ReportPrefs(
        enabled=_as_bool(r_raw.get("enabled", True), "report.enabled"),
        hour=_as_int(r_raw.get("hour", 7), "report.hour", minimum=0),
        minute=_as_int(r_raw.get("minute", 0), "report.minute", minimum=0),
        timezone=str(r_raw.get("timezone", "America/New_York")),
        catch_up_days=_as_int(
            r_raw.get("catch_up_days", 3), "report.catch_up_days", minimum=0
        ),
    )
    if report.hour > 23 or report.minute > 59:
        raise MonitoringConfigError("report hour/minute out of range")

    ret_raw = raw.get("retention") or {}
    if not isinstance(ret_raw, dict):
        raise MonitoringConfigError("retention must be an object")
    incidents_days = ret_raw.get("incidents_days")
    if incidents_days is not None:
        incidents_days = _as_int(
            incidents_days, "retention.incidents_days", minimum=1
        )
    retention = RetentionPrefs(
        health_checks_days=_as_int(
            ret_raw.get("health_checks_days", 7),
            "retention.health_checks_days",
            minimum=1,
        ),
        metric_samples_days=_as_int(
            ret_raw.get("metric_samples_days", 7),
            "retention.metric_samples_days",
            minimum=1,
        ),
        metric_aggregates_days=_as_int(
            ret_raw.get("metric_aggregates_days", 90),
            "retention.metric_aggregates_days",
            minimum=1,
        ),
        events_days=_as_int(
            ret_raw.get("events_days", 7),
            "retention.events_days",
            minimum=1,
        ),
        incidents_days=incidents_days,
    )

    ra_raw = raw.get("resource_alerts") or {}
    if not isinstance(ra_raw, dict):
        raise MonitoringConfigError("resource_alerts must be an object")

    def _as_float(value: Any, name: str) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise MonitoringConfigError(f"{name} must be a number")
        return float(value)

    resource_alerts = ResourceAlertPrefs(
        enabled=_as_bool(ra_raw.get("enabled", True), "resource_alerts.enabled"),
        cpu_percent=_as_float(ra_raw.get("cpu_percent", 90), "resource_alerts.cpu_percent"),
        memory_percent=_as_float(
            ra_raw.get("memory_percent", 90), "resource_alerts.memory_percent"
        ),
        disk_percent=_as_float(
            ra_raw.get("disk_percent", 90), "resource_alerts.disk_percent"
        ),
        temperature_c=_as_float(
            ra_raw.get("temperature_c", 80), "resource_alerts.temperature_c"
        ),
        clear_delta=_as_float(
            ra_raw.get("clear_delta", 5), "resource_alerts.clear_delta"
        ),
        breach_samples=_as_int(
            ra_raw.get("breach_samples", 3),
            "resource_alerts.breach_samples",
            minimum=1,
        ),
    )

    logging_prefs = _parse_logging_prefs(raw.get("logging"))

    return MonitoringSettings(
        notifications=notifications,
        certificate_thresholds_days=threshold_vals,
        notify_on_cert_renewal=_as_bool(
            raw.get("notify_on_cert_renewal", True), "notify_on_cert_renewal"
        ),
        report=report,
        retention=retention,
        resource_alerts=resource_alerts,
        logging=logging_prefs,
        ssl_check_interval=_as_int(
            raw.get("ssl_check_interval", 43200), "ssl_check_interval", minimum=1
        ),
        systemd_check_interval=_as_int(
            raw.get("systemd_check_interval", 60),
            "systemd_check_interval",
            minimum=1,
        ),
        systemd_failure_threshold=_as_int(
            raw.get("systemd_failure_threshold", 1),
            "systemd_failure_threshold",
            minimum=1,
        ),
        notification_worker_interval=_as_int(
            raw.get("notification_worker_interval", 15),
            "notification_worker_interval",
            minimum=1,
        ),
        cleanup_interval=_as_int(
            raw.get("cleanup_interval", 3600), "cleanup_interval", minimum=1
        ),
        server_collect_interval=_as_int(
            raw.get("server_collect_interval", 5),
            "server_collect_interval",
            minimum=1,
        ),
        server_persist_interval=_as_int(
            raw.get("server_persist_interval", 60),
            "server_persist_interval",
            minimum=1,
        ),
        server_disk_interval=_as_int(
            raw.get("server_disk_interval", 60),
            "server_disk_interval",
            minimum=1,
        ),
        docker_interval=_as_int(
            raw.get("docker_interval", 30), "docker_interval", minimum=1
        ),
        software_interval=_as_int(
            raw.get("software_interval", 86400), "software_interval", minimum=1
        ),
        backup_interval=_as_int(
            raw.get("backup_interval", 300), "backup_interval", minimum=1
        ),
        heartbeat_interval=_as_int(
            raw.get("heartbeat_interval", 30), "heartbeat_interval", minimum=1
        ),
    )


def _parse_logging_prefs(raw: Any) -> LoggingPrefs:
    """Parse optional logging section; missing section keeps defaults."""

    if raw is None:
        return LoggingPrefs()
    if not isinstance(raw, dict):
        raise MonitoringConfigError("logging must be an object")

    def _as_float(value: Any, name: str, minimum: float = 0.1) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise MonitoringConfigError(f"{name} must be a number")
        number = float(value)
        if number < minimum:
            raise MonitoringConfigError(f"{name} must be >= {minimum}")
        return number

    def _str_tuple(value: Any, name: str) -> tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, list):
            raise MonitoringConfigError(f"{name} must be a list")
        items: list[str] = []
        for item in value:
            text = str(item).strip()
            if text:
                items.append(text)
        return tuple(items)

    journal_raw = raw.get("journal") or {}
    if not isinstance(journal_raw, dict):
        raise MonitoringConfigError("logging.journal must be an object")
    docker_raw = raw.get("docker") or {}
    if not isinstance(docker_raw, dict):
        raise MonitoringConfigError("logging.docker must be an object")
    nginx_raw = raw.get("nginx") or {}
    if not isinstance(nginx_raw, dict):
        raise MonitoringConfigError("logging.nginx must be an object")

    default_journal = JournalLogPrefs()
    journal = JournalLogPrefs(
        enabled=_as_bool(
            journal_raw.get("enabled", default_journal.enabled),
            "logging.journal.enabled",
        ),
        units=_str_tuple(
            journal_raw.get("units", list(default_journal.units)),
            "logging.journal.units",
        )
        or default_journal.units,
        include_syslog=_as_bool(
            journal_raw.get("include_syslog", True),
            "logging.journal.include_syslog",
        ),
        include_kernel=_as_bool(
            journal_raw.get("include_kernel", False),
            "logging.journal.include_kernel",
        ),
        max_lines=_as_int(
            journal_raw.get("max_lines", 500),
            "logging.journal.max_lines",
            minimum=1,
        ),
    )
    docker = DockerLogPrefs(
        enabled=_as_bool(docker_raw.get("enabled", False), "logging.docker.enabled"),
        containers=_str_tuple(
            docker_raw.get("containers", []), "logging.docker.containers"
        ),
        max_lines=_as_int(
            docker_raw.get("max_lines", 200),
            "logging.docker.max_lines",
            minimum=1,
        ),
    )
    default_nginx = NginxLogPrefs()
    nginx = NginxLogPrefs(
        enabled=_as_bool(
            nginx_raw.get("enabled", True), "logging.nginx.enabled"
        ),
        access_paths=_str_tuple(
            nginx_raw.get("access_paths", list(default_nginx.access_paths)),
            "logging.nginx.access_paths",
        )
        or default_nginx.access_paths,
        error_paths=_str_tuple(
            nginx_raw.get("error_paths", list(default_nginx.error_paths)),
            "logging.nginx.error_paths",
        )
        or default_nginx.error_paths,
        discover=_as_bool(
            nginx_raw.get("discover", True), "logging.nginx.discover"
        ),
        max_lines=_as_int(
            nginx_raw.get("max_lines", 500),
            "logging.nginx.max_lines",
            minimum=1,
        ),
    )

    files_raw = raw.get("files") or []
    if not isinstance(files_raw, list):
        raise MonitoringConfigError("logging.files must be a list")
    files: list[dict] = []
    for idx, item in enumerate(files_raw):
        if not isinstance(item, dict):
            raise MonitoringConfigError(f"logging.files[{idx}] must be an object")
        source_id = str(item.get("id") or "").strip().lower()
        path = str(item.get("path") or "").strip()
        if not source_id or not path:
            raise MonitoringConfigError(
                f"logging.files[{idx}] requires id and path"
            )
        entry = {
            "id": source_id,
            "name": str(item.get("name") or source_id),
            "category": str(item.get("category") or "other").strip().lower(),
            "path": path,
        }
        if item.get("app"):
            entry["app"] = str(item["app"])
        files.append(entry)

    allow_roots = _str_tuple(
        raw.get("allow_roots", ["/var/log", "/opt", "/home", "/srv"]),
        "logging.allow_roots",
    )

    return LoggingPrefs(
        enabled=_as_bool(raw.get("enabled", True), "logging.enabled"),
        default_limit=_as_int(
            raw.get("default_limit", 100), "logging.default_limit", minimum=1
        ),
        max_limit=_as_int(raw.get("max_limit", 500), "logging.max_limit", minimum=1),
        query_timeout_seconds=_as_float(
            raw.get("query_timeout_seconds", 5),
            "logging.query_timeout_seconds",
        ),
        stream_poll_seconds=_as_float(
            raw.get("stream_poll_seconds", 2),
            "logging.stream_poll_seconds",
        ),
        stream_heartbeat_seconds=_as_float(
            raw.get("stream_heartbeat_seconds", 15),
            "logging.stream_heartbeat_seconds",
        ),
        redaction_enabled=_as_bool(
            raw.get("redaction_enabled", True), "logging.redaction_enabled"
        ),
        discovery_cache_seconds=_as_int(
            raw.get("discovery_cache_seconds", 5),
            "logging.discovery_cache_seconds",
            minimum=0,
        ),
        allow_roots=allow_roots or ("/var/log", "/opt", "/home", "/srv"),
        journal=journal,
        docker=docker,
        nginx=nginx,
        files=tuple(files),
    )


class MonitoringConfigLoader:
    """Load and hot-reload monitoring.json by mtime."""

    def __init__(self, path: str):
        self.path = path
        self.settings = MonitoringSettings()
        self._mtime: Optional[float] = None
        self.loaded = False

    def load(self) -> MonitoringSettings:
        with open(self.path, encoding="utf-8") as handle:
            raw = json.load(handle)
        self.settings = parse_monitoring_settings(raw)
        self._mtime = os.path.getmtime(self.path)
        self.loaded = True
        return self.settings

    def reload_if_changed(self) -> bool:
        try:
            mtime = os.path.getmtime(self.path)
        except OSError as error:
            logger.error("Monitoring config unavailable: %s", error)
            return False
        if self._mtime is not None and mtime == self._mtime:
            return False
        try:
            with open(self.path, encoding="utf-8") as handle:
                raw = json.load(handle)
            self.settings = parse_monitoring_settings(raw)
            self._mtime = mtime
            self.loaded = True
            logger.info("Monitoring settings reloaded from %s", self.path)
            return True
        except (OSError, json.JSONDecodeError, MonitoringConfigError) as error:
            logger.error(
                "Monitoring config invalid; keeping last settings: %s", error
            )
            self._mtime = mtime
            return False
