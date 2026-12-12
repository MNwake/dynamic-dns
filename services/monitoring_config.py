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
class MonitoringSettings:
    notifications: NotificationPrefs = field(default_factory=NotificationPrefs)
    certificate_thresholds_days: tuple[int, ...] = (30, 14, 7, 3, 1)
    notify_on_cert_renewal: bool = True
    report: ReportPrefs = field(default_factory=ReportPrefs)
    retention: RetentionPrefs = field(default_factory=RetentionPrefs)
    resource_alerts: ResourceAlertPrefs = field(default_factory=ResourceAlertPrefs)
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

    return MonitoringSettings(
        notifications=notifications,
        certificate_thresholds_days=threshold_vals,
        notify_on_cert_renewal=_as_bool(
            raw.get("notify_on_cert_renewal", True), "notify_on_cert_renewal"
        ),
        report=report,
        retention=retention,
        resource_alerts=resource_alerts,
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
