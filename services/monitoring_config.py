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
    incidents_days: Optional[int] = None  # None = keep indefinitely


@dataclass
class MonitoringSettings:
    notifications: NotificationPrefs = field(default_factory=NotificationPrefs)
    certificate_thresholds_days: tuple[int, ...] = (30, 14, 7, 3, 1)
    notify_on_cert_renewal: bool = True
    report: ReportPrefs = field(default_factory=ReportPrefs)
    retention: RetentionPrefs = field(default_factory=RetentionPrefs)
    ssl_check_interval: int = 43200  # 12 hours
    systemd_check_interval: int = 60
    systemd_failure_threshold: int = 1
    notification_worker_interval: int = 15
    cleanup_interval: int = 3600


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
        incidents_days=incidents_days,
    )

    return MonitoringSettings(
        notifications=notifications,
        certificate_thresholds_days=threshold_vals,
        notify_on_cert_renewal=_as_bool(
            raw.get("notify_on_cert_renewal", True), "notify_on_cert_renewal"
        ),
        report=report,
        retention=retention,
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
