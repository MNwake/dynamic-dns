"""Website and API health monitoring service with SQLite-backed incidents."""

from __future__ import annotations

import errno
import json
import logging
import os
import random
import socket
import ssl
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    Request,
    build_opener,
    urlopen,
)

import certifi

from services.dns_diagnostics import DnsDiagnosticService
from services.failure_correlation import (
    CorrelationConfig,
    FailureCorrelationService,
    FailureObservation,
)

logger = logging.getLogger(__name__)


class HealthState(str, Enum):
    UNKNOWN = "UNKNOWN"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    DOWN = "DOWN"


class TransitionType(str, Enum):
    DOWN = "down"
    RECOVERED = "recovered"
    DEGRADED = "degraded"


@dataclass(frozen=True)
class Endpoint:
    """Configured health-check target (inherits defaults unless overridden)."""

    id: str
    name: str
    url: str
    type: str
    enabled: bool = True
    check_interval: int = 60
    timeout: int = 10
    expected_status_codes: tuple[int, ...] = (200,)
    expected_json: Optional[dict[str, Any]] = None
    expected_content: Optional[str] = None
    follow_redirects: bool = True
    failure_threshold: int = 3
    recovery_threshold: int = 2
    retry_count: int = 2
    retry_delays_seconds: tuple[float, ...] = (5.0, 15.0)
    related_services: tuple[str, ...] = ()
    max_response_time_ms: Optional[float] = None
    monitor_ssl: bool = True
    notifications_enabled: bool = True

    def validation_fingerprint(self) -> tuple:
        expected_json = None
        if self.expected_json is not None:
            expected_json = json.dumps(
                self.expected_json, sort_keys=True, separators=(",", ":")
            )
        return (
            self.url,
            self.type,
            self.expected_status_codes,
            expected_json,
            self.expected_content,
            self.follow_redirects,
            self.failure_threshold,
            self.recovery_threshold,
            self.retry_count,
            self.retry_delays_seconds,
            self.max_response_time_ms,
            self.timeout,
        )


@dataclass
class HealthCheckResult:
    endpoint_id: str
    success: bool
    status_code: Optional[int]
    response_time_ms: Optional[float]
    error_type: Optional[str]
    error_message: Optional[str]
    checked_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    classification: Optional[str] = None
    monitoring_side_failure: bool = False
    dns_diagnostic: Optional[dict[str, Any]] = None
    attempt_number: int = 1
    cycle_id: Optional[str] = None
    is_cycle_result: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["checked_at"] = self.checked_at.isoformat()
        return data


@dataclass
class CycleResult:
    """Outcome of one scheduled check cycle (may include retries)."""

    endpoint_id: str
    success: bool
    classification: str
    attempt_count: int
    retry_count: int
    attempts: list[HealthCheckResult]
    cycle_id: str
    cycle_started_at: datetime
    cycle_finished_at: datetime
    response_time_ms: Optional[float] = None
    status_code: Optional[int] = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    dns_diagnostic: Optional[dict[str, Any]] = None
    monitoring_side_failure: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "classification": self.classification,
            "attempt_count": self.attempt_count,
            "retry_count": self.retry_count,
            "attempts": [item.to_dict() for item in self.attempts],
            "cycle_id": self.cycle_id,
            "cycle_started_at": self.cycle_started_at.isoformat(),
            "cycle_finished_at": self.cycle_finished_at.isoformat(),
            "response_time_ms": self.response_time_ms,
            "status_code": self.status_code,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "dns_diagnostic": self.dns_diagnostic,
            "monitoring_side_failure": self.monitoring_side_failure,
        }

    def as_health_check_result(self) -> HealthCheckResult:
        return HealthCheckResult(
            endpoint_id=self.endpoint_id,
            success=self.success,
            status_code=self.status_code,
            response_time_ms=self.response_time_ms,
            error_type=self.error_type,
            error_message=self.error_message,
            checked_at=self.cycle_finished_at,
            classification=self.classification,
            monitoring_side_failure=self.monitoring_side_failure,
            dns_diagnostic=self.dns_diagnostic,
            attempt_number=self.attempt_count,
            cycle_id=self.cycle_id,
            is_cycle_result=True,
        )


@dataclass
class EndpointHealth:
    endpoint_id: str
    state: HealthState = HealthState.UNKNOWN
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    total_checks: int = 0
    total_successes: int = 0
    total_failures: int = 0
    total_cycles: int = 0
    total_cycle_successes: int = 0
    total_cycle_failures: int = 0
    total_transient_failures: int = 0
    total_retries: int = 0
    avg_response_time_ms: Optional[float] = None
    min_response_time_ms: Optional[float] = None
    max_response_time_ms: Optional[float] = None
    last_check: Optional[HealthCheckResult] = None
    last_cycle: Optional[CycleResult] = None
    last_success_at: Optional[datetime] = None
    last_failure_at: Optional[datetime] = None
    first_failure_at: Optional[datetime] = None
    confirmed_down_at: Optional[datetime] = None
    outage_started_at: Optional[datetime] = None
    recovered_at: Optional[datetime] = None
    active_incident_id: Optional[int] = None
    dns_diagnostic: Optional[dict[str, Any]] = None
    shared_infra_event_ids: list[int] = field(default_factory=list)
    outage_notification_delivered: bool = False
    _response_time_sum_ms: float = field(default=0.0, repr=False)

    def outage_duration_seconds(
        self, at: Optional[datetime] = None
    ) -> Optional[float]:
        start = self.first_failure_at or self.outage_started_at
        if start is None:
            return None
        end = at or datetime.now(timezone.utc)
        return max(0.0, (end - start).total_seconds())

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "state": self.state.value,
            "consecutive_failures": self.consecutive_failures,
            "consecutive_successes": self.consecutive_successes,
            "total_checks": self.total_checks,
            "total_successes": self.total_successes,
            "total_failures": self.total_failures,
            "total_cycles": self.total_cycles,
            "total_cycle_successes": self.total_cycle_successes,
            "total_cycle_failures": self.total_cycle_failures,
            "total_transient_failures": self.total_transient_failures,
            "total_retries": self.total_retries,
            "avg_response_time_ms": self.avg_response_time_ms,
            "min_response_time_ms": self.min_response_time_ms,
            "max_response_time_ms": self.max_response_time_ms,
            "last_check": (
                self.last_check.to_dict() if self.last_check else None
            ),
            "last_cycle": (
                self.last_cycle.to_dict() if self.last_cycle else None
            ),
            "last_success_at": (
                self.last_success_at.isoformat()
                if self.last_success_at
                else None
            ),
            "last_failure_at": (
                self.last_failure_at.isoformat()
                if self.last_failure_at
                else None
            ),
            "first_failure_at": (
                self.first_failure_at.isoformat()
                if self.first_failure_at
                else None
            ),
            "confirmed_down_at": (
                self.confirmed_down_at.isoformat()
                if self.confirmed_down_at
                else None
            ),
            "outage_started_at": (
                self.outage_started_at.isoformat()
                if self.outage_started_at
                else None
            ),
            "recovered_at": (
                self.recovered_at.isoformat() if self.recovered_at else None
            ),
            "active_incident_id": self.active_incident_id,
            "dns_diagnostic": self.dns_diagnostic,
            "shared_infra_event_ids": list(self.shared_infra_event_ids),
            "outage_notification_delivered": self.outage_notification_delivered,
            "outage_duration_seconds": self.outage_duration_seconds(),
        }


@dataclass(frozen=True)
class HealthTransitionEvent:
    endpoint_id: str
    endpoint_name: str
    event_type: TransitionType
    previous_state: HealthState
    new_state: HealthState
    timestamp: datetime
    message: str
    outage_duration_seconds: Optional[float] = None
    result: Optional[HealthCheckResult] = None
    incident_id: Optional[int] = None
    notifications_enabled: bool = True
    should_notify: bool = True
    classification: Optional[str] = None
    monitoring_side_failure: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "endpoint_name": self.endpoint_name,
            "event_type": self.event_type.value,
            "previous_state": self.previous_state.value,
            "new_state": self.new_state.value,
            "timestamp": self.timestamp.isoformat(),
            "message": self.message,
            "outage_duration_seconds": self.outage_duration_seconds,
            "result": self.result.to_dict() if self.result else None,
            "incident_id": self.incident_id,
            "notifications_enabled": self.notifications_enabled,
            "should_notify": self.should_notify,
            "classification": self.classification,
            "monitoring_side_failure": self.monitoring_side_failure,
        }


@dataclass(frozen=True)
class CertificateTarget:
    host: str
    port: int
    source: str = "endpoint"  # endpoint | additional


@dataclass(frozen=True)
class EndpointsConfig:
    endpoints: list[Endpoint]
    additional_certificates: list[CertificateTarget]
    systemd_services: list[Any]  # SystemdUnitConfig list


class ConfigValidationError(ValueError):
    """Raised when endpoint configuration is invalid."""


def _as_bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ConfigValidationError(f"{field_name} must be a boolean")


def _as_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigValidationError(f"{field_name} must be an integer")
    if value <= 0:
        raise ConfigValidationError(f"{field_name} must be > 0")
    return value


def _as_optional_positive_number(
    value: Any, field_name: str
) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigValidationError(f"{field_name} must be a number")
    if value <= 0:
        raise ConfigValidationError(f"{field_name} must be > 0")
    return float(value)


def _as_status_codes(value: Any, field_name: str) -> tuple[int, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigValidationError(
            f"{field_name} must be a non-empty list of integers"
        )
    codes: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ConfigValidationError(
                f"{field_name} must be a non-empty list of integers"
            )
        codes.append(item)
    return tuple(codes)


def validate_and_parse_config(raw: Any) -> EndpointsConfig:
    if not isinstance(raw, dict):
        raise ConfigValidationError("Config root must be an object")

    defaults = raw.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise ConfigValidationError("defaults must be an object")

    default_interval = _as_positive_int(
        defaults.get("check_interval", 60), "defaults.check_interval"
    )
    default_timeout = _as_positive_int(
        defaults.get("timeout", 10), "defaults.timeout"
    )
    default_threshold = _as_positive_int(
        defaults.get("failure_threshold", 3), "defaults.failure_threshold"
    )
    default_recovery = _as_positive_int(
        defaults.get("recovery_threshold", 2), "defaults.recovery_threshold"
    )
    default_retry_count = defaults.get("retry_count", 2)
    if (
        isinstance(default_retry_count, bool)
        or not isinstance(default_retry_count, int)
        or default_retry_count < 0
    ):
        raise ConfigValidationError("defaults.retry_count must be an integer >= 0")
    default_retry_delays_raw = defaults.get("retry_delays_seconds", [5, 15])
    if not isinstance(default_retry_delays_raw, list):
        raise ConfigValidationError(
            "defaults.retry_delays_seconds must be a list of positive numbers"
        )
    default_retry_delays: tuple[float, ...] = tuple(
        float(item) for item in default_retry_delays_raw
    )
    for delay in default_retry_delays:
        if delay <= 0:
            raise ConfigValidationError(
                "defaults.retry_delays_seconds values must be > 0"
            )
    default_codes = _as_status_codes(
        defaults.get("expected_status_codes", [200]),
        "defaults.expected_status_codes",
    )
    default_follow = _as_bool(
        defaults.get("follow_redirects", True),
        "defaults.follow_redirects",
    )
    default_max_rt = _as_optional_positive_number(
        defaults.get("max_response_time_ms"),
        "defaults.max_response_time_ms",
    )
    default_monitor_ssl = _as_bool(
        defaults.get("monitor_ssl", True), "defaults.monitor_ssl"
    )
    default_notifications = _as_bool(
        defaults.get("notifications_enabled", True),
        "defaults.notifications_enabled",
    )

    endpoints_raw = raw.get("endpoints")
    if not isinstance(endpoints_raw, list):
        raise ConfigValidationError("endpoints must be a list")

    seen_ids: set[str] = set()
    endpoints: list[Endpoint] = []

    for index, item in enumerate(endpoints_raw):
        prefix = f"endpoints[{index}]"
        if not isinstance(item, dict):
            raise ConfigValidationError(f"{prefix} must be an object")

        endpoint_id = item.get("id")
        name = item.get("name")
        url = item.get("url")
        endpoint_type = item.get("type")

        if not isinstance(endpoint_id, str) or not endpoint_id.strip():
            raise ConfigValidationError(f"{prefix}.id must be a non-empty string")
        if endpoint_id in seen_ids:
            raise ConfigValidationError(f"Duplicate endpoint id: {endpoint_id}")
        seen_ids.add(endpoint_id)
        if not isinstance(name, str) or not name.strip():
            raise ConfigValidationError(
                f"{prefix}.name must be a non-empty string"
            )
        if not isinstance(url, str) or not url.strip():
            raise ConfigValidationError(
                f"{prefix}.url must be a non-empty string"
            )
        if not url.startswith(("http://", "https://")):
            raise ConfigValidationError(
                f"{prefix}.url must start with http:// or https://"
            )
        if endpoint_type not in {"website", "api"}:
            raise ConfigValidationError(
                f"{prefix}.type must be 'website' or 'api'"
            )

        expected_json = item.get("expected_json")
        if expected_json is not None and not isinstance(expected_json, dict):
            raise ConfigValidationError(
                f"{prefix}.expected_json must be an object when set"
            )
        expected_content = item.get("expected_content")
        if expected_content is not None and not isinstance(expected_content, str):
            raise ConfigValidationError(
                f"{prefix}.expected_content must be a string when set"
            )

        retry_count = item.get("retry_count", default_retry_count)
        if (
            isinstance(retry_count, bool)
            or not isinstance(retry_count, int)
            or retry_count < 0
        ):
            raise ConfigValidationError(
                f"{prefix}.retry_count must be an integer >= 0"
            )
        retry_delays_raw = item.get(
            "retry_delays_seconds", list(default_retry_delays)
        )
        if not isinstance(retry_delays_raw, list):
            raise ConfigValidationError(
                f"{prefix}.retry_delays_seconds must be a list"
            )
        retry_delays = tuple(float(d) for d in retry_delays_raw)
        related_raw = item.get("related_services") or []
        if not isinstance(related_raw, list):
            raise ConfigValidationError(
                f"{prefix}.related_services must be a list"
            )
        related_services = tuple(
            str(svc).strip() for svc in related_raw if str(svc).strip()
        )

        endpoints.append(
            Endpoint(
                id=endpoint_id,
                name=name,
                url=url,
                type=endpoint_type,
                enabled=_as_bool(item.get("enabled", True), f"{prefix}.enabled"),
                check_interval=_as_positive_int(
                    item.get("check_interval", default_interval),
                    f"{prefix}.check_interval",
                ),
                timeout=_as_positive_int(
                    item.get("timeout", default_timeout),
                    f"{prefix}.timeout",
                ),
                expected_status_codes=_as_status_codes(
                    item.get("expected_status_codes", list(default_codes)),
                    f"{prefix}.expected_status_codes",
                ),
                expected_json=expected_json,
                expected_content=expected_content,
                follow_redirects=_as_bool(
                    item.get("follow_redirects", default_follow),
                    f"{prefix}.follow_redirects",
                ),
                failure_threshold=_as_positive_int(
                    item.get("failure_threshold", default_threshold),
                    f"{prefix}.failure_threshold",
                ),
                recovery_threshold=_as_positive_int(
                    item.get("recovery_threshold", default_recovery),
                    f"{prefix}.recovery_threshold",
                ),
                retry_count=retry_count,
                retry_delays_seconds=retry_delays or default_retry_delays,
                related_services=related_services,
                max_response_time_ms=_as_optional_positive_number(
                    item.get("max_response_time_ms", default_max_rt),
                    f"{prefix}.max_response_time_ms",
                ),
                monitor_ssl=_as_bool(
                    item.get("monitor_ssl", default_monitor_ssl),
                    f"{prefix}.monitor_ssl",
                ),
                notifications_enabled=_as_bool(
                    item.get("notifications_enabled", default_notifications),
                    f"{prefix}.notifications_enabled",
                ),
            )
        )

    additional: list[CertificateTarget] = []
    extra = raw.get("additional_certificates") or []
    if not isinstance(extra, list):
        raise ConfigValidationError("additional_certificates must be a list")
    for index, item in enumerate(extra):
        prefix = f"additional_certificates[{index}]"
        if not isinstance(item, dict):
            raise ConfigValidationError(f"{prefix} must be an object")
        host = item.get("host")
        port = item.get("port", 443)
        if not isinstance(host, str) or not host.strip():
            raise ConfigValidationError(f"{prefix}.host must be a non-empty string")
        if isinstance(port, bool) or not isinstance(port, int) or port <= 0:
            raise ConfigValidationError(f"{prefix}.port must be a positive integer")
        additional.append(
            CertificateTarget(host=host.strip(), port=port, source="additional")
        )

    from services.systemd_monitor import SystemdUnitConfig

    systemd_services: list[SystemdUnitConfig] = []
    units = raw.get("systemd_services") or []
    if not isinstance(units, list):
        raise ConfigValidationError("systemd_services must be a list")
    for index, item in enumerate(units):
        prefix = f"systemd_services[{index}]"
        if isinstance(item, str):
            if not item.strip():
                raise ConfigValidationError(f"{prefix} must be a non-empty string")
            systemd_services.append(SystemdUnitConfig(unit=item.strip()))
            continue
        if not isinstance(item, dict):
            raise ConfigValidationError(
                f"{prefix} must be a string or object"
            )
        unit_name = item.get("unit") or item.get("name")
        if not isinstance(unit_name, str) or not unit_name.strip():
            raise ConfigValidationError(f"{prefix}.unit must be a non-empty string")
        expected = item.get("expected_active_states", ["active"])
        if not isinstance(expected, list) or not expected:
            raise ConfigValidationError(
                f"{prefix}.expected_active_states must be a non-empty list"
            )
        if any(not isinstance(state, str) for state in expected):
            raise ConfigValidationError(
                f"{prefix}.expected_active_states must be strings"
            )
        failure_threshold = item.get("failure_threshold", 2)
        if (
            isinstance(failure_threshold, bool)
            or not isinstance(failure_threshold, int)
            or failure_threshold <= 0
        ):
            raise ConfigValidationError(
                f"{prefix}.failure_threshold must be a positive integer"
            )
        systemd_services.append(
            SystemdUnitConfig(
                unit=unit_name.strip(),
                expected_active_states=tuple(expected),
                allow_inactive_if_disabled=_as_bool(
                    item.get("allow_inactive_if_disabled", False),
                    f"{prefix}.allow_inactive_if_disabled",
                ),
                failure_threshold=failure_threshold,
                notifications_enabled=_as_bool(
                    item.get("notifications_enabled", True),
                    f"{prefix}.notifications_enabled",
                ),
            )
        )

    return EndpointsConfig(
        endpoints=endpoints,
        additional_certificates=additional,
        systemd_services=systemd_services,
    )


def _json_matches(expected: dict[str, Any], actual: Any) -> bool:
    if not isinstance(actual, dict):
        return False
    for key, value in expected.items():
        if key not in actual:
            return False
        if isinstance(value, dict):
            if not _json_matches(value, actual[key]):
                return False
        elif actual[key] != value:
            return False
    return True


def classify_http_status(status_code: int, expected: tuple[int, ...]) -> str:
    if status_code in expected:
        return "ok"
    if 400 <= status_code < 500:
        return "http_4xx"
    if 500 <= status_code < 600:
        return "http_5xx"
    return "unexpected_status"


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        return None


class HealthMonitorService:
    """HTTP health checks, state machine, incidents. Scheduling stays in Application."""

    def __init__(
        self,
        config_path: str,
        storage: Optional[Any] = None,
        transition_callback: Optional[
            Callable[[HealthTransitionEvent], None]
        ] = None,
        dns_diagnostics: Optional[DnsDiagnosticService] = None,
        correlation: Optional[FailureCorrelationService] = None,
        retry_jitter_ratio: float = 0.2,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ):
        self.config_path = config_path
        self.storage = storage
        self.transition_callback = transition_callback
        self.ssl_context = ssl.create_default_context(cafile=certifi.where())
        self.dns_diagnostics = dns_diagnostics or DnsDiagnosticService()
        self.correlation = correlation or FailureCorrelationService(storage=storage)
        self.retry_jitter_ratio = max(0.0, retry_jitter_ratio)
        self.sleep_fn = sleep_fn or time.sleep

        self._endpoints: dict[str, Endpoint] = {}
        self._health: dict[str, EndpointHealth] = {}
        self._fingerprints: dict[str, tuple] = {}
        self._config_mtime: Optional[float] = None
        self._config_loaded = False
        self.additional_certificates: list[CertificateTarget] = []
        self.systemd_services: list[Any] = []
        self._config_listeners: list[Callable[[], None]] = []
        self._cycle_locks: dict[str, threading.Lock] = {}
        self._cycle_locks_guard = threading.Lock()

    @property
    def config_loaded(self) -> bool:
        return self._config_loaded

    def add_config_listener(self, callback: Callable[[], None]) -> None:
        self._config_listeners.append(callback)

    def get_endpoints(self, enabled_only: bool = True) -> list[Endpoint]:
        endpoints = list(self._endpoints.values())
        if enabled_only:
            return [endpoint for endpoint in endpoints if endpoint.enabled]
        return endpoints

    def get_endpoint(self, endpoint_id: str) -> Optional[Endpoint]:
        return self._endpoints.get(endpoint_id)

    def get_health(self, endpoint_id: str) -> Optional[EndpointHealth]:
        return self._health.get(endpoint_id)

    def get_all_health(self) -> dict[str, EndpointHealth]:
        return dict(self._health)

    def ssl_targets(self, *, enabled_only: bool = True) -> list[CertificateTarget]:
        """SSL check targets. Scheduling uses enabled endpoints; reconcile uses all configured."""

        targets: dict[tuple[str, int], CertificateTarget] = {}
        for endpoint in self.get_endpoints(enabled_only=enabled_only):
            if not endpoint.monitor_ssl:
                continue
            parsed = urlparse(endpoint.url)
            if parsed.scheme != "https":
                continue
            host = parsed.hostname
            if not host:
                continue
            port = parsed.port or 443
            targets[(host, port)] = CertificateTarget(
                host=host, port=port, source="endpoint"
            )
        for item in self.additional_certificates:
            targets[(item.host, item.port)] = item
        return list(targets.values())

    def configured_certificate_keys(self) -> set[tuple[str, int]]:
        """(host, port) keys still present in config (including disabled endpoints)."""

        return {
            (target.host, target.port)
            for target in self.ssl_targets(enabled_only=False)
        }

    def load_config(self) -> EndpointsConfig:
        with open(self.config_path, encoding="utf-8") as handle:
            raw = json.load(handle)
        parsed = validate_and_parse_config(raw)
        mtime = os.path.getmtime(self.config_path)
        self._apply_config(parsed, mtime)
        self._config_loaded = True
        self._restore_from_storage()
        return parsed

    def reload_config_if_changed(self) -> bool:
        try:
            mtime = os.path.getmtime(self.config_path)
        except OSError as error:
            logger.error(
                "Health config unavailable (%s): %s",
                self.config_path,
                error,
            )
            return False

        if self._config_mtime is not None and mtime == self._config_mtime:
            return False

        try:
            with open(self.config_path, encoding="utf-8") as handle:
                raw = json.load(handle)
            parsed = validate_and_parse_config(raw)
        except (OSError, json.JSONDecodeError, ConfigValidationError) as error:
            logger.error(
                "Health config validation failed; keeping last valid config: %s",
                error,
            )
            self._config_mtime = mtime
            return False

        self._apply_config(parsed, mtime)
        logger.info("Health config reloaded from %s", self.config_path)
        for listener in self._config_listeners:
            try:
                listener()
            except Exception as error:  # noqa: BLE001
                logger.error("Config listener failed: %s", error)
        return True

    def _restore_from_storage(self) -> None:
        if self.storage is None:
            return
        try:
            for row in self.storage.load_endpoint_health_rows():
                endpoint_id = row["endpoint_id"]
                if endpoint_id not in self._health:
                    continue
                health = self._health[endpoint_id]
                health.state = HealthState(row["state"])
                health.consecutive_failures = row["consecutive_failures"]
                health.consecutive_successes = row["consecutive_successes"]
                health.total_checks = row["total_checks"]
                health.total_successes = row["total_successes"]
                health.total_failures = row["total_failures"]
                health.avg_response_time_ms = row["avg_response_time_ms"]
                health.min_response_time_ms = row["min_response_time_ms"]
                health.max_response_time_ms = row["max_response_time_ms"]
                health._response_time_sum_ms = (
                    row["response_time_sum_ms"] or 0.0
                )
                if row["last_check_json"]:
                    payload = json.loads(row["last_check_json"])
                    checked_at = datetime.fromisoformat(payload["checked_at"])
                    health.last_check = HealthCheckResult(
                        endpoint_id=payload["endpoint_id"],
                        success=payload["success"],
                        status_code=payload.get("status_code"),
                        response_time_ms=payload.get("response_time_ms"),
                        error_type=payload.get("error_type"),
                        error_message=payload.get("error_message"),
                        checked_at=checked_at,
                    )
                health.last_success_at = (
                    datetime.fromisoformat(row["last_success_at"])
                    if row["last_success_at"]
                    else None
                )
                health.last_failure_at = (
                    datetime.fromisoformat(row["last_failure_at"])
                    if row["last_failure_at"]
                    else None
                )
                health.outage_started_at = (
                    datetime.fromisoformat(row["outage_started_at"])
                    if row["outage_started_at"]
                    else None
                )
                health.recovered_at = (
                    datetime.fromisoformat(row["recovered_at"])
                    if row["recovered_at"]
                    else None
                )
                health.active_incident_id = row["active_incident_id"]
                for key, attr in (
                    ("total_cycles", "total_cycles"),
                    ("total_cycle_successes", "total_cycle_successes"),
                    ("total_cycle_failures", "total_cycle_failures"),
                    ("total_transient_failures", "total_transient_failures"),
                    ("total_retries", "total_retries"),
                    ("outage_notification_delivered", "outage_notification_delivered"),
                ):
                    if key in row.keys() and row[key] is not None:
                        setattr(
                            health,
                            attr,
                            bool(row[key])
                            if attr == "outage_notification_delivered"
                            else int(row[key]),
                        )
                if "first_failure_at" in row.keys() and row["first_failure_at"]:
                    health.first_failure_at = datetime.fromisoformat(
                        row["first_failure_at"]
                    )
                if "confirmed_down_at" in row.keys() and row["confirmed_down_at"]:
                    health.confirmed_down_at = datetime.fromisoformat(
                        row["confirmed_down_at"]
                    )
                if "last_cycle_json" in row.keys() and row["last_cycle_json"]:
                    try:
                        health.last_cycle = None  # lightweight; last_check enough
                        payload = json.loads(row["last_cycle_json"])
                        health.dns_diagnostic = payload.get("dns_diagnostic")
                    except (TypeError, json.JSONDecodeError):
                        pass
                if "dns_diagnostic_json" in row.keys() and row["dns_diagnostic_json"]:
                    try:
                        health.dns_diagnostic = json.loads(
                            row["dns_diagnostic_json"]
                        )
                    except (TypeError, json.JSONDecodeError):
                        pass

            for incident in self.storage.get_active_incidents():
                endpoint_id = incident["endpoint_id"]
                health = self._health.get(endpoint_id)
                if health is None:
                    continue
                # Only restore confirmed incidents onto health state
                severity = None
                if "severity" in incident.keys():
                    severity = incident["severity"]
                confirmed = incident["confirmed_down_at"]
                if severity == "transient" or (
                    severity is None and not confirmed and health.state != HealthState.DOWN
                ):
                    # Stale unconfirmed open incident — close on reconcile
                    try:
                        self.storage.close_incident(
                            incident["id"],
                            datetime.now(timezone.utc),
                            close_reason="reconciled_unconfirmed",
                        )
                    except Exception as error:  # noqa: BLE001
                        logger.error(
                            "Failed reconciling unconfirmed incident: %s", error
                        )
                    continue
                health.active_incident_id = incident["id"]
                health.state = HealthState.DOWN
                if health.outage_started_at is None:
                    health.outage_started_at = datetime.fromisoformat(
                        incident["started_at"]
                    )
                if health.first_failure_at is None:
                    raw_first = incident["started_at"]
                    if "first_failure_at" in incident.keys() and incident["first_failure_at"]:
                        raw_first = incident["first_failure_at"]
                    health.first_failure_at = datetime.fromisoformat(raw_first)
                if confirmed and health.confirmed_down_at is None:
                    health.confirmed_down_at = datetime.fromisoformat(confirmed)
            logger.info("Restored health state and active incidents from SQLite")
        except Exception as error:  # noqa: BLE001
            logger.error(
                "Failed to restore health state from storage (DNS continues): %s",
                error,
            )

    def _apply_config(self, parsed: EndpointsConfig, mtime: float) -> None:
        previous_ids = set(self._endpoints)
        next_map = {endpoint.id: endpoint for endpoint in parsed.endpoints}
        next_ids = set(next_map)

        added = sorted(next_ids - previous_ids)
        removed = sorted(previous_ids - next_ids)
        updated: list[str] = []
        state_resets: list[str] = []

        for endpoint_id in sorted(next_ids & previous_ids):
            previous = self._endpoints[endpoint_id]
            current = next_map[endpoint_id]
            if previous != current:
                updated.append(endpoint_id)
            if previous.validation_fingerprint() != current.validation_fingerprint():
                state_resets.append(endpoint_id)

        for endpoint_id in removed:
            self._abandon_endpoint(endpoint_id, reason="removed")
            self._endpoints.pop(endpoint_id, None)
            self._health.pop(endpoint_id, None)
            self._fingerprints.pop(endpoint_id, None)
            logger.info("Health endpoint retired from config: %s", endpoint_id)

        for endpoint in parsed.endpoints:
            previous = self._endpoints.get(endpoint.id)
            self._endpoints[endpoint.id] = endpoint
            fingerprint = endpoint.validation_fingerprint()

            if previous is not None and previous.enabled and not endpoint.enabled:
                self._abandon_endpoint(endpoint.id, reason="disabled")

            if endpoint.id not in self._health:
                self._health[endpoint.id] = EndpointHealth(endpoint_id=endpoint.id)
                self._fingerprints[endpoint.id] = fingerprint
                logger.info(
                    "Health endpoint added%s: %s (%s)",
                    "" if endpoint.enabled else " (disabled)",
                    endpoint.id,
                    endpoint.url,
                )
            elif self._fingerprints.get(endpoint.id) != fingerprint:
                # Keep active incident abandoned then reset
                self._abandon_endpoint(endpoint.id, reason="criteria_changed")
                self._health[endpoint.id] = EndpointHealth(endpoint_id=endpoint.id)
                self._fingerprints[endpoint.id] = fingerprint
                logger.info(
                    "Health endpoint criteria changed; state reset: %s",
                    endpoint.id,
                )
            elif previous is not None and previous.enabled != endpoint.enabled:
                logger.info(
                    "Health endpoint %s: %s",
                    endpoint.id,
                    "enabled" if endpoint.enabled else "disabled",
                )
            elif previous is not None and previous != endpoint:
                logger.info("Health endpoint updated: %s", endpoint.id)

            self._fingerprints[endpoint.id] = fingerprint
            if self.storage is not None:
                try:
                    self.storage.upsert_endpoint(endpoint)
                except Exception as error:  # noqa: BLE001
                    logger.error("Storage upsert endpoint failed: %s", error)

        self.additional_certificates = list(parsed.additional_certificates)
        self.systemd_services = list(parsed.systemd_services)
        self._config_mtime = mtime
        self._reconcile_persisted_config(next_ids)

        if added or removed or updated or state_resets:
            logger.info(
                "Health config applied (added=%s removed=%s updated=%s resets=%s)",
                len(added),
                len(removed),
                len(updated),
                len(state_resets),
            )

    def _reconcile_persisted_config(self, configured_ids: set[str]) -> None:
        """Retire SQLite rows no longer in config; never called on failed loads."""

        if self.storage is None:
            return
        try:
            endpoint_stats = self.storage.reconcile_endpoints(configured_ids)
            if endpoint_stats.get("retired") or endpoint_stats.get("reactivated"):
                logger.info(
                    "Endpoint storage reconciled (retired=%s reactivated=%s)",
                    endpoint_stats.get("retired", 0),
                    endpoint_stats.get("reactivated", 0),
                )
        except Exception as error:  # noqa: BLE001
            logger.error("Endpoint reconciliation failed: %s", error)

        try:
            cert_stats = self.storage.reconcile_certificates(
                self.configured_certificate_keys()
            )
            if cert_stats.get("retired") or cert_stats.get("reactivated"):
                logger.info(
                    "Certificate storage reconciled (retired=%s reactivated=%s)",
                    cert_stats.get("retired", 0),
                    cert_stats.get("reactivated", 0),
                )
        except Exception as error:  # noqa: BLE001
            logger.error("Certificate reconciliation failed: %s", error)

    def _abandon_endpoint(self, endpoint_id: str, reason: str) -> None:
        """Close active incidents without treating as recovery."""

        health = self._health.get(endpoint_id)
        if health is None or health.active_incident_id is None:
            return
        if self.storage is not None:
            try:
                self.storage.close_incident(
                    health.active_incident_id,
                    datetime.now(timezone.utc),
                    close_reason=reason,
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed to close abandoned incident: %s", error)
        health.active_incident_id = None
        health.outage_started_at = None
        # Do not emit RECOVERED transition

    def check_endpoint(self, endpoint: Endpoint) -> HealthCheckResult:
        started = time.perf_counter()
        status_code: Optional[int] = None
        body = b""

        try:
            request = Request(
                url=endpoint.url,
                method="GET",
                headers={"User-Agent": "dynamic-dns-health-monitor/1.0"},
            )

            if endpoint.follow_redirects:
                with urlopen(
                    request,
                    timeout=endpoint.timeout,
                    context=self.ssl_context,
                ) as response:
                    status_code = (
                        getattr(response, "status", None) or response.getcode()
                    )
                    body = response.read()
            else:
                opener = build_opener(
                    HTTPSHandler(context=self.ssl_context),
                    _NoRedirectHandler(),
                )
                with opener.open(request, timeout=endpoint.timeout) as response:
                    status_code = (
                        getattr(response, "status", None) or response.getcode()
                    )
                    body = response.read()

            response_time_ms = (time.perf_counter() - started) * 1000.0
            return self._validate_response(
                endpoint, status_code, body, response_time_ms
            )

        except HTTPError as error:
            response_time_ms = (time.perf_counter() - started) * 1000.0
            status_code = error.code
            body = error.read() if hasattr(error, "read") else b""
            if status_code in endpoint.expected_status_codes:
                return self._validate_response(
                    endpoint, status_code, body, response_time_ms
                )
            error_type = classify_http_status(
                status_code, endpoint.expected_status_codes
            )
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=status_code,
                response_time_ms=response_time_ms,
                error_type=error_type,
                error_message=f"HTTP {status_code}: {error.reason}",
            )

        except ssl.SSLError as error:
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=None,
                response_time_ms=(time.perf_counter() - started) * 1000.0,
                error_type="ssl",
                error_message=str(error),
            )
        except (socket.timeout, TimeoutError) as error:
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=None,
                response_time_ms=(time.perf_counter() - started) * 1000.0,
                error_type="timeout",
                error_message=str(error) or "Connection timed out",
            )
        except URLError as error:
            return self._classify_url_error(
                endpoint.id, error, (time.perf_counter() - started) * 1000.0
            )
        except OSError as error:
            return self._classify_os_error(
                endpoint.id, error, (time.perf_counter() - started) * 1000.0
            )

    def _validate_response(
        self,
        endpoint: Endpoint,
        status_code: int,
        body: bytes,
        response_time_ms: float,
    ) -> HealthCheckResult:
        if status_code not in endpoint.expected_status_codes:
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=status_code,
                response_time_ms=response_time_ms,
                error_type=classify_http_status(
                    status_code, endpoint.expected_status_codes
                ),
                error_message=(
                    f"Unexpected status {status_code}; "
                    f"expected {list(endpoint.expected_status_codes)}"
                ),
            )

        if endpoint.expected_json is not None:
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                return HealthCheckResult(
                    endpoint_id=endpoint.id,
                    success=False,
                    status_code=status_code,
                    response_time_ms=response_time_ms,
                    error_type="json",
                    error_message=f"Invalid JSON response: {error}",
                )
            if not _json_matches(endpoint.expected_json, payload):
                return HealthCheckResult(
                    endpoint_id=endpoint.id,
                    success=False,
                    status_code=status_code,
                    response_time_ms=response_time_ms,
                    error_type="json",
                    error_message="JSON response did not match expected_json",
                )

        if endpoint.expected_content is not None:
            try:
                text = body.decode("utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                text = ""
            if endpoint.expected_content not in text:
                return HealthCheckResult(
                    endpoint_id=endpoint.id,
                    success=False,
                    status_code=status_code,
                    response_time_ms=response_time_ms,
                    error_type="content",
                    error_message="Response missing expected_content",
                )

        if (
            endpoint.max_response_time_ms is not None
            and response_time_ms > endpoint.max_response_time_ms
        ):
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=status_code,
                response_time_ms=response_time_ms,
                error_type="slow",
                error_message=(
                    f"Response too slow ({response_time_ms:.1f}ms > "
                    f"{endpoint.max_response_time_ms}ms)"
                ),
            )

        return HealthCheckResult(
            endpoint_id=endpoint.id,
            success=True,
            status_code=status_code,
            response_time_ms=response_time_ms,
            error_type=None,
            error_message=None,
        )

    def _classify_url_error(
        self, endpoint_id: str, error: URLError, response_time_ms: float
    ) -> HealthCheckResult:
        reason = error.reason
        message = str(reason)
        error_type = "connection"
        if isinstance(reason, (socket.timeout, TimeoutError)):
            error_type = "timeout"
        elif isinstance(reason, ssl.SSLError):
            error_type = "ssl"
        elif isinstance(reason, socket.gaierror):
            error_type = "dns"
        elif isinstance(reason, ConnectionRefusedError) or (
            isinstance(reason, OSError)
            and getattr(reason, "errno", None) == errno.ECONNREFUSED
        ):
            error_type = "refused"
        elif isinstance(reason, OSError):
            errno_value = getattr(reason, "errno", None)
            if errno_value in {socket.EAI_NONAME, socket.EAI_AGAIN} or (
                "name or service not known" in message.lower()
            ):
                error_type = "dns"
            elif "timed out" in message.lower():
                error_type = "timeout"
            elif errno_value == errno.ECONNREFUSED:
                error_type = "refused"
        return HealthCheckResult(
            endpoint_id=endpoint_id,
            success=False,
            status_code=None,
            response_time_ms=response_time_ms,
            error_type=error_type,
            error_message=message,
        )

    def _classify_os_error(
        self, endpoint_id: str, error: OSError, response_time_ms: float
    ) -> HealthCheckResult:
        message = str(error)
        error_type = "connection"
        if isinstance(error, socket.gaierror):
            error_type = "dns"
        elif isinstance(error, ConnectionRefusedError) or getattr(
            error, "errno", None
        ) == errno.ECONNREFUSED:
            error_type = "refused"
        elif "timed out" in message.lower():
            error_type = "timeout"
        return HealthCheckResult(
            endpoint_id=endpoint_id,
            success=False,
            status_code=None,
            response_time_ms=response_time_ms,
            error_type=error_type,
            error_message=message,
        )

    def _cycle_lock(self, endpoint_id: str) -> threading.Lock:
        with self._cycle_locks_guard:
            lock = self._cycle_locks.get(endpoint_id)
            if lock is None:
                lock = threading.Lock()
                self._cycle_locks[endpoint_id] = lock
            return lock

    def _retry_delay(self, endpoint: Endpoint, attempt_index: int) -> float:
        delays = endpoint.retry_delays_seconds or (5.0, 15.0)
        base = delays[min(attempt_index, len(delays) - 1)]
        if self.retry_jitter_ratio <= 0:
            return base
        jitter = base * self.retry_jitter_ratio * random.random()
        return base + jitter

    def _persist_attempt(self, result: HealthCheckResult) -> None:
        if self.storage is None:
            return
        try:
            self.storage.record_health_check(
                result.endpoint_id,
                result.success,
                result.status_code,
                result.response_time_ms,
                result.error_type,
                result.error_message,
                result.checked_at,
                cycle_id=result.cycle_id,
                attempt_number=result.attempt_number,
                is_cycle_result=result.is_cycle_result,
                classification=result.classification,
                monitoring_side_failure=result.monitoring_side_failure,
            )
        except TypeError:
            # Older storage signature during partial upgrades
            try:
                self.storage.record_health_check(
                    result.endpoint_id,
                    result.success,
                    result.status_code,
                    result.response_time_ms,
                    result.error_type,
                    result.error_message,
                    result.checked_at,
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed to persist health check: %s", error)
        except Exception as error:  # noqa: BLE001
            logger.error("Failed to persist health check: %s", error)

    def run_check_cycle(self, endpoint_id: str) -> Optional[CycleResult]:
        endpoint = self._endpoints.get(endpoint_id)
        if endpoint is None or not endpoint.enabled:
            return None

        lock = self._cycle_lock(endpoint_id)
        if not lock.acquire(blocking=False):
            logger.debug("Skipping overlapping check for %s", endpoint_id)
            return None
        try:
            cycle_id = uuid.uuid4().hex
            cycle_started = datetime.now(timezone.utc)
            attempts: list[HealthCheckResult] = []
            max_attempts = 1 + max(0, endpoint.retry_count)
            dns_diagnostic: Optional[dict[str, Any]] = None
            monitoring_side = False

            for attempt_number in range(1, max_attempts + 1):
                result = self.check_endpoint(endpoint)
                result.attempt_number = attempt_number
                result.cycle_id = cycle_id
                result.is_cycle_result = False
                result.classification = result.error_type or (
                    "ok" if result.success else "connection"
                )

                if (
                    not result.success
                    and result.error_type == "dns"
                    and self.dns_diagnostics is not None
                ):
                    try:
                        dns_diagnostic = self.dns_diagnostics.diagnose_check_failure(
                            endpoint.url, result.error_type
                        )
                        result.dns_diagnostic = dns_diagnostic
                        if dns_diagnostic.get("monitoring_side_failure"):
                            monitoring_side = True
                            result.monitoring_side_failure = True
                            result.classification = "monitoring_dns"
                            # Website reachable via secondary — cycle success
                            result = HealthCheckResult(
                                endpoint_id=endpoint.id,
                                success=True,
                                status_code=(
                                    (dns_diagnostic.get("diagnostic_http") or {}).get(
                                        "status_code"
                                    )
                                ),
                                response_time_ms=result.response_time_ms,
                                error_type="monitoring_dns",
                                error_message=(
                                    "System resolver failed; secondary DNS "
                                    "(and optional diagnostic HTTP) succeeded"
                                ),
                                checked_at=result.checked_at,
                                classification="monitoring_dns",
                                monitoring_side_failure=True,
                                dns_diagnostic=dns_diagnostic,
                                attempt_number=attempt_number,
                                cycle_id=cycle_id,
                                is_cycle_result=False,
                            )
                    except Exception as error:  # noqa: BLE001
                        logger.error("DNS diagnostic failed: %s", error)

                attempts.append(result)
                self._persist_attempt(result)

                if result.success:
                    break
                if attempt_number < max_attempts:
                    self.sleep_fn(self._retry_delay(endpoint, attempt_number - 1))

            final = attempts[-1]
            cycle_finished = datetime.now(timezone.utc)
            cycle = CycleResult(
                endpoint_id=endpoint.id,
                success=final.success,
                classification=final.classification or (
                    "ok" if final.success else (final.error_type or "connection")
                ),
                attempt_count=len(attempts),
                retry_count=max(0, len(attempts) - 1),
                attempts=attempts,
                cycle_id=cycle_id,
                cycle_started_at=cycle_started,
                cycle_finished_at=cycle_finished,
                response_time_ms=final.response_time_ms,
                status_code=final.status_code,
                error_type=final.error_type,
                error_message=final.error_message,
                dns_diagnostic=dns_diagnostic or final.dns_diagnostic,
                monitoring_side_failure=monitoring_side or final.monitoring_side_failure,
            )
            cycle_result = cycle.as_health_check_result()
            self._persist_attempt(cycle_result)
            self.apply_cycle_result(endpoint, cycle)
            return cycle
        finally:
            lock.release()

    def apply_result(
        self, endpoint: Endpoint, result: HealthCheckResult
    ) -> Optional[HealthTransitionEvent]:
        """Apply a single attempt as a one-attempt cycle (tests / direct calls)."""

        cycle = CycleResult(
            endpoint_id=endpoint.id,
            success=result.success,
            classification=result.classification
            or (result.error_type or ("ok" if result.success else "connection")),
            attempt_count=1,
            retry_count=0,
            attempts=[result],
            cycle_id=result.cycle_id or uuid.uuid4().hex,
            cycle_started_at=result.checked_at,
            cycle_finished_at=result.checked_at,
            response_time_ms=result.response_time_ms,
            status_code=result.status_code,
            error_type=result.error_type,
            error_message=result.error_message,
            dns_diagnostic=result.dns_diagnostic,
            monitoring_side_failure=result.monitoring_side_failure,
        )
        return self.apply_cycle_result(endpoint, cycle)

    def apply_cycle_result(
        self, endpoint: Endpoint, cycle: CycleResult
    ) -> Optional[HealthTransitionEvent]:
        health = self._health.get(endpoint.id)
        if health is None:
            health = EndpointHealth(endpoint_id=endpoint.id)
            self._health[endpoint.id] = health

        previous_state = health.state
        result = cycle.as_health_check_result()
        health.total_cycles += 1
        health.total_retries += cycle.retry_count
        health.last_cycle = cycle
        health.last_check = result
        if cycle.dns_diagnostic is not None:
            health.dns_diagnostic = cycle.dns_diagnostic

        # Raw attempt counters
        for attempt in cycle.attempts:
            health.total_checks += 1
            if attempt.success:
                health.total_successes += 1
            else:
                health.total_failures += 1
            if attempt.response_time_ms is not None:
                health._response_time_sum_ms += attempt.response_time_ms
                checked = max(1, health.total_checks)
                health.avg_response_time_ms = (
                    health._response_time_sum_ms / checked
                )
                if (
                    health.min_response_time_ms is None
                    or attempt.response_time_ms < health.min_response_time_ms
                ):
                    health.min_response_time_ms = attempt.response_time_ms
                if (
                    health.max_response_time_ms is None
                    or attempt.response_time_ms > health.max_response_time_ms
                ):
                    health.max_response_time_ms = attempt.response_time_ms

        event: Optional[HealthTransitionEvent] = None
        now = cycle.cycle_finished_at

        # Monitoring-side DNS success: not website downtime
        if cycle.success and cycle.monitoring_side_failure:
            health.total_cycle_successes += 1
            health.total_transient_failures += 1
            health.consecutive_failures = 0
            health.consecutive_successes += 1
            health.last_success_at = now
            if self.correlation is not None:
                self.correlation.observe(
                    FailureObservation(
                        endpoint_id=endpoint.id,
                        error_type="monitoring_dns",
                        classification="monitoring_dns",
                        related_services=endpoint.related_services,
                        timestamp=now,
                        monitoring_side_failure=True,
                    )
                )
                health.shared_infra_event_ids = (
                    self.correlation.active_event_ids_for(endpoint.id)
                )
            if previous_state == HealthState.UNKNOWN:
                health.state = HealthState.HEALTHY
            elif previous_state == HealthState.DEGRADED:
                if health.consecutive_successes >= endpoint.recovery_threshold:
                    health.state = HealthState.HEALTHY
                    health.first_failure_at = None
                    health.outage_started_at = None
                    logger.info(
                        "DEGRADED cleared for %s after monitoring-side DNS recovery "
                        "(no outage recovery notification)",
                        endpoint.name,
                    )
            elif previous_state != HealthState.DOWN:
                health.state = HealthState.HEALTHY
            # If DOWN, monitoring-side success still counts toward recovery
            if previous_state == HealthState.DOWN:
                if health.consecutive_successes >= endpoint.recovery_threshold:
                    event = self._recover_from_down(
                        endpoint, health, previous_state, result, now
                    )
            self._persist_health(health)
            self._emit(event)
            return event

        if cycle.success:
            health.total_cycle_successes += 1
            health.consecutive_successes += 1
            health.consecutive_failures = 0
            health.last_success_at = now
            if self.correlation is not None:
                self.correlation.observe_success(endpoint.id, at=now)
                health.shared_infra_event_ids = []

            if previous_state == HealthState.DOWN:
                if health.consecutive_successes >= endpoint.recovery_threshold:
                    event = self._recover_from_down(
                        endpoint, health, previous_state, result, now
                    )
                else:
                    logger.debug(
                        "Recovery progress %s (%s/%s)",
                        endpoint.name,
                        health.consecutive_successes,
                        endpoint.recovery_threshold,
                    )
            elif previous_state == HealthState.DEGRADED:
                if health.consecutive_successes >= endpoint.recovery_threshold:
                    # DEGRADED → HEALTHY is NOT outage recovery — no email
                    health.state = HealthState.HEALTHY
                    health.first_failure_at = None
                    health.outage_started_at = None
                    health.recovered_at = now
                    logger.info(
                        "DEGRADED→HEALTHY for %s (no recovery notification)",
                        endpoint.name,
                    )
                else:
                    logger.debug(
                        "Degraded recovery progress %s (%s/%s)",
                        endpoint.name,
                        health.consecutive_successes,
                        endpoint.recovery_threshold,
                    )
            else:
                health.state = HealthState.HEALTHY
                health.first_failure_at = None
                logger.debug(
                    "OK %s status=%s time=%.1fms",
                    endpoint.name,
                    result.status_code,
                    result.response_time_ms or 0.0,
                )
        else:
            health.total_cycle_failures += 1
            health.consecutive_failures += 1
            health.consecutive_successes = 0
            health.last_failure_at = now
            if health.first_failure_at is None:
                health.first_failure_at = now
                health.outage_started_at = now

            if self.correlation is not None:
                shared = self.correlation.observe(
                    FailureObservation(
                        endpoint_id=endpoint.id,
                        error_type=result.error_type,
                        classification=cycle.classification,
                        related_services=endpoint.related_services,
                        timestamp=now,
                        monitoring_side_failure=False,
                    )
                )
                health.shared_infra_event_ids = (
                    self.correlation.active_event_ids_for(endpoint.id)
                )
                if shared and self.storage is not None:
                    try:
                        self.storage.record_infrastructure_event(
                            "infra", shared
                        )
                    except Exception as error:  # noqa: BLE001
                        logger.error("Failed recording infra event: %s", error)

            if health.consecutive_failures >= endpoint.failure_threshold:
                if previous_state != HealthState.DOWN:
                    health.state = HealthState.DOWN
                    health.confirmed_down_at = now
                    health.outage_notification_delivered = False
                    # Open confirmed incident only at threshold
                    if health.active_incident_id is None and self.storage is not None:
                        try:
                            health.active_incident_id = self.storage.open_incident(
                                endpoint.id,
                                health.first_failure_at or now,
                                result.error_type,
                                result.error_message,
                                severity="confirmed",
                                first_failure_at=health.first_failure_at,
                                confirmed_down_at=now,
                                classification=cycle.classification,
                                shared_infra_event_id=(
                                    health.shared_infra_event_ids[0]
                                    if health.shared_infra_event_ids
                                    else None
                                ),
                            )
                        except TypeError:
                            try:
                                health.active_incident_id = self.storage.open_incident(
                                    endpoint.id,
                                    health.first_failure_at or now,
                                    result.error_type,
                                    result.error_message,
                                )
                                self.storage.update_incident(
                                    health.active_incident_id,
                                    confirmed_down_at=now,
                                    failure_count=health.consecutive_failures,
                                )
                            except Exception as error:  # noqa: BLE001
                                logger.error("Failed to open incident: %s", error)
                        except Exception as error:  # noqa: BLE001
                            logger.error("Failed to open incident: %s", error)
                    elif self.storage is not None and health.active_incident_id:
                        try:
                            self.storage.update_incident(
                                health.active_incident_id,
                                failure_count=health.consecutive_failures,
                                failure_type=result.error_type,
                                last_error=result.error_message,
                                confirmed_down_at=now,
                            )
                        except Exception as error:  # noqa: BLE001
                            logger.error(
                                "Failed to mark incident confirmed: %s", error
                            )
                    event = HealthTransitionEvent(
                        endpoint_id=endpoint.id,
                        endpoint_name=endpoint.name,
                        event_type=TransitionType.DOWN,
                        previous_state=previous_state,
                        new_state=health.state,
                        timestamp=now,
                        message=(
                            f"{endpoint.name} is DOWN after "
                            f"{health.consecutive_failures} failed cycles: "
                            f"{result.error_message}"
                        ),
                        result=result,
                        incident_id=health.active_incident_id,
                        notifications_enabled=endpoint.notifications_enabled,
                        should_notify=True,
                        classification=cycle.classification,
                    )
                    logger.error(
                        "OUTAGE: %s is DOWN (%s) after %s consecutive failed cycles",
                        endpoint.name,
                        result.error_type or "error",
                        health.consecutive_failures,
                    )
                else:
                    if self.storage is not None and health.active_incident_id:
                        try:
                            self.storage.update_incident(
                                health.active_incident_id,
                                failure_count=health.consecutive_failures,
                                failure_type=result.error_type,
                                last_error=result.error_message,
                            )
                        except Exception as error:  # noqa: BLE001
                            logger.error("Failed to update incident: %s", error)
                    logger.debug(
                        "Still DOWN %s (%s): %s",
                        endpoint.name,
                        result.error_type,
                        result.error_message,
                    )
            else:
                health.total_transient_failures += 1
                health.state = HealthState.DEGRADED
                if self.storage is not None:
                    try:
                        self.storage.record_transient_failure(
                            endpoint.id,
                            now,
                            result.error_type,
                            result.error_message,
                            classification=cycle.classification,
                            consecutive_failures=health.consecutive_failures,
                        )
                    except Exception as error:  # noqa: BLE001
                        logger.debug("Transient failure persist skipped: %s", error)
                if previous_state != HealthState.DEGRADED:
                    event = HealthTransitionEvent(
                        endpoint_id=endpoint.id,
                        endpoint_name=endpoint.name,
                        event_type=TransitionType.DEGRADED,
                        previous_state=previous_state,
                        new_state=health.state,
                        timestamp=now,
                        message=(
                            f"{endpoint.name} degraded "
                            f"({health.consecutive_failures}/"
                            f"{endpoint.failure_threshold}): "
                            f"{result.error_message}"
                        ),
                        result=result,
                        incident_id=None,
                        notifications_enabled=endpoint.notifications_enabled,
                        should_notify=False,
                        classification=cycle.classification,
                    )
                logger.warning(
                    "Temporary failure for %s (%s/%s): %s",
                    endpoint.name,
                    health.consecutive_failures,
                    endpoint.failure_threshold,
                    result.error_message,
                )

        self._persist_health(health)
        self._emit(event)
        return event

    def _recover_from_down(
        self,
        endpoint: Endpoint,
        health: EndpointHealth,
        previous_state: HealthState,
        result: HealthCheckResult,
        now: datetime,
    ) -> HealthTransitionEvent:
        duration = health.outage_duration_seconds(at=now)
        incident_id = health.active_incident_id
        notify = bool(
            endpoint.notifications_enabled and health.outage_notification_delivered
        )
        if self.storage is not None and incident_id is not None:
            try:
                self.storage.close_incident(
                    incident_id, now, close_reason="recovered"
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed to close recovered incident: %s", error)
        health.state = HealthState.HEALTHY
        health.recovered_at = now
        health.outage_started_at = None
        health.first_failure_at = None
        health.confirmed_down_at = None
        health.active_incident_id = None
        delivered = health.outage_notification_delivered
        health.outage_notification_delivered = False
        event = HealthTransitionEvent(
            endpoint_id=endpoint.id,
            endpoint_name=endpoint.name,
            event_type=TransitionType.RECOVERED,
            previous_state=previous_state,
            new_state=health.state,
            timestamp=now,
            message=(
                f"{endpoint.name} recovered"
                + (f" after {duration:.0f}s" if duration is not None else "")
            ),
            outage_duration_seconds=duration,
            result=result,
            incident_id=incident_id,
            notifications_enabled=endpoint.notifications_enabled,
            should_notify=notify,
            classification=result.classification,
        )
        if notify:
            logger.info(
                "RECOVERY: %s is healthy again%s",
                endpoint.name,
                f" (outage {duration:.0f}s)" if duration is not None else "",
            )
        else:
            logger.info(
                "RECOVERY (no email; outage notify delivered=%s): %s",
                delivered,
                endpoint.name,
            )
        return event

    def _persist_health(self, health: EndpointHealth) -> None:
        if self.storage is None:
            return
        try:
            self.storage.save_endpoint_health(health)
        except Exception as error:  # noqa: BLE001
            logger.error("Failed to persist endpoint health: %s", error)

    def _emit(self, event: Optional[HealthTransitionEvent]) -> None:
        if event is None or self.transition_callback is None:
            return
        try:
            self.transition_callback(event)
        except Exception as error:  # noqa: BLE001
            logger.error("Health transition callback failed: %s", error)

    def mark_outage_notification_delivered(self, endpoint_id: str) -> None:
        health = self._health.get(endpoint_id)
        if health is None:
            return
        health.outage_notification_delivered = True
        self._persist_health(health)

    def run_check(self, endpoint_id: str) -> Optional[HealthCheckResult]:
        cycle = self.run_check_cycle(endpoint_id)
        if cycle is None:
            return None
        return cycle.as_health_check_result()
