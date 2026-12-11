"""Website and API health monitoring service."""

from __future__ import annotations

import json
import logging
import os
import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional
from urllib.error import HTTPError, URLError
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    Request,
    build_opener,
    urlopen,
)

import certifi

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
    follow_redirects: bool = True
    failure_threshold: int = 3

    def validation_fingerprint(self) -> tuple:
        """Identity of URL/validation criteria; changes reset health state."""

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
            self.follow_redirects,
            self.failure_threshold,
            self.timeout,
        )


@dataclass
class HealthCheckResult:
    """Outcome of a single HTTP health check."""

    endpoint_id: str
    success: bool
    status_code: Optional[int]
    response_time_ms: Optional[float]
    error_type: Optional[str]
    error_message: Optional[str]
    checked_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["checked_at"] = self.checked_at.isoformat()
        return data


@dataclass
class EndpointHealth:
    """In-memory rolling health statistics for one endpoint.

    Designed so a future persistence layer can serialize ``to_dict()``
    without changing HealthMonitorService internals.
    """

    endpoint_id: str
    state: HealthState = HealthState.UNKNOWN
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    total_checks: int = 0
    total_successes: int = 0
    total_failures: int = 0
    avg_response_time_ms: Optional[float] = None
    min_response_time_ms: Optional[float] = None
    max_response_time_ms: Optional[float] = None
    last_check: Optional[HealthCheckResult] = None
    last_success_at: Optional[datetime] = None
    last_failure_at: Optional[datetime] = None
    outage_started_at: Optional[datetime] = None
    recovered_at: Optional[datetime] = None
    _response_time_sum_ms: float = field(default=0.0, repr=False)

    def outage_duration_seconds(
        self, at: Optional[datetime] = None
    ) -> Optional[float]:
        if self.outage_started_at is None:
            return None
        end = at or datetime.now(timezone.utc)
        return max(0.0, (end - self.outage_started_at).total_seconds())

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "state": self.state.value,
            "consecutive_failures": self.consecutive_failures,
            "consecutive_successes": self.consecutive_successes,
            "total_checks": self.total_checks,
            "total_successes": self.total_successes,
            "total_failures": self.total_failures,
            "avg_response_time_ms": self.avg_response_time_ms,
            "min_response_time_ms": self.min_response_time_ms,
            "max_response_time_ms": self.max_response_time_ms,
            "last_check": (
                self.last_check.to_dict() if self.last_check else None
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
            "outage_started_at": (
                self.outage_started_at.isoformat()
                if self.outage_started_at
                else None
            ),
            "recovered_at": (
                self.recovered_at.isoformat() if self.recovered_at else None
            ),
            "outage_duration_seconds": self.outage_duration_seconds(),
        }


@dataclass(frozen=True)
class HealthTransitionEvent:
    """Structured state-transition hook for a future NotificationService."""

    endpoint_id: str
    endpoint_name: str
    event_type: TransitionType
    previous_state: HealthState
    new_state: HealthState
    timestamp: datetime
    message: str
    outage_duration_seconds: Optional[float] = None
    result: Optional[HealthCheckResult] = None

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
        }


class ConfigValidationError(ValueError):
    """Raised when endpoint configuration is invalid."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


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


def validate_and_parse_config(raw: Any) -> list[Endpoint]:
    """Validate raw JSON config and return enabled+disabled endpoint models."""

    if not isinstance(raw, dict):
        raise ConfigValidationError("Config root must be an object")

    defaults = raw.get("defaults", {})
    if defaults is None:
        defaults = {}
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
    default_codes = _as_status_codes(
        defaults.get("expected_status_codes", [200]),
        "defaults.expected_status_codes",
    )
    default_follow = _as_bool(
        defaults.get("follow_redirects", True),
        "defaults.follow_redirects",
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

        enabled = _as_bool(item.get("enabled", True), f"{prefix}.enabled")
        check_interval = _as_positive_int(
            item.get("check_interval", default_interval),
            f"{prefix}.check_interval",
        )
        timeout = _as_positive_int(
            item.get("timeout", default_timeout),
            f"{prefix}.timeout",
        )
        failure_threshold = _as_positive_int(
            item.get("failure_threshold", default_threshold),
            f"{prefix}.failure_threshold",
        )
        expected_status_codes = _as_status_codes(
            item.get("expected_status_codes", list(default_codes)),
            f"{prefix}.expected_status_codes",
        )
        follow_redirects = _as_bool(
            item.get("follow_redirects", default_follow),
            f"{prefix}.follow_redirects",
        )

        expected_json = item.get("expected_json")
        if expected_json is not None and not isinstance(expected_json, dict):
            raise ConfigValidationError(
                f"{prefix}.expected_json must be an object when set"
            )

        endpoints.append(
            Endpoint(
                id=endpoint_id,
                name=name,
                url=url,
                type=endpoint_type,
                enabled=enabled,
                check_interval=check_interval,
                timeout=timeout,
                expected_status_codes=expected_status_codes,
                expected_json=expected_json,
                follow_redirects=follow_redirects,
                failure_threshold=failure_threshold,
            )
        )

    return endpoints


def _json_matches(expected: dict[str, Any], actual: Any) -> bool:
    """Return True when actual contains at least the expected key/value pairs."""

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


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        return None


class HealthMonitorService:
    """Performs HTTP health checks and tracks per-endpoint state transitions.

    Scheduling, thread pools, and process lifecycle belong in the Application
    controller — this service only checks, updates state, and reloads config.
    """

    def __init__(
        self,
        config_path: str,
        transition_callback: Optional[
            Callable[[HealthTransitionEvent], None]
        ] = None,
    ):
        self.config_path = config_path
        self.transition_callback = transition_callback
        self.ssl_context = ssl.create_default_context(cafile=certifi.where())

        self._endpoints: dict[str, Endpoint] = {}
        self._health: dict[str, EndpointHealth] = {}
        self._fingerprints: dict[str, tuple] = {}
        self._config_mtime: Optional[float] = None
        self._config_loaded = False

    @property
    def config_loaded(self) -> bool:
        return self._config_loaded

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

    def load_config(self) -> list[Endpoint]:
        """Load and apply configuration from disk. Raises on invalid config."""

        with open(self.config_path, encoding="utf-8") as handle:
            raw = json.load(handle)

        endpoints = validate_and_parse_config(raw)
        mtime = os.path.getmtime(self.config_path)
        self._apply_endpoints(endpoints, mtime)
        self._config_loaded = True
        return endpoints

    def reload_config_if_changed(self) -> bool:
        """Reload when config mtime changes. Keep last valid config on errors."""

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
            endpoints = validate_and_parse_config(raw)
        except (OSError, json.JSONDecodeError, ConfigValidationError) as error:
            logger.error(
                "Health config validation failed; keeping last valid config: %s",
                error,
            )
            # Advance mtime so we do not spam the same invalid file every tick
            # until it changes again.
            self._config_mtime = mtime
            return False

        self._apply_endpoints(endpoints, mtime)
        logger.info("Health config reloaded from %s", self.config_path)
        return True

    def _apply_endpoints(
        self, endpoints: list[Endpoint], mtime: float
    ) -> None:
        previous_ids = set(self._endpoints)
        next_map = {endpoint.id: endpoint for endpoint in endpoints}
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
            self._endpoints.pop(endpoint_id, None)
            self._health.pop(endpoint_id, None)
            self._fingerprints.pop(endpoint_id, None)
            logger.info("Health endpoint removed: %s", endpoint_id)

        for endpoint in endpoints:
            previous = self._endpoints.get(endpoint.id)
            self._endpoints[endpoint.id] = endpoint
            fingerprint = endpoint.validation_fingerprint()

            if endpoint.id not in self._health:
                self._health[endpoint.id] = EndpointHealth(
                    endpoint_id=endpoint.id
                )
                self._fingerprints[endpoint.id] = fingerprint
                if endpoint.enabled:
                    logger.info(
                        "Health endpoint added: %s (%s)",
                        endpoint.id,
                        endpoint.url,
                    )
                else:
                    logger.info(
                        "Health endpoint added (disabled): %s",
                        endpoint.id,
                    )
                continue

            if self._fingerprints.get(endpoint.id) != fingerprint:
                self._health[endpoint.id] = EndpointHealth(
                    endpoint_id=endpoint.id
                )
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

        if added or removed or updated or state_resets:
            logger.info(
                "Health config applied (added=%s removed=%s updated=%s resets=%s)",
                len(added),
                len(removed),
                len(updated),
                len(state_resets),
            )

        self._config_mtime = mtime

    def check_endpoint(self, endpoint: Endpoint) -> HealthCheckResult:
        """Perform a single HTTP GET health check for the endpoint."""

        started = time.perf_counter()
        status_code: Optional[int] = None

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

            if status_code not in endpoint.expected_status_codes:
                return HealthCheckResult(
                    endpoint_id=endpoint.id,
                    success=False,
                    status_code=status_code,
                    response_time_ms=response_time_ms,
                    error_type="http",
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
                        error_message=(
                            "JSON response did not match expected_json"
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

        except HTTPError as error:
            response_time_ms = (time.perf_counter() - started) * 1000.0
            status_code = error.code
            if status_code in endpoint.expected_status_codes:
                # Rare but allowed (e.g. expecting 401). Still may need JSON.
                body = error.read() if hasattr(error, "read") else b""
                if endpoint.expected_json is not None:
                    try:
                        payload = json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as json_error:
                        return HealthCheckResult(
                            endpoint_id=endpoint.id,
                            success=False,
                            status_code=status_code,
                            response_time_ms=response_time_ms,
                            error_type="json",
                            error_message=f"Invalid JSON response: {json_error}",
                        )
                    if not _json_matches(endpoint.expected_json, payload):
                        return HealthCheckResult(
                            endpoint_id=endpoint.id,
                            success=False,
                            status_code=status_code,
                            response_time_ms=response_time_ms,
                            error_type="json",
                            error_message=(
                                "JSON response did not match expected_json"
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
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=status_code,
                response_time_ms=response_time_ms,
                error_type="http",
                error_message=f"HTTP error {status_code}: {error.reason}",
            )

        except ssl.SSLError as error:
            response_time_ms = (time.perf_counter() - started) * 1000.0
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=None,
                response_time_ms=response_time_ms,
                error_type="ssl",
                error_message=str(error),
            )

        except socket.timeout as error:
            response_time_ms = (time.perf_counter() - started) * 1000.0
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=None,
                response_time_ms=response_time_ms,
                error_type="timeout",
                error_message=str(error) or "Connection timed out",
            )

        except TimeoutError as error:
            response_time_ms = (time.perf_counter() - started) * 1000.0
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=None,
                response_time_ms=response_time_ms,
                error_type="timeout",
                error_message=str(error) or "Connection timed out",
            )

        except URLError as error:
            response_time_ms = (time.perf_counter() - started) * 1000.0
            reason = error.reason
            error_type = "connection"
            message = str(reason)

            if isinstance(reason, socket.timeout) or isinstance(
                reason, TimeoutError
            ):
                error_type = "timeout"
            elif isinstance(reason, ssl.SSLError):
                error_type = "ssl"
            elif isinstance(reason, socket.gaierror):
                error_type = "dns"
            elif isinstance(reason, OSError):
                errno = getattr(reason, "errno", None)
                # Common DNS / name resolution errno values
                if errno in {socket.EAI_NONAME, socket.EAI_AGAIN} or (
                    isinstance(message, str)
                    and "name or service not known" in message.lower()
                ):
                    error_type = "dns"
                elif "timed out" in message.lower():
                    error_type = "timeout"

            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=None,
                response_time_ms=response_time_ms,
                error_type=error_type,
                error_message=message,
            )

        except OSError as error:
            response_time_ms = (time.perf_counter() - started) * 1000.0
            error_type = "connection"
            message = str(error)
            if isinstance(error, socket.gaierror):
                error_type = "dns"
            elif "timed out" in message.lower():
                error_type = "timeout"
            return HealthCheckResult(
                endpoint_id=endpoint.id,
                success=False,
                status_code=None,
                response_time_ms=response_time_ms,
                error_type=error_type,
                error_message=message,
            )

    def apply_result(
        self, endpoint: Endpoint, result: HealthCheckResult
    ) -> Optional[HealthTransitionEvent]:
        """Update health stats from a check result and emit transition events."""

        health = self._health.get(endpoint.id)
        if health is None:
            health = EndpointHealth(endpoint_id=endpoint.id)
            self._health[endpoint.id] = health

        previous_state = health.state
        health.total_checks += 1
        health.last_check = result

        if result.response_time_ms is not None:
            health._response_time_sum_ms += result.response_time_ms
            health.avg_response_time_ms = (
                health._response_time_sum_ms / health.total_checks
            )
            if (
                health.min_response_time_ms is None
                or result.response_time_ms < health.min_response_time_ms
            ):
                health.min_response_time_ms = result.response_time_ms
            if (
                health.max_response_time_ms is None
                or result.response_time_ms > health.max_response_time_ms
            ):
                health.max_response_time_ms = result.response_time_ms

        event: Optional[HealthTransitionEvent] = None
        now = result.checked_at

        if result.success:
            health.total_successes += 1
            health.consecutive_successes += 1
            health.consecutive_failures = 0
            health.last_success_at = now

            if previous_state == HealthState.DOWN:
                duration = health.outage_duration_seconds(at=now)
                health.state = HealthState.HEALTHY
                health.recovered_at = now
                health.outage_started_at = None
                event = HealthTransitionEvent(
                    endpoint_id=endpoint.id,
                    endpoint_name=endpoint.name,
                    event_type=TransitionType.RECOVERED,
                    previous_state=previous_state,
                    new_state=health.state,
                    timestamp=now,
                    message=(
                        f"{endpoint.name} recovered"
                        + (
                            f" after {duration:.0f}s"
                            if duration is not None
                            else ""
                        )
                    ),
                    outage_duration_seconds=duration,
                    result=result,
                )
                logger.info(
                    "RECOVERY: %s is healthy again%s",
                    endpoint.name,
                    (
                        f" (outage {duration:.0f}s)"
                        if duration is not None
                        else ""
                    ),
                )
            else:
                health.state = HealthState.HEALTHY
                logger.debug(
                    "OK %s status=%s time=%.1fms",
                    endpoint.name,
                    result.status_code,
                    result.response_time_ms or 0.0,
                )
        else:
            health.total_failures += 1
            health.consecutive_failures += 1
            health.consecutive_successes = 0
            health.last_failure_at = now

            if health.consecutive_failures >= endpoint.failure_threshold:
                if previous_state != HealthState.DOWN:
                    health.state = HealthState.DOWN
                    health.outage_started_at = (
                        health.outage_started_at or now
                    )
                    health.recovered_at = None
                    event = HealthTransitionEvent(
                        endpoint_id=endpoint.id,
                        endpoint_name=endpoint.name,
                        event_type=TransitionType.DOWN,
                        previous_state=previous_state,
                        new_state=health.state,
                        timestamp=now,
                        message=(
                            f"{endpoint.name} is DOWN after "
                            f"{health.consecutive_failures} failures: "
                            f"{result.error_message}"
                        ),
                        result=result,
                    )
                    logger.error(
                        "OUTAGE: %s is DOWN (%s) after %s consecutive failures",
                        endpoint.name,
                        result.error_type or "error",
                        health.consecutive_failures,
                    )
                else:
                    # Already DOWN — no repeated outage events.
                    logger.debug(
                        "Still DOWN %s (%s): %s",
                        endpoint.name,
                        result.error_type,
                        result.error_message,
                    )
            else:
                if previous_state != HealthState.DEGRADED:
                    health.state = HealthState.DEGRADED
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
                    )
                    logger.warning(
                        "Temporary failure for %s (%s/%s): %s",
                        endpoint.name,
                        health.consecutive_failures,
                        endpoint.failure_threshold,
                        result.error_message,
                    )
                else:
                    health.state = HealthState.DEGRADED
                    logger.warning(
                        "Temporary failure for %s (%s/%s): %s",
                        endpoint.name,
                        health.consecutive_failures,
                        endpoint.failure_threshold,
                        result.error_message,
                    )

        if event is not None and self.transition_callback is not None:
            try:
                self.transition_callback(event)
            except Exception as error:  # noqa: BLE001 — never break health loop
                logger.error(
                    "Health transition callback failed: %s",
                    error,
                )

        return event

    def run_check(self, endpoint_id: str) -> Optional[HealthCheckResult]:
        """Look up endpoint by id, check it, and apply the result."""

        endpoint = self._endpoints.get(endpoint_id)
        if endpoint is None or not endpoint.enabled:
            return None
        result = self.check_endpoint(endpoint)
        self.apply_result(endpoint, result)
        return result
