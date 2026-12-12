"""Resource threshold alerts with hysteresis via NotificationService."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class ResourceThresholds:
    cpu_percent: float = 90.0
    memory_percent: float = 90.0
    disk_percent: float = 90.0
    temperature_c: float = 80.0
    # Clear when metric falls below (threshold - clear_delta)
    clear_delta: float = 5.0
    # Require N consecutive breaches before alerting
    breach_samples: int = 3
    enabled: bool = True


@dataclass
class _MetricState:
    consecutive_high: int = 0
    consecutive_clear: int = 0
    alerting: bool = False


class ResourceAlertService:
    """Evaluate host snapshots and enqueue alerts with hysteresis."""

    def __init__(
        self,
        notification_service: Optional[Any] = None,
        thresholds: Optional[ResourceThresholds] = None,
        storage: Optional[Any] = None,
    ) -> None:
        self.notification_service = notification_service
        self.thresholds = thresholds or ResourceThresholds()
        self.storage = storage
        self._states: dict[str, _MetricState] = {}

    def update_thresholds(self, thresholds: ResourceThresholds) -> None:
        self.thresholds = thresholds

    def evaluate(self, overview: dict[str, Any]) -> list[dict[str, Any]]:
        if not self.thresholds.enabled:
            return []

        events: list[dict[str, Any]] = []
        thr = self.thresholds

        cpu = (overview.get("cpu") or {}).get("percent")
        if cpu is not None:
            events.extend(
                self._check(
                    "cpu",
                    float(cpu),
                    thr.cpu_percent,
                    unit="%",
                    label="CPU",
                )
            )

        mem = (overview.get("memory") or {}).get("percent")
        if mem is not None:
            events.extend(
                self._check(
                    "memory",
                    float(mem),
                    thr.memory_percent,
                    unit="%",
                    label="Memory",
                )
            )

        disk = overview.get("disk") or {}
        for fs in disk.get("filesystems") or []:
            pct = fs.get("percent")
            mount = fs.get("mountpoint") or fs.get("device") or "disk"
            if pct is None:
                continue
            events.extend(
                self._check(
                    f"disk:{mount}",
                    float(pct),
                    thr.disk_percent,
                    unit="%",
                    label=f"Disk {mount}",
                )
            )

        temp = None
        pi = overview.get("pi") or {}
        if pi.get("temperature_c") is not None:
            temp = float(pi["temperature_c"])
        else:
            readings = (overview.get("temperatures") or {}).get("readings") or []
            nums = [r.get("current_c") for r in readings if r.get("current_c") is not None]
            if nums:
                temp = float(max(nums))
        if temp is not None:
            events.extend(
                self._check(
                    "temperature",
                    temp,
                    thr.temperature_c,
                    unit="C",
                    label="Temperature",
                )
            )

        # Pi undervoltage / throttle — immediate informational with hysteresis on flag
        throttling = (pi.get("throttling") if isinstance(pi, dict) else None) or overview.get(
            "pi_throttling"
        )
        if isinstance(throttling, dict) and throttling.get("available"):
            if throttling.get("undervoltage_now"):
                events.extend(
                    self._check_flag("pi_undervoltage", True, label="Pi undervoltage")
                )
            else:
                events.extend(
                    self._check_flag("pi_undervoltage", False, label="Pi undervoltage")
                )
            if throttling.get("throttled_now"):
                events.extend(
                    self._check_flag("pi_throttled", True, label="Pi throttling")
                )
            else:
                events.extend(
                    self._check_flag("pi_throttled", False, label="Pi throttling")
                )

        return events

    def _state(self, key: str) -> _MetricState:
        if key not in self._states:
            self._states[key] = _MetricState()
        return self._states[key]

    def _check(
        self,
        key: str,
        value: float,
        threshold: float,
        *,
        unit: str,
        label: str,
    ) -> list[dict[str, Any]]:
        thr = self.thresholds
        clear_at = threshold - thr.clear_delta
        state = self._state(key)
        events: list[dict[str, Any]] = []

        if value >= threshold:
            state.consecutive_high += 1
            state.consecutive_clear = 0
            if not state.alerting and state.consecutive_high >= thr.breach_samples:
                state.alerting = True
                event = {
                    "event_type": "resource_high",
                    "metric": key,
                    "label": label,
                    "value": value,
                    "threshold": threshold,
                    "unit": unit,
                    "at": _utc_now().isoformat(),
                }
                events.append(event)
                self._notify(event)
        elif value <= clear_at:
            state.consecutive_clear += 1
            state.consecutive_high = 0
            if state.alerting and state.consecutive_clear >= thr.breach_samples:
                state.alerting = False
                event = {
                    "event_type": "resource_clear",
                    "metric": key,
                    "label": label,
                    "value": value,
                    "threshold": clear_at,
                    "unit": unit,
                    "at": _utc_now().isoformat(),
                }
                events.append(event)
                self._notify(event)
        else:
            # Hysteresis band — hold state, reset opposite streak softly
            state.consecutive_high = 0 if state.alerting else state.consecutive_high
            state.consecutive_clear = 0 if not state.alerting else state.consecutive_clear
        return events

    def _check_flag(
        self, key: str, active: bool, *, label: str
    ) -> list[dict[str, Any]]:
        state = self._state(key)
        events: list[dict[str, Any]] = []
        if active:
            state.consecutive_high += 1
            state.consecutive_clear = 0
            if not state.alerting and state.consecutive_high >= self.thresholds.breach_samples:
                state.alerting = True
                event = {
                    "event_type": "resource_high",
                    "metric": key,
                    "label": label,
                    "value": 1,
                    "threshold": 1,
                    "unit": "flag",
                    "at": _utc_now().isoformat(),
                }
                events.append(event)
                self._notify(event)
        else:
            state.consecutive_clear += 1
            state.consecutive_high = 0
            if state.alerting and state.consecutive_clear >= self.thresholds.breach_samples:
                state.alerting = False
                event = {
                    "event_type": "resource_clear",
                    "metric": key,
                    "label": label,
                    "value": 0,
                    "threshold": 0,
                    "unit": "flag",
                    "at": _utc_now().isoformat(),
                }
                events.append(event)
                self._notify(event)
        return events

    def _notify(self, event: dict[str, Any]) -> None:
        if self.storage is not None:
            try:
                self.storage.record_infrastructure_event("resource", event)
            except Exception as error:  # noqa: BLE001
                logger.debug("resource event persist failed: %s", error)
        svc = self.notification_service
        if svc is None:
            return
        prefs = getattr(getattr(svc, "settings", None), "notifications", None)
        if prefs is not None and not getattr(prefs, "resource_alerts", True):
            return
        kind = event["event_type"]
        subject = f"[RESOURCE] {event['label']} {kind.replace('_', ' ')}"
        text = (
            f"{event['label']}: {event['value']}{event['unit']} "
            f"(threshold {event['threshold']}{event['unit']})\n"
            f"Time (UTC): {event['at']}\n"
        )
        dedupe = f"resource:{kind}:{event['metric']}:{event['at'][:16]}"
        try:
            svc.enqueue(
                dedupe_key=dedupe,
                notification_type=kind,
                subject=subject,
                body_text=text,
                body_html=f"<html><body><pre>{text}</pre></body></html>",
                payload=event,
            )
        except Exception as error:  # noqa: BLE001
            logger.error("Failed enqueueing resource alert: %s", error)
