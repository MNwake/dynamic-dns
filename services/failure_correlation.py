"""Correlate simultaneous endpoint failures into shared infrastructure events."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class CorrelationConfig:
    enabled: bool = True
    window_seconds: int = 120
    min_endpoints: int = 2
    dns_error_types: tuple[str, ...] = ("dns", "monitoring_dns")


@dataclass
class FailureObservation:
    endpoint_id: str
    error_type: Optional[str]
    classification: Optional[str]
    related_services: tuple[str, ...] = ()
    timestamp: datetime = field(default_factory=_utc_now)
    monitoring_side_failure: bool = False


class FailureCorrelationService:
    """In-memory sliding window; persists shared events via storage when available."""

    def __init__(
        self,
        storage: Optional[Any] = None,
        config: Optional[CorrelationConfig] = None,
    ):
        self.storage = storage
        self.config = config or CorrelationConfig()
        self._lock = threading.RLock()
        self._observations: list[FailureObservation] = []
        self._active_event_id: Optional[int] = None

    def update_config(self, config: CorrelationConfig) -> None:
        self.config = config

    def observe(self, observation: FailureObservation) -> Optional[dict[str, Any]]:
        if not self.config.enabled:
            return None
        with self._lock:
            self._observations.append(observation)
            self._prune(observation.timestamp)
            return self._maybe_open_or_update(observation.timestamp)

    def observe_success(self, endpoint_id: str, at: Optional[datetime] = None) -> None:
        """Drop recent failures for endpoint; resolve shared event if window clears."""

        now = at or _utc_now()
        with self._lock:
            self._observations = [
                item
                for item in self._observations
                if item.endpoint_id != endpoint_id
            ]
            self._prune(now)
            if self._active_event_id is not None and not self._dns_endpoint_ids():
                self._resolve_active(now)

    def _prune(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self.config.window_seconds)
        self._observations = [
            item for item in self._observations if item.timestamp >= cutoff
        ]

    def _dns_endpoint_ids(self) -> set[str]:
        ids: set[str] = set()
        for item in self._observations:
            et = (item.error_type or "").lower()
            cl = (item.classification or "").lower()
            if (
                et in self.config.dns_error_types
                or "dns" in cl
                or item.monitoring_side_failure
            ):
                ids.add(item.endpoint_id)
        return ids

    def _maybe_open_or_update(self, now: datetime) -> Optional[dict[str, Any]]:
        endpoint_ids = sorted(self._dns_endpoint_ids())
        if len(endpoint_ids) < self.config.min_endpoints:
            return None

        related: list[str] = []
        for item in self._observations:
            if item.endpoint_id in endpoint_ids:
                for svc in item.related_services:
                    if svc not in related:
                        related.append(svc)

        classification = "local_resolver_failure"
        if any(item.monitoring_side_failure for item in self._observations):
            classification = "local_resolver_failure"
        summary = (
            f"{len(endpoint_ids)} endpoints failed DNS-like checks "
            f"within {self.config.window_seconds}s"
        )
        payload = {
            "event_type": "shared_dns_failure",
            "status": "active",
            "started_at": now.isoformat(),
            "ended_at": None,
            "window_seconds": self.config.window_seconds,
            "endpoint_ids": endpoint_ids,
            "related_services": related,
            "classification": classification,
            "summary": summary,
        }

        if self.storage is not None:
            try:
                if self._active_event_id is None:
                    self._active_event_id = self.storage.open_shared_infra_event(
                        event_type="shared_dns_failure",
                        started_at=now,
                        endpoint_ids=endpoint_ids,
                        related_services=related,
                        classification=classification,
                        summary=summary,
                        payload=payload,
                    )
                else:
                    self.storage.update_shared_infra_event(
                        self._active_event_id,
                        endpoint_ids=endpoint_ids,
                        related_services=related,
                        summary=summary,
                        payload=payload,
                    )
                payload["id"] = self._active_event_id
            except Exception as error:  # noqa: BLE001
                logger.error("Failed persisting shared infra event: %s", error)
        return payload

    def _resolve_active(self, now: datetime) -> None:
        if self._active_event_id is None:
            return
        if self.storage is not None:
            try:
                self.storage.resolve_shared_infra_event(
                    self._active_event_id, ended_at=now
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed resolving shared infra event: %s", error)
        self._active_event_id = None

    def active_event_ids_for(self, endpoint_id: str) -> list[int]:
        if self._active_event_id is None:
            return []
        if endpoint_id in self._dns_endpoint_ids():
            return [self._active_event_id]
        return []
