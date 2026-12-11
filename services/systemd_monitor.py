"""Optional read-only systemd unit monitoring (no auto-restart)."""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SystemdEvent:
    event_type: str  # fail | recover
    unit_name: str
    active_state: str
    sub_state: str
    message: str


class SystemdMonitorService:
    """Query systemctl show for configured unit names."""

    def __init__(
        self,
        storage: Optional[Any] = None,
        event_callback: Optional[Callable[[SystemdEvent], None]] = None,
        systemctl_runner: Optional[Callable[[list[str]], str]] = None,
    ):
        self.storage = storage
        self.event_callback = event_callback
        self.systemctl_runner = systemctl_runner or self._run_systemctl
        self.units: list[str] = []

    def set_units(self, units: list[str]) -> None:
        self.units = list(units)

    def check_all(self) -> list[SystemdEvent]:
        events: list[SystemdEvent] = []
        for unit in self.units:
            event = self.check_unit(unit)
            if event is not None:
                events.append(event)
        return events

    def check_unit(self, unit_name: str) -> Optional[SystemdEvent]:
        try:
            output = self.systemctl_runner(
                [
                    "systemctl",
                    "show",
                    unit_name,
                    "--property=ActiveState,SubState,Result",
                    "--no-page",
                ]
            )
        except Exception as error:  # noqa: BLE001
            logger.warning("systemctl show failed for %s: %s", unit_name, error)
            return None

        props = {}
        for line in output.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                props[key.strip()] = value.strip()

        active_state = props.get("ActiveState", "unknown")
        sub_state = props.get("SubState", "unknown")
        is_failed = active_state == "failed" or props.get("Result") == "failed"

        previous = None
        if self.storage is not None:
            try:
                previous = self.storage.get_systemd_state(unit_name)
            except Exception as error:  # noqa: BLE001
                logger.error("Failed reading systemd state: %s", error)

        was_failed = bool(previous and previous["is_failed"])
        failure_started_at = None
        if previous and previous["failure_started_at"]:
            failure_started_at = datetime.fromisoformat(
                previous["failure_started_at"]
            )
        if is_failed and failure_started_at is None:
            failure_started_at = datetime.now(timezone.utc)
        if not is_failed:
            failure_started_at = None

        if self.storage is not None:
            try:
                self.storage.save_systemd_state(
                    unit_name,
                    active_state,
                    sub_state,
                    is_failed,
                    failure_started_at,
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed saving systemd state: %s", error)

        event = None
        if is_failed and not was_failed:
            event = SystemdEvent(
                event_type="fail",
                unit_name=unit_name,
                active_state=active_state,
                sub_state=sub_state,
                message=f"systemd unit {unit_name} failed ({active_state}/{sub_state})",
            )
        elif was_failed and not is_failed:
            event = SystemdEvent(
                event_type="recover",
                unit_name=unit_name,
                active_state=active_state,
                sub_state=sub_state,
                message=f"systemd unit {unit_name} recovered ({active_state}/{sub_state})",
            )

        if event is not None:
            self._emit(event)
        return event

    def _emit(self, event: SystemdEvent) -> None:
        if self.event_callback is None:
            return
        try:
            self.event_callback(event)
        except Exception as error:  # noqa: BLE001
            logger.error("Systemd event callback failed: %s", error)

    @staticmethod
    def _run_systemctl(command: list[str]) -> str:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                completed.stderr.strip() or f"systemctl exit {completed.returncode}"
            )
        return completed.stdout
