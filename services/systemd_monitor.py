"""Optional read-only systemd unit monitoring (no auto-restart)."""

from __future__ import annotations

import logging
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SystemdUnitConfig:
    unit: str
    expected_active_states: tuple[str, ...] = ("active",)
    # When true, inactive+disabled/masked is treated as expected (no incident)
    allow_inactive_if_disabled: bool = False
    failure_threshold: int = 2
    notifications_enabled: bool = True


@dataclass(frozen=True)
class SystemdEvent:
    event_type: str  # fail | recover
    unit_name: str
    active_state: str
    sub_state: str
    load_state: str
    unit_file_state: str
    classification: str
    message: str
    incident_id: Optional[int] = None
    notifications_enabled: bool = True


@dataclass
class SystemdUnitHealth:
    unit: str
    classification: str = "unknown"
    consecutive_unhealthy: int = 0
    consecutive_healthy: int = 0
    active_incident_id: Optional[int] = None
    last_active_state: str = "unknown"
    last_sub_state: str = "unknown"
    last_load_state: str = "unknown"
    last_unit_file_state: str = "unknown"
    # Rich read-only fields from systemctl show
    description: Optional[str] = None
    main_pid: Optional[int] = None
    n_restarts: Optional[int] = None
    active_enter_timestamp: Optional[str] = None
    fragment_path: Optional[str] = None
    configured: bool = True


def classify_unit_state(
    *,
    load_state: str,
    active_state: str,
    sub_state: str,
    unit_file_state: str,
    result: str,
    expected_active_states: tuple[str, ...],
    allow_inactive_if_disabled: bool,
) -> tuple[bool, str]:
    """Return (is_healthy, classification)."""

    load = (load_state or "unknown").lower()
    active = (active_state or "unknown").lower()
    unit_file = (unit_file_state or "unknown").lower()
    result_l = (result or "").lower()

    if load in {"not-found", "error", "bad-setting", "masked"}:
        return False, "missing" if load == "not-found" else f"load_{load}"

    if active == "failed" or result_l == "failed":
        return False, "failed"

    if active in expected_active_states:
        return True, "healthy"

    if active == "inactive":
        if allow_inactive_if_disabled and unit_file in {
            "disabled",
            "masked",
            "static",
        }:
            return True, "expected_inactive"
        return False, "inactive"

    if active in {"deactivating", "activating", "reloading", "maintenance"}:
        # Transitional — classified distinctly; callers apply startup grace /
        # threshold before opening confirmed incidents.
        return False, f"transitional_{active}"

    return False, f"unexpected_{active}"


_SHOW_PROPERTIES = (
    "LoadState,ActiveState,SubState,Result,UnitFileState,"
    "Description,MainPID,NRestarts,ActiveEnterTimestamp,FragmentPath,"
    "Id,UnitFilePreset"
)


class SystemdMonitorService:
    """Read-only systemctl observation. Never starts/stops/restarts units.

    Configured units drive incidents/notifications. Discovered units are
    informational only — inactive discovered units never notify.
    """

    def __init__(
        self,
        storage: Optional[Any] = None,
        event_callback: Optional[Callable[[SystemdEvent], None]] = None,
        systemctl_runner: Optional[Callable[[list[str]], str]] = None,
        default_failure_threshold: int = 2,
        discover_running: bool = True,
        startup_grace_seconds: float = 60.0,
        started_at_mono: Optional[float] = None,
    ):
        import time as _time

        self.storage = storage
        self.event_callback = event_callback
        self.systemctl_runner = systemctl_runner or self._run_systemctl
        self.default_failure_threshold = default_failure_threshold
        self.discover_running = discover_running
        self.startup_grace_seconds = max(0.0, float(startup_grace_seconds))
        self._started_at_mono = (
            started_at_mono if started_at_mono is not None else _time.monotonic()
        )
        self.units: list[SystemdUnitConfig] = []
        self._health: dict[str, SystemdUnitHealth] = {}
        self._discovered: dict[str, dict[str, Any]] = {}
        self._reconciled = False

    def set_units(self, units: list[SystemdUnitConfig] | list[str]) -> None:
        parsed: list[SystemdUnitConfig] = []
        for item in units:
            if isinstance(item, SystemdUnitConfig):
                parsed.append(item)
            elif isinstance(item, str):
                parsed.append(SystemdUnitConfig(unit=item))
            else:
                raise TypeError(f"Unsupported systemd unit config: {item!r}")
        self.units = parsed
        # Drop health for removed units; abandon incidents
        current = {unit.unit for unit in self.units}
        for unit_name in list(self._health):
            if unit_name not in current:
                self._abandon(unit_name, reason="removed")
                self._health.pop(unit_name, None)
        if self.storage is not None:
            try:
                stats = self.storage.reconcile_systemd_units(current)
                if stats.get("retired") or stats.get("reactivated"):
                    logger.info(
                        "systemd storage reconciled (retired=%s reactivated=%s)",
                        stats.get("retired", 0),
                        stats.get("reactivated", 0),
                    )
            except Exception as error:  # noqa: BLE001
                logger.error("systemd reconciliation failed: %s", error)

    def check_all(self) -> list[SystemdEvent]:
        events: list[SystemdEvent] = []
        for unit in self.units:
            event = self.check_unit(unit)
            if event is not None:
                events.append(event)
        if self.discover_running:
            try:
                self.refresh_discovered()
            except Exception as error:  # noqa: BLE001
                logger.warning("systemd discovery failed: %s", error)
        return events

    def refresh_discovered(self) -> dict[str, dict[str, Any]]:
        """List running units for informational view. No incidents/notifications."""

        configured = {u.unit for u in self.units}
        discovered: dict[str, dict[str, Any]] = {}
        try:
            output = self.systemctl_runner(
                [
                    "systemctl",
                    "list-units",
                    "--type=service",
                    "--state=running",
                    "--no-pager",
                    "--no-legend",
                    "--plain",
                ]
            )
        except Exception as error:  # noqa: BLE001
            logger.debug("list-units failed: %s", error)
            self._discovered = {}
            return {}

        for line in output.splitlines():
            parts = line.split()
            if not parts:
                continue
            name = parts[0]
            if not name.endswith(".service"):
                continue
            props = self._show_unit(name) or {}
            discovered[name] = {
                "unit_name": name,
                "configured": name in configured,
                "active_state": props.get("ActiveState", parts[2] if len(parts) > 2 else "active"),
                "sub_state": props.get("SubState", parts[3] if len(parts) > 3 else "running"),
                "load_state": props.get("LoadState"),
                "unit_file_state": props.get("UnitFileState"),
                "description": props.get("Description"),
                "main_pid": self._as_int(props.get("MainPID")),
                "n_restarts": self._as_int(props.get("NRestarts")),
                "active_enter_timestamp": props.get("ActiveEnterTimestamp") or None,
                "fragment_path": props.get("FragmentPath") or None,
                "classification": "discovered_running",
                "notifications": False,
            }
        self._discovered = discovered
        if self.storage is not None:
            try:
                self.storage.save_server_snapshot(
                    "systemd_discovered",
                    {
                        "collected_at": datetime.now(timezone.utc).isoformat(),
                        "units": list(discovered.values()),
                    },
                )
            except Exception as error:  # noqa: BLE001
                logger.debug("Failed persisting discovered units: %s", error)
        return discovered

    def list_configured_states(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for unit in self.units:
            health = self._health.get(unit.unit)
            rows.append(
                {
                    "unit_name": unit.unit,
                    "configured": True,
                    "view": "configured",
                    "expected_active_states": list(unit.expected_active_states),
                    "allow_inactive_if_disabled": unit.allow_inactive_if_disabled,
                    "notifications_enabled": unit.notifications_enabled,
                    "classification": health.classification if health else "unknown",
                    "active_state": health.last_active_state if health else None,
                    "sub_state": health.last_sub_state if health else None,
                    "load_state": health.last_load_state if health else None,
                    "unit_file_state": health.last_unit_file_state if health else None,
                    "description": health.description if health else None,
                    "main_pid": health.main_pid if health else None,
                    "n_restarts": health.n_restarts if health else None,
                    "active_enter_timestamp": (
                        health.active_enter_timestamp if health else None
                    ),
                    "fragment_path": health.fragment_path if health else None,
                    "consecutive_unhealthy": (
                        health.consecutive_unhealthy if health else 0
                    ),
                    "active_incident_id": (
                        health.active_incident_id if health else None
                    ),
                }
            )
        return rows

    def list_discovered_states(self) -> list[dict[str, Any]]:
        return list(self._discovered.values())

    def services_overview(self) -> dict[str, Any]:
        return {
            "configured": self.list_configured_states(),
            "discovered_running": self.list_discovered_states(),
            "note": (
                "Only configured units open incidents/notifications. "
                "Discovered inactive units are never alerted."
            ),
        }

    @staticmethod
    def _as_int(value: Optional[str]) -> Optional[int]:
        if value is None or value == "":
            return None
        try:
            number = int(value)
        except ValueError:
            return None
        return number if number != 0 else None

    def check_unit(
        self, unit: SystemdUnitConfig | str
    ) -> Optional[SystemdEvent]:
        if isinstance(unit, str):
            unit = SystemdUnitConfig(unit=unit)

        props = self._show_unit(unit.unit)
        now = datetime.now(timezone.utc)

        if props is None:
            load_state = "not-found"
            active_state = "unknown"
            sub_state = "unknown"
            unit_file_state = "unknown"
            result = ""
        else:
            load_state = props.get("LoadState", "unknown")
            active_state = props.get("ActiveState", "unknown")
            sub_state = props.get("SubState", "unknown")
            unit_file_state = props.get("UnitFileState", "unknown")
            result = props.get("Result", "")

        healthy, classification = classify_unit_state(
            load_state=load_state,
            active_state=active_state,
            sub_state=sub_state,
            unit_file_state=unit_file_state,
            result=result,
            expected_active_states=unit.expected_active_states,
            allow_inactive_if_disabled=unit.allow_inactive_if_disabled,
        )

        health = self._health.get(unit.unit)
        if health is None:
            health = SystemdUnitHealth(unit=unit.unit, configured=True)
            self._health[unit.unit] = health

        health.classification = classification
        health.last_active_state = active_state
        health.last_sub_state = sub_state
        health.last_load_state = load_state
        health.last_unit_file_state = unit_file_state
        if props:
            health.description = props.get("Description") or None
            health.main_pid = self._as_int(props.get("MainPID"))
            health.n_restarts = self._as_int(props.get("NRestarts"))
            ts = props.get("ActiveEnterTimestamp") or ""
            health.active_enter_timestamp = ts if ts and ts != "n/a" else None
            health.fragment_path = props.get("FragmentPath") or None

        if self.storage is not None:
            try:
                self.storage.record_systemd_check(
                    unit_name=unit.unit,
                    healthy=healthy,
                    classification=classification,
                    active_state=active_state,
                    sub_state=sub_state,
                    load_state=load_state,
                    unit_file_state=unit_file_state,
                    checked_at=now,
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed persisting systemd check: %s", error)

        event: Optional[SystemdEvent] = None
        threshold = max(1, unit.failure_threshold or self.default_failure_threshold)
        import time as _time

        in_grace = (
            (_time.monotonic() - self._started_at_mono) < self.startup_grace_seconds
        )
        is_transitional = classification.startswith("transitional_")

        if healthy:
            health.consecutive_healthy += 1
            health.consecutive_unhealthy = 0
            if health.active_incident_id is not None:
                incident_id = health.active_incident_id
                if self.storage is not None:
                    try:
                        self.storage.close_systemd_incident(
                            incident_id, now, close_reason="recovered"
                        )
                    except Exception as error:  # noqa: BLE001
                        logger.error(
                            "Failed closing systemd incident: %s", error
                        )
                health.active_incident_id = None
                event = SystemdEvent(
                    event_type="recover",
                    unit_name=unit.unit,
                    active_state=active_state,
                    sub_state=sub_state,
                    load_state=load_state,
                    unit_file_state=unit_file_state,
                    classification=classification,
                    message=(
                        f"systemd unit {unit.unit} recovered "
                        f"({active_state}/{sub_state})"
                    ),
                    incident_id=incident_id,
                    notifications_enabled=unit.notifications_enabled,
                )
        else:
            # Startup grace: transitional states do not increment toward outage
            if in_grace and is_transitional:
                logger.debug(
                    "systemd transitional during startup grace: %s (%s)",
                    unit.unit,
                    classification,
                )
            else:
                health.consecutive_unhealthy += 1
                health.consecutive_healthy = 0

            # Open incident only once threshold is met (confirmed)
            if health.consecutive_unhealthy >= threshold:
                if health.active_incident_id is None and self.storage is not None:
                    try:
                        health.active_incident_id = (
                            self.storage.open_systemd_incident(
                                unit.unit,
                                now,
                                classification,
                                (
                                    f"{classification}: "
                                    f"{active_state}/{sub_state} "
                                    f"load={load_state} "
                                    f"unit_file={unit_file_state}"
                                ),
                            )
                        )
                    except Exception as error:  # noqa: BLE001
                        logger.error(
                            "Failed opening systemd incident: %s", error
                        )
                elif self.storage is not None and health.active_incident_id:
                    try:
                        self.storage.update_systemd_incident(
                            health.active_incident_id,
                            failure_count=health.consecutive_unhealthy,
                            failure_type=classification,
                            last_error=(
                                f"{classification}: {active_state}/{sub_state}"
                            ),
                        )
                    except Exception as error:  # noqa: BLE001
                        logger.error(
                            "Failed updating systemd incident: %s", error
                        )

                if health.consecutive_unhealthy == threshold:
                    event = SystemdEvent(
                        event_type="fail",
                        unit_name=unit.unit,
                        active_state=active_state,
                        sub_state=sub_state,
                        load_state=load_state,
                        unit_file_state=unit_file_state,
                        classification=classification,
                        message=(
                            f"systemd unit {unit.unit} unhealthy "
                            f"({classification}: {active_state}/{sub_state})"
                        ),
                        incident_id=health.active_incident_id,
                        notifications_enabled=unit.notifications_enabled,
                    )
                elif health.consecutive_unhealthy > threshold:
                    logger.debug(
                        "systemd still unhealthy %s (%s)",
                        unit.unit,
                        classification,
                    )
            else:
                logger.debug(
                    "systemd degraded %s (%s/%s): %s",
                    unit.unit,
                    health.consecutive_unhealthy,
                    threshold,
                    classification,
                )

        if self.storage is not None:
            try:
                self.storage.save_systemd_state(
                    unit.unit,
                    active_state,
                    sub_state,
                    is_failed=not healthy,
                    failure_started_at=(
                        now if not healthy and health.consecutive_unhealthy == 1
                        else None
                    ),
                    load_state=load_state,
                    unit_file_state=unit_file_state,
                    classification=classification,
                    active_incident_id=health.active_incident_id,
                    consecutive_unhealthy=health.consecutive_unhealthy,
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed saving systemd state: %s", error)

        if event is not None:
            self._emit(event)
        return event

    def _abandon(self, unit_name: str, reason: str) -> None:
        health = self._health.get(unit_name)
        if health is None or health.active_incident_id is None:
            return
        if self.storage is not None:
            try:
                self.storage.close_systemd_incident(
                    health.active_incident_id,
                    datetime.now(timezone.utc),
                    close_reason=reason,
                )
            except Exception as error:  # noqa: BLE001
                logger.error("Failed abandoning systemd incident: %s", error)
        health.active_incident_id = None

    def _show_unit(self, unit_name: str) -> Optional[dict[str, str]]:
        try:
            output = self.systemctl_runner(
                [
                    "systemctl",
                    "show",
                    unit_name,
                    f"--property={_SHOW_PROPERTIES}",
                    "--no-page",
                ]
            )
        except Exception as error:  # noqa: BLE001
            logger.warning("systemctl show failed for %s: %s", unit_name, error)
            # Distinguish command failure from missing unit when possible
            message = str(error).lower()
            if "not found" in message or "could not be found" in message:
                return {
                    "LoadState": "not-found",
                    "ActiveState": "inactive",
                    "SubState": "dead",
                    "Result": "",
                    "UnitFileState": "bad",
                }
            return None

        props: dict[str, str] = {}
        for line in output.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                props[key.strip()] = value.strip()
        return props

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
                completed.stderr.strip()
                or completed.stdout.strip()
                or f"systemctl exit {completed.returncode}"
            )
        return completed.stdout
