"""Optional read-only Docker container monitoring via docker CLI.

Uses the docker CLI only (never opens the Docker socket from Python).
If docker is missing, permission-denied, or otherwise unsafe/unavailable,
monitoring disables itself gracefully.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class DockerMonitorService:
    """Collect container name/state/health/cpu/mem/uptime/restarts — no management."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        docker_bin: str = "docker",
        timeout_seconds: float = 5.0,
    ) -> None:
        self.enabled = enabled
        self.docker_bin = docker_bin
        self.timeout_seconds = timeout_seconds
        self._disabled_reason: Optional[str] = None
        self._available: Optional[bool] = None

    @property
    def available(self) -> bool:
        if not self.enabled:
            return False
        if self._available is None:
            self._available = self._probe()
        return bool(self._available)

    @property
    def disabled_reason(self) -> Optional[str]:
        if not self.enabled:
            return "disabled"
        return self._disabled_reason

    def _probe(self) -> bool:
        path = shutil.which(self.docker_bin)
        if not path:
            self._disabled_reason = "docker_cli_not_found"
            logger.info("Docker monitor disabled: docker CLI not found")
            return False
        try:
            # Read-only probe: list containers. Never starts/stops/execs.
            proc = subprocess.run(
                [self.docker_bin, "ps", "-a", "--format", "{{.ID}}"],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._disabled_reason = f"docker_probe_failed:{exc.__class__.__name__}"
            logger.warning("Docker monitor probe failed: %s", exc)
            return False
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip().lower()
            if "permission denied" in err or "cannot connect" in err:
                self._disabled_reason = "docker_socket_unavailable_or_unsafe"
            else:
                self._disabled_reason = "docker_cli_error"
            logger.info(
                "Docker monitor disabled after probe (rc=%s): %s",
                proc.returncode,
                (proc.stderr or "")[:200],
            )
            return False
        self._disabled_reason = None
        return True

    def collect(self) -> dict[str, Any]:
        if not self.enabled:
            return {
                "available": False,
                "reason": "disabled",
                "containers": [],
                "collected_at": _utc_now().isoformat(),
            }
        if not self.available:
            return {
                "available": False,
                "reason": self.disabled_reason or "unavailable",
                "containers": [],
                "collected_at": _utc_now().isoformat(),
            }

        containers = self._list_containers()
        stats = self._stats_map()
        merged: list[dict[str, Any]] = []
        for item in containers:
            cid = item.get("id") or ""
            short = cid[:12]
            stat = stats.get(cid) or stats.get(short) or {}
            merged.append({**item, **stat})

        return {
            "available": True,
            "reason": None,
            "containers": merged,
            "collected_at": _utc_now().isoformat(),
        }

    def _run(self, args: list[str]) -> Optional[subprocess.CompletedProcess[str]]:
        try:
            return subprocess.run(
                [self.docker_bin, *args],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.warning("Docker command failed: %s (%s)", args[:2], exc)
            self._available = False
            self._disabled_reason = f"docker_command_failed:{exc.__class__.__name__}"
            return None

    def _list_containers(self) -> list[dict[str, Any]]:
        proc = self._run(
            [
                "ps",
                "-a",
                "--no-trunc",
                "--format",
                "{{json .}}",
            ]
        )
        if proc is None or proc.returncode != 0:
            return []

        containers: list[dict[str, Any]] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            cid = raw.get("ID") or raw.get("Id") or ""
            inspect = self._inspect_safe(cid) if cid else {}
            state = raw.get("State") or inspect.get("state")
            health = inspect.get("health") or raw.get("Status")
            containers.append(
                {
                    "id": cid,
                    "name": (raw.get("Names") or inspect.get("name") or "").lstrip("/"),
                    "image": raw.get("Image"),
                    "state": state,
                    "status": raw.get("Status"),
                    "health": health,
                    "restart_count": inspect.get("restart_count"),
                    "uptime_seconds": inspect.get("uptime_seconds"),
                    "started_at": inspect.get("started_at"),
                }
            )
        return containers

    def _inspect_safe(self, container_id: str) -> dict[str, Any]:
        """Inspect only state/health/restart — never Config.Env or mounts secrets."""

        proc = self._run(
            [
                "inspect",
                "--format",
                "{{json .}}",
                container_id,
            ]
        )
        if proc is None or proc.returncode != 0:
            return {}
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {}

        state = data.get("State") or {}
        health = (state.get("Health") or {}).get("Status")
        started = state.get("StartedAt")
        uptime = None
        if started and state.get("Running"):
            try:
                # Docker timestamps often like 2024-01-01T00:00:00.123456789Z
                cleaned = started.replace("Z", "+00:00")
                if "." in cleaned:
                    head, rest = cleaned.split(".", 1)
                    frac = "".join(ch for ch in rest if ch.isdigit())[:6]
                    tz = rest[len("".join(ch for ch in rest if ch.isdigit())) :]
                    cleaned = f"{head}.{frac}{tz}"
                started_dt = datetime.fromisoformat(cleaned)
                if started_dt.tzinfo is None:
                    started_dt = started_dt.replace(tzinfo=timezone.utc)
                uptime = max(0.0, (_utc_now() - started_dt).total_seconds())
            except ValueError:
                uptime = None

        name = ""
        names = data.get("Name")
        if isinstance(names, str):
            name = names.lstrip("/")

        return {
            "name": name,
            "state": state.get("Status"),
            "health": health,
            "restart_count": data.get("RestartCount"),
            "started_at": started,
            "uptime_seconds": uptime,
        }

    def _stats_map(self) -> dict[str, dict[str, Any]]:
        proc = self._run(
            [
                "stats",
                "--no-stream",
                "--format",
                "{{json .}}",
            ]
        )
        if proc is None or proc.returncode != 0:
            return {}
        result: dict[str, dict[str, Any]] = {}
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            cid = raw.get("ID") or raw.get("Container") or ""
            cpu = self._parse_percent(raw.get("CPUPerc"))
            mem_usage, mem_limit = self._parse_mem(raw.get("MemUsage"))
            entry = {
                "cpu_percent": cpu,
                "memory_usage_mb": mem_usage,
                "memory_limit_mb": mem_limit,
            }
            if cid:
                result[cid] = entry
                result[cid[:12]] = entry
            name = raw.get("Name")
            if name:
                result[name] = entry
        return result

    @staticmethod
    def _parse_percent(value: Any) -> Optional[float]:
        if value is None:
            return None
        text = str(value).strip().rstrip("%")
        try:
            return float(text)
        except ValueError:
            return None

    @staticmethod
    def _parse_mem(value: Any) -> tuple[Optional[float], Optional[float]]:
        if not value or not isinstance(value, str) or "/" not in value:
            return None, None

        def to_mb(part: str) -> Optional[float]:
            part = part.strip()
            units = {
                "B": 1 / (1024 * 1024),
                "KiB": 1 / 1024,
                "KB": 1 / 1000,
                "MiB": 1,
                "MB": 1,
                "GiB": 1024,
                "GB": 1000,
                "TiB": 1024 * 1024,
                "TB": 1000 * 1000,
            }
            for suffix, mult in units.items():
                if part.endswith(suffix):
                    try:
                        return float(part[: -len(suffix)].strip()) * mult
                    except ValueError:
                        return None
            try:
                return float(part)
            except ValueError:
                return None

        left, right = value.split("/", 1)
        return to_mb(left), to_mb(right)
