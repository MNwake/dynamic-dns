"""Software version inventory + read-only daily update availability check.

Never installs or upgrades packages. Uses allowlisted package-manager queries only.
"""

from __future__ import annotations

import logging
import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

_SAFE_PKG = re.compile(r"^[a-zA-Z0-9._+-]+$")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SoftwareMonitorService:
    def __init__(
        self,
        *,
        enabled: bool = True,
        packages: Optional[list[str]] = None,
        command_timeout: float = 60.0,
        runner: Optional[Callable[[list[str]], subprocess.CompletedProcess[str]]] = None,
        stale_after_seconds: float = 172800.0,
    ) -> None:
        self.enabled = enabled
        self.packages = packages or [
            "python3",
            "nginx",
            "docker.io",
            "docker-ce",
            "postgresql",
            "sqlite3",
        ]
        self.command_timeout = command_timeout
        self.stale_after_seconds = stale_after_seconds
        self.runner = runner or self._run
        self._last_versions: Optional[dict[str, Any]] = None
        self._last_updates: Optional[dict[str, Any]] = None
        self._versions_in_flight = False
        self._updates_in_flight = False

    def collect_versions(self) -> dict[str, Any]:
        if not self.enabled:
            return {"available": False, "reason": "disabled", "items": [], "stale": False}
        if self._versions_in_flight:
            return self._with_stale(self._last_versions, reason="in_flight")
        self._versions_in_flight = True
        try:
            return self._collect_versions_inner()
        finally:
            self._versions_in_flight = False

    def _with_stale(
        self, snapshot: Optional[dict[str, Any]], *, reason: str
    ) -> dict[str, Any]:
        if snapshot is None:
            return {
                "available": False,
                "reason": reason,
                "items": [],
                "stale": True,
                "timeout_seconds": self.command_timeout,
            }
        payload = dict(snapshot)
        payload["stale"] = True
        payload["stale_reason"] = reason
        payload["timeout_seconds"] = self.command_timeout
        return payload

    def _collect_versions_inner(self) -> dict[str, Any]:
        items: list[dict[str, Any]] = [
            {
                "name": "python",
                "version": platform.python_version(),
                "source": "runtime",
            },
            {
                "name": "platform",
                "version": platform.platform(),
                "source": "runtime",
            },
        ]
        # Key Python deps if importable
        for mod_name in ("psutil", "fastapi", "uvicorn", "dotenv"):
            try:
                mod = __import__(mod_name if mod_name != "dotenv" else "dotenv")
                ver = getattr(mod, "__version__", None)
                items.append(
                    {
                        "name": mod_name,
                        "version": ver,
                        "source": "python_package",
                        "available": ver is not None,
                    }
                )
            except Exception:  # noqa: BLE001
                items.append(
                    {
                        "name": mod_name,
                        "version": None,
                        "source": "python_package",
                        "available": False,
                    }
                )

        for pkg in self.packages:
            if not _SAFE_PKG.match(pkg):
                continue
            items.append(self._query_package(pkg))

        result = {
            "available": True,
            "collected_at": _utc_now().isoformat(),
            "items": items,
            "stale": False,
            "timeout_seconds": self.command_timeout,
        }
        self._last_versions = result
        return result

    def check_updates_available(self) -> dict[str, Any]:
        """Daily informational check — never apt-get upgrade/install."""

        if not self.enabled:
            return {"available": False, "reason": "disabled", "stale": False}
        if self._updates_in_flight:
            return self._with_stale(self._last_updates, reason="in_flight")
        self._updates_in_flight = True
        try:
            return self._check_updates_inner()
        except subprocess.TimeoutExpired:
            logger.warning(
                "Software update check timed out after %ss; keeping last snapshot",
                self.command_timeout,
            )
            return self._with_stale(self._last_updates, reason="timeout")
        except Exception as error:  # noqa: BLE001
            logger.warning("Software update check failed: %s", error)
            return self._with_stale(self._last_updates, reason="error")
        finally:
            self._updates_in_flight = False

    def _check_updates_inner(self) -> dict[str, Any]:
        apt = shutil.which("apt-get")
        if not apt:
            return {
                "available": False,
                "reason": "apt_not_found",
                "updates_available": None,
                "count": None,
                "stale": False,
                "timeout_seconds": self.command_timeout,
            }

        # Simulation against local apt cache only — never apt-get update/upgrade.
        # Independent of critical monitoring; configurable timeout (default 60s).
        try:
            proc = self.runner([apt, "-s", "upgrade"])
        except subprocess.TimeoutExpired:
            raise
        if proc is None:
            return self._with_stale(self._last_updates, reason="apt_query_failed")

        text = (proc.stdout or "") + (proc.stderr or "")
        inst = [line for line in text.splitlines() if line.startswith("Inst ")]
        result = {
            "available": True,
            "collected_at": _utc_now().isoformat(),
            "updates_available": len(inst) > 0,
            "count": len(inst),
            "sample": inst[:20],
            "auto_install": False,
            "stale": False,
            "stale_after_seconds": self.stale_after_seconds,
            "timeout_seconds": self.command_timeout,
            "note": (
                "Informational only using local apt cache; "
                "no packages were installed, upgraded, or fetched."
            ),
        }
        self._last_updates = result
        return result

    def _query_package(self, name: str) -> dict[str, Any]:
        dpkg = shutil.which("dpkg-query")
        if not dpkg:
            return {
                "name": name,
                "version": None,
                "source": "dpkg",
                "available": False,
                "reason": "dpkg_query_not_found",
            }
        proc = self.runner(
            [dpkg, "-W", "-f=${Package}\\t${Version}\\t${Status}\\n", name]
        )
        if proc is None or proc.returncode != 0:
            return {
                "name": name,
                "version": None,
                "source": "dpkg",
                "available": False,
            }
        line = (proc.stdout or "").strip().splitlines()
        if not line:
            return {
                "name": name,
                "version": None,
                "source": "dpkg",
                "available": False,
            }
        parts = line[0].split("\t")
        version = parts[1] if len(parts) > 1 else None
        status = parts[2] if len(parts) > 2 else None
        installed = bool(status and "installed" in status)
        return {
            "name": name,
            "version": version if installed else None,
            "status": status,
            "source": "dpkg",
            "available": installed,
        }

    def _run(self, command: list[str]) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.command_timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise
