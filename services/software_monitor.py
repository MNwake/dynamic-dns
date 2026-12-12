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
        command_timeout: float = 15.0,
        runner: Optional[Callable[[list[str]], subprocess.CompletedProcess[str]]] = None,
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
        self.runner = runner or self._run

    def collect_versions(self) -> dict[str, Any]:
        if not self.enabled:
            return {"available": False, "reason": "disabled", "items": []}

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

        return {
            "available": True,
            "collected_at": _utc_now().isoformat(),
            "items": items,
        }

    def check_updates_available(self) -> dict[str, Any]:
        """Daily informational check — never apt-get upgrade/install."""

        if not self.enabled:
            return {"available": False, "reason": "disabled"}

        apt = shutil.which("apt-get")
        if not apt:
            return {
                "available": False,
                "reason": "apt_not_found",
                "updates_available": None,
                "count": None,
            }

        # Simulation against local apt cache only — never apt-get update/upgrade.
        proc = self.runner([apt, "-s", "upgrade"])
        if proc is None:
            return {
                "available": False,
                "reason": "apt_query_failed",
                "updates_available": None,
                "count": None,
            }

        text = (proc.stdout or "") + (proc.stderr or "")
        inst = [line for line in text.splitlines() if line.startswith("Inst ")]
        return {
            "available": True,
            "collected_at": _utc_now().isoformat(),
            "updates_available": len(inst) > 0,
            "count": len(inst),
            "sample": inst[:20],
            "auto_install": False,
            "note": (
                "Informational only using local apt cache; "
                "no packages were installed, upgraded, or fetched."
            ),
        }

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
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=self.command_timeout,
            check=False,
        )
