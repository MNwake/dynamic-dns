"""Optional Docker container logs via docker CLI (feature-flagged).

Never opens the Docker socket from Python. Only configured container names
are queried — no unrestricted log access.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Optional

from services.logs.models import LogEntry, LogQuery, LogSource, Severity
from services.logs.paths import sanitize_filter_token
from services.logs.protocol import ProviderError

logger = logging.getLogger(__name__)


class DockerLogProvider:
    provider_id = "docker"

    def __init__(
        self,
        *,
        enabled: bool = False,
        containers: Optional[list[str]] = None,
        docker_bin: str = "docker",
        max_lines: int = 200,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.enabled = enabled
        self.containers = list(containers or [])
        self.docker_bin = docker_bin
        self.max_lines = max_lines
        self.timeout_seconds = timeout_seconds
        self._available: Optional[bool] = None
        self._reason: Optional[str] = None

    def _probe(self) -> bool:
        if not self.enabled:
            self._reason = "disabled"
            return False
        if not self.containers:
            self._reason = "no_containers_configured"
            return False
        if not shutil.which(self.docker_bin):
            self._reason = "docker_cli_not_found"
            return False
        try:
            proc = subprocess.run(
                [self.docker_bin, "ps", "-a", "--format", "{{.Names}}"],
                capture_output=True,
                text=True,
                timeout=min(self.timeout_seconds, 3.0),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._reason = f"probe_failed:{exc.__class__.__name__}"
            return False
        if proc.returncode != 0:
            err = (proc.stderr or "").lower()
            if "permission" in err or "cannot connect" in err:
                self._reason = "docker_socket_unavailable_or_unsafe"
            else:
                self._reason = "docker_cli_error"
            return False
        self._reason = None
        return True

    @property
    def available(self) -> bool:
        if self._available is None:
            self._available = self._probe()
        return bool(self._available)

    def discover_sources(self) -> list[LogSource]:
        sources: list[LogSource] = []
        avail = self.available
        for name in self.containers:
            token = sanitize_filter_token(name)
            if not token:
                continue
            source_id = f"docker-{token.lower()}"[:64]
            sources.append(
                LogSource(
                    id=source_id,
                    name=f"Docker: {token}",
                    category="docker",
                    provider=self.provider_id,
                    available=avail,
                    reason=None if avail else self._reason,
                    labels={"container": token},
                )
            )
        if not sources and self.enabled:
            sources.append(
                LogSource(
                    id="docker",
                    name="Docker logs",
                    category="docker",
                    provider=self.provider_id,
                    available=False,
                    reason=self._reason or "no_containers_configured",
                )
            )
        return sources

    def fetch(self, source: LogSource, query: LogQuery) -> list[LogEntry]:
        if not source.available:
            return []
        limit = min(max(query.limit, 1), self.max_lines)
        return self._docker_logs(source, limit=limit, timeout=query.timeout_seconds)

    def fetch_since(
        self,
        source: LogSource,
        *,
        after_cursor: Optional[str],
        limit: int,
        timeout_seconds: float,
    ) -> list[LogEntry]:
        _ = after_cursor  # docker logs --since timestamps optional; poll newest
        if not source.available:
            return []
        return self._docker_logs(
            source,
            limit=min(max(limit, 1), self.max_lines),
            timeout=timeout_seconds,
        )

    def _docker_logs(
        self,
        source: LogSource,
        *,
        limit: int,
        timeout: float,
    ) -> list[LogEntry]:
        container = sanitize_filter_token((source.labels or {}).get("container") or "")
        if not container:
            raise ProviderError("invalid docker container name")
        args = [
            self.docker_bin,
            "logs",
            "--timestamps",
            "--tail",
            str(limit),
            container,
        ]
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ProviderError("docker logs timeout") from exc
        except OSError as exc:
            raise ProviderError(f"docker logs failed: {exc}") from exc
        if proc.returncode != 0:
            raise ProviderError(
                "docker logs error",
                details={"stderr": (proc.stderr or "")[:200]},
            )

        # docker logs writes to stdout and stderr streams combined when captured
        combined = (proc.stdout or "") + (proc.stderr or "")
        entries: list[LogEntry] = []
        for idx, line in enumerate(combined.splitlines()):
            line = line.rstrip("\n")
            if not line:
                continue
            ts = datetime.now(timezone.utc).isoformat()
            message = line
            # timestamps format: 2026-12-12T20:00:00.000000000Z message
            if len(line) > 30 and line[4] == "-" and "T" in line[:30]:
                parts = line.split(" ", 1)
                if len(parts) == 2:
                    raw_ts, message = parts
                    try:
                        cleaned = raw_ts.replace("Z", "+00:00")
                        # trim nanoseconds to microseconds if needed
                        if "." in cleaned:
                            head, rest = cleaned.split(".", 1)
                            frac = rest.split("+", 1)[0].split("-", 1)[0]
                            tz = ""
                            if "+" in rest:
                                tz = "+" + rest.split("+", 1)[1]
                            elif rest.count("-") > 0 and "T" in raw_ts:
                                # timezone negative — rare in Z form
                                pass
                            cleaned = f"{head}.{frac[:6]}{tz or '+00:00'}"
                        dt = datetime.fromisoformat(cleaned)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        ts = dt.astimezone(timezone.utc).isoformat()
                    except ValueError:
                        message = line
            entries.append(
                LogEntry(
                    id=f"d:{container}:{idx}:{hash(line) & 0xFFFFFFFF:x}",
                    timestamp=ts,
                    source_id=source.id,
                    source_name=source.name,
                    category="docker",
                    severity=Severity.INFO.value,
                    message=message,
                    app=container,
                    pid=None,
                    metadata={"container": container},
                )
            )
        entries.reverse()
        return entries[:limit]
