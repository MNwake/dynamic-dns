"""systemd journal provider via journalctl JSON (cursors, no shell)."""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Optional

from services.logs.models import LogEntry, LogQuery, LogSource, Severity
from services.logs.paths import sanitize_filter_token
from services.logs.protocol import ProviderError

logger = logging.getLogger(__name__)


def _utc_iso_from_journal(realtime: Any) -> str:
    """Convert journal __REALTIME_TIMESTAMP (µs) to UTC ISO-8601."""

    try:
        micros = int(realtime)
        seconds = micros / 1_000_000.0
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return datetime.now(timezone.utc).isoformat()


def _priority_to_severity(priority: Any) -> str:
    return Severity.parse(priority).value


class JournalLogProvider:
    """Read unit/system journals with journalctl --output=json."""

    provider_id = "journal"

    def __init__(
        self,
        *,
        enabled: bool = True,
        units: Optional[list[str]] = None,
        include_syslog: bool = True,
        include_kernel: bool = False,
        journalctl_bin: str = "journalctl",
        max_lines: int = 500,
        timeout_seconds: float = 5.0,
    ) -> None:
        self.enabled = enabled
        self.units = list(units or [])
        self.include_syslog = include_syslog
        self.include_kernel = include_kernel
        self.journalctl_bin = journalctl_bin
        self.max_lines = max_lines
        self.timeout_seconds = timeout_seconds
        self._available: Optional[bool] = None
        self._reason: Optional[str] = None

    def _probe(self) -> bool:
        if not self.enabled:
            self._reason = "disabled"
            return False
        path = shutil.which(self.journalctl_bin)
        if not path:
            self._reason = "journalctl_not_found"
            return False
        try:
            proc = subprocess.run(
                [self.journalctl_bin, "--version"],
                capture_output=True,
                text=True,
                timeout=min(self.timeout_seconds, 3.0),
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._reason = f"probe_failed:{exc.__class__.__name__}"
            return False
        if proc.returncode != 0:
            self._reason = "journalctl_error"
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
        reason = self._reason
        if self.include_syslog:
            sources.append(
                LogSource(
                    id="journal-syslog",
                    name="System journal",
                    category="journal",
                    provider=self.provider_id,
                    available=avail,
                    reason=None if avail else reason,
                    labels={"scope": "syslog"},
                )
            )
        if self.include_kernel:
            sources.append(
                LogSource(
                    id="journal-kernel",
                    name="Kernel journal",
                    category="journal",
                    provider=self.provider_id,
                    available=avail,
                    reason=None if avail else reason,
                    labels={"scope": "kernel"},
                )
            )
        for unit in self.units:
            token = sanitize_filter_token(unit)
            if not token:
                continue
            slug = token.replace(".", "-").replace("@", "-at-").lower()
            if not slug.startswith("journal-"):
                source_id = f"journal-{slug}"
            else:
                source_id = slug
            # Keep ids compact and valid.
            source_id = source_id[:64]
            sources.append(
                LogSource(
                    id=source_id,
                    name=f"Journal: {token}",
                    category="journal",
                    provider=self.provider_id,
                    available=avail,
                    reason=None if avail else reason,
                    labels={"unit": token},
                )
            )
        return sources

    def fetch(self, source: LogSource, query: LogQuery) -> list[LogEntry]:
        if not source.available:
            return []
        limit = min(max(query.limit, 1), self.max_lines)
        timeout = min(query.timeout_seconds, self.timeout_seconds * 2)
        args = self._build_args(source, query, limit=limit)
        return self._run_journalctl(source, args, timeout=timeout, limit=limit)

    def fetch_since(
        self,
        source: LogSource,
        *,
        after_cursor: Optional[str],
        limit: int,
        timeout_seconds: float,
    ) -> list[LogEntry]:
        if not source.available:
            return []
        limit = min(max(limit, 1), self.max_lines)
        query = LogQuery(cursor=after_cursor, limit=limit, timeout_seconds=timeout_seconds)
        args = self._build_args(source, query, limit=limit, follow_cursor=True)
        return self._run_journalctl(source, args, timeout=timeout_seconds, limit=limit)

    def _build_args(
        self,
        source: LogSource,
        query: LogQuery,
        *,
        limit: int,
        follow_cursor: bool = False,
    ) -> list[str]:
        args = [
            self.journalctl_bin,
            "--output=json",
            "--no-pager",
            f"--lines={limit}",
        ]
        scope = (source.labels or {}).get("scope")
        unit = (source.labels or {}).get("unit")
        if unit:
            safe_unit = sanitize_filter_token(unit)
            if not safe_unit:
                raise ProviderError("invalid journal unit filter")
            args.append(f"--unit={safe_unit}")
        elif scope == "kernel":
            args.append("--dmesg")
        # syslog scope: no extra filter (user journal / system depending on perms)

        # journalctl accepts ISO-8601; only pass values already validated by the API.
        if query.since and "\x00" not in query.since and len(query.since) < 64:
            args.append(f"--since={query.since}")
        if query.until and "\x00" not in query.until and len(query.until) < 64:
            args.append(f"--until={query.until}")

        cursor = query.cursor
        if cursor and cursor.startswith("j:"):
            # Format: j:<cursor>
            raw = cursor[2:]
            if raw and "\x00" not in raw and len(raw) < 512 and ";" not in raw:
                if follow_cursor:
                    args.append(f"--after-cursor={raw}")
                else:
                    # Page older/equal: use cursor as end marker when paging backward
                    args.append(f"--cursor={raw}")
                    args.append("--output=json")
        return args

    def _run_journalctl(
        self,
        source: LogSource,
        args: list[str],
        *,
        timeout: float,
        limit: int,
    ) -> list[LogEntry]:
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ProviderError("journalctl timeout", details={"args_bin": args[0]}) from exc
        except OSError as exc:
            raise ProviderError(f"journalctl failed: {exc}") from exc

        if proc.returncode not in (0, 1):
            # 1 can mean no entries
            err = (proc.stderr or "").strip()[:200]
            if "permission" in err.lower() or "access" in err.lower():
                raise ProviderError(
                    "journal permission denied",
                    details={"hint": "add user to systemd-journal or adm group"},
                )
            raise ProviderError(
                "journalctl error",
                details={"returncode": proc.returncode, "stderr": err},
            )

        entries: list[LogEntry] = []
        for line in (proc.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(payload, dict):
                continue
            entry = self._to_entry(source, payload)
            if entry is not None:
                entries.append(entry)
            if len(entries) >= limit:
                break
        return entries

    def _to_entry(self, source: LogSource, payload: dict[str, Any]) -> Optional[LogEntry]:
        cursor = payload.get("__CURSOR") or payload.get("CURSOR")
        if not cursor:
            # Synthetic id from timestamp + message hash fragment
            ts = payload.get("__REALTIME_TIMESTAMP") or "0"
            cursor = f"{ts}:{payload.get('MESSAGE', '')[:32]}"
        message = payload.get("MESSAGE")
        if message is None:
            message = payload.get("message") or ""
        if isinstance(message, list):
            message = " ".join(str(part) for part in message)
        message = str(message)

        unit = payload.get("_SYSTEMD_UNIT") or payload.get("SYSLOG_IDENTIFIER")
        pid_raw = payload.get("_PID") or payload.get("SYSLOG_PID")
        pid: Optional[int]
        try:
            pid = int(pid_raw) if pid_raw is not None else None
        except (TypeError, ValueError):
            pid = None

        meta = {
            "priority": payload.get("PRIORITY"),
            "syslog_identifier": payload.get("SYSLOG_IDENTIFIER"),
            "unit": payload.get("_SYSTEMD_UNIT"),
            "hostname": payload.get("_HOSTNAME"),
            "transport": payload.get("_TRANSPORT"),
        }
        return LogEntry(
            id=f"j:{cursor}",
            timestamp=_utc_iso_from_journal(payload.get("__REALTIME_TIMESTAMP")),
            source_id=source.id,
            source_name=source.name,
            category=source.category,
            severity=_priority_to_severity(payload.get("PRIORITY")),
            message=message,
            app=str(unit) if unit else source.labels.get("unit"),
            pid=pid,
            metadata={k: v for k, v in meta.items() if v is not None},
        )
