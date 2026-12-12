"""Nginx access/error log discovery, rotation awareness, and light parsing."""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from services.logs.models import LogEntry, LogQuery, LogSource, Severity
from services.logs.paths import read_tail_lines, resolve_allowed_path

logger = logging.getLogger(__name__)

# Combined / common-ish: ... "METHOD path proto" status ...
_ACCESS_RE = re.compile(
    r'(?P<remote>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+)(?P<rest>[^"]*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)
_ERROR_LEVEL = re.compile(
    r"\[(?P<level>emerg|alert|crit|error|warn|notice|info|debug)\]",
    re.IGNORECASE,
)
_ERROR_TS = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})"
)

DEFAULT_ACCESS = ("/var/log/nginx/access.log",)
DEFAULT_ERROR = ("/var/log/nginx/error.log",)
DISCOVER_GLOBS = (
    "/var/log/nginx/access.log",
    "/var/log/nginx/access.log.1",
    "/var/log/nginx/error.log",
    "/var/log/nginx/error.log.1",
)


def _parse_access_time(text: str) -> Optional[str]:
    # 12/Dec/2026:15:04:05 +0000
    try:
        dt = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        return None


def _parse_error_time(text: str) -> Optional[str]:
    try:
        dt = datetime.strptime(text, "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except ValueError:
        return None


def _line_id(source_id: str, offset: int, line: str) -> str:
    digest = hashlib.sha1(
        f"{source_id}:{offset}:{line}".encode("utf-8", errors="replace")
    ).hexdigest()[:16]
    return f"n:{source_id}:{offset}:{digest}"


class NginxLogProvider:
    """Discover and parse nginx access/error logs from configured paths only."""

    provider_id = "nginx"

    def __init__(
        self,
        *,
        enabled: bool = True,
        access_paths: Optional[list[str]] = None,
        error_paths: Optional[list[str]] = None,
        discover: bool = True,
        allow_roots: Optional[list[str]] = None,
        max_lines: int = 500,
        max_bytes: int = 2_000_000,
    ) -> None:
        self.enabled = enabled
        self.access_paths = list(access_paths if access_paths is not None else DEFAULT_ACCESS)
        self.error_paths = list(error_paths if error_paths is not None else DEFAULT_ERROR)
        self.discover = discover
        self.allow_roots = [Path(p) for p in (allow_roots or ["/var/log/nginx"])]
        self.max_lines = max_lines
        self.max_bytes = max_bytes

    def discover_sources(self) -> list[LogSource]:
        if not self.enabled:
            return [
                LogSource(
                    id="nginx-access",
                    name="Nginx access",
                    category="nginx",
                    provider=self.provider_id,
                    available=False,
                    reason="disabled",
                ),
                LogSource(
                    id="nginx-error",
                    name="Nginx error",
                    category="nginx",
                    provider=self.provider_id,
                    available=False,
                    reason="disabled",
                ),
            ]

        candidates: list[tuple[str, str, str]] = []
        for path in self.access_paths:
            candidates.append(("nginx-access", "Nginx access", path))
        for path in self.error_paths:
            candidates.append(("nginx-error", "Nginx error", path))

        if self.discover:
            for pattern in DISCOVER_GLOBS:
                # Only exact known rotated names — no user-controlled globs.
                if pattern not in {c[2] for c in candidates}:
                    kind = "access" if "access" in pattern else "error"
                    suffix = ".1" if pattern.endswith(".1") else ""
                    source_id = f"nginx-{kind}{'-rotated' if suffix else ''}"
                    name = f"Nginx {kind}{(' (rotated)' if suffix else '')}"
                    candidates.append((source_id, name, pattern))

        seen: set[str] = set()
        sources: list[LogSource] = []
        for source_id, name, path_raw in candidates:
            if source_id in seen:
                continue
            seen.add(source_id)
            path = resolve_allowed_path(path_raw, allow_roots=self.allow_roots or None)
            available = False
            reason: Optional[str] = None
            if path is None:
                reason = "path_rejected"
            elif not path.exists():
                reason = "missing"
            elif not path.is_file():
                reason = "not_a_file"
            else:
                try:
                    with path.open("rb"):
                        available = True
                except OSError:
                    reason = "unreadable"
            kind = "error" if "error" in source_id else "access"
            sources.append(
                LogSource(
                    id=source_id,
                    name=name,
                    category="nginx",
                    provider=self.provider_id,
                    available=available,
                    reason=reason,
                    labels={"path": path_raw, "kind": kind},
                )
            )
        return sources

    def fetch(self, source: LogSource, query: LogQuery) -> list[LogEntry]:
        return self._read(source, limit=min(query.limit, self.max_lines), cursor=query.cursor)

    def fetch_since(
        self,
        source: LogSource,
        *,
        after_cursor: Optional[str],
        limit: int,
        timeout_seconds: float,
    ) -> list[LogEntry]:
        _ = timeout_seconds
        return self._read(
            source,
            limit=min(limit, self.max_lines),
            cursor=after_cursor,
            newer_only=True,
        )

    def _read(
        self,
        source: LogSource,
        *,
        limit: int,
        cursor: Optional[str],
        newer_only: bool = False,
    ) -> list[LogEntry]:
        if not source.available:
            return []
        path_raw = (source.labels or {}).get("path")
        if not path_raw:
            return []
        path = resolve_allowed_path(path_raw, allow_roots=self.allow_roots or None)
        if path is None or not path.is_file():
            return []
        try:
            mtime = path.stat().st_mtime
        except OSError:
            return []
        lines = read_tail_lines(path, max_lines=max(limit * 2, limit), max_bytes=self.max_bytes)
        after_offset = -1
        if cursor and cursor.startswith(f"n:{source.id}:"):
            parts = cursor.split(":")
            if len(parts) >= 3:
                try:
                    after_offset = int(parts[2])
                except ValueError:
                    after_offset = -1

        kind = (source.labels or {}).get("kind") or "access"
        entries: list[LogEntry] = []
        for idx, line in enumerate(lines):
            if newer_only and after_offset >= 0 and idx <= after_offset:
                continue
            if not newer_only and after_offset >= 0 and idx >= after_offset:
                continue
            entry = self._parse_line(source, kind, idx, line, mtime)
            entries.append(entry)
        entries.reverse()
        return entries[:limit]

    def _parse_line(
        self,
        source: LogSource,
        kind: str,
        offset: int,
        line: str,
        mtime: float,
    ) -> LogEntry:
        meta: dict[str, Any] = {"path": (source.labels or {}).get("path"), "offset": offset}
        severity = Severity.INFO.value
        ts = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
        message = line

        if kind == "access":
            match = _ACCESS_RE.search(line)
            if match:
                parsed_ts = _parse_access_time(match.group("time"))
                if parsed_ts:
                    ts = parsed_ts
                status = int(match.group("status"))
                meta.update(
                    {
                        "remote": match.group("remote"),
                        "method": match.group("method"),
                        "path": match.group("path"),
                        "status": status,
                        "size": match.group("size"),
                    }
                )
                if status >= 500:
                    severity = Severity.ERROR.value
                elif status >= 400:
                    severity = Severity.WARNING.value
                else:
                    severity = Severity.INFO.value
        else:
            ts_match = _ERROR_TS.match(line)
            if ts_match:
                parsed = _parse_error_time(ts_match.group("ts"))
                if parsed:
                    ts = parsed
            level_match = _ERROR_LEVEL.search(line)
            if level_match:
                severity = Severity.parse(level_match.group("level")).value
            else:
                severity = Severity.ERROR.value

        return LogEntry(
            id=_line_id(source.id, offset, line),
            timestamp=ts,
            source_id=source.id,
            source_name=source.name,
            category="nginx",
            severity=severity,
            message=message,
            app="nginx",
            pid=None,
            metadata=meta,
        )
