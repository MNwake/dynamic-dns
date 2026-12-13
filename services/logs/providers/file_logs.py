"""Configured app / system / database / Let's Encrypt file log provider."""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from services.logs.models import LogEntry, LogQuery, LogSource, Severity
from services.logs.paths import is_valid_source_id, read_tail_lines, resolve_allowed_path

logger = logging.getLogger(__name__)

_SEVERITY_LINE = re.compile(
    r"\b(ERROR|ERR|WARN(?:ING)?|INFO|DEBUG|CRITICAL|CRIT|NOTICE|FATAL|EMERG)\b",
    re.IGNORECASE,
)
_TS_PREFIX = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)


def _guess_severity(line: str) -> str:
    match = _SEVERITY_LINE.search(line)
    if not match:
        return Severity.UNKNOWN.value
    return Severity.parse(match.group(1)).value


def _guess_timestamp(line: str, fallback_mtime: float) -> str:
    match = _TS_PREFIX.match(line)
    if match:
        text = match.group(1).replace(" ", "T", 1)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            pass
    return datetime.fromtimestamp(fallback_mtime, tz=timezone.utc).isoformat()


def _line_id(source_id: str, offset: int, line: str) -> str:
    digest = hashlib.sha1(f"{source_id}:{offset}:{line}".encode("utf-8", errors="replace")).hexdigest()[
        :16
    ]
    return f"f:{source_id}:{offset}:{digest}"


class FileLogProvider:
    """Tail configured absolute log files (never from request path params)."""

    provider_id = "file"

    def __init__(
        self,
        *,
        files: Optional[list[dict[str, Any]]] = None,
        allow_roots: Optional[list[str]] = None,
        max_lines: int = 500,
        max_bytes: int = 2_000_000,
    ) -> None:
        self.files = list(files or [])
        self.allow_roots = [Path(p) for p in (allow_roots or [])]
        self.max_lines = max_lines
        self.max_bytes = max_bytes

    def discover_sources(self) -> list[LogSource]:
        sources: list[LogSource] = []
        for item in self.files:
            if not isinstance(item, dict):
                continue
            source_id = str(item.get("id") or "").strip().lower()
            path_raw = str(item.get("path") or "").strip()
            if not is_valid_source_id(source_id) or not path_raw:
                logger.debug("Skipping invalid file log config: %s", item)
                continue
            category = str(item.get("category") or "other").strip().lower() or "other"
            name = str(item.get("name") or source_id)
            path = resolve_allowed_path(
                path_raw,
                allow_roots=self.allow_roots or None,
            )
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
            labels = {"path": path_raw}
            app = item.get("app")
            if app:
                labels["app"] = str(app)
            sources.append(
                LogSource(
                    id=source_id,
                    name=name,
                    category=category,
                    provider=self.provider_id,
                    available=available,
                    reason=reason,
                    labels=labels,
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
        # File provider: return newest lines; cursor filters to newer offsets when present.
        _ = timeout_seconds
        return self._read(source, limit=min(limit, self.max_lines), cursor=after_cursor, newer_only=True)

    def _resolved_path(self, source: LogSource) -> Optional[Path]:
        path_raw = (source.labels or {}).get("path")
        if not path_raw:
            return None
        return resolve_allowed_path(path_raw, allow_roots=self.allow_roots or None)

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
        path = self._resolved_path(source)
        if path is None or not path.is_file():
            return []
        try:
            mtime = path.stat().st_mtime
        except OSError:
            return []
        lines = read_tail_lines(path, max_lines=max(limit * 2, limit), max_bytes=self.max_bytes)
        # Approximate offsets from end
        start_offset = max(0, 0)  # logical index in this window
        entries: list[LogEntry] = []
        after_offset = -1
        if cursor and cursor.startswith(f"f:{source.id}:"):
            parts = cursor.split(":")
            if len(parts) >= 3:
                try:
                    after_offset = int(parts[2])
                except ValueError:
                    after_offset = -1

        for idx, line in enumerate(lines):
            offset = start_offset + idx
            if newer_only and after_offset >= 0 and offset <= after_offset:
                continue
            if not newer_only and after_offset >= 0 and offset >= after_offset:
                # cursor means "page before this offset" for backward pagination
                continue
            entries.append(
                LogEntry(
                    id=_line_id(source.id, offset, line),
                    timestamp=_guess_timestamp(line, mtime),
                    source_id=source.id,
                    source_name=source.name,
                    category=source.category,
                    severity=_guess_severity(line),
                    message=line,
                    app=(source.labels or {}).get("app"),
                    pid=None,
                    metadata={"path": (source.labels or {}).get("path"), "offset": offset},
                )
            )
        # Newest last in file → return newest-first for API consistency with journal
        entries.reverse()
        return entries[:limit]
