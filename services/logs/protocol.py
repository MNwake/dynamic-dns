"""Abstract log provider protocol."""

from __future__ import annotations

from typing import Any, Optional, Protocol, runtime_checkable

from services.logs.models import LogEntry, LogQuery, LogSource


@runtime_checkable
class LogProvider(Protocol):
    """Provider retrieves logs on demand; never writes to SQLite."""

    @property
    def provider_id(self) -> str:
        """Stable provider key (journal, file, docker, nginx)."""

    def discover_sources(self) -> list[LogSource]:
        """Hot-discover available sources for this provider."""

    def fetch(
        self,
        source: LogSource,
        query: LogQuery,
    ) -> list[LogEntry]:
        """Fetch a bounded page of entries for one validated source."""

    def fetch_since(
        self,
        source: LogSource,
        *,
        after_cursor: Optional[str],
        limit: int,
        timeout_seconds: float,
    ) -> list[LogEntry]:
        """Incremental fetch for SSE (newer than cursor when possible)."""


class ProviderError(Exception):
    """Non-fatal provider failure (logged; never blocks DNS/health)."""

    def __init__(self, message: str, *, details: Optional[dict[str, Any]] = None):
        super().__init__(message)
        self.details = details or {}
