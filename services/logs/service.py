"""LogService: discovery, query, summary, SSE poll — failures never raise to callers."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from services.logs.models import LogEntry, LogQuery, LogSource, Severity
from services.logs.paths import is_valid_source_id
from services.logs.protocol import LogProvider, ProviderError
from services.logs.providers.docker_logs import DockerLogProvider
from services.logs.providers.file_logs import FileLogProvider
from services.logs.providers.journal import JournalLogProvider
from services.logs.providers.nginx_logs import NginxLogProvider
from services.logs.redaction import redact_metadata, redact_text

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class LogService:
    """Central on-demand log retrieval. Does not write raw logs to SQLite."""

    def __init__(
        self,
        *,
        settings: Optional[dict[str, Any]] = None,
        providers: Optional[list[LogProvider]] = None,
        redaction_enabled: bool = True,
        default_limit: int = 100,
        max_limit: int = 500,
        query_timeout_seconds: float = 5.0,
    ) -> None:
        self.redaction_enabled = redaction_enabled
        self.default_limit = default_limit
        self.max_limit = max_limit
        self.query_timeout_seconds = query_timeout_seconds
        self._settings = settings or {}
        self._providers: list[LogProvider] = providers or []
        self._source_cache: list[LogSource] = []
        self._source_cache_at: float = 0.0
        self._source_cache_ttl = float(self._settings.get("discovery_cache_seconds", 5))
        if not self._providers:
            self._providers = self._build_providers(self._settings)

    @classmethod
    def from_logging_prefs(cls, prefs: Any) -> "LogService":
        """Build from MonitoringSettings.logging (LoggingPrefs dataclass)."""

        settings = {
            "enabled": getattr(prefs, "enabled", True),
            "default_limit": getattr(prefs, "default_limit", 100),
            "max_limit": getattr(prefs, "max_limit", 500),
            "query_timeout_seconds": getattr(prefs, "query_timeout_seconds", 5.0),
            "redaction_enabled": getattr(prefs, "redaction_enabled", True),
            "discovery_cache_seconds": getattr(prefs, "discovery_cache_seconds", 5),
            "allow_roots": list(getattr(prefs, "allow_roots", []) or []),
            "journal": {
                "enabled": getattr(prefs.journal, "enabled", True),
                "units": list(getattr(prefs.journal, "units", []) or []),
                "include_syslog": getattr(prefs.journal, "include_syslog", True),
                "include_kernel": getattr(prefs.journal, "include_kernel", False),
                "max_lines": getattr(prefs.journal, "max_lines", 500),
            },
            "docker": {
                "enabled": getattr(prefs.docker, "enabled", False),
                "containers": list(getattr(prefs.docker, "containers", []) or []),
                "max_lines": getattr(prefs.docker, "max_lines", 200),
            },
            "nginx": {
                "enabled": getattr(prefs.nginx, "enabled", True),
                "access_paths": list(getattr(prefs.nginx, "access_paths", []) or []),
                "error_paths": list(getattr(prefs.nginx, "error_paths", []) or []),
                "discover": getattr(prefs.nginx, "discover", True),
                "max_lines": getattr(prefs.nginx, "max_lines", 500),
            },
            "files": list(getattr(prefs, "files", []) or []),
        }
        return cls(
            settings=settings,
            redaction_enabled=settings["redaction_enabled"],
            default_limit=settings["default_limit"],
            max_limit=settings["max_limit"],
            query_timeout_seconds=float(settings["query_timeout_seconds"]),
        )

    def _build_providers(self, settings: dict[str, Any]) -> list[LogProvider]:
        if not settings.get("enabled", True):
            return []
        allow_roots = settings.get("allow_roots") or [
            "/var/log",
            "/opt",
            "/home",
            "/srv",
        ]
        journal_cfg = settings.get("journal") or {}
        docker_cfg = settings.get("docker") or {}
        nginx_cfg = settings.get("nginx") or {}
        files = settings.get("files") or []

        providers: list[LogProvider] = [
            JournalLogProvider(
                enabled=bool(journal_cfg.get("enabled", True)),
                units=list(journal_cfg.get("units") or []),
                include_syslog=bool(journal_cfg.get("include_syslog", True)),
                include_kernel=bool(journal_cfg.get("include_kernel", False)),
                max_lines=int(journal_cfg.get("max_lines", 500)),
                timeout_seconds=self.query_timeout_seconds,
            ),
            NginxLogProvider(
                enabled=bool(nginx_cfg.get("enabled", True)),
                access_paths=list(nginx_cfg.get("access_paths") or []) or None,
                error_paths=list(nginx_cfg.get("error_paths") or []) or None,
                discover=bool(nginx_cfg.get("discover", True)),
                # Prefer configured allow_roots (Pi-friendly + test fixtures);
                # include /var/log by default for production nginx paths.
                allow_roots=list(allow_roots) or ["/var/log/nginx", "/var/log"],
                max_lines=int(nginx_cfg.get("max_lines", 500)),
            ),
            FileLogProvider(
                files=list(files),
                allow_roots=list(allow_roots),
                max_lines=self.max_limit,
            ),
            DockerLogProvider(
                enabled=bool(docker_cfg.get("enabled", False)),
                containers=list(docker_cfg.get("containers") or []),
                max_lines=int(docker_cfg.get("max_lines", 200)),
                timeout_seconds=self.query_timeout_seconds,
            ),
        ]
        return providers

    def reload_settings(self, prefs: Any) -> None:
        """Hot-reload logging prefs (monitoring.json change)."""

        try:
            rebuilt = LogService.from_logging_prefs(prefs)
            self.redaction_enabled = rebuilt.redaction_enabled
            self.default_limit = rebuilt.default_limit
            self.max_limit = rebuilt.max_limit
            self.query_timeout_seconds = rebuilt.query_timeout_seconds
            self._settings = rebuilt._settings
            self._providers = rebuilt._providers
            self._source_cache = []
            self._source_cache_at = 0.0
        except Exception:  # noqa: BLE001
            logger.exception("Log settings reload failed; keeping previous providers")

    def list_sources(self, *, force: bool = False) -> list[LogSource]:
        now = time.monotonic()
        if (
            not force
            and self._source_cache
            and (now - self._source_cache_at) < self._source_cache_ttl
        ):
            return list(self._source_cache)
        sources: list[LogSource] = []
        for provider in self._providers:
            try:
                sources.extend(provider.discover_sources())
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Log provider %s discovery failed: %s",
                    getattr(provider, "provider_id", "?"),
                    exc,
                )
        # Deduplicate by id (first wins)
        by_id: dict[str, LogSource] = {}
        for source in sources:
            if source.id not in by_id:
                by_id[source.id] = source
        self._source_cache = list(by_id.values())
        self._source_cache_at = now
        return list(self._source_cache)

    def get_source(self, source_id: str) -> Optional[LogSource]:
        if not is_valid_source_id(source_id):
            return None
        for source in self.list_sources():
            if source.id == source_id:
                return source
        return None

    def clamp_limit(self, limit: Optional[int]) -> int:
        if limit is None or limit <= 0:
            return self.default_limit
        return min(int(limit), self.max_limit)

    def query(self, query: LogQuery) -> dict[str, Any]:
        """Fetch logs from validated sources only. Never raises."""

        started = time.monotonic()
        limit = self.clamp_limit(query.limit)
        query.limit = limit
        query.timeout_seconds = min(
            query.timeout_seconds or self.query_timeout_seconds,
            self.query_timeout_seconds * 2,
        )

        sources = self.list_sources()
        selected = self._select_sources(sources, query)
        errors: list[dict[str, str]] = []
        entries: list[LogEntry] = []

        per_source_limit = limit
        for source in selected:
            if time.monotonic() - started > query.timeout_seconds:
                errors.append({"source_id": source.id, "error": "query_timeout"})
                break
            provider = self._provider_for(source)
            if provider is None:
                errors.append({"source_id": source.id, "error": "provider_missing"})
                continue
            try:
                remaining = max(1, query.timeout_seconds - (time.monotonic() - started))
                source_query = LogQuery(
                    source_ids=[source.id],
                    categories=query.categories,
                    severities=query.severities,
                    apps=query.apps,
                    search=query.search,
                    since=query.since,
                    until=query.until,
                    cursor=query.cursor if query.source_ids and len(query.source_ids) == 1 else None,
                    limit=per_source_limit,
                    timeout_seconds=remaining,
                )
                batch = provider.fetch(source, source_query)
                entries.extend(batch)
            except ProviderError as exc:
                logger.info("Log provider error for %s: %s", source.id, exc)
                errors.append({"source_id": source.id, "error": str(exc)})
            except Exception as exc:  # noqa: BLE001
                logger.warning("Log fetch failed for %s: %s", source.id, exc)
                errors.append({"source_id": source.id, "error": "fetch_failed"})

        filtered = self._filter_entries(entries, query)
        filtered.sort(key=lambda e: e.timestamp or "", reverse=True)
        page = filtered[:limit]
        next_cursor = page[-1].id if page else None
        return {
            "count": len(page),
            "limit": limit,
            "next_cursor": next_cursor,
            "generated_at": _utc_now().isoformat(),
            "sources": [s.id for s in selected],
            "errors": errors,
            "items": [self._serialize_entry(e) for e in page],
        }

    def summary(
        self,
        *,
        since: Optional[str] = None,
        until: Optional[str] = None,
        source_ids: Optional[list[str]] = None,
        limit: int = 200,
    ) -> dict[str, Any]:
        """Bounded severity/source counts from a recent query window (on-demand)."""

        end = until or _utc_now().isoformat()
        start = since or (_utc_now() - timedelta(hours=1)).isoformat()
        result = self.query(
            LogQuery(
                source_ids=source_ids,
                since=start,
                until=end,
                limit=self.clamp_limit(limit),
                timeout_seconds=self.query_timeout_seconds,
            )
        )
        by_severity: dict[str, int] = {}
        by_source: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for item in result["items"]:
            sev = item.get("severity") or Severity.UNKNOWN.value
            by_severity[sev] = by_severity.get(sev, 0) + 1
            sid = item.get("source_id") or "unknown"
            by_source[sid] = by_source.get(sid, 0) + 1
            cat = item.get("category") or "other"
            by_category[cat] = by_category.get(cat, 0) + 1
        return {
            "generated_at": _utc_now().isoformat(),
            "since": start,
            "until": end,
            "sampled_count": result["count"],
            "by_severity": by_severity,
            "by_source": by_source,
            "by_category": by_category,
            "errors": result.get("errors") or [],
            "note": (
                "Summary is computed from an on-demand sample (not a stored index). "
                "sampled_count may be less than total matching lines."
            ),
        }

    def poll_stream(
        self,
        *,
        source_ids: Optional[list[str]],
        after_cursors: dict[str, str],
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Incremental entries for SSE; failures yield empty list for that source."""

        query = LogQuery(source_ids=source_ids, limit=self.clamp_limit(limit))
        sources = self._select_sources(self.list_sources(), query)
        items: list[LogEntry] = []
        for source in sources:
            provider = self._provider_for(source)
            if provider is None or not source.available:
                continue
            cursor = after_cursors.get(source.id)
            try:
                batch = provider.fetch_since(
                    source,
                    after_cursor=cursor,
                    limit=self.clamp_limit(limit),
                    timeout_seconds=self.query_timeout_seconds,
                )
                items.extend(batch)
            except Exception as exc:  # noqa: BLE001
                logger.debug("SSE log poll failed for %s: %s", source.id, exc)
        items.sort(key=lambda e: e.timestamp or "", reverse=False)
        return [self._serialize_entry(e) for e in items[-self.clamp_limit(limit) :]]

    def _select_sources(
        self, sources: list[LogSource], query: LogQuery
    ) -> list[LogSource]:
        selected = sources
        if query.source_ids:
            wanted = {sid for sid in query.source_ids if is_valid_source_id(sid)}
            # Reject unknown ids silently for listing; API layer may 400
            selected = [s for s in selected if s.id in wanted]
        if query.categories:
            cats = {c.strip().lower() for c in query.categories if c}
            selected = [s for s in selected if s.category.lower() in cats]
        return selected

    def _provider_for(self, source: LogSource) -> Optional[LogProvider]:
        for provider in self._providers:
            if getattr(provider, "provider_id", None) == source.provider:
                return provider
        return None

    def _filter_entries(
        self, entries: list[LogEntry], query: LogQuery
    ) -> list[LogEntry]:
        result = entries
        if query.severities:
            wanted = {Severity.parse(s).value for s in query.severities}
            result = [e for e in result if e.severity in wanted]
        if query.apps:
            apps = {a.strip().lower() for a in query.apps if a}
            result = [
                e for e in result if (e.app or "").lower() in apps
            ]
        if query.search:
            needle = query.search.lower()
            if "\x00" not in needle and len(needle) <= 200:
                result = [e for e in result if needle in (e.message or "").lower()]
        if query.since:
            result = [e for e in result if (e.timestamp or "") >= query.since]
        if query.until:
            result = [e for e in result if (e.timestamp or "") <= query.until]
        return result

    def _serialize_entry(self, entry: LogEntry) -> dict[str, Any]:
        data = entry.to_dict()
        data["message"] = redact_text(
            data.get("message") or "", enabled=self.redaction_enabled
        )
        data["metadata"] = redact_metadata(
            data.get("metadata") or {}, enabled=self.redaction_enabled
        )
        return data

    def validate_source_ids(self, source_ids: list[str]) -> tuple[list[str], list[str]]:
        """Return (valid_known, invalid_or_unknown)."""

        known = {s.id for s in self.list_sources()}
        valid: list[str] = []
        invalid: list[str] = []
        for sid in source_ids:
            if not is_valid_source_id(sid) or sid not in known:
                invalid.append(sid)
            else:
                valid.append(sid)
        return valid, invalid
