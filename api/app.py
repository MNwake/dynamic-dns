"""Read-only FastAPI Infrastructure API."""

from __future__ import annotations

import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse

from api.log_stream import log_event_stream
from api.serializers import (
    certificate_dict,
    count_endpoint_health,
    endpoint_summary,
    health_check_dict,
    history_item_dict,
    incident_dict,
    notification_dict,
    parse_json_field,
    report_dict,
    row_to_dict,
    sanitize,
    service_dict,
    shared_infra_event_dict,
    systemd_incident_dict,
)
from api.sse import EventBroker, STALE_AFTER_SECONDS, event_stream
from services.logs import LogQuery, LogService
from services.monitoring_config import MonitoringConfigLoader, MonitoringSettings
from storage import SQLiteStorage

logger = logging.getLogger(__name__)

API_VERSION = "1.1.0"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: Optional[str], default: datetime) -> datetime:
    if not value:
        return default
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid datetime") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _clamp_limit(limit: int, *, default: int = 100, maximum: int = 500) -> int:
    if limit <= 0:
        return default
    return min(limit, maximum)


def create_app(
    storage: Optional[SQLiteStorage] = None,
    *,
    db_path: Optional[Path | str] = None,
    log_service: Optional[LogService] = None,
    monitoring_settings_path: Optional[Path | str] = None,
) -> FastAPI:
    broker = EventBroker()
    settings_path = None
    if monitoring_settings_path:
        settings_path = Path(monitoring_settings_path)
    elif os.getenv("MONITORING_SETTINGS_PATH"):
        settings_path = Path(os.getenv("MONITORING_SETTINGS_PATH", ""))

    monitoring_loader: Optional[MonitoringConfigLoader] = None
    if log_service is None:
        settings = MonitoringSettings()
        if settings_path and settings_path.is_file():
            try:
                monitoring_loader = MonitoringConfigLoader(str(settings_path))
                settings = monitoring_loader.load()
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Monitoring settings unavailable for logs (%s); using defaults",
                    exc,
                )
        log_service = LogService.from_logging_prefs(settings.logging)

    state: dict[str, Any] = {
        "storage": storage,
        "db_path": Path(db_path) if db_path else None,
        "broker": broker,
        "started_at": _utc_now().isoformat(),
        "owns_storage": storage is None,
        "log_service": log_service,
        "monitoring_loader": monitoring_loader,
        "monitoring_settings_path": settings_path,
    }

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # Startup: nothing required; storage opens lazily on first read.
        yield
        # Shutdown: end SSE subscribers, then close DB we opened.
        try:
            await broker.close_all()
        except Exception:  # noqa: BLE001
            logger.debug("SSE broker shutdown ignored an error", exc_info=True)
        store = state.get("storage")
        if store is not None and state.get("owns_storage"):
            try:
                store.close()
            except Exception:  # noqa: BLE001
                pass
            state["storage"] = None

    app = FastAPI(
        title="Infrastructure API",
        version=API_VERSION,
        description=(
            "Read-only infrastructure status API. Auth is expected at the "
            "reverse proxy (Nginx basic auth on the status host)."
        ),
        lifespan=lifespan,
    )
    app.state.infra = state

    def get_storage() -> SQLiteStorage:
        existing = state.get("storage")
        if existing is not None:
            return existing
        path = state.get("db_path")
        if path is None:
            raise HTTPException(status_code=503, detail="Storage unavailable")
        try:
            opened = SQLiteStorage(path, read_only=True)
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed opening read-only DB: %s", exc)
            raise HTTPException(status_code=503, detail="Storage unavailable") from exc
        state["storage"] = opened
        return opened

    def get_log_service() -> LogService:
        service: LogService = state["log_service"]
        loader: Optional[MonitoringConfigLoader] = state.get("monitoring_loader")
        if loader is not None:
            try:
                if loader.reload_if_changed():
                    service.reload_settings(loader.settings.logging)
            except Exception:  # noqa: BLE001
                logger.debug("Log config hot-reload ignored an error", exc_info=True)
        return service

    def _split_csv(raw: Optional[str]) -> Optional[list[str]]:
        if not raw:
            return None
        parts = [part.strip() for part in raw.split(",") if part.strip()]
        return parts or None

    def poll_events(
        after_id: int,
        event_types: Optional[list[str]],
        limit: int,
    ) -> list[dict[str, Any]]:
        store = get_storage()
        rows = store.get_infrastructure_events(
            after_id=after_id, event_types=event_types, limit=limit
        )
        result = []
        for row in rows:
            result.append(
                {
                    "id": row["id"],
                    "event_type": row["event_type"],
                    "payload": parse_json_field(row["payload_json"], {}),
                    "created_at": row["created_at"],
                }
            )
        return result

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled API error on %s", request.url.path)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )

    @app.get("/api/v1/health")
    def api_health():
        store_ok = False
        try:
            store = get_storage()
            _ = store.get_meta("last_public_ip")
            store_ok = True
        except Exception:  # noqa: BLE001
            store_ok = False
        return {
            "status": "ok" if store_ok else "degraded",
            "api_version": API_VERSION,
            "started_at": state["started_at"],
            "storage_readable": store_ok,
            "sse_subscribers": broker.subscriber_count,
            "stale_after_seconds": STALE_AFTER_SECONDS,
        }

    @app.get("/api/v1/overview")
    def overview():
        store = get_storage()
        endpoints = store.list_endpoints()
        health_rows = {
            row["endpoint_id"]: row for row in store.list_endpoint_health()
        }
        endpoint_payloads = [
            endpoint_summary(ep, health_rows.get(ep["id"])) for ep in endpoints
        ]
        active = store.get_active_incidents()
        services = [service_dict(row) for row in store.list_systemd_states()]
        certificates = [certificate_dict(row) for row in store.list_certificates()]
        server = store.get_server_snapshot("overview") or store.get_server_snapshot(
            "fast"
        )
        docker = {
            "available": False,
            "containers": store.list_docker_snapshots(),
        }
        docker_meta = store.get_server_snapshot("docker")
        if docker_meta:
            docker = sanitize(docker_meta)
        heartbeat = store.get_server_snapshot("heartbeat")
        software = store.get_server_snapshot("software")
        backups = store.get_server_snapshot("backup")

        endpoint_counts = count_endpoint_health(endpoint_payloads)
        confirmed_active = [
            row
            for row in active
            if row["confirmed_down_at"]
            or (
                "severity" in row.keys()
                and row["severity"] == "confirmed"
            )
        ]
        shared_events = []
        try:
            shared_events = [
                shared_infra_event_dict(row)
                for row in store.list_shared_infra_events(
                    limit=20, active_only=True
                )
            ]
        except Exception:  # noqa: BLE001
            shared_events = []
        return sanitize(
            {
                "generated_at": _utc_now().isoformat(),
                "dns": {
                    "last_public_ip": store.get_meta("last_public_ip"),
                    "previous_public_ip": store.get_meta("previous_public_ip"),
                    "last_ip_change_at": store.get_meta("last_ip_change_at"),
                },
                "counts": {
                    **endpoint_counts,
                    "endpoints_down": endpoint_counts.get(
                        "endpoints_unhealthy", 0
                    ),
                    "active_incidents": len(confirmed_active),
                    "active_confirmed_incidents": len(confirmed_active),
                    "open_transient_failures": max(
                        0, len(active) - len(confirmed_active)
                    ),
                    "shared_infra_events_active": len(shared_events),
                    "services": len(services),
                    "services_failed": sum(1 for s in services if s.get("is_failed")),
                    "certificates": len(certificates),
                    "containers": len(docker.get("containers") or []),
                },
                "server": sanitize(server) if server else None,
                "docker": docker,
                "heartbeat": sanitize(heartbeat) if heartbeat else None,
                "software": sanitize(software) if software else None,
                "backups": sanitize(backups) if backups else None,
                "endpoints": endpoint_payloads,
                "services": services,
                "certificates": certificates,
                "active_incidents": [incident_dict(row) for row in confirmed_active],
                "shared_infra_events": shared_events,
            }
        )

    @app.get("/api/v1/server")
    def server_overview():
        store = get_storage()
        snap = store.get_server_snapshot("overview")
        if snap is None:
            snap = {
                "available": False,
                "fast": store.get_server_snapshot("fast"),
                "disk": store.get_server_snapshot("disk"),
                "system": store.get_server_snapshot("system"),
                "top_processes": store.get_server_snapshot("top_processes"),
            }
        return sanitize(snap)

    @app.get("/api/v1/server/info")
    def server_info():
        store = get_storage()
        return sanitize(
            store.get_server_snapshot("system") or {"available": False}
        )

    @app.get("/api/v1/server/cpu")
    def server_cpu():
        return _server_group("cpu")

    @app.get("/api/v1/server/memory")
    def server_memory():
        return _server_group("memory")

    @app.get("/api/v1/server/disk")
    def server_disk():
        store = get_storage()
        return sanitize(store.get_server_snapshot("disk") or {"available": False})

    @app.get("/api/v1/server/network")
    def server_network():
        store = get_storage()
        return sanitize(
            store.get_server_snapshot("network")
            or _server_group("network")
        )

    @app.get("/api/v1/server/temperatures")
    def server_temps():
        return _server_group("temperatures")

    @app.get("/api/v1/server/pi")
    def server_pi():
        store = get_storage()
        fast = store.get_server_snapshot("fast") or {}
        overview = store.get_server_snapshot("overview") or {}
        pi = overview.get("pi") or fast.get("pi")
        return sanitize(pi or {"available": False, "reason": "no_snapshot"})

    @app.get("/api/v1/server/processes")
    def server_processes():
        store = get_storage()
        return sanitize(
            store.get_server_snapshot("top_processes")
            or {"available": False, "processes": []}
        )

    @app.get("/api/v1/server/software")
    def server_software():
        store = get_storage()
        return {
            "versions": sanitize(
                store.get_server_snapshot("software") or {"available": False}
            ),
            "updates": sanitize(
                store.get_server_snapshot("software_updates")
                or {"available": False}
            ),
        }

    @app.get("/api/v1/server/backups")
    def server_backups():
        store = get_storage()
        return sanitize(
            store.get_server_snapshot("backup") or {"available": False}
        )

    @app.get("/api/v1/server/heartbeat")
    def server_heartbeat():
        store = get_storage()
        return sanitize(
            store.get_server_snapshot("heartbeat")
            or {
                "available": False,
                "collector_heartbeat_at": store.get_meta("collector_heartbeat_at"),
            }
        )

    @app.get("/api/v1/server/history")
    def server_history(
        metric_group: str = Query("cpu"),
        start: Optional[str] = None,
        end: Optional[str] = None,
        limit: int = Query(500),
        aggregates: bool = Query(False),
    ):
        store = get_storage()
        limit = _clamp_limit(limit, default=500, maximum=2000)
        end_dt = _parse_dt(end, _utc_now())
        start_dt = _parse_dt(start, end_dt - timedelta(hours=6))
        if aggregates:
            rows = store.get_server_metric_aggregates(
                metric_group, start_dt, end_dt, limit=limit
            )
            items = [
                history_item_dict(
                    metric_group=row["metric_group"],
                    payload=parse_json_field(row["payload_json"], {}),
                    period_start=row["period_start"],
                    period_end=row["period_end"],
                    item_id=row["id"],
                )
                for row in rows
            ]
        else:
            rows = store.get_server_metric_samples(
                metric_group, start_dt, end_dt, limit=limit
            )
            items = [
                history_item_dict(
                    metric_group=row["metric_group"],
                    payload=parse_json_field(row["payload_json"], {}),
                    collected_at=row["collected_at"],
                    item_id=row["id"],
                )
                for row in rows
            ]
        # Chronological for charts (storage returns newest-first).
        items.reverse()
        chartable = sum(
            1
            for item in items
            if item.get("percent") is not None or item.get("value") is not None
        )
        return {
            "metric_group": metric_group,
            "start": start_dt.isoformat(),
            "end": end_dt.isoformat(),
            "aggregates": aggregates,
            "count": len(items),
            "chartable_count": chartable,
            "series_keys": ["timestamp", "percent", "value", "percent_avg"],
            "items": sanitize(items),
        }

    def _server_group(group: str) -> dict[str, Any]:
        store = get_storage()
        fast = store.get_server_snapshot("fast") or {}
        if group in fast:
            return sanitize(
                {
                    "available": fast.get("available", True),
                    "collected_at": fast.get("collected_at")
                    or fast.get("_collected_at"),
                    group: fast.get(group),
                }
            )
        snap = store.get_server_snapshot(group)
        return sanitize(snap or {"available": False, "reason": "no_snapshot"})

    @app.get("/api/v1/endpoints")
    def list_endpoints():
        store = get_storage()
        health_rows = {
            row["endpoint_id"]: row for row in store.list_endpoint_health()
        }
        return {
            "items": [
                endpoint_summary(ep, health_rows.get(ep["id"]))
                for ep in store.list_endpoints()
            ]
        }

    @app.get("/api/v1/endpoints/{endpoint_id}")
    def get_endpoint(endpoint_id: str):
        store = get_storage()
        ep = store.get_endpoint(endpoint_id, include_retired=False)
        if ep is None:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        return endpoint_summary(ep, store.get_endpoint_health(endpoint_id))

    @app.get("/api/v1/endpoints/{endpoint_id}/history")
    def endpoint_history(
        endpoint_id: str,
        start: Optional[str] = None,
        end: Optional[str] = None,
        limit: int = Query(200),
    ):
        store = get_storage()
        # History remains available for retired endpoints.
        if store.get_endpoint(endpoint_id, include_retired=True) is None:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        limit = _clamp_limit(limit, default=200, maximum=1000)
        end_dt = _parse_dt(end, _utc_now())
        start_dt = _parse_dt(start, end_dt - timedelta(hours=24))
        rows = store.get_health_checks(endpoint_id, start_dt, end_dt)
        items = [health_check_dict(row) for row in rows[:limit]]
        return {
            "endpoint_id": endpoint_id,
            "start": start_dt.isoformat(),
            "end": end_dt.isoformat(),
            "count": len(items),
            "items": items,
        }

    @app.get("/api/v1/services")
    def list_services(view: str = Query("configured")):
        store = get_storage()
        configured = [service_dict(row) for row in store.list_systemd_states()]
        discovered_snap = store.get_server_snapshot("systemd_discovered") or {}
        discovered = sanitize(discovered_snap.get("units") or [])
        if view == "discovered":
            return {
                "view": "discovered",
                "items": discovered,
                "note": "Informational running units; inactive discovered units never alert.",
            }
        if view == "all":
            return {
                "view": "all",
                "configured": configured,
                "discovered_running": discovered,
            }
        return {"view": "configured", "items": configured}

    @app.get("/api/v1/services/{unit_name}")
    def get_service(unit_name: str):
        store = get_storage()
        row = store.get_systemd_state(unit_name)
        if row is None:
            discovered = store.get_server_snapshot("systemd_discovered") or {}
            for item in discovered.get("units") or []:
                if item.get("unit_name") == unit_name:
                    return sanitize(item)
            raise HTTPException(status_code=404, detail="Service not found")
        data = service_dict(row)
        return data

    @app.get("/api/v1/containers")
    def list_containers():
        store = get_storage()
        snap = store.get_server_snapshot("docker")
        if snap:
            return sanitize(snap)
        return {
            "available": False,
            "reason": "no_snapshot",
            "containers": store.list_docker_snapshots(),
        }

    @app.get("/api/v1/certificates")
    def list_certificates():
        store = get_storage()
        return {
            "items": [certificate_dict(row) for row in store.list_certificates()]
        }

    @app.get("/api/v1/infra-events")
    def list_infra_events(
        limit: int = Query(50),
        offset: int = Query(0),
        active_only: bool = Query(False),
    ):
        store = get_storage()
        limit = _clamp_limit(limit)
        offset = max(0, offset)
        try:
            rows = store.list_shared_infra_events(
                limit=limit, offset=offset, active_only=active_only
            )
        except Exception as error:  # noqa: BLE001
            logger.error("infra-events failed: %s", error)
            rows = []
        return {
            "count": len(rows),
            "items": [shared_infra_event_dict(row) for row in rows],
        }

    @app.get("/api/v1/incidents")
    def list_incidents(
        status: Optional[str] = None,
        endpoint_id: Optional[str] = None,
        limit: int = Query(100),
        offset: int = Query(0),
        include_systemd: bool = Query(True),
    ):
        store = get_storage()
        limit = _clamp_limit(limit)
        offset = max(0, offset)
        items = [
            incident_dict(row)
            for row in store.list_incidents(
                status=status,
                endpoint_id=endpoint_id,
                limit=limit,
                offset=offset,
            )
        ]
        if include_systemd and endpoint_id is None:
            # systemd incidents share pagination loosely — append recent active/closed
            for row in store.get_systemd_incidents_overlapping(
                _utc_now() - timedelta(days=30), _utc_now()
            )[:limit]:
                if status and row["status"] != status:
                    continue
                items.append(systemd_incident_dict(row))
        return {"count": len(items), "items": items}

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(incident_id: int):
        store = get_storage()
        row = store.get_incident(incident_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return incident_dict(row)

    @app.get("/api/v1/reports")
    def list_reports(limit: int = Query(30), offset: int = Query(0)):
        store = get_storage()
        limit = _clamp_limit(limit, default=30, maximum=100)
        rows = store.list_daily_reports(limit=limit, offset=max(0, offset))
        return {"items": [report_dict(row) for row in rows]}

    @app.get("/api/v1/reports/{report_id}")
    def get_report(report_id: str):
        store = get_storage()
        row = store.get_daily_report(report_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Report not found")
        return report_dict(row)

    @app.get("/api/v1/notifications")
    def list_notifications(
        limit: int = Query(100),
        offset: int = Query(0),
        notification_type: Optional[str] = None,
        include_outbox: bool = Query(True),
    ):
        store = get_storage()
        limit = _clamp_limit(limit)
        history = [
            notification_dict(row)
            for row in store.list_notification_history(
                limit=limit,
                offset=max(0, offset),
                notification_type=notification_type,
            )
        ]
        outbox = []
        if include_outbox:
            outbox = [
                notification_dict(row)
                for row in store.list_notification_outbox(limit=min(limit, 50))
            ]
        return {"history": history, "outbox": outbox}

    @app.get("/api/v1/dns")
    def dns_status():
        store = get_storage()
        return {
            "last_public_ip": store.get_meta("last_public_ip"),
            "previous_public_ip": store.get_meta("previous_public_ip"),
            "last_ip_change_at": store.get_meta("last_ip_change_at"),
            "record_name": os.getenv("CLOUDFLARE_RECORD_NAME"),
        }

    @app.get("/api/v1/dns/history")
    def dns_history():
        # IP changes are stored in meta + notification history of type ip_change
        store = get_storage()
        items = [
            notification_dict(row)
            for row in store.list_notification_history(
                limit=50, notification_type="ip_change"
            )
        ]
        return {
            "last_public_ip": store.get_meta("last_public_ip"),
            "previous_public_ip": store.get_meta("previous_public_ip"),
            "last_ip_change_at": store.get_meta("last_ip_change_at"),
            "items": items,
        }

    @app.get("/api/v1/events")
    async def events(
        request: Request,
        last_event_id: Optional[str] = Query(None, alias="lastEventId"),
        types: Optional[str] = Query(
            None, description="Comma-separated event type filter"
        ),
    ):
        cursor = 0
        header_id = request.headers.get("Last-Event-ID")
        raw_id = last_event_id or header_id or "0"
        try:
            cursor = int(raw_id)
        except ValueError:
            cursor = 0
        event_types = None
        if types:
            event_types = [part.strip() for part in types.split(",") if part.strip()]

        generator = event_stream(
            broker=broker,
            poll_events=poll_events,
            last_event_id=cursor,
            event_types=event_types,
        )
        return StreamingResponse(
            generator,
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
                "X-SSE-Stale-After-Seconds": str(int(STALE_AFTER_SECONDS)),
            },
        )

    # --- Centralized logs (on-demand; never persisted to SQLite) ---

    @app.get("/api/v1/logs/sources")
    def list_log_sources(refresh: bool = Query(False)):
        service = get_log_service()
        try:
            sources = service.list_sources(force=refresh)
        except Exception:  # noqa: BLE001
            logger.exception("Log source discovery failed")
            return {"items": [], "count": 0, "errors": ["discovery_failed"]}
        return {
            "count": len(sources),
            "items": sanitize([s.to_dict() for s in sources]),
        }

    @app.get("/api/v1/logs")
    def list_logs(
        sources: Optional[str] = Query(
            None, description="Comma-separated validated source ids"
        ),
        categories: Optional[str] = Query(None),
        severity: Optional[str] = Query(
            None, description="Comma-separated severities"
        ),
        apps: Optional[str] = Query(None),
        search: Optional[str] = Query(None, max_length=200),
        since: Optional[str] = None,
        until: Optional[str] = None,
        cursor: Optional[str] = Query(None, max_length=512),
        limit: int = Query(100),
    ):
        service = get_log_service()
        source_ids = _split_csv(sources)
        if source_ids is not None:
            valid, invalid = service.validate_source_ids(source_ids)
            if invalid:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "message": "Unknown or invalid source id(s)",
                        "invalid": invalid,
                    },
                )
            source_ids = valid
        if search is not None and "\x00" in search:
            raise HTTPException(status_code=400, detail="Invalid search")
        if cursor is not None and ("\x00" in cursor or len(cursor) > 512):
            raise HTTPException(status_code=400, detail="Invalid cursor")

        # Validate optional datetimes without requiring them.
        if since:
            _parse_dt(since, _utc_now())
        if until:
            _parse_dt(until, _utc_now())

        try:
            result = service.query(
                LogQuery(
                    source_ids=source_ids,
                    categories=_split_csv(categories),
                    severities=_split_csv(severity),
                    apps=_split_csv(apps),
                    search=search,
                    since=since,
                    until=until,
                    cursor=cursor,
                    limit=limit,
                    timeout_seconds=service.query_timeout_seconds,
                )
            )
        except Exception:  # noqa: BLE001
            logger.exception("Log query failed")
            return {
                "count": 0,
                "limit": service.clamp_limit(limit),
                "next_cursor": None,
                "generated_at": _utc_now().isoformat(),
                "sources": source_ids or [],
                "errors": [{"error": "query_failed"}],
                "items": [],
            }
        return sanitize(result)

    @app.get("/api/v1/logs/summary")
    def logs_summary(
        sources: Optional[str] = Query(None),
        since: Optional[str] = None,
        until: Optional[str] = None,
        limit: int = Query(200),
    ):
        service = get_log_service()
        source_ids = _split_csv(sources)
        if source_ids is not None:
            valid, invalid = service.validate_source_ids(source_ids)
            if invalid:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "message": "Unknown or invalid source id(s)",
                        "invalid": invalid,
                    },
                )
            source_ids = valid
        if since:
            _parse_dt(since, _utc_now())
        if until:
            _parse_dt(until, _utc_now())
        try:
            return sanitize(
                service.summary(
                    since=since,
                    until=until,
                    source_ids=source_ids,
                    limit=limit,
                )
            )
        except Exception:  # noqa: BLE001
            logger.exception("Log summary failed")
            return {
                "generated_at": _utc_now().isoformat(),
                "sampled_count": 0,
                "by_severity": {},
                "by_source": {},
                "by_category": {},
                "errors": [{"error": "summary_failed"}],
            }

    @app.get("/api/v1/logs/stream")
    async def logs_stream(
        sources: Optional[str] = Query(None),
        limit: int = Query(50),
    ):
        service = get_log_service()
        source_ids = _split_csv(sources)
        if source_ids is not None:
            valid, invalid = service.validate_source_ids(source_ids)
            if invalid:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "message": "Unknown or invalid source id(s)",
                        "invalid": invalid,
                    },
                )
            source_ids = valid

        prefs = None
        loader = state.get("monitoring_loader")
        if loader is not None:
            prefs = getattr(loader, "settings", None)
        heartbeat = 15.0
        poll = 2.0
        if prefs is not None and getattr(prefs, "logging", None) is not None:
            heartbeat = float(prefs.logging.stream_heartbeat_seconds)
            poll = float(prefs.logging.stream_poll_seconds)

        def poll_logs(
            ids: Optional[list[str]],
            cursors: dict[str, str],
            page_limit: int,
        ) -> list[dict[str, Any]]:
            try:
                return service.poll_stream(
                    source_ids=ids,
                    after_cursors=cursors,
                    limit=page_limit,
                )
            except Exception:  # noqa: BLE001
                logger.debug("log stream poll error", exc_info=True)
                return []

        generator = log_event_stream(
            poll_logs=poll_logs,
            source_ids=source_ids,
            heartbeat_seconds=heartbeat,
            poll_seconds=poll,
            limit=service.clamp_limit(limit),
        )
        return StreamingResponse(
            generator,
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
                "X-SSE-Stale-After-Seconds": str(int(STALE_AFTER_SECONDS)),
            },
        )

    return app
