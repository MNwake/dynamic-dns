"""SSE stream for /api/v1/logs/stream (on-demand provider poll)."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Callable, Optional

from api.sse import STALE_AFTER_SECONDS, format_sse

logger = logging.getLogger(__name__)

DEFAULT_HEARTBEAT_SECONDS = 15.0
DEFAULT_POLL_SECONDS = 2.0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


async def log_event_stream(
    *,
    poll_logs: Callable[..., list[dict[str, Any]]],
    source_ids: Optional[list[str]],
    initial_cursors: Optional[dict[str, str]] = None,
    heartbeat_seconds: float = DEFAULT_HEARTBEAT_SECONDS,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
    limit: int = 50,
) -> AsyncIterator[str]:
    """Yield SSE frames for log entries + heartbeats.

    poll_logs(source_ids, after_cursors, limit) -> list of serialized LogEntry dicts
    """

    cursors: dict[str, str] = dict(initial_cursors or {})
    yield format_sse(
        "connected",
        {
            "connected_at": _utc_now_iso(),
            "sources": source_ids,
            "stale_after_seconds": STALE_AFTER_SECONDS,
            "heartbeat_seconds": heartbeat_seconds,
            "hint": (
                "Reconnect if no SSE frames (including heartbeats) arrive "
                f"within {STALE_AFTER_SECONDS:.0f}s."
            ),
        },
    )

    try:
        while True:
            try:
                items = await asyncio.to_thread(
                    poll_logs, source_ids, cursors, limit
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("Log SSE poll failed: %s", exc)
                items = []

            for item in items:
                entry_id = item.get("id")
                source_id = item.get("source_id")
                if entry_id and source_id:
                    cursors[str(source_id)] = str(entry_id)
                yield format_sse(
                    "log",
                    {
                        "type": "log",
                        "created_at": item.get("timestamp") or _utc_now_iso(),
                        "data": item,
                    },
                    event_id=str(entry_id) if entry_id else None,
                )

            await asyncio.sleep(poll_seconds)
            yield format_sse(
                "heartbeat",
                {
                    "ts": _utc_now_iso(),
                    "cursors": cursors,
                    "stale_after_seconds": STALE_AFTER_SECONDS,
                },
            )
    finally:
        logger.debug("Log SSE stream closed")
