"""Server-Sent Events helpers for /api/v1/events."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import deque
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Optional

logger = logging.getLogger(__name__)

DEFAULT_HEARTBEAT_SECONDS = 15.0
DEFAULT_POLL_SECONDS = 2.0
DEFAULT_QUEUE_SIZE = 256
# Frontend guidance: if no event (including heartbeat) arrives within
# STALE_AFTER_SECONDS, treat the stream as stale and reconnect.
STALE_AFTER_SECONDS = 45.0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def format_sse(
    event: str,
    data: Any,
    *,
    event_id: Optional[str] = None,
) -> str:
    payload = json.dumps(data, default=str, separators=(",", ":"))
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    for part in payload.splitlines() or [""]:
        lines.append(f"data: {part}")
    lines.append("")
    return "\n".join(lines) + "\n"


class EventBroker:
    """Fan-out broker with per-subscriber bounded queues."""

    def __init__(self, max_queue_size: int = DEFAULT_QUEUE_SIZE) -> None:
        self.max_queue_size = max_queue_size
        self._subscribers: set[asyncio.Queue[Optional[tuple[str, Any, Optional[str]]]]] = (
            set()
        )
        self._lock = asyncio.Lock()

    async def subscribe(
        self,
    ) -> asyncio.Queue[Optional[tuple[str, Any, Optional[str]]]]:
        queue: asyncio.Queue[Optional[tuple[str, Any, Optional[str]]]] = asyncio.Queue(
            maxsize=self.max_queue_size
        )
        async with self._lock:
            self._subscribers.add(queue)
        return queue

    async def unsubscribe(
        self, queue: asyncio.Queue[Optional[tuple[str, Any, Optional[str]]]]
    ) -> None:
        async with self._lock:
            self._subscribers.discard(queue)

    async def publish(
        self, event: str, data: Any, *, event_id: Optional[str] = None
    ) -> None:
        item = (event, data, event_id)
        async with self._lock:
            subscribers = list(self._subscribers)
        for queue in subscribers:
            try:
                queue.put_nowait(item)
            except asyncio.QueueFull:
                # Drop oldest then enqueue; keep stream moving.
                try:
                    _ = queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                try:
                    queue.put_nowait(item)
                except asyncio.QueueFull:
                    logger.debug("SSE subscriber queue still full; dropping event")

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    async def close_all(self) -> None:
        """Signal every subscriber to end (graceful SSE shutdown)."""

        async with self._lock:
            subscribers = list(self._subscribers)
            self._subscribers.clear()
        for queue in subscribers:
            try:
                queue.put_nowait(None)
            except asyncio.QueueFull:
                try:
                    _ = queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                try:
                    queue.put_nowait(None)
                except asyncio.QueueFull:
                    pass


async def event_stream(
    *,
    broker: EventBroker,
    poll_events,
    heartbeat_seconds: float = DEFAULT_HEARTBEAT_SECONDS,
    poll_seconds: float = DEFAULT_POLL_SECONDS,
    last_event_id: int = 0,
    event_types: Optional[list[str]] = None,
) -> AsyncIterator[str]:
    """Yield SSE frames: live broker events + DB-polled events + heartbeats.

    poll_events(after_id, event_types, limit) -> list of dicts with
    keys: id, event_type, payload, created_at
    """

    queue = await broker.subscribe()
    cursor = last_event_id
    try:
        yield format_sse(
            "connected",
            {
                "connected_at": _utc_now_iso(),
                "last_event_id": cursor,
                "stale_after_seconds": STALE_AFTER_SECONDS,
                "heartbeat_seconds": heartbeat_seconds,
                "hint": (
                    "Reconnect if no SSE frames (including heartbeats) arrive "
                    f"within {STALE_AFTER_SECONDS:.0f}s."
                ),
            },
        )
        while True:
            # Drain DB backlog first
            try:
                rows = await asyncio.to_thread(
                    poll_events, cursor, event_types, 100
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("SSE poll failed: %s", exc)
                rows = []
            for row in rows:
                cursor = max(cursor, int(row["id"]))
                event_name = str(row["event_type"])
                if event_types and event_name not in event_types:
                    continue
                payload = row["payload"]
                if isinstance(payload, str):
                    try:
                        payload = json.loads(payload)
                    except json.JSONDecodeError:
                        payload = {"raw": payload}
                data = {
                    "id": row["id"],
                    "type": event_name,
                    "created_at": row["created_at"],
                    "data": payload,
                }
                yield format_sse(event_name, data, event_id=str(row["id"]))

            try:
                item = await asyncio.wait_for(queue.get(), timeout=poll_seconds)
            except asyncio.TimeoutError:
                yield format_sse(
                    "heartbeat",
                    {
                        "ts": _utc_now_iso(),
                        "last_event_id": cursor,
                        "stale_after_seconds": STALE_AFTER_SECONDS,
                    },
                )
                continue

            if item is None:
                break
            event_name, data, event_id = item
            if event_types and event_name not in event_types and event_name not in {
                "heartbeat",
                "connected",
                "metrics",
            }:
                continue
            yield format_sse(event_name, data, event_id=event_id)
    finally:
        await broker.unsubscribe(queue)


class RecentEventBuffer:
    """Small in-memory ring used for tests / optional fan-out."""

    def __init__(self, maxlen: int = 200) -> None:
        self._items: deque[dict[str, Any]] = deque(maxlen=maxlen)

    def append(self, item: dict[str, Any]) -> None:
        self._items.append(item)

    def since(self, after_id: int) -> list[dict[str, Any]]:
        return [item for item in self._items if int(item.get("id", 0)) > after_id]
