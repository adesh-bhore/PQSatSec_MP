"""Event bus: ring buffer, monotonic seq, WebSocket fan-out with coalescing
(Requirement 3). Security-relevant events are never coalesced (Req 3.9)."""
from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from typing import Any, Optional

from .events.models import (
    COALESCABLE_EVENT_TYPES,
    SECURITY_EVENT_TYPES,
    validate_event,
)


class ClientQueue:
    """Bounded per-client queue; overflow disconnects instead of blocking (Req 3.5/3.6)."""

    def __init__(self, maxsize: int = 2048):
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=maxsize)
        self.dropped = 0

    def put_nowait(self, item: dict[str, Any]) -> bool:
        try:
            self.queue.put_nowait(item)
            return True
        except asyncio.QueueFull:
            self.dropped += 1
            return False


class EventBus:
    def __init__(self, ring_size: int = 10_000, coalesce_threshold_pps: float = 120.0):
        self.ring: deque[dict[str, Any]] = deque(maxlen=ring_size)
        self.seq = 0
        self.clients: dict[int, ClientQueue] = {}
        self._next_cid = 0
        self.coalesce_threshold_pps = coalesce_threshold_pps
        self._run_id = "-"
        self._batch: list[dict[str, Any]] = []
        self._batch_t = 0.0
        self._frame_events_window: deque[float] = deque()
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------- emit
    def emit(self, source: str, type_: str, data: dict[str, Any], t_sim: float,
             run_id: Optional[str] = None) -> dict[str, Any]:
        """Validate + stamp + store + fan out one event."""
        payload = dict(data)
        payload["type"] = type_
        validate_event(payload)
        env = {
            "v": 1,
            "seq": self.seq,
            "run_id": run_id or self._run_id,
            "t_wall": time.time(),
            "t_sim": round(t_sim, 6),
            "source": source,
            "type": type_,
            "data": payload,
        }
        self.seq += 1

        # coalescing for frame traffic above threshold (Req 3.8)
        if type_ in COALESCABLE_EVENT_TYPES and type_ not in SECURITY_EVENT_TYPES:
            now = time.time()
            self._frame_events_window.append(now)
            while self._frame_events_window and self._frame_events_window[0] < now - 1.0:
                self._frame_events_window.popleft()
            if len(self._frame_events_window) > self.coalesce_threshold_pps:
                self._batch.append(env)
                if len(self._batch) >= 32:
                    self._flush_batch(t_sim)
                return env

        self._flush_batch(t_sim)
        self.ring.append(env)
        self._fanout(env)
        return env

    def _flush_batch(self, t_sim: float) -> None:
        if not self._batch:
            return
        frames = [dict(e["data"]) for e in self._batch]
        self._batch = []
        payload = {"type": "frame_batch", "count": len(frames), "frames": frames}
        validate_event(payload)
        env = {
            "v": 1,
            "seq": self.seq,
            "run_id": self._run_id,
            "t_wall": time.time(),
            "t_sim": round(t_sim, 6),
            "source": "sim",
            "type": "frame_batch",
            "data": payload,
        }
        self.seq += 1
        self.ring.append(env)
        self._fanout(env)

    def _fanout(self, env: dict[str, Any]) -> None:
        dead = []
        for cid, cq in self.clients.items():
            if not cq.put_nowait(env):
                dead.append(cid)
        for cid in dead:
            self.clients.pop(cid, None)

    # ------------------------------------------------------------- query
    def since(self, seq: int) -> Optional[list[dict[str, Any]]]:
        if self.ring and seq < self.ring[0]["seq"]:
            return None  # resync_required (Req 3.3)
        return [e for e in self.ring if e["seq"] > seq]

    def set_run(self, run_id: str) -> None:
        self._run_id = run_id

    # ------------------------------------------------------------- clients
    def subscribe(self) -> ClientQueue:
        cq = ClientQueue()
        self._next_cid += 1
        self.clients[self._next_cid] = cq
        return cq

    def unsubscribe(self, cq: ClientQueue) -> None:
        for cid, c in list(self.clients.items()):
            if c is cq:
                self.clients.pop(cid, None)


def to_jsonl(events: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps(e, sort_keys=True) for e in events) + "\n"
