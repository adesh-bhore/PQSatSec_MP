"""Event hub (REAL_DEMO_SPEC_v2 §2): all four processes write events over UDP
to the hub (localhost), which appends to a run JSONL and fans out to the viz
browser page. Fire-and-forget for producers; nothing printed comes from
anywhere but real events."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Callable, Optional

from .transport import EVHUB_PORT

RUNS_DIR = Path(__file__).resolve().parents[2] / "runs"


class EventHub:
    def __init__(self, run_id: str, fanout: Optional[Callable[[dict], None]] = None):
        self.run_id = run_id
        self.fanout = fanout
        d = RUNS_DIR / run_id
        d.mkdir(parents=True, exist_ok=True)
        self.log_path = d / "events.jsonl"
        self.count = 0

    def ingest(self, raw: bytes) -> None:
        try:
            env = json.loads(raw)
        except Exception:
            return
        env.setdefault("v", 1)
        env.setdefault("seq", self.count)
        env.setdefault("run_id", self.run_id)
        env.setdefault("t_wall", time.time())
        self.count += 1
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(env, sort_keys=True) + "\n")
        if self.fanout:
            self.fanout(env)


class _HubProto(asyncio.DatagramProtocol):
    def __init__(self, hub: EventHub):
        self.hub = hub

    def datagram_received(self, data: bytes, addr) -> None:
        self.hub.ingest(data)


async def run_hub(hub: EventHub) -> asyncio.DatagramTransport:
    loop = asyncio.get_running_loop()
    t, _ = await loop.create_datagram_endpoint(lambda: _HubProto(hub),
                                               local_addr=("0.0.0.0", EVHUB_PORT))
    return t


def emit_event(source: str, type_: str, data: dict[str, Any],
               run_id: str, t_sim: float = 0.0, host: str = "127.0.0.1") -> None:
    """Fire-and-forget event emit used by every demo process (synchronous)."""
    import socket

    env = {
        "v": 1, "run_id": run_id, "t_wall": time.time(), "t_sim": t_sim,
        "source": source, "type": type_, "data": {**data, "type": type_},
        # canonical aliases for viz + trace consumers
        "origin": source, "event_type": type_, "payload": data,
        "t_utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time()*1000)%1000:03d}Z",
        "severity": data.get("severity", "INFO"),
    }
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(json.dumps(env).encode(), (host, EVHUB_PORT))
        s.close()
    except OSError:
        pass
