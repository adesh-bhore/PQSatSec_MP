"""Live Link Twin — hardware-in-the-loop satellite link (NOVEL FEATURE).

A real phone (or any browser) runs the Satellite Agent page and connects over
``/ws/satellite-link``. The backend relays real frame payloads to the device
through a space-link EMULATOR: one-way delay, packet loss and bandwidth are
shaped per the selected link preset, while round-trip times are MEASURED on
the real path. Device telemetry (battery, GPS, orientation) is ingested as
``provenance="measured"`` telemetry.

So the demo runs REAL devices carrying REAL sealed frames over an emulated
RF link — laptop = ground station, phone = satellite.
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class TokenBucket:
    rate_bytes_s: float
    tokens: float = 0.0
    last: float = field(default_factory=time.perf_counter)

    def take(self, n: int) -> float:
        """Consume n bytes; return wait seconds imposed by the bandwidth cap."""
        now = time.perf_counter()
        self.tokens = min(self.rate_bytes_s * 4.0, self.tokens + (now - self.last) * self.rate_bytes_s)
        self.last = now
        if self.tokens >= n:
            self.tokens -= n
            return 0.0
        wait = (n - self.tokens) / self.rate_bytes_s
        self.tokens = 0.0
        return wait


@dataclass
class SatelliteAgent:
    agent_id: str
    label: str = "phone"
    connected: bool = True
    telemetry: dict[str, Any] = field(default_factory=dict)
    device: dict[str, Any] = field(default_factory=dict)
    frames_relayed: int = 0
    rtt_ms: Optional[float] = None
    last_ping: float = 0.0
    queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=256))


class LinkEmulator:
    """Applies delay/loss/bandwidth of a link preset to real relay traffic."""

    def __init__(self, rate_kbps: float, one_way_delay_ms: float, loss_pct: float):
        self.delay_s = one_way_delay_ms / 1000.0
        self.loss_pct = loss_pct
        self.bucket = TokenBucket(rate_kbps * 1024 / 8)

    async def transmit(self, agent: SatelliteAgent, payload: dict[str, Any],
                       on_loss, rng) -> None:
        wait = self.bucket.take(len(str(payload)))
        if wait:
            await asyncio.sleep(min(wait, 2.0))
        if rng.random() * 100 < self.loss_pct:
            on_loss()
            return
        await asyncio.sleep(self.delay_s)
        try:
            agent.queue.put_nowait(payload)
            agent.frames_relayed += 1
        except asyncio.QueueFull:
            on_loss()
