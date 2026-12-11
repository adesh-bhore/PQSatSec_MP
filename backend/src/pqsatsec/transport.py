"""Transport abstraction (REAL_DEMO_SPEC_v2 §1 rule override).

* ``InProcessLink`` — default, deterministic, used by tests/benchmarks.
* ``UdpTransport``  — live demo mode: real UDP datagrams to the link daemon.

Label everywhere: "EMULATED CHANNEL over UDP" — never an RF link.
"""
from __future__ import annotations

import asyncio
import random
from abc import ABC, abstractmethod
from typing import Callable, Optional

Receiver = Callable[[str, bytes], None]  # (lane, datagram)

LANES = ("primary", "backup")

# Node-side fixed ports (one laptop, loopback). The link daemon listens on
# 7001 (primary) / 7002 (backup) and relays between the two sides.
LINK_HOST = "127.0.0.1"
LINK_PRIMARY = 7001
LINK_BACKUP = 7002
LINK_CONTROL = 7000
TAP_PORT = 7010
SAT_LOCAL = {("primary"): 7101, ("backup"): 7102}
GS_LOCAL = {("primary"): 7201, ("backup"): 7202}
EVHUB_PORT = 7900
VIZ_PORT = 8080


class Transport(ABC):
    """One node's view of the channel."""

    @abstractmethod
    async def start(self) -> None: ...

    @abstractmethod
    async def send(self, lane: str, datagram: bytes) -> None: ...

    @abstractmethod
    def set_receiver(self, cb: Receiver) -> None: ...

    @abstractmethod
    async def stop(self) -> None: ...


class InProcessLink(Transport):
    """Deterministic in-memory link with optional delay/loss/rate shaping."""

    def __init__(self, core: "InProcessLinkCore", side: str):
        self.core = core
        self.side = side  # "sat" | "gs"
        self._cb: Optional[Receiver] = None

    async def start(self) -> None:
        self.core.attach(self.side, self)

    async def send(self, lane: str, datagram: bytes) -> None:
        self.core.submit(self.side, lane, datagram)

    def set_receiver(self, cb: Receiver) -> None:
        self._cb = cb

    def _deliver(self, lane: str, datagram: bytes) -> None:
        if self._cb:
            self._cb(lane, datagram)

    async def stop(self) -> None:
        pass


class InProcessLinkCore:
    """Relays datagrams between two InProcessLink endpoints; can also feed taps
    (the attacker's wire view) with raw datagram copies."""

    def __init__(self, seed: int = 1, loss_pct: float = 0.0, delay_s: float = 0.0,
                 rate_bps: float = 0.0, backup_rate_bps: float = 1200.0):
        self.rng = random.Random(seed)
        self.loss_pct = loss_pct
        self.delay_s = delay_s
        self.rate_bps = rate_bps
        self.backup_rate_bps = backup_rate_bps
        self.ends: dict[str, InProcessLink] = {}
        self.taps: list[Callable[[str, str, str, bytes], None]] = []
        self._tokens = {"primary": 0.0, "backup": 0.0}
        self._last = asyncio.get_event_loop().time() if False else 0.0
        self.sent = {"sat": 0, "gs": 0}
        self.dropped = 0

    def attach(self, side: str, link: InProcessLink) -> None:
        self.ends[side] = link

    def add_tap(self, fn: Callable[[str, str, str, bytes], None]) -> None:
        """fn(src_side, lane, datagram)."""
        self.taps.append(fn)

    def submit(self, src: str, lane: str, datagram: bytes) -> None:
        self.sent[src] = self.sent.get(src, 0) + 1
        for tap in self.taps:
            tap(src, lane, datagram)
        if self.rng.random() * 100 < self.loss_pct:
            self.dropped += 1
            return
        dst = "gs" if src == "sat" else "sat"
        peer = self.ends.get(dst)
        if peer is None:
            return
        # token-bucket rate shaping (backup lane is slow -> SOS takes seconds)
        rate = self.backup_rate_bps if lane == "backup" else self.rate_bps
        if rate > 0:
            need = len(datagram) * 8 / rate
            self._tokens[lane] = max(0.0, self._tokens.get(lane, 0.0) - need)
            if self._tokens[lane] <= 0:
                self._tokens[lane] = need
        if self.delay_s > 0:
            loop = asyncio.get_event_loop()
            loop.call_later(self.delay_s, peer._deliver, lane, datagram)
        else:
            peer._deliver(lane, datagram)


class UdpTransport(Transport):
    """Real UDP endpoint for live demo mode."""

    def __init__(self, role: str, lane: str, local_port: int, peer_host: str, peer_port: int):
        self.role = role
        self.lane = lane
        self.local_port = local_port
        self.peer = (peer_host, peer_port)
        self._cb: Optional[Receiver] = None
        self._transport: Optional[asyncio.DatagramTransport] = None

    class _Proto(asyncio.DatagramProtocol):
        def __init__(self, outer: "UdpTransport"):
            self.outer = outer

        def datagram_received(self, data: bytes, addr) -> None:
            if self.outer._cb:
                self.outer._cb(self.outer.lane, data)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: UdpTransport._Proto(self),
            local_addr=("0.0.0.0", self.local_port),
        )

    async def send(self, lane: str, datagram: bytes) -> None:
        if self._transport:
            self._transport.sendto(datagram, self.peer)

    def set_receiver(self, cb: Receiver) -> None:
        self._cb = cb

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()


class DualLaneTransport(Transport):
    """A node's two lanes (primary + backup) presented as one Transport."""

    def __init__(self, primary: Transport, backup: Transport):
        self.lanes = {"primary": primary, "backup": backup}
        self._cb: Optional[Receiver] = None

    async def start(self) -> None:
        for t in self.lanes.values():
            t.set_receiver(lambda lane, data: self._cb and self._cb(lane, data))
            await t.start()

    async def send(self, lane: str, datagram: bytes) -> None:
        await self.lanes[lane].send(lane, datagram)

    def set_receiver(self, cb: Receiver) -> None:
        self._cb = cb
        for t in self.lanes.values():
            t.set_receiver(lambda lane, data: cb(lane, data))

    async def stop(self) -> None:
        for t in self.lanes.values():
            await t.stop()


def build_udp_transport(role: str) -> DualLaneTransport:
    if role == "sat":
        return DualLaneTransport(
            UdpTransport("sat", "primary", SAT_LOCAL["primary"], LINK_HOST, LINK_PRIMARY),
            UdpTransport("sat", "backup", SAT_LOCAL["backup"], LINK_HOST, LINK_BACKUP),
        )
    return DualLaneTransport(
        UdpTransport("gs", "primary", GS_LOCAL["primary"], LINK_HOST, LINK_PRIMARY),
        UdpTransport("gs", "backup", GS_LOCAL["backup"], LINK_HOST, LINK_BACKUP),
    )


async def send_control(message: dict, host: str = LINK_HOST, port: int = LINK_CONTROL) -> None:
    """One-shot instructor control message to the link daemon (e.g. set loss)."""
    import json

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: asyncio.DatagramProtocol(),
        remote_addr=(host, port),
    )
    transport.sendto(json.dumps(message).encode())
    transport.close()
