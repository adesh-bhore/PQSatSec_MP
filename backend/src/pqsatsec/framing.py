"""MTU framing: fragmentation, reassembly and NACK retransmission
(REAL_DEMO_SPEC_v2 §3). Default MTU 256 B — a ~4.5 KB PQ handshake message
becomes ~18 datagrams and losses trigger real NACK retransmits.

Datagram kinds:
  0x10 fragment   [kind][msg_id 4B][idx 1B][total 1B][chunk]
  0x20 NACK       [kind][msg_id 4B][idx 1B]
  0x21 ACK        [kind][msg_id 4B]
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

MTU = 256
FRAG_HDR = 7  # kind(1) + msg_id(4) + idx(1) + total(1)
PAYLOAD = MTU - FRAG_HDR

KIND_FRAG = 0x10
KIND_NACK = 0x20
KIND_ACK = 0x21


@dataclass
class Datagram:
    kind: int
    msg_id: int
    idx: int
    total: int
    chunk: bytes


def encode_frag(msg_id: int, idx: int, total: int, chunk: bytes) -> bytes:
    return struct.pack(">BIBB", KIND_FRAG, msg_id & 0xFFFFFFFF, idx & 0xFF, total & 0xFF) + chunk


def encode_nack(msg_id: int, idx: int) -> bytes:
    return struct.pack(">BIB", KIND_NACK, msg_id & 0xFFFFFFFF, idx & 0xFF)


def encode_ack(msg_id: int) -> bytes:
    return struct.pack(">BI", KIND_ACK, msg_id & 0xFFFFFFFF)


def fragment_as(msg_id: int, message: bytes) -> list[bytes]:
    """Fragment under an explicit msg id (attacker-side crafting: random ids)."""
    total = max(1, -(-len(message) // PAYLOAD))
    return [encode_frag(msg_id, i, total, message[i * PAYLOAD:(i + 1) * PAYLOAD])
            for i in range(total)]


def decode(datagram: bytes) -> Datagram:
    if not datagram:
        raise ValueError("empty datagram")
    kind = datagram[0]
    if kind == KIND_FRAG:
        _, msg_id, idx, total = struct.unpack(">BIBB", datagram[:FRAG_HDR])
        return Datagram(kind, msg_id, idx, total, datagram[FRAG_HDR:])
    if kind == KIND_NACK:
        _, msg_id, idx = struct.unpack(">BIB", datagram[:6])
        return Datagram(kind, msg_id, idx, 0, b"")
    if kind == KIND_ACK:
        _, msg_id = struct.unpack(">BI", datagram[:5])
        return Datagram(kind, msg_id, 0, 0, b"")
    raise ValueError(f"unknown datagram kind {kind}")


class Fragmenter:
    def __init__(self) -> None:
        self._next_id = 1

    def fragment(self, message: bytes) -> tuple[int, list[bytes]]:
        msg_id = self._next_id
        self._next_id = (self._next_id + 1) & 0xFFFFFFFF or 1
        total = max(1, -(-len(message) // PAYLOAD))
        out = []
        for i in range(total):
            out.append(encode_frag(msg_id, i, total, message[i * PAYLOAD:(i + 1) * PAYLOAD]))
        return msg_id, out


@dataclass
class PendingMessage:
    msg_id: int
    datagrams: list[bytes]
    acked: bool = False


@dataclass
class Reassembler:
    """Collects fragments; reports missing indices for NACK generation."""

    _buf: dict[int, dict[int, bytes]] = field(default_factory=dict)
    _total: dict[int, int] = field(default_factory=dict)
    complete: list[tuple[int, bytes]] = field(default_factory=list)
    completed_ids: set[int] = field(default_factory=set)

    def feed(self, d: Datagram) -> Optional[tuple[int, bytes]]:
        """Returns (msg_id, message) when a message completes."""
        if d.msg_id in self.completed_ids:
            return None  # stale resend of an already-completed message — ignore
        if self._total.get(d.msg_id) not in (None, d.total):
            self._buf[d.msg_id] = {}  # id reused with a different total — fresh start
        if d.msg_id not in self._buf:
            self._buf[d.msg_id] = {}
        if d.idx not in self._buf[d.msg_id]:
            self._buf[d.msg_id][d.idx] = d.chunk
        self._total[d.msg_id] = d.total
        got = self._buf[d.msg_id]
        if len(got) == d.total:
            message = b"".join(got[i] for i in range(d.total))
            del self._buf[d.msg_id]
            del self._total[d.msg_id]
            self.complete.append((d.msg_id, message))
            self.completed_ids.add(d.msg_id)
            if len(self.completed_ids) > 2048:
                self.completed_ids = set(list(self.completed_ids)[-1024:])
            return d.msg_id, message
        return None

    def missing(self, msg_id: int) -> list[int]:
        total = self._total.get(msg_id)
        if total is None:
            return []
        got = self._buf.get(msg_id, {})
        return [i for i in range(total) if i not in got]

    def in_progress(self) -> list[int]:
        return [m for m, got in self._buf.items()
                if len(got) < self._total.get(m, 0)]


class ReliableSender:
    """Tracks unACKed messages; answers NACKs with retransmits; resends on
    timeout. Node code calls :meth:`tick` periodically."""

    def __init__(self, send_fn, resend_interval_s: float = 1.5):
        self.send_fn = send_fn  # async (datagram: bytes)
        self.resend_interval_s = resend_interval_s
        self.pending: dict[int, PendingMessage] = {}
        self._frag = Fragmenter()  # persistent — msg ids must be unique per sender

    async def send_message(self, message: bytes) -> int:
        msg_id, datagrams = self._frag.fragment(message)
        self.pending[msg_id] = PendingMessage(msg_id, datagrams)
        for dg in datagrams:
            await self.send_fn(dg)
        return msg_id

    async def on_datagram(self, d: Datagram) -> None:
        if d.kind == KIND_NACK:
            p = self.pending.get(d.msg_id)
            if p and not p.acked and d.idx < len(p.datagrams):
                await self.send_fn(p.datagrams[d.idx])
        elif d.kind == KIND_ACK:
            p = self.pending.get(d.msg_id)
            if p:
                p.acked = True
                del self.pending[d.msg_id]

    async def tick(self) -> None:
        """Resend all fragments of stalled unACKed messages (real retransmits)."""
        for p in list(self.pending.values()):
            if not p.acked:
                for dg in p.datagrams:
                    await self.send_fn(dg)


class ReliableReceiver:
    """Feeds fragments, generates NACKs for gaps and ACKs on completion."""

    def __init__(self, send_fn):
        self.send_fn = send_fn
        self.reasm = Reassembler()
        self.completed: list[tuple[int, bytes]] = []

    async def on_datagram(self, d: Datagram) -> Optional[bytes]:
        if d.kind == KIND_FRAG:
            if d.msg_id in self.reasm.completed_ids:
                await self.send_fn(encode_ack(d.msg_id))  # idempotent re-ACK
                return None
            res = self.reasm.feed(d)
            if res is None:
                # NACK only the first gap (avoid NACK storms on first fragment)
                for idx in self.reasm.missing(d.msg_id)[:1]:
                    await self.send_fn(encode_nack(d.msg_id, idx))
                return None
            msg_id, message = res
            await self.send_fn(encode_ack(msg_id))
            self.completed.append((msg_id, message))
            return message
        return None
