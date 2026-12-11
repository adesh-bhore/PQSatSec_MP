"""Link emulator daemon (REAL_DEMO_SPEC_v2 §2/§3) — `python -m pqsatsec link`.

UDP proxy between the satellite and ground processes: delay, loss and rate in
both directions; backup lane token-bucket limited to 1.2 kbps so SOS really
takes seconds; raw datagram taps for the attacker; one-shot instructor
controls (`pqsatsec link set loss 0.05`). Label: EMULATED CHANNEL over UDP.
"""
from __future__ import annotations

import asyncio
import json
import random
import time
from pathlib import Path
from typing import Any, Optional

from . import wire
from .transport import (
    GS_LOCAL, LINK_BACKUP, LINK_CONTROL, LINK_PRIMARY, SAT_LOCAL, TAP_PORT,
)

BACKUP_RATE_BPS = 1200.0  # 1.2 kbps backup lane (spec §3)


class TokenBucket:
    def __init__(self, rate_bps: float):
        self.rate_bps = rate_bps
        self.tokens = 0.0
        self.last = time.monotonic()

    def wait_s(self, n_bytes: int) -> float:
        now = time.monotonic()
        self.tokens = min(self.rate_bps, self.tokens + (now - self.last) * self.rate_bps)
        self.last = now
        need = n_bytes * 8
        if self.tokens >= need:
            self.tokens -= need
            return 0.0
        wait = (need - self.tokens) / self.rate_bps
        self.tokens = 0.0
        return wait


class LinkDaemon:
    def __init__(self, preset: Optional[dict[str, Any]] = None, seed: int = 7,
                 log_dir: Optional[Path] = None):
        p = preset or {}
        self.delay_s = float(p.get("one_way_delay_ms", 4.0)) / 1000.0
        self.loss_pct = float(p.get("loss_pct", 0.0))
        self.rate_bps = float(p.get("rate_kbps", 100.0)) * 1000.0
        self.backup_rate_bps = BACKUP_RATE_BPS
        self.rng = random.Random(seed)
        self.t0 = time.time()
        self.buckets = {"primary": TokenBucket(max(self.rate_bps, 1.0)),
                        "backup": TokenBucket(self.backup_rate_bps)}
        self.taps: list[tuple] = []  # (transport, addr)
        self.tap_on = False
        self.capture_on = False
        self.stats = {"relayed": 0, "dropped": 0, "tapped": 0, "corrupted": 0, "injected": 0}
        self.corrupt: Optional[dict[str, Any]] = None  # armed tamper-live
        self.log_path: Optional[Path] = None
        if log_dir:
            log_dir.mkdir(parents=True, exist_ok=True)
            self.log_path = log_dir / "link.jsonl"
        self._transports: dict[str, asyncio.DatagramTransport] = {}

    # ---------------------------------------------------------------- wiring
    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        for name, port, lane in (("primary", LINK_PRIMARY, "primary"),
                                 ("backup", LINK_BACKUP, "backup")):
            t, _ = await loop.create_datagram_endpoint(
                lambda lane=lane: _LaneProto(self, lane),
                local_addr=("0.0.0.0", port),
            )
            self._transports[lane] = t
        t, _ = await loop.create_datagram_endpoint(
            lambda: _ControlProto(self), local_addr=("0.0.0.0", LINK_CONTROL))
        self._transports["control"] = t

    def _peer_port(self, lane: str, src_port: int) -> Optional[int]:
        if src_port == SAT_LOCAL[lane]:
            return GS_LOCAL[lane]
        if src_port == GS_LOCAL[lane]:
            return SAT_LOCAL[lane]
        return None  # unknown source (e.g. attacker injection)

    # ---------------------------------------------------------------- relay
    def on_lane(self, lane: str, data: bytes, addr) -> None:
        asyncio.get_running_loop().create_task(self._relay(lane, data, addr))

    async def _relay(self, lane: str, data: bytes, addr) -> None:
        src_port = addr[1]
        to_sat = src_port not in (SAT_LOCAL[lane], GS_LOCAL[lane])
        if to_sat:
            # attacker injection toward the satellite (tap port source)
            self.stats["injected"] += 1
            dst_port = SAT_LOCAL[lane]
            side = "ATK"
        else:
            dst_port = self._peer_port(lane, src_port)
            side = "S" if src_port == SAT_LOCAL[lane] else "G"
            if dst_port is None:
                return
        self._tap(side, lane, data)
        if self.rng.random() * 100 < self.loss_pct:
            self.stats["dropped"] += 1
            self._log({"t": time.time(), "lane": lane, "side": side, "event": "loss", "size": len(data)})
            return
        payload = data
        if self.corrupt and self.corrupt.get("count", 0) > 0:
            payload = self._apply_corruption(payload)
        wait = self.buckets[lane].wait_s(len(payload))
        if self.delay_s > 0:
            await asyncio.sleep(self.delay_s)
        if wait > 0:
            await asyncio.sleep(min(wait, 8.0))
        self._transports[lane].sendto(payload, ("127.0.0.1", dst_port))
        self.stats["relayed"] += 1
        self._log({"t": time.time(), "lane": lane, "side": side, "event": "relay",
                   "size": len(data), "dst": dst_port})

    def _apply_corruption(self, data: bytes) -> bytes:
        """tamper-live: flip a bit in the next relayed datagram region."""
        region = self.corrupt.get("region", "body")
        bit = int(self.corrupt.get("bit", 0))
        buf = bytearray(data)
        if region == "header":
            idx = min(bit // 8, 23)
        else:
            idx = min(24 + bit // 8, max(24, len(buf) - 1))
        if idx < len(buf):
            buf[idx] ^= 1 << (bit % 8)
        self.corrupt["count"] = int(self.corrupt.get("count", 1)) - 1
        self.stats["corrupted"] += 1
        if self.corrupt["count"] <= 0:
            self.corrupt = None
        return bytes(buf)

    def _tap(self, side: str, lane: str, data: bytes) -> None:
        if not self.tap_on:
            return
        wrap = b"\x40" + side.encode() + lane[0].encode() + b"\x00" + data
        for t, addr in self.taps:
            t.sendto(wrap, addr)
        self.stats["tapped"] += 1
        if self.capture_on and self.log_path:
            try:
                hdr = wire.unpack_header(data)
                meta = {"frame_type": hdr.frame_type, "session_id": hdr.session_id,
                        "counter": hdr.counter}
            except ValueError:
                meta = {"frame_type": "?", "session_id": "", "counter": 0}
            rec = {"t": round(time.time() - self.t0, 3), "side": side, "lane": lane,
                   "size_b": len(data), **meta, "raw_hex": data.hex()}
            with self.log_path.parent.joinpath("frames.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")

    def _log(self, rec: dict) -> None:
        if self.log_path:
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")

    # ---------------------------------------------------------------- control
    def control(self, msg: dict, proto=None) -> dict:
        cmd = msg.get("cmd")
        if cmd == "set":
            key, val = msg.get("key"), float(msg.get("value", 0))
            if key == "loss":
                self.loss_pct = val
            elif key == "delay":
                self.delay_s = val / 1000.0
            elif key == "rate":
                self.rate_bps = val
                self.buckets["primary"] = TokenBucket(max(val, 1.0))
            elif key == "backup_rate":
                self.backup_rate_bps = val
                self.buckets["backup"] = TokenBucket(max(val, 1.0))
            else:
                return {"ok": False, "reason": f"unknown key {key}"}
            return {"ok": True, "key": key, "value": val}
        if cmd == "preset":
            name = msg.get("name", "")
            from .config import load_links
            links = load_links()
            if name not in links:
                return {"ok": False, "reason": f"unknown preset {name}"}
            l = links[name]
            self.loss_pct = l.loss_pct
            self.delay_s = l.one_way_delay_ms / 1000.0
            self.rate_bps = l.rate_kbps * 1000.0
            self.buckets["primary"] = TokenBucket(max(self.rate_bps, 1.0))
            return {"ok": True, "preset": l.model_dump()}
        if cmd == "tap":
            on = bool(msg.get("on", True))
            self.tap_on = on
            if on and proto is not None and proto.transport is not None:
                addr = (msg.get("host", "127.0.0.1"), int(msg.get("port", 0)) or
                        proto.transport.get_extra_info("peername")[1] if
                        proto.transport.get_extra_info("peername") else 0)
                if addr[1]:
                    self.taps = [(proto.transport, addr)]
            else:
                self.taps = []
            self.capture_on = bool(msg.get("capture", False))
            return {"ok": True, "tap": self.tap_on, "capture": self.capture_on}
        if cmd == "tamper":
            self.corrupt = {"region": msg.get("region", "body"),
                            "bit": int(msg.get("bit", 0)),
                            "count": int(msg.get("count", 1))}
            return {"ok": True, "armed": self.corrupt}
        if cmd == "stats":
            return {"ok": True, "stats": dict(self.stats),
                    "loss_pct": self.loss_pct, "delay_ms": self.delay_s * 1000,
                    "rate_bps": self.rate_bps, "backup_rate_bps": self.backup_rate_bps}
        return {"ok": False, "reason": f"unknown cmd {cmd}"}


class _LaneProto(asyncio.DatagramProtocol):
    def __init__(self, daemon: LinkDaemon, lane: str):
        self.daemon = daemon
        self.lane = lane

    def datagram_received(self, data: bytes, addr) -> None:
        self.daemon.on_lane(self.lane, data, addr)


class _ControlProto(asyncio.DatagramProtocol):
    def __init__(self, daemon: LinkDaemon):
        self.daemon = daemon
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        try:
            msg = json.loads(data)
        except Exception:
            return
        if msg.get("cmd") == "tap_register":
            self.daemon.taps.append((self.transport, addr))
            self.daemon.tap_on = True
            self.daemon.capture_on = bool(msg.get("capture", False))
            self.transport.sendto(json.dumps({"ok": True, "tap": "registered"}).encode(), addr)
            return
        resp = self.daemon.control(msg, self)
        if self.transport and not msg.get("silent"):
            self.transport.sendto(json.dumps(resp).encode(), addr)


async def run_link(preset_name: Optional[str] = None, log_dir: Optional[Path] = None) -> None:
    preset = None
    if preset_name:
        from .config import load_links
        l = load_links().get(preset_name)
        if l:
            preset = l.model_dump()
    daemon = LinkDaemon(preset=preset, log_dir=log_dir)
    await daemon.start()
    print(f"[link] EMULATED CHANNEL over UDP — primary :{LINK_PRIMARY} backup :{LINK_BACKUP} "
          f"(backup {daemon.backup_rate_bps:.0f} bps) delay {daemon.delay_s*1000:.0f} ms "
          f"loss {daemon.loss_pct:.2f}% rate {daemon.rate_bps:.0f} bps | control :{LINK_CONTROL}")
    while True:
        await asyncio.sleep(3600)
