"""Attacker node — RED console logic (REAL_DEMO_SPEC_v2 §5.3).

Sees only the wire: datagram sizes, timing, lane, silence (§4). Everything it
prints about effects is INFERENCE. It injects real bytes at the link and the
satellite's named rejections are the ground truth it never gets to see.
"""
from __future__ import annotations

import asyncio
import json
import math
import os
import random
import time
from typing import Any, Callable, Optional

from . import crypto, wire, wirehs
from .attacker_hndl import EscrowOracle
from .config import SuiteDef
from .eventhub import emit_event
from .framing import KIND_FRAG, Reassembler, decode, fragment_as
from .transport import GS_LOCAL, LINK_BACKUP, LINK_CONTROL, LINK_PRIMARY, SAT_LOCAL


def shannon(b: bytes) -> float:
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


class Attacker:
    def __init__(self, run_id: str, suites: dict[str, SuiteDef], seed: int = 7,
                 expected_suite: str = "P2"):
        self.run_id = run_id
        self.suites = suites
        self.seed = seed
        self.expected_suite = expected_suite
        self.oracle = EscrowOracle(seed)
        self.logger: Callable[[dict], None] = lambda e: None
        self.t0 = time.time()

        self.sniff_stats = {"datagrams": 0, "bytes": 0, "per_lane": {"primary": 0, "backup": 0}}
        self.caps: list[dict] = []
        self.inference: list[dict] = []
        self.attack_log: list[dict] = []
        self.impact: Optional[dict] = None
        self.wire_hook: Optional[Callable[[str, dict], None]] = None
        self._reassemblers: dict[str, Reassembler] = {}
        self._frag = __import__("pqsatsec.framing", fromlist=["Fragmenter"]).Fragmenter()
        self._tap_seq = 0
        self._flood_task: Optional[asyncio.Task] = None
        self._flood_sent = 0
        self.flood_active = False

        self._inject: Optional[asyncio.DatagramTransport] = None
        self._tap_transport: Optional[asyncio.DatagramTransport] = None

    def ev(self, kind: str, text: str, **extra: Any) -> dict:
        e = {"utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) +
             f".{int(time.time()*1000)%1000:03d}Z",
             "met": f"{int(time.time()-self.t0)//60:02d}:{int(time.time()-self.t0)%60:02d}",
             "kind": kind, "msg": text}
        e.update(extra)
        self.logger(e)
        return e

    def t_sim(self) -> float:
        return time.time() - self.t0

    # ------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._inject, _ = await loop.create_datagram_endpoint(
            lambda: asyncio.DatagramProtocol(), remote_addr=("127.0.0.1", LINK_PRIMARY))
        self._tap_transport, _ = await loop.create_datagram_endpoint(
            lambda: _TapProto(self), local_addr=("127.0.0.1", 0))
        tap_port = self._tap_transport.get_extra_info("sockname")[1]
        self._tap_transport.sendto(json.dumps({"cmd": "tap_register", "port": tap_port,
                                               "capture": True, "silent": True}).encode(),
                                  ("127.0.0.1", LINK_CONTROL))
        self.ev("SNIFF", "promiscuous datagram capture on the link (passive — nothing sent)")
        emit_event("atk", "sniff_started", {"lanes": ["primary", "backup"]}, self.run_id, self.t_sim())

    # ------------------------------------------------------------ tap stream
    def on_tap(self, data: bytes) -> None:
        try:
            sep = data.index(b"\x00")
        except ValueError:
            return
        head = data[1:sep]
        if not head:
            return
        side = head[:-1].decode(errors="replace")
        lane = "primary" if head[-1:] == b"p" else "backup"
        raw = data[sep + 1:]
        self.sniff_stats["datagrams"] += 1
        self.sniff_stats["bytes"] += len(raw)
        self.sniff_stats["per_lane"][lane] += 1
        try:
            d = decode(raw)
        except ValueError:
            return
        if d.kind != KIND_FRAG:
            return
        key = side  # reassemble per source stream
        ra = self._reassemblers.setdefault(key, Reassembler())
        res = ra.feed(d)
        if res:
            _msg_id, message = res
            self._record_frame(side, lane, message)

    def _record_frame(self, side: str, lane: str, raw: bytes) -> None:
        try:
            hdr = wire.unpack_header(raw)
        except ValueError:
            return
        self._tap_seq += 1
        body = raw[wire.HEADER_SIZE:]
        rec = {"frame_id": self._tap_seq, "side": side, "lane": lane,
               "size_b": len(raw), "payload_b": len(body),
               "frame_type": hdr.frame_type, "session_id": hdr.session_id,
               "counter": hdr.counter, "t": round(time.time() - self.t0, 2),
               "entropy_bpb": round(shannon(raw[:64]), 2),
               "preview_hex": raw[:48].hex(), "raw": raw}
        self.caps.append(rec)
        if self.wire_hook:
            try:
                self.wire_hook("rx", rec)
            except Exception:
                pass
        if len(self.caps) > 2000:
            self.caps = self.caps[-1500:]
        # capture handshake bodies when seen (for the oracle)
        if hdr.frame_type == "HS":
            self.oracle.capture_handshake(
                [(c["raw"], c["frame_type"]) for c in self.caps if c["frame_type"] == "HS"],
                self.suites)

    # ------------------------------------------------------------ views
    def view_sniff(self) -> dict:
        return {"stats": dict(self.sniff_stats), "note": "passive observation only — counts are real"}

    def view_cap(self, limit: int = 20) -> list[dict]:
        out = []
        for c in self.caps[-limit:]:
            out.append({k: v for k, v in c.items() if k != "raw"})
        return out

    def view_entropy(self, limit: int = 12) -> list[dict]:
        out = []
        for c in self.caps[-limit:]:
            out.append({"frame_id": c["frame_id"], "frame_type": c["frame_type"],
                        "size_b": c["size_b"], "entropy_bpb": c["entropy_bpb"]})
        return out

    def view_observe(self, limit: int = 12) -> list[dict]:
        """Inference only — never ground truth (§4)."""
        out = []
        for c in self.caps[-limit:]:
            t = c["frame_type"]
            if t == "HS":
                inf = "handshake exchange in progress (HS frame pattern) INFERRED"
            elif t == "TM":
                inf = "telemetry/keepalive pattern (TM, steady cadence) INFERRED"
            elif t == "TC":
                inf = "command traffic (TC) INFERRED"
            elif t == "SOS":
                inf = "low-rate urgent traffic on backup lane INFERRED (possible recovery)"
            else:
                inf = "unknown pattern INFERRED"
            out.append({"frame_id": c["frame_id"], "t": c["t"], "lane": c["lane"],
                        "size_b": c["size_b"], "inference": inf})
        # silence detection
        tm_times = [c["t"] for c in self.caps if c["frame_type"] == "TM"]
        if len(tm_times) >= 2:
            gap = tm_times[-1] - tm_times[-2]
            if gap > 4.0:
                out.append({"gap_s": round(gap, 1),
                            "inference": "link appears quiet (TM cadence broken) INFERRED"})
        return out

    def view_loot(self) -> dict:
        by_type: dict[str, int] = {}
        for c in self.caps:
            by_type[c["frame_type"]] = by_type.get(c["frame_type"], 0) + 1
        return {
            "captured_frames": len(self.caps),
            "by_type": by_type,
            "bytes_seen": self.sniff_stats["bytes"],
            "plaintext": "none — only sizes/timing/lane/silence observed (and modelled oracle output)",
            "inference_only": True,
            "attacks_run": [a.get("attack") for a in self.attack_log],
            "impact": self.impact,
        }

    # ------------------------------------------------------------ attacks
    def _inject_raw(self, raw: bytes, lane: str = "primary") -> None:
        if self._inject is None:
            return
        # wrap crafted bytes as real fragment datagrams — random msg ids (a real
        # attacker picks its own; collisions with legit ids would be its problem)
        msg_id = random.getrandbits(32) or 1
        port = LINK_PRIMARY if lane == "primary" else LINK_BACKUP
        for dg in fragment_as(msg_id, raw):
            self._inject.sendto(dg, ("127.0.0.1", port))

    def attack_replay(self, frame_id: int) -> dict:
        c = self._find(frame_id)
        if not c:
            return self._log_attack("replay", {"error": f"no captured frame {frame_id}"})
        self._inject_raw(c["raw"], c["lane"])
        return self._log_attack("replay", {"frame_id": frame_id, "size_b": c["size_b"],
                                           "counter": c["counter"],
                                           "note": "exact copy re-sent — sat should name a rejection"})

    def attack_tamper(self, frame_id: int, where: str = "body", bit: int = 0) -> dict:
        c = self._find(frame_id)
        if not c:
            return self._log_attack("tamper", {"error": f"no captured frame {frame_id}"})
        raw = bytearray(c["raw"])
        if where == "header":
            idx = min(bit // 8, wire.HEADER_SIZE - 1)
        else:
            idx = min(wire.HEADER_SIZE + bit // 8, len(raw) - 1)
        raw[idx] ^= 1 << (bit % 8)
        self._inject_raw(bytes(raw), c["lane"])
        return self._log_attack("tamper", {"frame_id": frame_id, "where": where,
                                           "bit": bit, "byte_index": idx,
                                           "note": "one bit flipped on the wire"})

    def attack_forge(self, mode: str = "downgrade") -> dict:
        """forge --downgrade: offer/select a weaker suite than configured.
        forge --binding: right suite but a wrong session-binding MAC."""
        if mode == "downgrade":
            weak = "C1" if self.expected_suite != "C1" else "P2"
            sdef = self.suites[weak]
            m1, _ = wirehs.build_m1(sdef, sorted(self.suites), weak, "session_start")
            info = {"selected": weak, "expected": self.expected_suite}
        else:
            sdef = self.suites[self.expected_suite]
            m1, _ = wirehs.build_m1(sdef, sorted(self.suites), self.expected_suite,
                                    "session_start", session_key=os.urandom(32))
            info = {"selected": self.expected_suite, "binding": "wrong MAC"}
        hdr = wire.FrameHeader(ver=1, frame_type="HS", flags=wire.FLAG_ATTACKER, rsv=0,
                               session_id="0" * 16, size_b=wire.HEADER_SIZE + len(m1), counter=1)
        self._inject_raw(hdr.pack() + m1)
        return self._log_attack("forge", {"mode": mode, "m1_b": len(m1), **info,
                                          "note": "forged M1 injected — expect a named rejection"})

    def attack_flood(self, pps: int = 200, seconds: float = 6.0) -> dict:
        if self.flood_active:
            return {"error": "flood already running"}
        self.flood_active = True
        self._flood_sent = 0

        async def run():
            rng = random.Random(self.seed)
            interval = 1.0 / max(pps, 1)
            end = time.time() + seconds
            while time.time() < end and self.flood_active:
                payload = rng.randbytes(rng.randint(8, 48))
                hdr = wire.FrameHeader(ver=1, frame_type="TC", flags=wire.FLAG_ATTACKER, rsv=0,
                                       session_id=f"{rng.getrandbits(64):016x}",
                                       size_b=wire.HEADER_SIZE + len(payload),
                                       counter=rng.getrandbits(32))
                self._inject_raw(hdr.pack() + payload)
                self._flood_sent += 1
                await asyncio.sleep(interval)
            self.flood_active = False
            self.ev("FLOOD", f"flood ended — {self._flood_sent} frames injected")

        self._flood_task = asyncio.get_running_loop().create_task(run())
        return self._log_attack("flood", {"pps": pps, "seconds": seconds,
                                          "note": "injection started — watch the other consoles"})

    def attack_probe(self, what: str = "old-session") -> dict:
        old = [c for c in self.caps if c["frame_type"] == "TC" and c["session_id"] != "0" * 16]
        if what == "old-session" and old:
            c = old[0]
            self._inject_raw(c["raw"], c["lane"])
            return self._log_attack("probe", {"what": what, "frame_id": c["frame_id"],
                                              "session_id": c["session_id"],
                                              "note": "pre-rekey frame re-sent — expect named rejection"})
        # no old frame captured: craft one with a stale session id
        payload = b"TC#0 NOOP"
        hdr = wire.FrameHeader(ver=1, frame_type="TC", flags=wire.FLAG_ATTACKER, rsv=0,
                               session_id="deadbeefdeadbeef",
                               size_b=wire.HEADER_SIZE + len(payload), counter=99)
        self._inject_raw(hdr.pack() + payload)
        return self._log_attack("probe", {"what": what, "session_id": "deadbeefdeadbeef",
                                          "note": "crafted stale-session frame — expect named rejection"})

    def attack_oracle_escrow(self) -> dict:
        comps = self.oracle.component_secrets()
        out = {"components": [
            {"component": c["component"],
             "escrow": "classical key held" if c["ss"] is not None else "NOT escrowable"}
            for c in comps],
            "suite": self.oracle.captured_suite.id if self.oracle.captured_suite else None,
            "purpose": self.oracle.purpose,
            "provenance": "QUANTUM ORACLE: MODELLED · primitives real",
        }
        return self._log_attack("oracle_escrow", out)

    def attack_oracle_decrypt(self, frame_id: int) -> dict:
        c = self._find(frame_id)
        if not c:
            return self._log_attack("oracle_decrypt", {"error": f"no captured frame {frame_id}"})
        r = self.oracle.decrypt_frame(frame_id, c["raw"])
        out = {"frame_id": frame_id, "outcome": r.outcome, "detail": r.detail,
               "plaintext": r.plaintext, "components": r.per_component,
               "t_ms": round(r.t_ms, 3), "provenance": r.provenance}
        return self._log_attack("oracle_decrypt", out)

    # ------------------------------------------------------------ helpers
    def _find(self, frame_id: int) -> Optional[dict]:
        return next((c for c in self.caps if c["frame_id"] == frame_id), None)

    def _log_attack(self, name: str, detail: dict) -> dict:
        rec = {"attack": name, "t": round(time.time() - self.t0, 2), **detail}
        self.attack_log.append(rec)
        self.ev("ATTACK", f"{name} — {json.dumps({k: v for k, v in detail.items() if k != 'components'})}",
                attack=name)
        emit_event("atk", "attack_launched", {"attack_kind": name, "parameters": detail},
                   self.run_id, self.t_sim())
        return rec


class _TapProto(asyncio.DatagramProtocol):
    def __init__(self, outer: Attacker):
        self.outer = outer
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.outer.on_tap(data)
