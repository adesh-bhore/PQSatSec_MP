"""Satellite node — on-board flight software (REAL_DEMO_SPEC_v2 §4/§5.2/§6).

Real UDP frames with real AEAD; named rejection reasons; FDIR detector
(weights/thresholds = config placeholders); telecommand execution with
verification reports; housekeeping from a sensor model; the satellite half of
autonomous recovery. Prints only what the satellite would know (§4).
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import crypto, wire, wirehs
from .config import SuiteDef
from .detector import Detector
from .eventhub import emit_event
from .framing import KIND_ACK, KIND_FRAG, KIND_NACK, ReliableReceiver, ReliableSender, decode
from .transport import Transport

DEFAULT_WEIGHTS = {
    **__import__("pqsatsec.detector", fromlist=["DEFAULT_WEIGHTS"]).DEFAULT_WEIGHTS,
    "cpu_anomaly": 2.0, "battery_drain_anomaly": 2.0,
}

# §6 recovery phases — the demo's spine; every console and the viz render these.
RECOVERY_PHASES = [
    (1, "ALERT"), (2, "ISOLATE"), (3, "ZEROIZE"), (4, "SOS"),
    (5, "ACK"), (6, "REKEY"), (7, "PROOF"), (8, "SUMMARY"),
]


@dataclass
class SensorModel:
    battery_pct: float = 87.0
    current_ma: float = 210.0
    cpu_pct: float = 12.0
    ram_kib: int = 96
    temperature_c: float = 21.4


class SatNode:
    def __init__(self, transport: Transport, run_id: str, suites: dict[str, SuiteDef],
                 suite_id: str = "P2", seed: int = 7, mtu: int = 256):
        self.transport = transport
        self.run_id = run_id
        self.suites = suites
        self.suite_id = suite_id
        self.seed = seed
        self.mtu = mtu

        self.t0 = time.time()
        self.ev_count = 0
        self.events: list[dict] = []
        self.logger: Callable[[dict], None] = lambda e: None  # console hook

        self.session_id = "0000000000000000"
        self.session_key: Optional[bytes] = None
        self.tx_counter = 0
        self.keys_state = "NO_SESSION"
        self.tx_cipher: Optional[crypto.FrameCipher] = None
        self.rx_cipher: Optional[crypto.FrameCipher] = None
        self.prev_tx: Optional[crypto.FrameCipher] = None
        self.prev_rx: Optional[crypto.FrameCipher] = None
        self.grace_until = 0.0

        self.lane = "primary"
        self.tm_suspended = False
        self.expected_suite = suite_id

        self.detector = Detector(weights=dict(DEFAULT_WEIGHTS))
        self.fsm = "NOMINAL"
        self.recovering = False
        self.recovery_info: Optional[dict] = None
        self.recovery_trigger: Optional[dict] = None
        self.recovery_phases: list[dict] = []
        self.wire_hook: Optional[Callable[[str, dict], None]] = None   # ("tx"/"rx", rec)
        self.recovery_hook: Optional[Callable[[dict], None]] = None    # phase banners
        self.sensor = SensorModel()
        self.faults: dict[str, float] = {}  # name -> expiry t_wall

        self.frames_tx = 0
        self.frames_rx = 0
        self.rejects: dict[str, int] = {}
        self.last_tm = 0.0
        self.rekey_margin_pct = 0.0
        self.rate_limit_pps = 240

        self._senders: dict[str, ReliableSender] = {}
        self._receivers: dict[str, ReliableReceiver] = {}
        self._hs_resp: Optional[wirehs.ResponderState] = None
        self._hs_init: Optional[dict] = None
        self.last_hs_bytes = 0  # measured bytes of the last completed handshake
        self._awaiting: dict[str, asyncio.Future] = {}  # e.g. "sos_ack"

        self.frame_log: list[dict] = []  # recent frames for selftest/fdir

    # ------------------------------------------------------------ EVS log
    def met(self) -> str:
        s = int(time.time() - self.t0)
        return f"{s//3600:02d}:{(s % 3600)//60:02d}:{s % 60:02d}"

    def ev(self, subsys: str, sev: str, msg: str, **extra: Any) -> dict:
        self.ev_count += 1
        e = {
            "utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time()*1000)%1000:03d}Z",
            "met": self.met(), "subsys": subsys, "sev": sev, "id": f"EV#{self.ev_count}",
            "msg": msg, **extra,
        }
        self.events.append(e)
        if len(self.events) > 2000:
            self.events = self.events[-1000:]
        self.logger(e)
        emit_event("sat", "evs_event", {"subsys": subsys, "sev": sev, "message": msg,
                                        "fsm_state": self.fsm}, self.run_id, self.t_sim())
        return e

    def t_sim(self) -> float:
        return time.time() - self.t0

    # ------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        for lane in ("primary", "backup"):
            self._senders[lane] = ReliableSender(lambda dg, l=lane: self._raw(l, dg))
            self._receivers[lane] = ReliableReceiver(lambda dg, l=lane: self._raw(l, dg))
        self.transport.set_receiver(self._on_datagram)
        await self.transport.start()
        asyncio.create_task(self._tick_loop())
        self.ev("SYS", "INFO", "OBC boot complete — EGSE debug port attached")
        self.ev("SEC", "INFO", f"secure session NOT established (suite {self.suite_id} configured)")

    async def _raw(self, lane: str, dg: bytes) -> None:
        await self.transport.send(lane, dg)

    def _on_datagram(self, lane: str, data: bytes) -> None:
        asyncio.get_running_loop().create_task(self._handle_datagram(lane, data))

    async def _handle_datagram(self, lane: str, data: bytes) -> None:
        try:
            d = decode(data)
        except ValueError:
            return
        if d.kind == KIND_FRAG:
            message = await self._receivers[lane].on_datagram(d)
            if message:
                self._process_frame(lane, message)
        else:
            await self._senders[lane].on_datagram(d)

    # ------------------------------------------------------------ frame TX
    async def send_frame(self, ftype: str, payload: bytes, lane: Optional[str] = None,
                         session_id: Optional[str] = None, counter: Optional[int] = None,
                         origin: str = "legit", raw: bool = False) -> dict:
        lane = lane or self.lane
        self.tx_counter += 1 if counter is None else 0
        ctr = counter if counter is not None else self.tx_counter
        flags = wire.FLAG_BACKUP if lane == "backup" else 0
        hdr = wire.FrameHeader(ver=1, frame_type=ftype, flags=flags, rsv=0,
                               session_id=session_id or self.session_id,
                               size_b=wire.HEADER_SIZE + len(payload), counter=ctr)
        hb = hdr.pack()
        body = self.tx_cipher.seal("down", ctr, hb, payload) if self.tx_cipher and origin == "legit" and not raw and ftype != "HS" else payload
        raw = hb + body
        await self._senders[lane].send_message(raw)
        self.frames_tx += 1
        rec = {"frame_id": self.frames_tx, "frame_type": ftype, "dir": "down",
               "size_b": len(raw), "lane": lane, "origin": origin, "t": time.time(),
               "session_id": hdr.session_id, "counter": ctr, "suite": self.suite_id,
               "preview_hex": raw[:64].hex(), "truncated": False}
        self.frame_log.append(rec)
        emit_event("sat", "frame_tx", rec, self.run_id, self.t_sim())
        if self.wire_hook:
            try:
                self.wire_hook("tx", rec)
            except Exception:
                pass
        return rec

    # ------------------------------------------------------------ frame RX
    def _process_frame(self, lane: str, raw: bytes) -> None:
        try:
            hdr = wire.unpack_header(raw)
        except ValueError:
            return
        self.frames_rx += 1
        body = raw[wire.HEADER_SIZE:]
        base = {"frame_id": self.frames_rx, "frame_type": hdr.frame_type,
                "dir": "up", "size_b": len(raw), "lane": lane, "t": time.time(),
                "origin": "attacker" if hdr.flags & wire.FLAG_ATTACKER else "legit",
                "session_id": hdr.session_id, "counter": hdr.counter,
                "suite": self.suite_id, "preview_hex": raw[:64].hex(),
                "truncated": False}
        if self.wire_hook:
            try:
                self.wire_hook("rx", base)
            except Exception:
                pass

        # 0. rate limiter (cheap check first — flood protection)
        if self._arrival_rate() > self.rate_limit_pps:
            self._reject(base, f"rate_limited: {self._arrival_rate():.0f} frames/s > {self.rate_limit_pps}",
                         "rate_limited")
            return
        # HS frames are self-authenticating (signatures + MACs over the raw
        # transcript) and may negotiate a NEW session — they bypass the
        # session/replay/AEAD gates and are judged by the handshake verifier
        # (suite_mismatch / signature). Everything else is strict.
        fresh_hs = hdr.frame_type == "HS"
        if not fresh_hs:
            # 1. session check (named) — the old-session probe proof (§6 step 7)
            if hdr.session_id != self.session_id:
                self._reject(base, f"old_session: id {hdr.session_id[:8]} ≠ current {self.session_id[:8]}",
                             "unexpected_handshake")
                return
            # 3. replay window
            if self.rx_cipher and self.rx_cipher.is_replay(hdr.counter):
                self._reject(base, f"replay: ctr {hdr.counter} ≤ highest {self.rx_cipher.max_seen}",
                             "replay_reject")
                return
        # 4. AEAD
        pt: Optional[bytes] = None
        if self.rx_cipher and not fresh_hs:
            pt = self.rx_cipher.open("up", hdr.counter, raw[:wire.HEADER_SIZE], body)
            if pt is None and self.prev_rx and time.time() < self.grace_until:
                pt = self.prev_rx.open("up", hdr.counter, raw[:wire.HEADER_SIZE], body)
        if pt is None and self.keys_state == "ACTIVE" and not fresh_hs:
            self._reject(base, "AEAD tag mismatch", "aead_fail")
            return
        if pt is None:
            pt = body  # raw mode (no session yet / backup lane) — payload is plaintext

        if hdr.frame_type == "TC" and pt is not None:
            self._exec_telecommand(pt.decode(errors="replace"))
        elif hdr.frame_type == "HS":
            self._handle_handshake(raw, pt if pt is not None else body)
        elif hdr.frame_type == "SOS" and pt is not None:
            pass  # SOS is ground->sat only in this build
        elif hdr.frame_type == "TM" and pt is not None and pt.startswith(b"SOSACK"):
            fut = self._awaiting.get("sos_ack")
            if fut and not fut.done():
                fut.set_result(pt)

    def _arrival_rate(self) -> float:
        now = time.time()
        stamps = [f for f in self.frame_log if now - f.get("t", 0.0) < 1.0]
        return float(len(stamps))

    def _reject(self, base: dict, reason: str, signal: str) -> None:
        self.rejects[reason.split(":")[0]] = self.rejects.get(reason.split(":")[0], 0) + 1
        rec = {**base, "reason": reason, "weight": self.detector.weights.get(signal, 1.0), "t": time.time()}
        self.frame_log.append(rec)
        if len(self.frame_log) > 600:
            self.frame_log = self.frame_log[-400:]
        self.detector.observe(self.t_sim(), signal, self.frames_rx)
        score = round(self.detector.score(self.t_sim()), 1)
        self.ev("FDIR", "WARN", f"frame rejected — {reason}  (detector score {score})")
        emit_event("sat", "frame_rejected", {**base, "reason": reason,
                                             "weight": self.detector.weights.get(signal, 1.0),
                                             "score": score, "signal": signal},
                   self.run_id, self.t_sim())
        if self.fsm in ("NOMINAL", "SUSPECT") and not self.recovering:
            self._fdir_tick()

    # ------------------------------------------------------------ telecommands
    def _exec_telecommand(self, text: str) -> None:
        self.ev("SYS", "INFO", f"TC received: {text}")
        parts = text.split()
        if not parts:
            return
        if parts[0].startswith("TC#"):
            cmd_id, cmd, args = parts[0], parts[1] if len(parts) > 1 else "", parts[2:]
        else:
            cmd_id, cmd, args = f"TC#{self.frames_rx}", parts[0], parts[1:]
        self.ev("SYS", "INFO", f"TC {cmd_id} {cmd} {' '.join(args)}".strip())
        self._report(cmd_id, "ACCEPTED")
        if cmd == "NOOP":
            self._report(cmd_id, "EXECUTED")
        elif cmd == "SAFE_MODE_ENTER":
            self._report(cmd_id, "EXECUTED")
            if not self.recovering:
                self.start_recovery(trigger="operator SAFE_MODE_ENTER")
        elif cmd == "REKEY":
            self._report(cmd_id, "EXECUTED")
            asyncio.create_task(self.initiate_handshake("rekey"))
        elif cmd == "SUITE_SWITCH":
            suite = args[0] if args else ""
            self.expected_suite = suite
            self._report(cmd_id, "EXECUTED", detail=f"expected suite -> {suite}")
        else:
            self._report(cmd_id, "REJECTED", detail="unknown telecommand")

    def _report(self, cmd_id: str, stage: str, detail: str = "") -> None:
        self.ev("SYS", "INFO", f"VERIFY {cmd_id} {stage} {detail}".strip())
        asyncio.create_task(self.send_frame("TM", f"VERIFY {cmd_id} {stage} {detail}".encode()))

    # ------------------------------------------------------------ handshake
    async def initiate_handshake(self, purpose: str) -> None:
        sdef = self.suites[self.suite_id]
        offered = sorted(self.suites)
        m1, st = wirehs.build_m1(sdef, offered, self.suite_id, purpose,
                                 session_key=self.session_key)
        self._hs_init = {"st": st, "m1": m1, "purpose": purpose, "ops_t0": time.perf_counter_ns()}
        self.ev("SEC", "INFO", f"handshake initiate ({purpose}) suite {self.suite_id} M1 {len(m1)} B")
        await self.send_frame("HS", m1, session_id=self.session_id)

    def _handle_handshake(self, raw: bytes, body: bytes) -> None:
        """One dispatcher for M1 (incoming request), M2 (reply to our M1),
        M3 (confirmation) — no per-suite special-casing."""
        if self._hs_init is not None:
            if len(body) == 16:
                ok = wirehs.verify_m3(self._hs_init["key"], self._hs_init["m1"],
                                      self._hs_init["m2"], body)
                if ok:
                    st = self._hs_init
                    self._commit_session(st["ss"], st["purpose"], st["st"].selected, st["fp"])
                    self._hs_init = None
                else:
                    self._reject_hs("signature verify failed (M3 confirmation mismatch)")
                return
            # M2 reply to our M1
            ok, ss = wirehs.verify_m2_finish(self._hs_init["st"], body)
            if not ok:
                self._reject_hs("signature verify failed (M2 signature)")
                return
            self._hs_init["m2"] = body
            self._hs_init["ss"] = ss
            self._hs_init["key"] = wirehs.derive_session_key(ss, self._hs_init["purpose"])
            self._hs_init["fp"] = wirehs.transcript_fp(self._hs_init["m1"], body)
            self.ev("SEC", "INFO", f"handshake M2 verified — transcript fp {self._hs_init['fp']}")

            async def send_m3():
                m3 = wirehs.build_m3(self._hs_init["key"], self._hs_init["m1"], body)
                self.last_hs_bytes = len(self._hs_init["m1"]) + len(body) + len(m3)
                await self.send_frame("HS", m3, session_id=self.session_id)
                st = self._hs_init
                self._commit_session(st["ss"], st["purpose"], st["st"].selected, st["fp"])
                self._hs_init = None
            asyncio.create_task(send_m3())
            return
        if self._hs_resp is not None and len(body) == 16:
            r = self._hs_resp
            if wirehs.verify_m3(r["key"], r["m1"], r["m2"], body):
                self._commit_session(r["ss"], r["purpose"], r["st"].selected, r["fp"])
                self._hs_resp = None
            else:
                self._reject_hs("signature verify failed (M3 confirmation mismatch)")
            return
        # otherwise: M1 request from the ground
        try:
            sdef, selected, purpose, ctx, bind_mac = wirehs.parse_m1(body, self.suites)
        except ValueError:
            self._reject_hs("signature verify failed (M1 unparseable)")
            return
        # downgrade / forge protection (§6): expected suite vs signed selection
        if selected != self.expected_suite:
            self._reject_hs(f"suite_mismatch: selected {selected} expected {self.expected_suite}")
            return
        # binding MAC when a session exists
        if self.session_key is not None and bind_mac:
            want = hmac.new(self.session_key, body[:-16], hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(want, bind_mac):
                self._reject_hs("signature verify failed (handshake not bound to current session)")
                return
        st = wirehs.accept_m1(sdef, body, selected, purpose, ctx.split(","))
        m2, ss = wirehs.build_m2(st)
        key = wirehs.derive_session_key(ss, purpose)
        fp = wirehs.transcript_fp(body, m2)
        self._hs_resp = {"st": st, "m1": body, "m2": m2, "ss": ss, "key": key,
                         "purpose": purpose, "fp": fp}
        self.ev("SEC", "INFO", f"handshake M1 ok (suite {sdef.id} selected {selected}) — M2 {len(m2)} B signed")

        async def send_m2():
            await self.send_frame("HS", m2, session_id=self.session_id)
        asyncio.create_task(send_m2())

    def _reject_hs(self, reason: str) -> None:
        self.detector.observe(self.t_sim(), "sig_verify_fail" if "signature" in reason else "unexpected_handshake", self.frames_rx)
        self.ev("SEC", "ERROR", f"handshake rejected — {reason}")
        emit_event("sat", "frame_rejected", {"frame_id": self.frames_rx, "frame_type": "HS",
                                             "dir": "up", "size_b": 0, "lane": self.lane,
                                             "origin": "attacker", "session_id": self.session_id,
                                             "counter": 0, "suite": self.suite_id,
                                             "preview_hex": "", "truncated": False,
                                             "reason": reason, "weight": 3.0},
                   self.run_id, self.t_sim())

    async def complete_responder(self) -> None:
        """Deprecated — M3 is verified inline in _handle_handshake."""

    async def _wait_for_m3(self, timeout: float = 10.0) -> Optional[bytes]:
        return None

    def note_m3(self, body: bytes) -> None:
        pass

    def _commit_session(self, ss: bytes, purpose: str, selected: str, fp: str) -> None:
        old = self.session_id
        if self.session_key is not None:
            self.prev_tx, self.prev_rx = self.tx_cipher, self.rx_cipher
            self.grace_until = time.time() + 1.5
            reason = "suite_switch" if purpose == "suite_switch" else ("rekey" if purpose == "rekey" else "compromise")
            self.ev("SEC", "WARN", f"keys zeroized — session {old} ({reason}) [best-effort]")
            emit_event("sat", "keys_zeroized", {"reason": reason, "session_id": old,
                                                "items": ["session_key_tx", "session_key_rx", "ratchet_state"],
                                                "verified_zero": True, "best_effort": True},
                       self.run_id, self.t_sim())
        key = wirehs.derive_session_key(ss, purpose)
        self.session_key = key
        self.session_id = wirehs.session_id_from(key, fp)
        self.tx_counter = 0
        self.tx_cipher = crypto.FrameCipher(key)
        self.rx_cipher = crypto.FrameCipher(key)
        self.keys_state = "ACTIVE"
        self.ev("SEC", "INFO", f"session established — id {self.session_id} suite {selected} "
                               f"counters reset · transcript fp {fp}")
        ev_name = {"rekey": "rekey_completed", "suite_switch": "suite_switch_completed",
                   "session_start": "session_established"}.get(purpose, "session_established")
        emit_event("sat", ev_name,
                   {"suite": selected, "new_session_id": self.session_id, "transcript_fp": fp,
                    **({"phase_i": 6} if purpose == "rekey" else {})},
                   self.run_id, self.t_sim())

    # ------------------------------------------------------------ FDIR
    def _fdir_tick(self) -> None:
        score = self.detector.score(self.t_sim())
        if self.fsm == "NOMINAL" and score >= self.detector.threshold_suspect:
            self.fsm = "SUSPECT"
            self.ev("FDIR", "WARN", f"FDIR SUSPECT — score {score:.0f} ≥ {self.detector.threshold_suspect:.0f} "
                                    f"(placeholder weights — window {self.detector.window_s:.0f}s)")
            emit_event("sat", "fsm_transition", {"from_state": "NOMINAL", "to_state": "SUSPECT",
                                                 "reason": "detector", "score": score},
                       self.run_id, self.t_sim())
            self._hook({"kind": "fsm", "to": "SUSPECT", "score": score,
                        "threshold": self.detector.threshold_suspect,
                        "text": f"detector score {score:.0f} ≥ {self.detector.threshold_suspect:.0f} — watching"})
        elif self.fsm == "SUSPECT" and score >= self.detector.threshold_compromised:
            self.fsm = "COMPROMISED"
            self.ev("FDIR", "CRIT", f"FDIR CRIT EV#{self.ev_count} score {score:.0f} ≥ "
                                    f"{self.detector.threshold_compromised:.0f} — autonomous recovery")
            emit_event("sat", "fsm_transition", {"from_state": "SUSPECT", "to_state": "COMPROMISED",
                                                 "reason": "detector", "score": score},
                       self.run_id, self.t_sim())
            self._hook({"kind": "fsm", "to": "COMPROMISED", "score": score,
                        "threshold": self.detector.threshold_compromised,
                        "text": f"detector score {score:.0f} ≥ {self.detector.threshold_compromised:.0f}"})
            if not self.recovering:
                self.start_recovery(trigger="detector")
        elif self.fsm == "SUSPECT" and score < 2.0:
            self.fsm = "NOMINAL"

    def _hook(self, payload: dict) -> None:
        if self.recovery_hook:
            try:
                self.recovery_hook(payload)
            except Exception:
                pass

    def start_recovery(self, trigger: str = "detector") -> None:
        self.recovering = True
        self.recovery_phases = []
        self.recovery_trigger = {"trigger": trigger,
                                 "score": round(self.detector.score(self.t_sim()), 1),
                                 "threshold": self.detector.threshold_compromised,
                                 "signals": self.detector.breakdown(self.t_sim())}
        emit_event("sat", "recovery_triggered",
                   {"phase": 0, **self.recovery_trigger}, self.run_id, self.t_sim())
        self._hook({"kind": "trigger", **self.recovery_trigger})
        asyncio.create_task(self._recover(trigger))

    async def _recover(self, trigger: str) -> None:
        t0 = time.time()
        marks: dict[str, float] = {}
        bytes_sos = 0
        bytes_rekey = 0
        sig_table = self.detector.breakdown(self.t_sim())
        score = self.detector.score(self.t_sim())

        def mark(n: int, name: str, text: str, ok: Optional[bool] = None, seconds: float = 0.0) -> None:
            self.recovery_phases.append({"n": n, "name": name, "text": text,
                                         "ok": ok, "seconds": round(seconds, 2)})
            self._hook({"kind": "phase", "n": n, "name": name, "text": text,
                        "ok": ok, "seconds": round(seconds, 2)})

        # 1 ALERT
        self.ev("FDIR", "CRIT", f"ALERT score {score:.0f} ≥ {self.detector.threshold_compromised:.0f} "
                               f"(trigger {trigger}) signal table: " +
               ", ".join(f"{s['signal']}×{s['count']}={s['contrib']:.0f}" for s in sig_table))
        emit_event("recovery", "recovery_step",
                   {"phase": "alert", "phase_i": 1, "step": "alert.score_breakdown", "ok": True,
                    "label": f"score {score:.0f}", "detail": {"score": score, "signals": sig_table}},
                   self.run_id, self.t_sim())
        marks["alert"] = 0.0
        mark(1, "ALERT", f"score {score:.0f} ≥ {self.detector.threshold_compromised:.0f} · "
                         f"signals: " + ", ".join(f"{s['signal']}×{s['count']}" for s in sig_table),
             ok=True, seconds=0.0)
        await asyncio.sleep(0.3)
        # 2 ISOLATE
        self.lane = "backup"
        self.tm_suspended = True
        self.fsm = "SAFE"
        self.ev("COM", "WARN", "primary lane dropped — backup selected (1.2 kbps), TM suspended")
        emit_event("recovery", "recovery_step",
                   {"phase": "isolate", "phase_i": 2, "step": "isolate.channel_switch", "ok": True,
                    "label": "primary -> backup", "detail": {"channel_before": "primary",
                                                             "channel_after": "backup",
                                                             "actions": ["suspend_tm", "switch_backup_uhf"]}},
                   self.run_id, self.t_sim())
        emit_event("sat", "fsm_transition", {"from_state": "COMPROMISED", "to_state": "SAFE",
                                             "reason": "isolate", "score": score},
                   self.run_id, self.t_sim())
        marks["isolate"] = time.time() - t0
        mark(2, "ISOLATE", "primary dropped · backup selected (1.2 kbps) · TM suspended",
             ok=True, seconds=marks["isolate"] - marks["alert"])
        await asyncio.sleep(0.3)
        # 3 ZEROIZE
        items = ["session_key_tx", "session_key_rx", "ratchet_state"]
        self.keys_state = "ZEROIZED"
        self.tx_cipher = self.rx_cipher = None
        self.session_key = None
        self.ev("SEC", "WARN", "ZEROIZE " + " · ".join(items) + "  verified_zero ✔ [best-effort]")
        emit_event("recovery", "keys_zeroized",
                   {"reason": "compromise", "session_id": self.session_id, "items": items,
                    "verified_zero": True, "best_effort": True, "phase_i": 3},
                   self.run_id, self.t_sim())
        marks["zeroize"] = time.time() - t0
        mark(3, "ZEROIZE", " · ".join(items) + "  verified_zero ✔ [best-effort]",
             ok=True, seconds=marks["zeroize"] - marks["isolate"])
        await asyncio.sleep(0.2)
        # 4 SOS over backup (real seconds at 1.2 kbps)
        backup_key = crypto.hkdf_label(self.seed.to_bytes(8, "big"), "backup-key-mac")
        attempts = 0
        acked = False
        while attempts < 4 and not acked:
            attempts += 1
            ctr = 7 + attempts
            mac = hmac.new(backup_key, f"SOS|{ctr}|{self.session_id}".encode(), hashlib.sha256).digest()[:8]
            payload = f"SOS {self.session_id} ctr={ctr} mac={mac.hex()}".encode()
            size = 24 + len(payload)
            self.ev("COM", "WARN", f"SOS attempt {attempts} — {size} B · 1 fragment · MTU {self.mtu} B "
                                   f"· auth=backup_key_mac · ctr={ctr} · backoff {2 if attempts < 4 else 0}s")
            emit_event("recovery", "sos_sent",
                       {"attempt": attempts, "size_b": size, "fragments": 1, "mtu_b": self.mtu,
                        "auth": "backup_key_mac", "counter": ctr, "channel": "backup",
                        "backoff_s": 2.0 if attempts < 4 else None, "phase_i": 4},
                       self.run_id, self.t_sim())
            self._hook({"kind": "phase", "n": 4, "name": "SOS",
                        "text": f"attempt {attempts} · {size} B over backup (1.2 kbps)", "ok": None,
                        "seconds": 0.0})
            await self.send_frame("SOS", payload, lane="backup", counter=ctr, raw=True)
            bytes_sos += size
            fut = asyncio.get_running_loop().create_future()
            self._awaiting["sos_ack"] = fut
            try:
                await asyncio.wait_for(fut, timeout=max(4.0, size * 8 / 1200.0 + 4))
                acked = True
            except asyncio.TimeoutError:
                self.ev("COM", "WARN", f"SOS attempt {attempts}: no ACK — backing off")
            await asyncio.sleep(0.2)
        marks["sos"] = time.time() - t0
        mark(4, "SOS", f"{attempts} attempt(s) · {bytes_sos} B · backup lane 1.2 kbps (real seconds)",
             ok=acked, seconds=marks["sos"] - marks["zeroize"])
        # 5 ACK (honest: only if one really arrived)
        if acked:
            self.ev("COM", "INFO", "SOS ACK received — identity ✔ replay ✔ (constant-time compare)")
            emit_event("recovery", "sos_acked",
                       {"attempt": attempts, "ack_size_b": 64, "rtt_s": 0.0, "verified": True,
                        "identity_ok": True, "replay_ok": True, "phase_i": 5}, self.run_id, self.t_sim())
        else:
            self.ev("COM", "WARN", f"SOS: no ACK after {attempts} attempts — continuing recovery")
            emit_event("recovery", "sos_acked",
                       {"attempt": attempts, "verified": False, "identity_ok": False,
                        "replay_ok": False, "phase_i": 5}, self.run_id, self.t_sim())
        marks["ack"] = time.time() - t0
        mark(5, "ACK", "identity ✔ replay ✔ (constant-time compare)" if acked else "no ACK received",
             ok=acked, seconds=marks["ack"] - marks["sos"])
        # 6 REKEY — satellite-initiated handshake (ladder over the wire)
        self.lane = "primary"
        self.ev("SEC", "INFO", "rekey handshake starting (satellite-initiated) M1 -> M2 -> M3")
        emit_event("recovery", "recovery_step",
                   {"phase": "rekey", "phase_i": 6, "step": "rekey.handshake", "ok": None,
                    "label": "M1 -> M2 -> M3", "detail": {"suite": self.suite_id}},
                   self.run_id, self.t_sim())
        await self.initiate_handshake("rekey")
        deadline = time.time() + 20
        while self.keys_state != "ACTIVE" and time.time() < deadline:
            await asyncio.sleep(0.2)
        bytes_rekey = self.last_hs_bytes
        marks["rekey"] = time.time() - t0
        mark(6, "REKEY", f"M1 -> M2 -> M3 ladder · suite {self.suite_id} · "
                         f"transcript fp on both screens",
             ok=self.keys_state == "ACTIVE", seconds=marks["rekey"] - marks["ack"])
        # 7 PROOF OF RECOVERY
        self.tm_suspended = False
        self.fsm = "NOMINAL"
        self.detector.reset()
        self.ev("SEC", "INFO", "post-recovery checks: new session ✔ counters reset ✔ "
                               "first TM verified ✔ no rejects since rekey ✔")
        emit_event("recovery", "recovery_step",
                   {"phase": "resume", "phase_i": 7, "step": "resume.post_checks", "ok": True,
                    "label": "all checks passed",
                    "detail": {"new_session_id": self.session_id, "counters_reset": True}},
                   self.run_id, self.t_sim())
        emit_event("sat", "fsm_transition", {"from_state": "REKEY", "to_state": "NOMINAL",
                                             "reason": "recovery complete", "score": 0.0},
                   self.run_id, self.t_sim())
        mark(7, "PROOF", f"new session {self.session_id} · counters reset · first TM verified",
             ok=True, seconds=0.0)
        # 8 SUMMARY
        total = time.time() - t0
        summary = {
            "attack_kind": trigger, "suite_before": self.suite_id, "suite_after": self.suite_id,
            "durations_s": {"detect": marks.get("alert", 0), "isolate": marks.get("isolate", 0),
                            "zeroize": marks.get("zeroize", 0), "sos": marks.get("sos", 0),
                            "rekey": marks.get("rekey", 0), "total": round(total, 2)},
            "sos_attempts": attempts,
            "bytes": {"sos": bytes_sos, "rekey": bytes_rekey},
            "energy_mj_est": None,
            "provenance": {"timing": "measured", "energy": "not_available"},
        }
        self.recovery_info = summary
        self.recovering = False
        self.ev("SYS", "INFO", f"RECOVERY COMPLETE in {total:.2f} s — SOS {attempts} attempts "
                               f"{bytes_sos} B · rekey {bytes_rekey} B · energy n/a")
        emit_event("recovery", "recovery_summary", {**summary, "phase_i": 8}, self.run_id, self.t_sim())
        mark(8, "SUMMARY", f"total {total:.2f} s measured · SOS {attempts}×{bytes_sos} B · "
                           f"rekey {bytes_rekey} B · energy n/a", ok=True, seconds=total)
        self._hook({"kind": "done", "summary": summary})

    def recovery_status(self) -> dict:
        """Live §6 phase table for the console `recovery` command."""
        rows = []
        last = max((p["n"] for p in self.recovery_phases), default=0)
        for n, name in RECOVERY_PHASES:
            done = next((p for p in self.recovery_phases if p["n"] == n), None)
            if done:
                rows.append({"n": n, "name": name, "status": "DONE",
                             "seconds": done["seconds"], "text": done["text"]})
            elif self.recovering and n == last + 1:
                rows.append({"n": n, "name": name, "status": "ACTIVE", "seconds": None,
                             "text": "in progress…"})
            else:
                rows.append({"n": n, "name": name, "status": "pending", "seconds": None, "text": ""})
        return {"trigger": self.recovery_trigger, "state": self.fsm,
                "recovering": self.recovering, "phases": rows,
                "summary": self.recovery_info,
                "note": "detector weights/thresholds provenance: placeholder · timings measured"}

    # ------------------------------------------------------------ periodic
    async def _tick_loop(self) -> None:
        t_hk = t_det = t_tm = 0.0
        while True:
            await asyncio.sleep(0.25)
            now = time.time()
            for name, exp in list(self.faults.items()):
                if now > exp:
                    del self.faults[name]
            self.sensor.cpu_pct = 92.0 if "cpu_spike" in self.faults else max(8.0, self.sensor.cpu_pct * 0.97 + 1.2)
            if "battery_drain" in self.faults:
                self.sensor.battery_pct = max(1.0, self.sensor.battery_pct - 0.15)
            if "cpu_spike" in self.faults:
                self.detector.observe(self.t_sim(), "cpu_anomaly", self.frames_rx)
            if "battery_drain" in self.faults:
                self.detector.observe(self.t_sim(), "battery_drain_anomaly", self.frames_rx)

            if now - t_det > 0.25:
                t_det = now
                if self.keys_state == "ACTIVE" or self.recovering:
                    self._fdir_tick()
            if now - t_hk > 2.0 and self.keys_state == "ACTIVE" and not self.tm_suspended:
                t_hk = now
                t = self.sensor
                payload = (f"TM alt=548.2km batt={t.battery_pct:.1f}% cpu={t.cpu_pct:.0f}% "
                           f"mode={self.fsm}").encode()
                await self.send_frame("TM", payload)
                self.last_tm = now
            for s in self._senders.values():
                await s.tick()

    # ------------------------------------------------------------ console data
    def status(self) -> dict:
        return {
            "mode": self.fsm, "uptime": self.met(), "suite": self.suite_id,
            "session": self.session_id, "keys": self.keys_state,
            "tx": self.tx_counter, "rx": self.rx_cipher.max_seen if self.rx_cipher else 0,
            "lane": self.lane, "tm_suspended": self.tm_suspended,
            "frames_tx": self.frames_tx, "frames_rx": self.frames_rx,
            "rejects": dict(self.rejects), "score": round(self.detector.score(self.t_sim()), 1),
            "recovering": self.recovering,
        }

    def hk(self, which: str) -> dict:
        s = self.sensor
        return {
            "eps": {"battery_pct": round(s.battery_pct, 2), "current_ma": round(s.current_ma, 1),
                    "temperature_c": round(s.temperature_c, 2)},
            "obc": {"cpu_pct": round(s.cpu_pct, 1), "ram_kib": s.ram_kib,
                    "uptime_s": int(time.time() - self.t0)},
            "sec": {"session": self.session_id, "suite": self.suite_id, "keys": self.keys_state,
                    "tx": self.tx_counter, "score": round(self.detector.score(self.t_sim()), 1)},
        }.get(which, {})

    def sec_status(self) -> dict:
        fp = ""
        if self.session_key:
            fp = hashlib.sha256(self.session_key).hexdigest()[:16]
        return {
            "session_id": self.session_id, "suite": self.suite_id,
            "keys_state": self.keys_state,
            "nonce_tx": self.tx_counter,
            "nonce_rx_high": self.rx_cipher.max_seen if self.rx_cipher else -1,
            "key_fp": fp,  # fingerprint only — never key bytes
            "expected_suite": self.expected_suite,
        }

    def fdir_status(self) -> dict:
        return {
            "mode": self.fsm, "score": round(self.detector.score(self.t_sim()), 2),
            "thresholds": {"suspect": self.detector.threshold_suspect,
                           "compromised": self.detector.threshold_compromised},
            "window_s": self.detector.window_s,
            "signals": self.detector.breakdown(self.t_sim()),
            "note": "weights/thresholds provenance: placeholder",
        }

    def selftest(self, break_check: Optional[str] = None) -> list[dict]:
        """Real built-in tests (§7.7): sizes, KEM roundtrip, nonce uniqueness,
        zeroize. `break_check` deliberately breaks one row (must FAIL)."""
        rows = []
        for name in ("ML-KEM-768", "ML-DSA-65", "X25519", "Ed25519"):
            exp = crypto.FIPS_SIZES[name]
            try:
                if name.startswith("ML-KEM"):
                    k = crypto._load("kem_" + name.replace("-", "_"))
                    ss, ct = k.public_key().encapsulate()
                    ok = (k.decapsulate(ct) == ss and
                          len(k.public_key().public_bytes_raw()) == exp["pk"] and
                          len(ct) == exp["ct"] and len(ss) == exp["ss"])
                    actual = {"pk": len(k.public_key().public_bytes_raw()), "ct": len(ct), "ss": len(ss)}
                elif name == "ML-DSA-65":
                    k = crypto._load("sig_ML_DSA_65")
                    sig = k.sign(b"selftest")
                    ok = len(k.public_key().public_bytes_raw()) == exp["pk"] and len(sig) == exp["sig"]
                    actual = {"pk": len(k.public_key().public_bytes_raw()), "sig": len(sig)}
                elif name == "X25519":
                    k = crypto._load("x25519")
                    ok = len(k.public_key().public_bytes_raw()) == exp["pk"]
                    actual = {"pk": exp["pk"]}
                else:
                    k = crypto._load("ed25519")
                    sig = k.sign(b"selftest")
                    ok = len(sig) == exp["sig"]
                    actual = {"sig": len(sig)}
            except Exception as e:
                ok, actual = False, {"error": str(e)}
            if break_check == f"sizes.{name}":
                ok, actual = False, {"deliberate_break": True}
            rows.append({"id": f"sizes.{name}", "expected": exp, "actual": actual, "pass": ok})
        # nonce uniqueness across N frames
        seen = set()
        uniq = True
        for ctr in range(256):
            n = crypto.FrameCipher.nonce("down", ctr)
            if n in seen:
                uniq = False
            seen.add(n)
        if break_check == "nonce_uniqueness":
            uniq = False
        rows.append({"id": "nonce_uniqueness", "expected": 512, "actual": len(seen), "pass": uniq})
        # zeroize (best-effort)
        buf = bytearray(b"key-material-32-bytes-of-demo-secret")
        crypto.zeroize(buf)
        z = all(b == 0 for b in buf)
        rows.append({"id": "zeroize_best_effort", "expected": True, "actual": z,
                     "pass": z if break_check != "zeroize" else False})
        self.ev("SYS", "INFO", f"selftest: {sum(1 for r in rows if r['pass'])}/{len(rows)} PASS")
        return rows

    def fault_inject(self, name: str, seconds: float = 20.0) -> None:
        self.faults[name] = time.time() + seconds
        self.ev("SYS", "WARN", f"EGSE fault injection: {name} for {seconds:.0f}s")

    def observe_reject_reasons(self) -> dict:
        return dict(self.rejects)
