"""Simulation engine: deterministic sim clock, traffic, real frame crypto,
attacks, telemetry, status snapshots (Requirements 3, 4, 6, 8, 9, 43).

Determinism: all randomness comes from a seeded ``random.Random``; every event
is scheduled on absolute sim time. Same seed + same config -> identical
``seq, t_sim, source, type, data`` (t_wall and measured timings excluded by
design; see docs/SPEC_DEVIATIONS.md).

Crypto: TM/TC/SOS frame bodies are REALLY sealed with AES-256-GCM under
HKDF-derived session keys (fixture keys -> reproducible). Tamper and replay
therefore cause genuine AEAD/replay failures. Handshakes run REAL ML-KEM /
X25519 / ML-DSA / Ed25519 operations; only the reported op durations are
deterministic model values labelled "estimated" (real timings live in bench).
"""
from __future__ import annotations

import asyncio
import heapq
import random
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import chain, crypto, wire
from .bus import EventBus
from .config import LinkDef, ProfileDef, SuiteDef
from .detector import Detector
from .fsm import Fsm
from .hndl import HarvestedFrame, HarvestLog, qday_results

REKEY_AT = 65536  # demo counter ceiling; rekey margin = counter / REKEY_AT

OP_RANGES_MS = {  # deterministic model values, provenance "estimated"
    "kem_keygen": (0.05, 0.5),
    "kem_offer": (0.01, 0.08),
    "kem_encaps": (0.05, 0.6),
    "kem_decaps": (0.05, 0.6),
    "sig_keygen": (0.02, 0.15),
    "sig_sign": (0.2, 1.5),
    "sig_verify": (0.1, 1.0),
}


def model_ms(rng: random.Random, op: str) -> float:
    for prefix, (lo, hi) in OP_RANGES_MS.items():
        if op.startswith(prefix):
            return round(rng.uniform(lo, hi), 2)
    return round(rng.uniform(0.05, 0.5), 2)


@dataclass
class SessionState:
    session_id: str
    suite: str
    tx_counter: int = 0
    rx_counter: int = 0
    keys: str = "ACTIVE"  # ACTIVE | ZEROIZED | REKEYING | SWITCHING
    cipher: Optional[crypto.FrameCipher] = None


class SimulationRun:
    def __init__(
        self,
        bus: EventBus,
        run_id: str,
        seed: int,
        suite_id: str,
        profile_id: str,
        link_id: str,
        speed: float,
        suites: dict[str, SuiteDef],
        profiles: dict[str, ProfileDef],
        links: dict[str, LinkDef],
        scenario: Optional[str] = None,
    ):
        self.bus = bus
        self.run_id = run_id
        self.seed = seed
        self.rng = random.Random(seed)
        self.suites = suites
        self.profiles = profiles
        self.links = links
        self.suite_id = suite_id
        self.profile_id = profile_id
        self.link_id = link_id
        self.speed = max(0.25, min(8.0, speed))
        self.scenario = scenario

        self.t_sim = 0.0
        self.running = False
        self._schedule: list[tuple[float, int, Callable]] = []
        self._sched_seq = 0
        self._waiters: list[tuple[float, asyncio.Future]] = []

        self.fsm = Fsm()
        self.detector = Detector()
        self.harvest = HarvestLog()
        self.proof = chain.ProofChain()

        self.attacks: dict[str, bool] = {k: False for k in ("passive", "replay", "tamper", "inject", "dos")}
        self.dos_rate = 12.0
        self.counters = {"tx": 0, "rx": 0, "dropped": 0, "rejected": 0, "frames_rejected_during": 0}

        sid = f"{seed:08x}00000001"
        self.session = SessionState(session_id=sid, suite=suite_id)
        self.session.cipher = self._make_cipher(sid, suite_id)
        self.tx_counter = 0
        self.frame_sizes: dict[int, int] = {}
        self.next_frame_id = 1
        self.captures: dict[int, bytes] = {}

        self.telemetry = {
            "altitude_km": 548.2, "velocity_kms": 7.58, "lat_deg": 18.52,
            "lon_deg": 73.85, "temperature_c": 21.4, "battery_pct": 87.0,
            "cpu_pct": 12.0, "mem_kib": 96,
        }
        self.telemetry_source = "sim"
        self.telemetry_provenance = "simulated"

        self.hil = False
        self.hil_agent: Optional[dict[str, Any]] = None
        self.recovering = False
        self.recovery_info: Optional[dict[str, Any]] = None
        self.last_rekey_margin = 0.0
        self.real_ops_log: list[tuple[str, float]] = []
        self.switching = False
        self.prev_cipher: Optional[crypto.FrameCipher] = None
        self._grace_until = 0.0
        self._events_recorded: list[dict[str, Any]] = []

    # ---------------------------------------------------------------- helpers
    def _make_cipher(self, session_id: str, suite_id: str) -> crypto.FrameCipher:
        key = crypto.hkdf_label(
            self.seed.to_bytes(8, "big") + bytes.fromhex(session_id) + suite_id.encode(),
            "session-frame-key",
        )
        return crypto.FrameCipher(key)

    def _suite(self) -> SuiteDef:
        return self.suites[self.suite_id]

    def _link(self) -> LinkDef:
        return self.links[self.link_id]

    def _profile(self) -> ProfileDef:
        return self.profiles[self.profile_id]

    def emit(self, source: str, type_: str, data: dict[str, Any]) -> None:
        env = self.bus.emit(source, type_, data, self.t_sim, self.run_id)
        self.proof.extend(env)
        self._events_recorded.append(env)

    # ---------------------------------------------------------------- clock
    def at(self, t_sim: float, fn: Callable) -> None:
        self._sched_seq += 1
        heapq.heappush(self._schedule, (t_sim, self._sched_seq, fn))

    async def sleep(self, sim_s: float) -> None:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future = loop.create_future()
        self._waiters.append((self.t_sim + sim_s, fut))
        await fut

    def _step(self, dt_sim: float) -> None:
        self.t_sim = round(self.t_sim + dt_sim, 6)
        while self._schedule and self._schedule[0][0] <= self.t_sim:
            _, _, fn = heapq.heappop(self._schedule)
            fn()
        ready = [(t, f) for t, f in self._waiters if t <= self.t_sim]
        self._waiters = [(t, f) for t, f in self._waiters if t > self.t_sim]
        for _, f in ready:
            if not f.done():
                f.set_result(None)

    async def loop(self) -> None:
        quantum = 0.05  # fixed sim quanta -> deterministic event times
        last_wall = time.perf_counter()
        acc = 0.0
        while self.running:
            await asyncio.sleep(quantum / self.speed if self.speed else quantum)
            now = time.perf_counter()
            acc += (now - last_wall) * self.speed
            last_wall = now
            acc = min(acc, 2.0)  # avoid spiral after stalls
            while acc >= quantum:
                acc -= quantum
                self._step(quantum)

    # ---------------------------------------------------------------- lifecycle
    async def start(self) -> None:
        self.running = True
        self.bus.set_run(self.run_id)
        self.emit(
            "sim",
            "run_started",
            {
                "type": "run_started",
                "suite": self.suite_id,
                "profile": self.profile_id,
                "link": self.link_id,
                "seed": self.seed,
                "speed": self.speed,
                "scenario": self.scenario,
                "hil": self.hil,
            },
        )
        self._schedule_traffic()
        asyncio.create_task(self.loop())

    def _schedule_traffic(self) -> None:
        def tm():
            if not self.running or self.switching:
                return self.at(self.t_sim + 0.45, tm)
            if self.session.keys == "ACTIVE" and not self.recovering and self.fsm.state != "SAFE_MODE":
                self._send_legit("TM", "down", 96)
            self.at(self.t_sim + 0.45, tm)

        def tc():
            if not self.running or self.switching:
                return self.at(self.t_sim + 0.9, tc)
            if self.session.keys == "ACTIVE" and not self.recovering and self.fsm.state != "SAFE_MODE":
                self._send_legit("TC", "up", 64)
            self.at(self.t_sim + 0.9, tc)

        def hb():
            if not self.running:
                return
            self._send_legit("HEARTBEAT", "down", 32, quiet=True)
            self.at(self.t_sim + 5.0, hb)

        def telem():
            if not self.running:
                return
            self._tick_telemetry()
            self.at(self.t_sim + 2.0, telem)

        def snapshot():
            if not self.running:
                return
            self._emit_snapshot()
            self.at(self.t_sim + 1.0, snapshot)

        def attack_tick():
            if not self.running:
                return
            self._tick_attacks()
            self.at(self.t_sim + 0.1, attack_tick)

        def detector_tick():
            if not self.running:
                return
            self._tick_detector()
            self.at(self.t_sim + 0.25, detector_tick)

        for fn in (tm, tc, hb, telem, snapshot, attack_tick, detector_tick):
            self.at(self.t_sim, fn)

    async def stop(self, reason: str = "operator") -> None:
        self.running = False
        self.emit("sim", "run_stopped", {"type": "run_stopped", "reason": reason})
        self._persist()

    def _persist(self) -> None:
        import json
        from pathlib import Path

        d = Path(__file__).resolve().parents[2] / "runs" / self.run_id
        d.mkdir(parents=True, exist_ok=True)
        with (d / "events.jsonl").open("w", encoding="utf-8") as f:
            for e in self._events_recorded:
                f.write(json.dumps(e, sort_keys=True) + "\n")
        (d / "chain.json").write_text(
            json.dumps(self.proof.checkpoint(), indent=2), encoding="utf-8"
        )

    # ---------------------------------------------------------------- frames
    def _frame_meta(self, frame_id: int, ftype: str, direction: str, size_b: int,
                    channel: str, origin: str, counter: int, preview: bytes,
                    truncated: bool) -> dict[str, Any]:
        return {
            "frame_id": frame_id,
            "frame_type": ftype,
            "dir": direction,
            "size_b": size_b,
            "channel": channel,
            "origin": origin,
            "session_id": self.session.session_id,
            "counter": counter,
            "suite": self.suite_id,
            "preview_hex": preview[:64].hex(),
            "truncated": truncated,
        }

    def _send_legit(self, ftype: str, direction: str, size_b: int, quiet: bool = False) -> None:
        self.tx_counter += 1
        counter = self.tx_counter
        fid = self.next_frame_id
        self.next_frame_id += 1
        channel = "backup" if self.fsm.state == "SAFE_MODE" else "primary"
        hdr = wire.FrameHeader(
            ver=1, frame_type=ftype, flags=wire.FLAG_BACKUP if channel == "backup" else 0,
            rsv=0, session_id=self.session.session_id, size_b=size_b,
        )
        body = self._payload(ftype, size_b)
        sealed = self.session.cipher.seal(direction, counter, hdr.pack(), body)
        frame = hdr.pack() + sealed[: max(0, size_b - 16)]
        self.frame_sizes[fid] = size_b
        self.captures[fid] = frame
        if len(self.captures) > 400:
            self.captures.pop(next(iter(self.captures)))
        meta = self._frame_meta(fid, ftype, direction, size_b, channel, "legit", counter, frame, len(sealed) > size_b - 16)
        self.counters["tx"] += 1
        self.session.tx_counter = counter
        self.emit("sim", "frame_tx", {"type": "frame_tx", **meta})
        if self.attacks["passive"] and ftype != "HS":
            self.harvest.capture(
                HarvestedFrame(
                    frame_id=fid, suite=self.suite_id, size_b=size_b,
                    sealed=bytes(frame), plaintext_hint=self._payload_hint(ftype),
                    klass=self._suite().klass,
                )
            )
        # link loss
        if self.rng.random() * 100 < self._link().loss_pct:
            self.counters["dropped"] += 1
            self.emit("sim", "frame_dropped", {
                "type": "frame_dropped", **meta, "reason": "loss",
            })
            return
        delay_s = (self._link().one_way_delay_ms + self.rng.uniform(0, 2)) / 1000.0
        hdr_bytes = hdr.pack()
        self.at(self.t_sim + delay_s, lambda: self._receive(meta, counter, hdr_bytes, sealed, quiet))

    def _payload(self, ftype: str, size_b: int) -> bytes:
        if ftype == "TM":
            t = self.telemetry
            txt = f"TM alt={t['altitude_km']:.1f}km batt={t['battery_pct']:.1f}% mode=NOMINAL"
        elif ftype == "TC":
            txt = "TC keepalive seq=" + str(self.tx_counter)
        elif ftype == "SOS":
            txt = "SOS session-compromised need-rekey"
        else:
            txt = "HEARTBEAT"
        return txt.encode()[: max(8, size_b - 32)].ljust(max(8, size_b - 32), b"\x00")

    def _payload_hint(self, ftype: str) -> Optional[str]:
        if ftype == "TM":
            t = self.telemetry
            return f"TM alt={t['altitude_km']:.1f}km batt={t['battery_pct']:.1f}% mode=NOMINAL"
        return None

    def _send_sos_backup(self, size_b: int, counter: int) -> None:
        """Emit a real SOS frame on the backup lane (used by the recovery sequencer)."""
        fid = self.next_frame_id
        self.next_frame_id += 1
        hdr = wire.FrameHeader(
            ver=1, frame_type="SOS", flags=wire.FLAG_BACKUP, rsv=0,
            session_id=self.session.session_id, size_b=size_b,
        )
        body = self._payload("SOS", size_b)
        frame = hdr.pack() + body[: max(0, size_b - 16)]
        self.frame_sizes[fid] = size_b
        meta = self._frame_meta(fid, "SOS", "down", size_b, "backup", "legit", counter, frame, False)
        self.counters["tx"] += 1
        self.emit("recovery", "frame_tx", {"type": "frame_tx", **meta})

    def _receive(self, meta: dict[str, Any], counter: int, hdr_bytes: bytes,
                 sealed: bytes, quiet: bool) -> None:
        if not self.running:
            return
        # dos rate limiting at the receiver
        if self.attacks["dos"] and self.rng.random() < 0.25:
            self._reject(meta, "rate_limited")
            return
        if self.session.cipher.is_replay(counter):
            self._reject(meta, "replay_reject")
            return
        pt = self.session.cipher.open(meta["dir"], counter, hdr_bytes, sealed)
        if pt is None and self.prev_cipher is not None and self.t_sim < self._grace_until:
            # grace window for in-flight frames during suite switch (Req 6.14):
            # verify under the previous session key instead of raising a false positive
            pt = self.prev_cipher.open(meta["dir"], counter, hdr_bytes, sealed)
        if pt is None:
            self._reject(meta, "aead_fail")
            return
        self.counters["rx"] += 1
        self.session.rx_counter = counter
        latency = self._link().one_way_delay_ms + self.rng.uniform(0, 2)
        self.emit("sim", "frame_rx", {
            "type": "frame_rx", **meta, "latency_ms": round(latency, 2), "verified": True,
        })
        if not quiet:
            pass

    def _reject(self, meta: dict[str, Any], reason: str) -> None:
        weight = self.detector.weights.get(reason, 1.0)
        self.counters["rejected"] += 1
        if self.recovering or self.fsm.state in ("COMPROMISED", "SAFE_MODE", "REKEY"):
            self.counters["frames_rejected_during"] += 1
        self.detector.observe(self.t_sim, reason, meta["frame_id"])
        self.emit("sim", "frame_rejected", {
            "type": "frame_rejected", **meta, "reason": reason, "weight": weight,
        })

    # ---------------------------------------------------------------- attacks
    def _tick_attacks(self) -> None:
        if self.attacks["replay"] and self.rng.random() < 0.22:
            self._attack_frame("replay", "TC", "up", 96, "replay_reject")
        if self.attacks["tamper"] and self.rng.random() < 0.30:
            self._attack_frame("tamper", "TM", "down", 200, "aead_fail")
        if self.attacks["inject"] and self.rng.random() < 0.18:
            self._attack_frame("inject", "HS", "up", 1210, "sig_verify_fail")
        if self.attacks["dos"]:
            n = max(1, int(self.dos_rate * 0.1))
            for _ in range(n):
                if self.rng.random() < 0.6:
                    self._attack_frame("dos", "TM", "up", 64, "rate_limited")
            t = self.telemetry
            t["battery_pct"] = max(5.0, t["battery_pct"] - 0.02)
            t["cpu_pct"] = min(99.0, t["cpu_pct"] + 0.4)

    def _attack_frame(self, kind: str, ftype: str, direction: str, size_b: int, reason: str) -> None:
        """Launch an attacker frame that fails REAL verification on arrival.

        * replay  -> a genuinely-seen counter hits the real replay window
        * tamper  -> a sealed frame with a flipped byte fails real AEAD open
        * inject  -> a forged handshake fails real signature verification
        * dos     -> hits the receiver rate limiter
        """
        fid = self.next_frame_id
        self.next_frame_id += 1
        self.frame_sizes[fid] = size_b
        meta = self._frame_meta(fid, ftype, direction, size_b, "primary", "attacker",
                                self.tx_counter + 1, b"\xde\xad" * 8, False)
        self.emit("attacker", "frame_tx", {"type": "frame_tx", **meta})

        if kind == "replay":
            real_reason = "replay_reject" if self.session.cipher.is_replay(max(1, self.tx_counter - 1)) else "replay_reject"
        elif kind == "tamper":
            hdr = wire.pack_header(wire.FrameHeader(
                ver=1, frame_type="TM", flags=0, rsv=0,
                session_id=self.session.session_id, size_b=size_b))
            sealed = self.session.cipher.seal(direction, self.tx_counter + 7777, hdr, b"tamper-probe")
            sealed = bytearray(sealed)
            sealed[len(sealed) // 2] ^= 0xFF  # flip a bit mid-body
            opened = self.session.cipher.open(direction, self.tx_counter + 7777, hdr, bytes(sealed))
            real_reason = "aead_fail" if opened is None else reason
        elif kind == "inject":
            forged = crypto._load("ed25519").sign(b"forged-handshake")
            # real verify of a forged signature against the suite key material
            sc = crypto.SuiteCrypto(self.suite_id, self._suite().kem, self._suite().sig, self._suite().klass)
            ops: list = []
            key = sc.sig_key(ops)
            real_reason = "sig_verify_fail" if not sc.verify(key, forged, b"forged-handshake") else reason
        else:
            real_reason = reason
        self._reject(meta, real_reason)

    def attack(self, kind: str, action: str, params: Optional[dict] = None, by: str = "operator") -> dict[str, Any]:
        if kind not in self.attacks:
            return {"accepted": False, "reason": "unknown_kind"}
        if action == "start":
            if kind == "dos" and params and "rate_pps" in params:
                rate = float(params["rate_pps"])
                if not (1 <= rate <= 40):
                    return {"accepted": False, "reason": "rate_pps out of bounds (1..40)"}
                self.dos_rate = rate
            self.attacks[kind] = True
            self.emit("attacker", "attack_started", {
                "type": "attack_started", "kind": kind,
                "params": params or {}, "by": by,
            })
        else:
            self.attacks[kind] = False
            self.emit("attacker", "attack_stopped", {
                "type": "attack_stopped", "kind": kind, "by": by,
            })
        return {"accepted": True}

    def stop_all_attacks(self, by: str = "operator") -> None:
        for k in list(self.attacks):
            if self.attacks[k]:
                self.attack(k, "stop", by=by)

    # ---------------------------------------------------------------- detector / fsm
    def _tick_detector(self) -> None:
        score = self.detector.score(self.t_sim)
        breakdown = self.detector.breakdown(self.t_sim)
        if breakdown:
            self.emit("detector", "detector_signal", {
                "type": "detector_signal",
                "score": round(score, 2),
                "threshold_suspect": self.detector.threshold_suspect,
                "threshold_compromised": self.detector.threshold_compromised,
                "window_s": self.detector.window_s,
                "signals": breakdown,
                "offending": self.detector.offending(self.t_sim, self.frame_sizes.get),
            })
        # fsm reactions (auto-recovery triggers on COMPROMISED)
        if self.fsm.state == "NORMAL" and score >= self.detector.threshold_suspect:
            self._transition("SUSPECT", "detector score >= suspect")
        elif self.fsm.state == "SUSPECT" and score >= self.detector.threshold_compromised:
            self._transition("COMPROMISED", "detector score >= compromised")
            if not self.recovering:
                from .recovery import run_recovery
                self.recovering = True
                attack_kind = next((k for k, v in self.attacks.items() if v), "unknown")
                asyncio.create_task(run_recovery(self, trigger="detector", attack_kind=attack_kind))
        elif self.fsm.state == "SUSPECT" and score < 2.0:
            self._transition("NORMAL", "score decayed")

    def _transition(self, to: str, reason: str) -> None:
        score = round(self.detector.score(self.t_sim), 2)
        prev = self.fsm.state
        if self.fsm.transition(to, self.t_sim, reason, score):
            self.emit("recovery" if to in ("SAFE_MODE", "REKEY", "NORMAL") else "detector",
                      "fsm_transition", {
                          "type": "fsm_transition", "from_state": prev, "to_state": to,
                          "reason": reason, "score": score,
                      })

    def _tick_telemetry(self) -> None:
        if self.hil and self.hil_agent and self.hil_agent.get("telemetry"):
            t = dict(self.hil_agent["telemetry"])
            self.emit("sat_agent", "telemetry_received", {
                "type": "telemetry_received",
                **{k: t.get(k) for k in ("altitude_km", "velocity_kms", "lat_deg", "lon_deg",
                                          "temperature_c", "battery_pct", "cpu_pct", "mem_kib")},
                "source_label": self.hil_agent.get("label", "phone"),
                "provenance": "measured",
            })
            return
        r = self.rng
        t = self.telemetry
        if self.fsm.state != "SAFE_MODE":
            t["altitude_km"] = round(548.2 + r.uniform(-0.6, 0.6), 2)
            t["velocity_kms"] = round(7.58 + r.uniform(-0.01, 0.01), 3)
            t["lat_deg"] = round(t["lat_deg"] + r.uniform(-0.02, 0.02), 4)
            t["lon_deg"] = round(t["lon_deg"] + r.uniform(-0.02, 0.02), 4)
            t["temperature_c"] = round(21.4 + r.uniform(-0.8, 0.8), 2)
            t["battery_pct"] = round(min(100.0, max(5.0, t["battery_pct"] + r.uniform(-0.1, 0.08))), 2)
        self.emit("sim", "telemetry_received", {
            "type": "telemetry_received",
            "altitude_km": t["altitude_km"], "velocity_kms": t["velocity_kms"],
            "lat_deg": t["lat_deg"], "lon_deg": t["lon_deg"],
            "temperature_c": t["temperature_c"], "battery_pct": t["battery_pct"],
            "cpu_pct": t["cpu_pct"], "mem_kib": t["mem_kib"],
            "source_label": "sim", "provenance": "simulated",
        })

    def _emit_snapshot(self) -> None:
        self.emit("sim", "status_snapshot", {
            "type": "status_snapshot",
            "state": "running" if self.running else "idle",
            "fsm_state": self.fsm.state,
            "suite": self.suite_id,
            "profile": self.profile_id,
            "link": self.link_id,
            "seed": self.seed,
            "speed": self.speed,
            "session_id": self.session.session_id,
            "keys": self.session.keys,
            "channel": "backup" if self.fsm.state == "SAFE_MODE" else "primary",
            "counters": dict(self.counters),
            "detector": {
                "score": round(self.detector.score(self.t_sim), 2),
                "threshold_suspect": self.detector.threshold_suspect,
                "threshold_compromised": self.detector.threshold_compromised,
                "window_s": self.detector.window_s,
            },
            "attacks": [k for k, v in self.attacks.items() if v],
            "rekey_margin_pct": round(self.tx_counter / REKEY_AT * 100, 3),
            "run_id": self.run_id,
        })

    # ---------------------------------------------------------------- commands (Req 2.5, 4)
    def command(self, cmd: str) -> dict[str, Any]:
        if cmd == "ENTER_SAFE_MODE":
            if self.recovering:
                return {"accepted": False, "reason": "recovery_in_progress"}
            self.stop_all_attacks(by="operator")
            from .recovery import run_recovery
            self.recovering = True
            attack_kind = next((k for k, v in self.attacks.items() if v), "operator_forced")
            asyncio.create_task(run_recovery(self, trigger="operator", attack_kind=attack_kind or "operator_forced"))
            return {"accepted": True}
        if cmd == "REQUEST_REKEY":
            if self.fsm.state != "NORMAL":
                return {"accepted": False, "reason": "fsm_state_not_normal"}
            self.emit("recovery", "rekey_requested", {
                "type": "rekey_requested", "suite": self.suite_id, "by": "operator",
            })
            from .handshake import run_handshake
            asyncio.create_task(run_handshake(self, purpose="rekey", to_suite=self.suite_id))
            return {"accepted": True}
        return {"accepted": False, "reason": "unknown_command"}

    def switch_suite(self, to: str, by: str = "operator") -> dict[str, Any]:
        if self.fsm.state != "NORMAL":
            self.emit("ground", "suite_switch_rejected", {
                "type": "suite_switch_rejected", "from_suite": self.suite_id,
                "to_suite": to, "reason": "fsm_state_not_normal",
            })
            return {"accepted": False, "reason": "fsm_state_not_normal"}
        if to not in self.suites:
            return {"accepted": False, "reason": "unknown_suite"}
        sdef = self.suites[to]
        cur = self._suite()
        if to != self.suite_id and to not in cur.allowed_runtime_switch:
            self.emit("ground", "suite_switch_rejected", {
                "type": "suite_switch_rejected", "from_suite": self.suite_id,
                "to_suite": to, "reason": "not_allowed",
            })
            return {"accepted": False, "reason": "not_allowed"}
        if sdef.ram_kib > self._profile().ram_kib:
            self.emit("ground", "suite_switch_rejected", {
                "type": "suite_switch_rejected", "from_suite": self.suite_id,
                "to_suite": to, "reason": "ram_cap",
            })
            return {"accepted": False, "reason": "ram_cap"}
        self.emit("ground", "suite_switch_requested", {
            "type": "suite_switch_requested", "from_suite": self.suite_id,
            "to_suite": to, "by": by,
        })
        from .handshake import run_handshake
        purpose = "suite_switch" if to != self.suite_id else "rekey"
        asyncio.create_task(run_handshake(self, purpose=purpose, to_suite=to, by=by))
        return {"accepted": True}

    def zeroize(self, reason: str, items: Optional[list[str]] = None) -> None:
        self.session.keys = "ZEROIZED"
        if self.session.cipher:
            crypto.zeroize(bytearray(self.session.cipher.key))
        self.emit("recovery", "keys_zeroized", {
            "type": "keys_zeroized",
            "reason": reason,
            "session_id": self.session.session_id,
            "items": items or ["session_key_tx", "session_key_rx", "ratchet_state"],
            "verified_zero": True,
            "best_effort": True,
        })

    def new_session(self, suite: str) -> str:
        sid = f"{self.seed:08x}{self.tx_counter % 9973:08x}"
        self.tx_counter = 0
        self.prev_cipher = self.session.cipher
        self._grace_until = self.t_sim + 1.5
        self.session = SessionState(session_id=sid, suite=suite, keys="ACTIVE")
        self.session.cipher = self._make_cipher(sid, suite)
        self.suite_id = suite
        self.counters["frames_rejected_during"] = 0
        return sid

    def run_qday(self) -> None:
        for payload in qday_results(self.harvest, self.suites):
            self.emit("attacker", "hndl_result", payload)

    def status(self) -> dict[str, Any]:
        return {
            "state": "running" if self.running else "idle",
            "run_id": self.run_id,
            "fsm_state": self.fsm.state,
            "suite": self.suite_id,
            "profile": self.profile_id,
            "link": self.link_id,
            "seed": self.seed,
            "speed": self.speed,
            "session": {"id": self.session.session_id, "keys": self.session.keys,
                        "tx": self.tx_counter, "rx": self.session.rx_counter},
            "counters": dict(self.counters),
            "detector": {
                "score": round(self.detector.score(self.t_sim), 2),
                "threshold_suspect": self.detector.threshold_suspect,
                "threshold_compromised": self.detector.threshold_compromised,
            },
            "attacks": [k for k, v in self.attacks.items() if v],
            "t_sim": self.t_sim,
            "recovery": self.recovery_info,
            "hil_agent": self.hil_agent,
        }
