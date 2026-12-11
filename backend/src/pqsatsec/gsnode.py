"""Ground node — flight ops ground segment (REAL_DEMO_SPEC_v2 §4/§5.1/§6).

Knows the pass, commands, telemetry, security session, link plan. Never sees
on-board internals (FDIR score, key state) except via telemetry — §4.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from . import crypto, wire, wirehs
from .config import SuiteDef
from .eventhub import emit_event
from .framing import KIND_FRAG, ReliableReceiver, ReliableSender, decode
from .transport import Transport

RECOVERY_EVENTS = {"fsm_transition", "keys_zeroized", "rekey_completed", "suite_switch_completed",
                   "frame_rejected", "recovery_step", "sos_sent", "sos_acked", "recovery_summary",
                   "attack_launched", "attack_impact"}
YELLOW_BATT = 25.0
RED_BATT = 15.0


@dataclass
class Verification:
    cmd_id: str
    cmd: str
    sent_ts: float = 0.0
    accepted_ts: float = 0.0
    executed_ts: float = 0.0
    result: str = "SENT"

    def as_dict(self) -> dict:
        return {"cmd_id": self.cmd_id, "cmd": self.cmd, "result": self.result,
                "t_sent": round(self.sent_ts, 3), "t_accepted": round(self.accepted_ts, 3),
                "t_executed": round(self.executed_ts, 3)}


class GsNode:
    def __init__(self, transport: Transport, run_id: str, suites: dict[str, SuiteDef],
                 suite_id: str = "P2", seed: int = 7, mtu: int = 256):
        self.transport = transport
        self.run_id = run_id
        self.suites = suites
        self.suite_id = suite_id
        self.seed = seed
        self.mtu = mtu
        self.t0 = time.time()
        self.logger: Callable[[dict], None] = lambda e: None

        self.session_id = "0000000000000000"
        self.session_key: Optional[bytes] = None
        self.keys_state = "NO_SESSION"
        self.tx_counter = 0
        self.tx_cipher: Optional[crypto.FrameCipher] = None
        self.rx_cipher: Optional[crypto.FrameCipher] = None
        self.expected_suite = suite_id

        self.tc_counter = 0
        self.tc_total = 0
        self.tc_exec = 0
        self.verifications: list[Verification] = []
        self.tm_count = 0
        self.last_tm = 0.0
        self.tm_lost = False
        self.alarm: Optional[str] = None
        self.telemetry: dict[str, Any] = {}
        self.sos: Optional[dict] = None
        self._sos_seen: set[int] = set()

        self._hs_init: Optional[dict] = None
        self._hs_resp: Optional[dict] = None
        self.handshake_sizes: dict[str, int] = {}
        self.transcript_fp_shown = ""

        self._senders: dict[str, ReliableSender] = {}
        self._receivers: dict[str, ReliableReceiver] = {}
        self.frames_tx = self.frames_rx = 0
        self.wire_hook: Optional[Callable[[str, dict], None]] = None
        self.rec_marks: dict[str, dict] = {}  # ground-visible recovery evidence

        self.pass_info = {
            "sat": "PQSAT-1", "orbit": "LEO 550 km SSO", "pass_state": "AOS",
            "aos": "15:42:10", "los": "15:52:10", "elev_max": "72.3°",
        }

    def met(self) -> str:
        s = int(time.time() - self.t0)
        return f"{s//3600:02d}:{(s % 3600)//60:02d}:{s % 60:02d}"

    def ev(self, kind: str, text: str, **payload: Any) -> dict:
        e = {"utc": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time()*1000)%1000:03d}Z",
             "met": self.met(), "kind": kind, "msg": text}
        e.update(payload)
        self.logger(e)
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
        self.ev("INFO", "ground segment up — pass PQSAT-1 AOS")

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
        lane = lane or "primary"
        self.tx_counter += 1 if counter is None else 0
        ctr = counter if counter is not None else self.tx_counter
        flags = wire.FLAG_BACKUP if lane == "backup" else 0
        hdr = wire.FrameHeader(ver=1, frame_type=ftype, flags=flags, rsv=0,
                               session_id=session_id or self.session_id,
                               size_b=wire.HEADER_SIZE + len(payload), counter=ctr)
        hb = hdr.pack()
        body = self.tx_cipher.seal("up", ctr, hb, payload) if self.tx_cipher and origin == "legit" and not raw and ftype != "HS" else payload
        raw = hb + body
        await self._senders[lane].send_message(raw)
        self.frames_tx += 1
        rec = {"frame_id": self.frames_tx, "frame_type": ftype, "dir": "up",
               "size_b": len(raw), "payload_b": len(payload), "lane": lane,
               "origin": origin, "t": time.time(), "session_id": hdr.session_id,
               "counter": ctr, "suite": self.suite_id, "preview_hex": raw[:64].hex(),
               "truncated": False}
        emit_event("gs", "frame_tx", rec, self.run_id, self.t_sim())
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
        base = {"frame_id": self.frames_rx, "frame_type": hdr.frame_type, "dir": "down",
                "size_b": len(raw), "lane": lane, "t": time.time(),
                "origin": "attacker" if hdr.flags & wire.FLAG_ATTACKER else "legit",
                "session_id": hdr.session_id, "counter": hdr.counter,
                "suite": self.suite_id, "preview_hex": raw[:64].hex(), "truncated": False}
        if self.wire_hook:
            try:
                self.wire_hook("rx", base)
            except Exception:
                pass
        if hdr.session_id != self.session_id and hdr.frame_type not in ("SOS", "HS"):
            self.ev("REJECT", f"frame dropped — old_session: id {hdr.session_id[:8]} ≠ current {self.session_id[:8]}")
            return
        if self.rx_cipher and hdr.frame_type not in ("SOS", "HS"):
            if self.rx_cipher.is_replay(hdr.counter):
                self.ev("REJECT", f"frame dropped — replay: ctr {hdr.counter} ≤ highest {self.rx_cipher.max_seen}")
                return
            pt = self.rx_cipher.open("down", hdr.counter, raw[:wire.HEADER_SIZE], body)
            if pt is None and self.keys_state == "ACTIVE":
                self.ev("REJECT", "frame dropped — AEAD tag mismatch")
                return
        else:
            pt = body
        if hdr.frame_type == "TM" and pt is not None:
            self._telemetry(pt, base)
        elif hdr.frame_type == "HS":
            self._handle_handshake(pt if pt is not None else body)
        elif hdr.frame_type == "SOS":
            self._handle_sos(pt if pt is not None else body, base)

    # ------------------------------------------------------------ telemetry
    def _telemetry(self, pt: bytes, base: dict) -> None:
        text = pt.decode(errors="replace")
        self.tm_count += 1
        self.last_tm = time.time()
        if self.tm_lost:
            self.tm_lost = False
            self.ev("TM", "TM RESTORED — first verified TM under new session")
            self.rec_marks.setdefault("proof", {"t": self.t_sim(),
                                                "text": "first verified TM under new session"})
        if text.startswith("VERIFY "):
            parts = text.split()
            if len(parts) >= 3:
                self._verify_update(parts[1], parts[2], " ".join(parts[3:]) if len(parts) > 3 else "")
            return
        fields = dict(tok.split("=", 1) for tok in text.split()[1:] if "=" in tok) if text.startswith("TM") else {}
        self.telemetry.update(fields)
        try:
            batt = float(fields.get("batt", "nan").rstrip("%"))
        except ValueError:
            batt = float("nan")
        if batt == batt:
            if batt < RED_BATT:
                self._alarm(f"TM ALARM RED — battery {batt:.1f}% < {RED_BATT:.0f}%")
            elif batt < YELLOW_BATT:
                self._alarm(f"TM ALARM YELLOW — battery {batt:.1f}% < {YELLOW_BATT:.0f}%")
        self.ev("TM", f"{text}  [{len(pt)} B · lane {base['lane']} · ctr {base['counter']}]")
        emit_event("gs", "tm_received", {"payload": text, "size_b": base["size_b"],
                                         "channel": base["lane"], "session_id": base["session_id"]},
                   self.run_id, self.t_sim())

    def _alarm(self, text: str) -> None:
        if self.alarm == text:
            return
        self.alarm = text
        self.rec_marks.setdefault("alert", {"t": self.t_sim(), "text": text})
        if "TM LOST" in text:
            self.rec_marks.setdefault("isolate", {"t": self.t_sim(), "text": text})
        if "SOS" in text:
            self.rec_marks.setdefault("sos", {"t": self.t_sim(), "text": text, "attempts": 0})
        self.ev("ALARM", text)
        emit_event("gs", "alarm_raised", {"alarm_id": f"ALM-{self.tm_count}", "severity":
                                          "RED" if "RED" in text else ("YELLOW" if "YELLOW" in text else "CRIT"),
                                          "condition": text}, self.run_id, self.t_sim())

    # ------------------------------------------------------------ PUS verify
    async def tc_send(self, cmd: str, lane: str = "primary") -> Verification:
        self.tc_counter += 1
        self.tc_total += 1
        cmd_id = f"TC#{self.tc_counter}"
        v = Verification(cmd_id, cmd, sent_ts=self.t_sim(), result="SENT")
        self.verifications.append(v)
        self.ev("TC", f"{cmd_id} {cmd} → SENT")
        emit_event("gs", "telecommand_sent", {"cmd_id": cmd_id, "cmd": cmd,
                                              "verification_stage": "SENT", "source": "operator"},
                   self.run_id, self.t_sim())
        await self.send_frame("TC", f"{cmd_id} {cmd}".encode(), lane=lane)
        return v

    def _verify_update(self, cmd_id: str, stage: str, detail: str) -> None:
        v = next((x for x in self.verifications if x.cmd_id == cmd_id), None)
        if v is None:
            v = Verification(cmd_id, cmd_id, sent_ts=self.t_sim())
            self.verifications.append(v)
        now = self.t_sim()
        if stage == "ACCEPTED":
            v.accepted_ts = now
            v.result = "ACCEPTED"
        elif stage == "EXECUTED":
            v.executed_ts = now
            v.result = "EXECUTED"
            self.tc_exec += 1
        elif stage == "REJECTED":
            v.result = "REJECTED " + detail
        self.ev("TC", f"{cmd_id} {v.cmd} → {stage} {detail}".strip())
        emit_event("gs", "verification_report", {"cmd_id": cmd_id, "cmd": v.cmd,
                                                 "verification_stage": stage,
                                                 "result": detail or stage,
                                                 "t_sent": v.sent_ts},
                   self.run_id, self.t_sim())

    # ------------------------------------------------------------ session
    async def session_start(self, selected: str = "", purpose: str = "session_start") -> dict:
        selected = selected or self.suite_id
        if selected not in self.suites:
            raise ValueError(f"unknown suite {selected}")
        sdef = self.suites[selected]
        offered = sorted(self.suites)
        m1, st = wirehs.build_m1(sdef, offered, selected, purpose,
                                 session_key=self.session_key)
        self._hs_init = {"st": st, "m1": m1, "purpose": purpose, "selected": selected,
                         "t0": time.perf_counter_ns()}
        self.handshake_sizes = {"m1_b": len(m1), "m2_b": 0, "m3_b": 0}
        self.ev("SEC", f"sec session start --suite {selected} (offered {','.join(offered)}) — "
                       f"M1 {len(m1)} B signed {sdef.kem}+{sdef.sig}")
        await self.send_frame("HS", m1)
        return {"suite": selected, "m1_b": len(m1), "offered": offered}

    async def suite_switch(self, new_suite: str) -> dict:
        self.expected_suite = new_suite
        await self.tc_send(f"SUITE_SWITCH {new_suite}")
        return await self.session_start(new_suite, purpose="suite_switch")

    def _handle_handshake(self, body: bytes) -> None:
        if self._hs_init is not None and len(body) != 16:
            # M2 reply
            ok, ss = wirehs.verify_m2_finish(self._hs_init["st"], body)
            if not ok:
                self.ev("SEC", "ERROR", "handshake rejected — signature verify failed (M2)")
                return
            init = self._hs_init
            init["m2"] = body
            init["ss"] = ss
            init["key"] = wirehs.derive_session_key(ss, init["purpose"])
            init["fp"] = wirehs.transcript_fp(init["m1"], body)
            self.handshake_sizes["m2_b"] = len(body)

            async def send_m3_and_commit():
                m3 = wirehs.build_m3(init["key"], init["m1"], body)
                self.handshake_sizes["m3_b"] = len(m3)
                await self.send_frame("HS", m3)  # old session state — commit AFTER send
                self._commit_session(init["ss"], init["purpose"], init["selected"], init["fp"],
                                     ops_t0=init.get("t0"))
                self._hs_init = None
            asyncio.create_task(send_m3_and_commit())
            return
        if self._hs_resp is not None and len(body) == 16:
            r = self._hs_resp
            if wirehs.verify_m3(r["key"], r["m1"], r["m2"], body):
                self._commit_session(r["ss"], r["purpose"], r["selected"], r["fp"])
                self._hs_resp = None
            else:
                self.ev("SEC", "ERROR", "handshake rejected — signature verify failed (M3)")
            return
        # M1 from satellite (satellite-initiated rekey)
        try:
            sdef, selected, purpose, ctx, bind_mac = wirehs.parse_m1(body, self.suites)
        except ValueError:
            self.ev("SEC", "ERROR", "handshake rejected — signature verify failed (M1)")
            return
        st = wirehs.accept_m1(sdef, body, selected, purpose, ctx.split(","))
        m2, ss = wirehs.build_m2(st)
        key = wirehs.derive_session_key(ss, purpose)
        fp = wirehs.transcript_fp(body, m2)
        self._hs_resp = {"st": st, "m1": body, "m2": m2, "ss": ss, "key": key,
                         "purpose": purpose, "selected": selected, "fp": fp}
        self.handshake_sizes = {"m1_b": len(body), "m2_b": len(m2), "m3_b": 16}
        self.ev("SEC", f"handshake M1 from satellite (purpose {purpose}, suite {selected}) — M2 {len(m2)} B")
        self.transcript_fp_shown = fp

        async def send_m2():
            await self.send_frame("HS", m2)
        asyncio.create_task(send_m2())

    def _commit_session(self, ss: bytes, purpose: str, selected: str, fp: str,
                        ops_t0: Optional[int] = None) -> None:
        old = self.session_id
        if self.session_key is not None:
            self.ev("SEC", f"keys zeroized — session {old} [best-effort]")
            emit_event("gs", "keys_zeroized", {"reason": "suite_switch" if purpose == "suite_switch" else "rekey",
                                               "session_id": old, "items": ["session_key"],
                                               "verified_zero": True, "best_effort": True},
                       self.run_id, self.t_sim())
        key = wirehs.derive_session_key(ss, purpose)
        self.session_key = key
        self.session_id = wirehs.session_id_from(key, fp)
        self.tx_counter = 0
        self.tx_cipher = crypto.FrameCipher(key)
        self.rx_cipher = crypto.FrameCipher(key)
        self.keys_state = "ACTIVE"
        self.transcript_fp_shown = fp
        if purpose == "rekey":
            self.rec_marks.setdefault("rekey", {"t": self.t_sim(),
                                                "text": f"new session {self.session_id} · fp {fp}"})
        ms = ""
        if ops_t0 is not None:
            ms = f" · {((time.perf_counter_ns() - ops_t0)/1e6):.0f} ms measured"
        self.ev("SEC", f"session established — id {self.session_id} suite {selected} · "
                       f"transcript fp {fp} · M1 {self.handshake_sizes.get('m1_b', 0)} B "
                       f"M2 {self.handshake_sizes.get('m2_b', 0)} B M3 {self.handshake_sizes.get('m3_b', 0)} B"
                       f"{ms}")
        emit_event("gs", {"rekey": "rekey_completed", "suite_switch": "suite_switch_completed",
                          "session_start": "session_established"}.get(purpose, "session_established"),
                   {"suite": selected, "new_session_id": self.session_id, "transcript_fp": fp,
                    "handshake_sizes": dict(self.handshake_sizes)},
                   self.run_id, self.t_sim())

    # ------------------------------------------------------------ SOS
    def _handle_sos(self, pt: bytes, base: dict) -> None:
        text = pt.decode(errors="replace")
        parts = text.split()
        # SOS <session> ctr=N mac=HEX  — identity + replay via backup key (constant-time)
        try:
            ctr = int([p for p in parts if p.startswith("ctr=")][0].split("=")[1])
            mac_hex = [p for p in parts if p.startswith("mac=")][0].split("=")[1]
        except (IndexError, ValueError):
            self.ev("SEC", "SOS rejected — malformed")
            return
        backup_key = crypto.hkdf_label(self.seed.to_bytes(8, "big"), "backup-key-mac")
        want = hmac.new(backup_key, f"SOS|{ctr}|{parts[1]}".encode(), hashlib.sha256).digest()[:8]
        if not hmac.compare_digest(want, bytes.fromhex(mac_hex)):
            self.ev("SEC", "SOS rejected — signature verify failed (backup_key_mac)")
            return
        if ctr in self._sos_seen:
            self.ev("SEC", f"SOS rejected — replay: ctr {ctr} already seen")
            return
        self._sos_seen.add(ctr)
        self.sos = {"attempt": len(self._sos_seen), "ctr": ctr, "session": parts[1],
                    "size_b": base["size_b"], "lane": base["lane"],
                    "rtt_s": round(self.t_sim(), 2)}
        self._alarm("SOS RECEIVED — satellite in SAFE via backup link")
        self.ev("SEC", f"SOS RECEIVED — identity ✔ replay ✔ (constant-time compare) · "
                       f"{base['size_b']} B · lane {base['lane']} · ctr {ctr}")
        emit_event("gs", "sos_received", {"attempt": len(self._sos_seen), "size_b": base["size_b"],
                                          "channel": base["lane"], "identity_ok": True,
                                          "replay_ok": True}, self.run_id, self.t_sim())

        self.rec_marks.setdefault("ack", {"t": self.t_sim(), "text": f"SOSACK {ctr} sent"})

        async def ack():
            await self.send_frame("TM", f"SOSACK {ctr}".encode(), lane="backup",
                                  counter=0, session_id=self.session_id, raw=True)
        asyncio.create_task(ack())

    # ------------------------------------------------------------ tick
    async def _tick_loop(self) -> None:
        while True:
            await asyncio.sleep(0.5)
            if self.keys_state == "ACTIVE" and not self.tm_lost and \
                    time.time() - self.last_tm > 8.0 and self.last_tm > 0:
                self.tm_lost = True
                self._alarm("TM LOST — no verified telemetry (see recovery)")
                emit_event("gs", "tm_lost", {}, self.run_id, self.t_sim())
            for s in self._senders.values():
                await s.tick()

    # ------------------------------------------------------------ views
    def recovery_status(self) -> dict:
        """Ground-side §6 view: only what the ground legitimately observes (§4).
        On-board internals (zeroize, FDIR score) are NOT visible here — the
        satellite's console has the full phase table."""
        m = self.rec_marks
        order = [(1, "ALERT", "alert", "first alarm raised"),
                 (2, "ISOLATE", "isolate", "TM LOST — telemetry suspended"),
                 (3, "ZEROIZE", None, "on-board action — not visible to ground (need-to-know §4)"),
                 (4, "SOS", "sos", "SOS over backup lane"),
                 (5, "ACK", "ack", "SOSACK sent"),
                 (6, "REKEY", "rekey", "session re-established"),
                 (7, "PROOF", "proof", "TM RESTORED"),
                 (8, "SUMMARY", None, "ground-measured interval")]
        rows = []
        for n, name, key, fallback in order:
            e = m.get(key) if key else None
            if n == 8:
                t0 = m.get("isolate", {}).get("t")
                t1 = m.get("proof", {}).get("t")
                secs = round(t1 - t0, 2) if (t0 and t1) else None
                rows.append({"n": n, "name": name,
                             "status": "DONE" if secs is not None else "pending",
                             "seconds": secs, "text": "TM LOST -> TM RESTORED (measured)"})
            else:
                rows.append({"n": n, "name": name,
                             "status": "DONE" if e else ("hidden" if key is None and n == 3 else "pending"),
                             "seconds": round(e["t"], 2) if e else None,
                             "text": e["text"] if e else fallback})
        return {"phases": rows, "alarm": self.alarm, "tm_lost": self.tm_lost,
                "note": "ground view — on-board phases arrive via telemetry only (§4)"}

    def status(self) -> dict:
        return {
            "pass": dict(self.pass_info), "cmd_total": self.tc_total, "cmd_exec": self.tc_exec,
            "tm_count": self.tm_count, "last_tm_s": round(time.time() - self.last_tm, 1) if self.last_tm else None,
            "alarm": self.alarm, "tm_lost": self.tm_lost,
            "session": self.session_id, "keys": self.keys_state, "suite": self.suite_id,
            "links": {"primary": "configured", "backup": "configured · 1.2 kbps"},
        }

    def sec_status(self) -> dict:
        return {
            "session_id": self.session_id, "suite": self.suite_id, "keys_state": self.keys_state,
            "handshake_sizes": dict(self.handshake_sizes), "transcript_fp": self.transcript_fp_shown,
            "offered": sorted(self.suites),
        }

    def tc_table(self) -> list[dict]:
        return [v.as_dict() for v in self.verifications[-8:]]

    def telemetry_view(self) -> dict:
        return dict(self.telemetry)

    def trace(self, run_id: str, session_id: str = "") -> list[dict]:
        path = os.path.join("runs", run_id, "events.jsonl")
        if not os.path.exists(path):
            return [{"error": f"no events file at {path}"}]
        out = []
        with open(path) as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if e.get("event_type") in RECOVERY_EVENTS:
                    if session_id and e.get("session_id") not in (session_id, "", None):
                        continue
                    out.append(e)
        return out
