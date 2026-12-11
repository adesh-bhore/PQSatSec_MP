"""v2 three-terminal demo acceptance tests (REAL_DEMO_SPEC_v2 §11).

Real handshake bytes, real AEAD, named rejections, the escrow-oracle's ONE code
path, NACK retransmits, and the §6 recovery event order — all over the
deterministic InProcessLink (no real ports).
"""
from __future__ import annotations

import asyncio
import os
import time

from pqsatsec import crypto, wire, wirehs
from pqsatsec.attacker_hndl import EscrowOracle
from pqsatsec.config import load_suites
from pqsatsec.eventhub import EventHub, run_hub
from pqsatsec.framing import Fragmenter, Reassembler, ReliableReceiver, ReliableSender, decode, fragment_as
from pqsatsec.gsnode import GsNode
from pqsatsec.satnode import SatNode
from pqsatsec.transport import InProcessLink, InProcessLinkCore

SUITES = load_suites()
_FRAG = Fragmenter()


def inject(core: InProcessLinkCore, raw: bytes, lane: str = "primary") -> None:
    """Submit attacker-crafted bytes in the real wire format (fragment datagrams),
    with random msg ids like a real adversary would use."""
    import random
    msg_id = random.getrandbits(32) or 1
    for dg in fragment_as(msg_id, raw):
        core.submit("atk", lane, dg)


# ------------------------------------------------------------------ wirehs
def test_wirehs_roundtrip_matching_fingerprints():
    for sid in ("C1", "P2", "H1", "P3"):
        sdef = SUITES[sid]
        offered = sorted(SUITES)
        m1, st_i = wirehs.build_m1(sdef, offered, sid, "session_start")
        sdef2, selected, purpose, ctx, mac = wirehs.parse_m1(m1, SUITES)
        assert sdef2.id == sid and selected == sid and purpose == "session_start"
        st_r = wirehs.accept_m1(sdef, m1, selected, purpose, ctx.split(","))
        m2, ss_r = wirehs.build_m2(st_r)
        ok, ss_i = wirehs.verify_m2_finish(st_i, m2)
        assert ok
        assert ss_r == ss_i
        key_gs = wirehs.derive_session_key(ss_i, purpose)
        key_sat = wirehs.derive_session_key(ss_r, purpose)
        assert key_gs == key_sat
        fp_gs = wirehs.transcript_fp(m1, m2)
        fp_sat = wirehs.transcript_fp(m1, m2)
        assert fp_gs == fp_sat
        m3 = wirehs.build_m3(key_gs, m1, m2)
        assert wirehs.verify_m3(key_sat, m1, m2, m3)


def test_wirehs_binding_mac_binds_session():
    sdef = SUITES["P2"]
    session_key = os.urandom(32)
    m1, _ = wirehs.build_m1(sdef, sorted(SUITES), "P2", "rekey", session_key=session_key)
    *_, mac = wirehs.parse_m1(m1, SUITES)
    assert len(mac) == 16
    import hashlib, hmac
    assert hmac.compare_digest(mac, hmac.new(session_key, m1[:-16], hashlib.sha256).digest()[:16])


# ------------------------------------------------------------------ framing
def test_framing_nack_retransmit():
    async def go():
        frag = Fragmenter()
        msg = os.urandom(4500)  # fragment at MTU 256
        msg_id, dgs = frag.fragment(msg)
        assert len(dgs) == -(-4500 // (256 - 7))

        loss_rng = [True, False, True]  # drop 1st and 3rd attempts of some frags
        drop_idx = {2, 7}
        sender_box = {}

        async def sender_out(dg):
            d = decode(dg)
            if d.kind == 0x10 and d.idx in drop_idx and d.idx not in sender_box.setdefault("resent", set()):
                sender_box["resent"].add(d.idx)
                return  # simulate loss
            await receiver.on_datagram(d)

        async def receiver_out(dg):
            await sender.on_datagram(decode(dg))

        sender = ReliableSender(sender_out)
        receiver = ReliableReceiver(receiver_out)
        got = {}

        async def run():
            await sender.send_message(msg)
            for _ in range(12):
                await sender.tick()
                await asyncio.sleep(0)

        await run()
        assert receiver.completed, "message must complete after NACK retransmits"
        assert receiver.completed[-1][1] == msg

    asyncio.run(go())


# ------------------------------------------------------------------ oracle
def _frame(ftype: str, session_id: str, counter: int, payload: bytes,
           key: bytes | None, direction: str = "down") -> bytes:
    hdr = wire.FrameHeader(ver=1, frame_type=ftype, flags=0, rsv=0,
                           session_id=session_id,
                           size_b=wire.HEADER_SIZE + len(payload), counter=counter)
    hb = hdr.pack()
    body = crypto.FrameCipher(key).seal(direction, counter, hb, payload) if key else payload
    return hb + body


def test_oracle_one_code_path_all_suites():
    """C1 → real plaintext; P2/H1 → real tag mismatch; NO suite branching."""
    for sid in ("C1", "P2", "H1", "P3"):
        sdef = SUITES[sid]
        m1, st_i = wirehs.build_m1(sdef, sorted(SUITES), sid, "session_start")
        st_r = wirehs.accept_m1(sdef, m1, sid, "session_start", sorted(SUITES))
        m2, ss_r = wirehs.build_m2(st_r)
        ok, _ = wirehs.verify_m2_finish(st_i, m2)
        assert ok
        key = wirehs.derive_session_key(ss_r, "session_start")
        fp = wirehs.transcript_fp(m1, m2)
        sid_hex = wirehs.session_id_from(key, fp)
        # a real telemetry frame as the satellite would send it
        tm = b"TM alt=548.2km batt=87.0% cpu=12% mode=NOMINAL"
        raw = _frame("TM", sid_hex, 5, tm, key)

        oracle = EscrowOracle(seed=7)
        frames = [(_frame("HS", sid_hex, 1, m1, None), "HS"),
                  (_frame("HS", sid_hex, 2, m2, None), "HS"),
                  (_frame("HS", sid_hex, 3, wirehs.build_m3(key, m1, m2), None), "HS")]
        cap = oracle.capture_handshake(frames, SUITES)
        assert cap["suite"] == sid
        r = oracle.decrypt_frame(99, raw)
        if sid == "C1":
            assert r.outcome == "DECRYPTED"
            assert r.plaintext == tm.decode()
        else:
            assert r.outcome == "AES-GCM tag mismatch"
            assert "not in escrow" in r.detail or "wrong" in r.detail
        # the same code path produced both outcomes — no suite check anywhere


# ------------------------------------------------------------------ nodes
def test_named_rejections_on_satellite():
    async def go():
        core = InProcessLinkCore(seed=3)
        t_sat, t_gs = InProcessLink(core, "sat"), InProcessLink(core, "gs")
        sat = SatNode(t_sat, "t-rej", SUITES, "P2", seed=7)
        gs = GsNode(t_gs, "t-rej", SUITES, "P2", seed=7)
        captured: list[tuple[str, bytes]] = []
        core.add_tap(lambda side, lane, dg: captured.append((side, dg)))
        await sat.start()
        await gs.start()

        await gs.session_start("P2")
        for _ in range(200):
            await asyncio.sleep(0.01)
            if sat.keys_state == "ACTIVE" and gs.keys_state == "ACTIVE":
                break
        assert sat.keys_state == "ACTIVE" and gs.keys_state == "ACTIVE"

        # capture one real GS->SAT frame (fresh) for replay
        await gs.tc_send("NOOP")
        await asyncio.sleep(0.05)
        from pqsatsec.framing import decode as _dec
        # reassemble captured fragments to the full frame
        ra = Reassembler()
        full = None
        for side, dg in captured:
            if side != "gs":
                continue
            d = _dec(dg)
            if d.kind == 0x10:
                res = ra.feed(d)
                if res:
                    full = res[1]
        assert full is not None

        # 1. REPLAY the exact frame
        inject(core, full)
        await asyncio.sleep(0.05)
        # 2. AEAD mismatch: same frame but with a fresh counter in the header
        hdr = wire.unpack_header(full)
        hdr2 = wire.FrameHeader(ver=1, frame_type=hdr.frame_type, flags=hdr.flags, rsv=0,
                                session_id=hdr.session_id,
                                size_b=hdr.size_b, counter=hdr.counter + 777)
        inject(core, hdr2.pack() + full[wire.HEADER_SIZE:])
        await asyncio.sleep(0.05)
        # 3. old session probe
        hdr3 = wire.FrameHeader(ver=1, frame_type="TC", flags=1, rsv=0,
                                session_id="deadbeefdeadbeef",
                                size_b=wire.HEADER_SIZE + 9, counter=1)
        inject(core, hdr3.pack() + b"TC#0 NOOP")
        await asyncio.sleep(0.05)
        # 4. forge --downgrade (C1 while P2 expected) — fresh-session HS request
        m1, _ = wirehs.build_m1(SUITES["C1"], sorted(SUITES), "C1", "session_start")
        hdr4 = wire.FrameHeader(ver=1, frame_type="HS", flags=1, rsv=0,
                                session_id="0" * 16,
                                size_b=wire.HEADER_SIZE + len(m1), counter=1)
        inject(core, hdr4.pack() + m1)
        await asyncio.sleep(0.05)
        # 5. forge --binding (right suite, wrong binding MAC)
        m1b, _ = wirehs.build_m1(SUITES["P2"], sorted(SUITES), "P2", "session_start",
                                 session_key=os.urandom(32))
        hdr5 = wire.FrameHeader(ver=1, frame_type="HS", flags=1, rsv=0,
                                session_id="0" * 16,
                                size_b=wire.HEADER_SIZE + len(m1b), counter=2)
        inject(core, hdr5.pack() + m1b)
        for _ in range(100):
            await asyncio.sleep(0.01)
            if len(sat.rejects) >= 4:
                break

        msgs = [e["msg"] for e in sat.events]
        joined = " | ".join(msgs)
        assert "replay: ctr" in joined, joined
        assert "AEAD tag mismatch" in joined, joined
        assert "old_session:" in joined, joined
        assert "suite_mismatch: selected C1 expected P2" in joined, joined
        assert "signature verify failed (handshake not bound" in joined, joined
        # attacker-marked frames
        assert any(f.get("origin") == "attacker" for f in sat.frame_log)

    asyncio.run(go())


# ------------------------------------------------------------------ recovery
def test_recovery_event_order_full_stack():
    async def go():
        run_id = f"t-rec-{int(time.time()*1000) % 100000}"
        hub = EventHub(run_id)
        transport = await run_hub(hub)
        try:
            core = InProcessLinkCore(seed=5)
            t_sat, t_gs = InProcessLink(core, "sat"), InProcessLink(core, "gs")
            sat = SatNode(t_sat, run_id, SUITES, "P2", seed=7)
            gs = GsNode(t_gs, run_id, SUITES, "P2", seed=7)
            await sat.start()
            await gs.start()
            await gs.session_start("P2")
            for _ in range(200):
                await asyncio.sleep(0.01)
                if sat.keys_state == "ACTIVE":
                    break
            assert sat.keys_state == "ACTIVE"

            # scripted attacker: burst of junk frames (flood-style)
            import random as _r
            rng = _r.Random(1)
            for i in range(80):
                payload = rng.randbytes(rng.randint(8, 40))
                hdr = wire.FrameHeader(ver=1, frame_type="TC", flags=1, rsv=0,
                                       session_id=f"{rng.getrandbits(64):016x}",
                                       size_b=wire.HEADER_SIZE + len(payload),
                                       counter=rng.getrandbits(32))
                inject(core, hdr.pack() + payload)
                await asyncio.sleep(0)
            # wait for autonomous recovery to complete
            for _ in range(1500):
                await asyncio.sleep(0.02)
                if sat.recovery_info is not None:
                    break
            assert sat.recovery_info is not None, "recovery summary must exist"
            # probe old-session after recovery
            hdr = wire.FrameHeader(ver=1, frame_type="TC", flags=1, rsv=0,
                                   session_id="deadbeefdeadbeef",
                                   size_b=wire.HEADER_SIZE + 9, counter=1)
            inject(core, hdr.pack() + b"TC#0 NOOP")
            for _ in range(100):
                await asyncio.sleep(0.01)
                if "old_session" in sat.observe_reject_reasons():
                    break
            assert "old_session" in sat.observe_reject_reasons()

            # allow the fire-and-forget UDP events to land
            await asyncio.sleep(0.3)
        finally:
            transport.close()

        events = hub.read_all() if hasattr(hub, "read_all") else []
        if not events:
            import json
            from pathlib import Path
            p = hub.log_path
            events = [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
        # UDP fire-and-forget can arrive out of order under load — restore emit order
        events.sort(key=lambda e: e.get("t_wall", 0))

        def first_index(type_name):
            return next((i for i, e in enumerate(events) if e.get("event_type") == type_name), -1)

        i_fsm = first_index("fsm_transition")
        i_zero = first_index("keys_zeroized")
        i_sos = first_index("sos_sent")
        i_ack = first_index("sos_acked")
        i_rekey = first_index("rekey_completed")
        i_sum = first_index("recovery_summary")
        assert -1 not in (i_fsm, i_zero, i_sos, i_ack, i_rekey, i_sum), \
            (i_fsm, i_zero, i_sos, i_ack, i_rekey, i_sum)
        assert i_fsm < i_zero < i_sos < i_ack < i_rekey < i_sum, "§6 phase order broken"
        # the summary carries real measured durations
        summary = events[i_sum]["payload"]
        assert summary["durations_s"]["total"] > 0
        assert summary["sos_attempts"] >= 1
        # probe rejection named
        rej = [e for e in events if e.get("event_type") == "frame_rejected"
               and "old_session" in str(e.get("payload", {}))]
        assert rej, "old-session probe must be rejected by name"

    asyncio.run(go())


def test_selftest_deliberate_break_fails():
    core = InProcessLinkCore(seed=9)
    sat = SatNode(InProcessLink(core, "sat"), "t-st", SUITES, "P2", seed=7)
    rows_ok = sat.selftest()
    assert all(r["pass"] for r in rows_ok), [r for r in rows_ok if not r["pass"]]
    rows_break = sat.selftest(break_check="sizes.ML-KEM-768")
    broken = [r for r in rows_break if not r["pass"]]
    assert broken and broken[0]["id"] == "sizes.ML-KEM-768"


def test_hs_sizes_derive_from_measured_crypto():
    """plan/bench must derive sizes from measured crypto — never literals."""
    for sid in ("C1", "P2", "H1", "P3"):
        sdef = SUITES[sid]
        sc = crypto.SuiteCrypto(sdef.id, sdef.kem, sdef.sig, sdef.klass)
        parts = sc._kem_parts()
        pk = sum(crypto.FIPS_SIZES[w]["pk"] for w in parts)
        ct = sum(crypto.FIPS_SIZES[w]["ct"] for w in parts)
        sig = crypto.FIPS_SIZES[sdef.sig]["sig"]
        m1, st_i = wirehs.build_m1(sdef, sorted(SUITES), sid, "session_start")
        st_r = wirehs.accept_m1(sdef, m1, sid, "session_start", sorted(SUITES))
        m2, ss = wirehs.build_m2(st_r)
        m3 = wirehs.build_m3(wirehs.derive_session_key(ss, "session_start"), m1, m2)
        ctx_len = len(f"{','.join(sorted(SUITES))}->{sid}|session_start")
        assert len(m1) == pk + len(sid) + 8 + 2 + ctx_len
        assert len(m2) == ct + sig
        assert len(m3) == 16  # M3 = truncated HMAC confirmation
