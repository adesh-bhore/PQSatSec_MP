"""Handshake runner: live suite switch / rekey (Requirement 4).

The old session stays active until the new handshake reaches ESTABLISHED
(Req 4.6); old keys are then zeroized with reason "suite_switch" (Req 4.7/6.12).
Offered suite lists and the selected suite id are folded into the signed
transcript; a mismatch fails closed with suite_switch_rejected (Req 4.3).

The crypto operations are REAL (ML-KEM / X25519 encaps+decaps agree, ML-DSA /
Ed25519 signatures verify). Op timings in events are deterministic model values
labelled "estimated"; real measured timings are aggregated for bench.
``transcript_fp`` is derived deterministically from the transcript structure
(sizes + offered lists + selected id) so runs reproduce byte-for-byte.
"""
from __future__ import annotations

import hashlib

from . import crypto
from .sim import SimulationRun, model_ms


async def run_handshake(sim: SimulationRun, purpose: str, to_suite: str,
                        by: str = "operator", expect_mismatch: bool = False) -> bool:
    sdef = sim.suites[to_suite]
    sc = crypto.SuiteCrypto(to_suite, sdef.kem, sdef.sig, sdef.klass)
    sim.switching = True
    was_zeroized = sim.session.keys == "ZEROIZED"
    sim.session.keys = "SWITCHING" if purpose == "suite_switch" else "REKEYING"

    offered = sorted(sim.suites.keys())
    selected = ("C1" if to_suite != "C1" else "P2") if expect_mismatch else to_suite
    mismatch = selected != to_suite
    transcript_extra = (",".join(offered) + "->" + selected).encode()

    hs = sc.handshake(purpose, context=transcript_extra)  # real crypto runs here
    for op in hs.ops:
        sim.real_ops_log.append((op.op, op.ms))
    mismatch = mismatch or not hs.verified
    fp_src = transcript_extra + b"|" + purpose.encode() + b"|" + str(hs.sizes).encode() + b"|" + str(sim.seed).encode()
    transcript_fp = hashlib.sha256(fp_src).hexdigest()[:16]

    ladder = [("M1", "up", hs.sizes["M1"], 1), ("M2", "down", hs.sizes["M2"], 2), ("M3", "up", hs.sizes["M3"], 3)]
    op_names = {1: ["kem_keygen", "kem_offer"], 2: ["kem_encaps", "sig_sign"], 3: ["kem_decaps", "sig_verify"]}
    for msg, direction, size_b, step in ladder:
        ops = [{"op": n, "ms": model_ms(sim.rng, n), "provenance": "estimated"} for n in op_names[step]]
        sim.emit("ground" if direction == "up" else "sim", "handshake_step", {
            "type": "handshake_step",
            "purpose": purpose,
            "step": step,
            "msg": msg,
            "dir": direction,
            "size_b": size_b,
            "ops": ops,
            "verified": not (mismatch and step >= 3),
            "transcript_fp": transcript_fp,
        })
        await sim.sleep(0.8)

    if mismatch:
        reason = "suite_mismatch" if selected != to_suite else "handshake_failed"
        sim.emit("ground", "suite_switch_rejected", {
            "type": "suite_switch_rejected",
            "from_suite": sim.suite_id,
            "to_suite": to_suite,
            "reason": reason,
        })
        sim.session.keys = "ACTIVE"  # old session continues (Req 4.8)
        sim.switching = False
        return False

    old_suite = sim.suite_id
    if purpose == "suite_switch":
        sim.zeroize("suite_switch")  # Req 4.7 / 6.12
    elif not was_zeroized:
        sim.zeroize("rekey")  # operator rekey while ACTIVE
    new_sid = sim.new_session(to_suite)
    sim.switching = False

    if purpose == "suite_switch":
        sim.emit("ground", "suite_switch_completed", {
            "type": "suite_switch_completed",
            "from_suite": old_suite,
            "to_suite": to_suite,
            "new_session_id": new_sid,
            "old_zeroized": True,
            "transcript_fp": transcript_fp,
        })
    else:
        sim.emit("recovery", "rekey_completed", {
            "type": "rekey_completed",
            "suite": to_suite,
            "new_session_id": new_sid,
            "transcript_fp": transcript_fp,
        })
        if sim.fsm.state == "REKEY":
            sim._transition("NORMAL", "rekey completed")
    return True
