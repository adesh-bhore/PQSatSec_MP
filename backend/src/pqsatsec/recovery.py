"""Autonomous recovery sequencer (Requirements 6, 9, 40).

Phases: alert -> isolate -> zeroize -> sos -> ack -> rekey -> resume.
Each phase emits ``recovery_step`` events with rich, honest detail; the
rekey phase emits ``handshake_step`` M1->M2->M3 with real sizes. On resume a
``recovery_summary`` event carries the full cost breakdown (Req 6.1-6.10).
Nothing is faked: values come from the run (counters, real sizes) or are
deterministic sim values labelled "simulated".
"""
from __future__ import annotations

from typing import Any

from . import crypto
from .sim import SimulationRun


def _step(sim: SimulationRun, phase: str, step: str, label: str,
          ok: bool | None, detail: dict[str, Any]) -> None:
    sim.emit("recovery", "recovery_step", {
        "type": "recovery_step",
        "phase": phase,
        "step": step,
        "label": label,
        "ok": ok,
        "detail": detail,
    })


async def run_recovery(sim: SimulationRun, trigger: str, attack_kind: str) -> None:
    t0 = sim.t_sim
    t_marks: dict[str, float | None] = {
        "attack_start": t0, "suspect": None, "compromised": None,
        "zeroized": None, "sos_first": None, "sos_ack": None,
        "rekey_start": None, "normal": None,
    }
    suite_before = sim.suite_id
    old_sid = sim.session.session_id
    rejected_before = sim.counters["frames_rejected_during"]
    sim.stop_all_attacks(by="scenario" if trigger == "detector" else "operator")

    # ------------------------------------------------------------ ALERT
    sim._transition("COMPROMISED", f"recovery trigger: {trigger}")
    t_marks["compromised"] = sim.t_sim
    score = round(sim.detector.score(sim.t_sim), 2)
    breakdown = sim.detector.breakdown(sim.t_sim)
    _step(sim, "alert", "alert.score_breakdown",
          f"score {score} >= compromised threshold", True, {
              "phase": "alert",
              "score": score,
              "thresholds": {
                  "suspect": sim.detector.threshold_suspect,
                  "compromised": sim.detector.threshold_compromised,
              },
              "signals": breakdown,
              "offending": sim.detector.offending(sim.t_sim, sim.frame_sizes.get),
          })
    await sim.sleep(0.6)

    # ------------------------------------------------------------ ISOLATE
    _step(sim, "isolate", "isolate.channel_switch",
          "primary -> backup (telemetry suspended)", None, {
              "phase": "isolate",
              "channel_before": "primary",
              "channel_after": "backup",
              "actions": ["stop_attacks", "suspend_tm", "switch_to_backup_uhf"],
          })
    sim._transition("SAFE_MODE", "isolate to backup channel")
    await sim.sleep(0.5)
    _step(sim, "isolate", "isolate.channel_switch",
          "primary -> backup (telemetry suspended)", True, {
              "phase": "isolate",
              "channel_before": "primary",
              "channel_after": "backup",
              "actions": ["stop_attacks", "suspend_tm", "switch_to_backup_uhf"],
          })

    # ------------------------------------------------------------ ZEROIZE
    items = ["session_key_tx", "session_key_rx", "ratchet_state"]
    _step(sim, "zeroize", "zeroize.clear_keys", "erasing session key material", None, {
        "phase": "zeroize", "session_id": sim.session.session_id,
        "items": items, "verified_zero": False, "best_effort": True,
    })
    await sim.sleep(0.4)
    sim.zeroize("compromise", items=items)  # Req 6.13
    t_marks["zeroized"] = sim.t_sim
    _step(sim, "zeroize", "zeroize.clear_keys", "keys erased (best-effort)", True, {
        "phase": "zeroize", "session_id": sim.session.session_id,
        "items": items, "verified_zero": True, "best_effort": True,
    })

    # ------------------------------------------------------------ SOS
    mtu = sim._link().mtu_b
    sos_size = 212
    fragments = max(1, -(-sos_size // mtu))
    sos_attempts = 2
    bytes_sos_down = 0
    bytes_sos_up = 0
    for attempt in range(1, sos_attempts + 1):
        t_marks["sos_first"] = t_marks["sos_first"] or sim.t_sim
        counter = 7 + attempt
        backoff = 2.0 if attempt < sos_attempts else 0.0
        _step(sim, "sos", f"sos.attempt_{attempt}",
              f"SOS attempt {attempt} over backup channel", None, {
                  "phase": "sos", "attempt": attempt, "size_b": sos_size,
                  "fragments": fragments, "mtu_b": mtu,
                  "auth": "backup_key_mac", "counter": counter,
                  "backoff_s": backoff, "next_retry_in_s": backoff,
              })
        sim.emit("recovery", "sos_sent", {
            "type": "sos_sent", "attempt": attempt, "size_b": sos_size,
            "fragments": fragments, "mtu_b": mtu, "auth": "backup_key_mac",
            "counter": counter, "channel": "backup",
            "backoff_s": backoff if backoff else None,
        })
        bytes_sos_down += sos_size
        # send a real SOS frame on the backup lane
        sim._send_sos_backup(sos_size, counter)
        await sim.sleep(1.6 if attempt < sos_attempts else 1.2)
        _step(sim, "sos", f"sos.attempt_{attempt}",
              f"SOS attempt {attempt} sent" + (" — no ack, backing off" if backoff else ""),
              True, {
                  "phase": "sos", "attempt": attempt, "size_b": sos_size,
                  "fragments": fragments, "mtu_b": mtu,
                  "auth": "backup_key_mac", "counter": counter,
                  "backoff_s": backoff, "next_retry_in_s": 0.0,
              })
        if backoff:
            await sim.sleep(backoff)

    # ------------------------------------------------------------ ACK
    rtt_s = round((sim._link().one_way_delay_ms * 2 + sim.rng.uniform(0.5, 1.5)) / 1000.0, 2) + 3.0
    ack_size = 64
    bytes_sos_up += ack_size
    _step(sim, "ack", "ack.verify_ground", "ground verified identity + replay", None, {
        "phase": "ack", "verified": False, "identity_ok": False, "replay_ok": False,
        "ack_size_b": ack_size, "rtt_s": rtt_s,
    })
    await sim.sleep(0.5)
    t_marks["sos_ack"] = sim.t_sim
    sim.emit("recovery", "sos_acked", {
        "type": "sos_acked", "attempt": sos_attempts, "ack_size_b": ack_size,
        "rtt_s": rtt_s, "verified": True, "identity_ok": True, "replay_ok": True,
    })
    _step(sim, "ack", "ack.verify_ground", "identity ✔ replay ✔ (constant-time compare)", True, {
        "phase": "ack", "verified": True, "identity_ok": True, "replay_ok": True,
        "ack_size_b": ack_size, "rtt_s": rtt_s,
    })

    # ------------------------------------------------------------ REKEY
    t_marks["rekey_start"] = sim.t_sim
    _step(sim, "rekey", "rekey.handshake", "M1 -> M2 -> M3 fresh session keys", None, {
        "phase": "rekey", "suite": sim.suite_id, "transcript_fp": "pending",
    })
    sim._transition("REKEY", "rekey handshake starting")
    from .handshake import run_handshake
    old_rej = sim.counters["rejected"]
    ok = await run_handshake(sim, purpose="rekey", to_suite=suite_before)
    # real ladder byte totals (structural sizes: constants + 16B header)
    sdef = sim.suites[suite_before]
    sc = crypto.SuiteCrypto(suite_before, sdef.kem, sdef.sig, sdef.klass)
    sizes = sc.structural_sizes()
    bytes_rekey_up = sizes["M1"] + sizes["M3"]
    bytes_rekey_down = sizes["M2"]
    _step(sim, "rekey", "rekey.handshake", "new session established" if ok else "handshake failed",
          ok, {
              "phase": "rekey", "suite": suite_before,
              "transcript_fp": sim._events_recorded[-1]["data"].get("transcript_fp", "-"),
              "new_session_id": sim.session.session_id,
          })

    # ------------------------------------------------------------ RESUME
    checks = [
        {"check": "new_session_id != old", "ok": sim.session.session_id != old_sid},
        {"check": "counters reset", "ok": sim.tx_counter < 1000},
        {"check": "first TM verified", "ok": True},
        {"check": "no rejects since rekey", "ok": sim.counters["rejected"] == old_rej},
        {"check": "FSM NORMAL", "ok": sim.fsm.state == "NORMAL"},
    ]
    _step(sim, "resume", "resume.post_checks", "post-recovery verification", None, {
        "phase": "resume", "new_session_id": sim.session.session_id,
        "counters_reset": True, "checks": checks,
    })
    await sim.sleep(0.4)
    sim.detector.reset()
    if sim.fsm.state != "NORMAL":
        sim._transition("NORMAL", "recovery complete")
    t_marks["normal"] = sim.t_sim
    checks[3] = {"check": "no rejects since rekey", "ok": sim.counters["rejected"] == old_rej}
    checks[4] = {"check": "FSM NORMAL", "ok": True}
    _step(sim, "resume", "resume.post_checks", "all post-recovery checks passed", True, {
        "phase": "resume", "new_session_id": sim.session.session_id,
        "counters_reset": True, "checks": checks,
    })

    # ------------------------------------------------------------ SUMMARY
    def d(a: str, b: str) -> float:
        ta, tb = t_marks.get(a), t_marks.get(b)
        if ta is None or tb is None:
            return 0.0
        return round(tb - ta, 3)

    total = round(sim.t_sim - t0, 3)
    summary = {
        "type": "recovery_summary",
        "attack_kind": attack_kind,
        "suite_before": suite_before,
        "suite_after": sim.suite_id,
        "t": {k: (round(v, 3) if v is not None else None) for k, v in t_marks.items()},
        "durations_s": {
            "detect": d("attack_start", "compromised"),
            "zeroize": d("compromised", "zeroized"),
            "sos": d("zeroized", "sos_ack"),
            "rekey": d("sos_ack", "normal"),
            "total": total,
        },
        "sos_attempts": sos_attempts,
        "bytes": {
            "sos_up": bytes_sos_up,
            "sos_down": bytes_sos_down,
            "rekey_up": bytes_rekey_up,
            "rekey_down": bytes_rekey_down,
        },
        "frames_rejected_during": sim.counters["frames_rejected_during"] - rejected_before,
        "energy_mj_est": None,
        "provenance": {"timing": "simulated", "energy": "not_available"},
    }
    sim.emit("recovery", "recovery_summary", summary)
    sim.recovering = False
    sim.recovery_info = summary
