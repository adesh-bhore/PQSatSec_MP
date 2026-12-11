"""Recovery integration: full auto-recovery runs and recovery_summary is
recomputable from the emitted events (Req 44.9). Background tasks need the
TestClient context manager so the app event loop persists between requests."""
import time

from pqsatsec.api import STATE
from fastapi.testclient import TestClient


def test_auto_recovery_summary_consistent():
    with TestClient(__import__("pqsatsec.api", fromlist=["app"]).app) as client:
        r = client.post("/api/sim/start", json={"suite": "P2", "profile": "B",
                                                "link": "link_100kbps_leo",
                                                "seed": 42, "speed": 8.0})
        run_id = r.json()["run_id"]
        client.post("/api/attack/dos", json={"action": "start", "params": {"rate_pps": 30}})

        sim = STATE.sim
        deadline = time.time() + 90
        summary = None
        while time.time() < deadline:
            for e in sim._events_recorded:
                if e["type"] == "recovery_summary":
                    summary = e["data"]
                    break
            if summary:
                break
            time.sleep(0.5)
        assert summary is not None, "auto-recovery did not complete"

        # recompute durations from t.* and compare (Req 44.9)
        t = summary["t"]
        d = summary["durations_s"]
        if t["compromised"] is not None and t["zeroized"] is not None:
            assert abs((t["zeroized"] - t["compromised"]) - d["zeroize"]) < 0.02
        assert d["total"] > 0
        assert summary["provenance"]["timing"] == "simulated"
        assert summary["provenance"]["energy"] == "not_available"
        assert summary["energy_mj_est"] is None
        assert summary["sos_attempts"] >= 1

        # phases all present as recovery_step events
        phases = {e["data"]["phase"] for e in sim._events_recorded if e["type"] == "recovery_step"}
        assert {"alert", "isolate", "zeroize", "sos", "ack", "rekey", "resume"} <= phases

        # handshake ladder M1..M3 with real sizes
        ladder = [e["data"] for e in sim._events_recorded if e["type"] == "handshake_step"]
        assert [h["msg"] for h in ladder][:3] == ["M1", "M2", "M3"]
        assert ladder[0]["size_b"] > 1000  # ML-KEM-768 offer + header

        # FSM sequence NORMAL -> ... -> NORMAL
        seq = [e["data"]["to_state"] for e in sim._events_recorded if e["type"] == "fsm_transition"]
        assert "SAFE_MODE" in seq and "REKEY" in seq and seq[-1] == "NORMAL"

        client.post("/api/sim/stop")


def test_zeroize_reasons():
    with TestClient(__import__("pqsatsec.api", fromlist=["app"]).app) as client:
        r = client.post("/api/sim/start", json={"suite": "C1", "seed": 5, "speed": 8.0})
        client.post("/api/sim/command", json={"cmd": "SWITCH_SUITE", "suite": "P2"})
        deadline = time.time() + 30
        reasons = []
        while time.time() < deadline:
            sim = STATE.sim
            reasons = [e["data"]["reason"] for e in sim._events_recorded if e["type"] == "keys_zeroized"]
            if "suite_switch" in reasons:
                break
            time.sleep(0.5)
        assert "suite_switch" in reasons
        client.post("/api/sim/stop")
