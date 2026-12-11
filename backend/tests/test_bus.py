"""Bus coalescing rules (Req 44.4/44.5) and WS resume/resync (Req 44.6/44.7)."""
from pqsatsec.bus import EventBus
from pqsatsec.events.models import SECURITY_EVENT_TYPES


def _frame(i):
    return {"type": "frame_tx", "frame_id": i, "frame_type": "TM", "dir": "down",
            "size_b": 96, "channel": "primary", "origin": "legit",
            "session_id": "aabbccdd", "counter": i, "suite": "P2",
            "preview_hex": "00", "truncated": False}


def test_security_events_never_coalesced():
    bus = EventBus(coalesce_threshold_pps=10.0)
    for i in range(50):
        bus.emit("sim", "frame_tx", _frame(i), t_sim=i * 0.01)
        if i == 10:
            bus.emit("detector", "detector_signal", {
                "type": "detector_signal", "score": 5.0, "threshold_suspect": 5.0,
                "threshold_compromised": 15.0, "window_s": 10.0,
                "signals": [], "offending": []}, t_sim=i * 0.01)
    types = [e["type"] for e in bus.ring]
    assert "detector_signal" in types  # security events always individual
    assert types.count("detector_signal") == 1
    # frame bursts may appear as frame_batch once above threshold
    assert "frame_tx" in types or "frame_batch" in types


def test_since_seq_resume_and_resync():
    bus = EventBus()
    for i in range(20):
        bus.emit("sim", "frame_tx", _frame(i), t_sim=float(i))
    missed = bus.since(15)  # seqs 0..19 emitted -> 16..19 remain
    assert missed is not None and len(missed) == 4
    assert bus.since(-100) is None  # older than ring window -> resync
