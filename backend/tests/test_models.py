"""Event model round-trip + schema stability (Req 44.1/44.2)."""
from pqsatsec.events.models import (
    AnyEvent, EventEnvelope, export_schema, parse_event, validate_event,
)


def _sample_envs():
    base = dict(v=1, seq=1, run_id="r1", t_wall=1000.0, t_sim=1.5, source="sim")
    return [
        {**base, "type": "frame_tx", "data": {
            "type": "frame_tx", "frame_id": 1, "frame_type": "TM", "dir": "down",
            "size_b": 96, "channel": "primary", "origin": "legit",
            "session_id": "aabbccdd", "counter": 1, "suite": "P2",
            "preview_hex": "01ff", "truncated": False}},
        {**base, "type": "frame_rejected", "data": {
            "type": "frame_rejected", "frame_id": 2, "frame_type": "TM", "dir": "down",
            "size_b": 96, "channel": "primary", "origin": "attacker",
            "session_id": "aabbccdd", "counter": 2, "suite": "P2",
            "preview_hex": "01ff", "truncated": False,
            "reason": "aead_fail", "weight": 2.0}},
        {**base, "type": "recovery_summary", "data": {
            "type": "recovery_summary", "attack_kind": "dos", "suite_before": "P2",
            "suite_after": "P2",
            "t": {"attack_start": 1.0, "suspect": None, "compromised": 2.0,
                  "zeroized": 3.0, "sos_first": 4.0, "sos_ack": 8.0,
                  "rekey_start": 9.0, "normal": 12.0},
            "durations_s": {"detect": 1.0, "zeroize": 1.0, "sos": 5.0, "rekey": 3.0, "total": 11.0},
            "sos_attempts": 2,
            "bytes": {"sos_up": 64, "sos_down": 424, "rekey_up": 1200, "rekey_down": 4400},
            "frames_rejected_during": 7,
            "energy_mj_est": None,
            "provenance": {"timing": "simulated", "energy": "not_available"}}},
        {**base, "type": "hndl_result", "data": {
            "type": "hndl_result", "suite": "C1", "oracle": "modelled_escrow",
            "frames_captured": 12, "bytes_captured": 1152, "frames_decrypted": 12,
            "components": [{"name": "X25519", "role": "kem", "broken_by_oracle": True}],
            "outcome": "decrypted",
            "plaintext_samples": ["TM alt=548.2km batt=87% mode=NOMINAL"]}},
    ]


def test_envelope_roundtrip():
    for env in _sample_envs():
        parsed = parse_event(env)
        again = parse_event(parsed.model_dump())
        assert again.model_dump() == parsed.model_dump()


def test_data_type_must_match_envelope():
    env = _sample_envs()[0]
    env = dict(env)
    env["type"] = "frame_rx"
    try:
        parse_event(env)
        assert False, "mismatched type must fail"
    except Exception:
        pass


def test_hndl_sample_bounds():
    env = _sample_envs()[3]
    bad = json_deepcopy(env)
    bad["data"]["plaintext_samples"] = ["x" * 200]
    try:
        validate_event(bad["data"])
        assert False
    except Exception:
        pass


def json_deepcopy(d):
    import json
    return json.loads(json.dumps(d))


def test_schema_export_stable():
    a = export_schema()
    b = export_schema()
    assert a == b
    assert "hndl_result" in a and "recovery_summary" in a


def test_unknown_event_type_rejected():
    try:
        validate_event({"type": "not_a_type"})
        assert False
    except Exception:
        pass
