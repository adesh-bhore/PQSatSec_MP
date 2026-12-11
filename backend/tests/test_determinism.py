"""Determinism: same seed -> identical (seq, t_sim, source, type, data) stream
(Req 43/44.3). Also config round-trip (Req 46.4)."""
import hashlib
import json

from pqsatsec.__main__ import _determinism_hash, _run_headless
from pqsatsec.config import (
    load_links, load_profiles, load_scenarios, load_suites, round_trip_ok,
)


def test_same_seed_identical_events():
    a = _run_headless(42, 8.0)
    b = _run_headless(42, 8.0)
    assert len(a) == len(b) > 50
    assert _determinism_hash(a) == _determinism_hash(b)


def test_different_seed_differs():
    a = _run_headless(42, 8.0)
    b = _run_headless(43, 8.0)
    assert _determinism_hash(a) != _determinism_hash(b)


def test_seq_monotonic():
    events = _run_headless(7, 5.0)
    seqs = [e["seq"] for e in events]
    assert seqs == sorted(seqs)
    assert len(set(seqs)) == len(seqs)


def test_config_roundtrip():
    for s in load_suites().values():
        assert round_trip_ok(s)
    for p in load_profiles().values():
        assert round_trip_ok(p)
    for l in load_links().values():
        assert round_trip_ok(l)


def test_full_demo_scenario_loads():
    scs = load_scenarios()
    assert "full_demo" in scs
    steps = scs["full_demo"].parsed_steps()
    assert len(steps) == 23  # 15 story beats across 23 machine steps
    kinds = {getattr(s, "kind", None) for s in steps}
    assert "passive" in kinds and "dos" in kinds
