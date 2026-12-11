# PQ-SatSec · Mission Control

Post-quantum satellite link security demonstration: a Python FastAPI simulation
backend (real crypto) + React Mission Control (Link Theater, panels, drawers,
Ops Console) + Evidence/HNDL pages + phone-as-satellite **Live Link Twin**.

## Quick start (two terminals)

```bash
# terminal 1 — backend (Python ≥3.11)
cd backend
pip install -e .            # deps: fastapi uvicorn pydantic pyyaml cryptography
python -m pqsatsec conformance   # generate conformance.json (real checks)
python -m pqsatsec bench         # real micro-benchmarks -> backend/results/
python -m pqsatsec serve --port 8000

# terminal 2 — frontend (Node ≥18)
cd frontend
npm install
npm run dev                     # http://localhost:5173  (proxies /api + /ws)
```

Open http://localhost:5173 → press **▶ Auto Demo** (or start a run and use
the attack buttons / Ops Console commands).

## What's where

| Path | What |
|---|---|
| `backend/src/pqsatsec/events/models.py` | event contract (27 types, discriminated union, JSON Schema export) |
| `backend/src/pqsatsec/sim.py` | deterministic sim clock, traffic, real frame crypto, attacks, telemetry |
| `backend/src/pqsatsec/recovery.py` | 7-phase autonomous recovery + recovery_summary |
| `backend/src/pqsatsec/handshake.py` | live suite switch / rekey (M1→M2→M3) |
| `backend/src/pqsatsec/conformance.py` | FIPS 203/204, RFC 7748/8032, SP 800-38D checks |
| `backend/src/pqsatsec/hil.py` + `api.py /ws/satellite-link` | Live Link Twin (phone demo) |
| `backend/src/pqsatsec/chain.py` | ProofChain (tamper-evident mission record) |
| `frontend/src/components/stage/` | Link Theater + Three.js stage canvas |
| `frontend/src/components/OpsConsole.tsx` | the big CLI + recovery trace |
| `frontend/src/pages/SatelliteAgent.tsx` | the phone page (satellite node) |
| `docs/DESIGN.md` | demo storyboard + novel features |
| `docs/LIVE_LINK.md` | laptop=ground station, phone=satellite setup |
| `docs/SPEC_DEVIATIONS.md` | documented deviations (Req 45.31) |

## CLI

```bash
python -m pqsatsec schema        # export backend/schema/events.schema.json
python -m pqsatsec conformance   # -> backend/conformance.json (17 real passes)
python -m pqsatsec bench         # -> backend/results/*.csv (measured)
python -m pqsatsec demo-record   # deterministic golden run -> backend/runs/
python -m pqsatsec ops --plain   # stream events from a running server
```

## Tests

```bash
cd backend && python3 -m pytest -q     # 30 tests: determinism, wire round-trip,
                                       # recovery recompute, API, WS, traversal,
                                       # v2 wirehs/NACK/named-rejects/oracle/recovery-order
cd frontend && npx tsc --noEmit        # typecheck
```

## Phone demo (Live Link Twin) — superseded

See `docs/LIVE_LINK.md`. The phone/multi-device story is superseded by the
v2 three-terminal demo below (see `docs/REAL_DEMO_SPEC_v2.md`, authoritative).

## Three-terminal real-UDP demo (v2)

**Start here: [`docs/DEMO_00_OVERVIEW.md`](docs/DEMO_00_OVERVIEW.md)** — the
one-shot project view. Then [`DEMO_01_FLOW.md`](docs/DEMO_01_FLOW.md) (what
happens step by step), [`DEMO_02_UI_MAP.md`](docs/DEMO_02_UI_MAP.md) (every
element of every screen), [`DEMO_03_OPERATOR.md`](docs/DEMO_03_OPERATOR.md)
(the scripted demo runs), [`DEMO_04_RECOVERY.md`](docs/DEMO_04_RECOVERY.md)
(when recovery triggers and what each screen shows).

Three separate console processes on one laptop exchange **real UDP datagrams**
through a headless link daemon (delay/loss/rate, backup lane token-bucketed to
1.2 kbps so the recovery SOS really takes seconds), with a read-only viz page
fed by the event hub. No key material is ever printed — only fingerprints.

Requires Python 3.11+ and `cryptography>=51` (the ML-KEM/ML-DSA primitives;
older versions raise an actionable error). On Windows use `py` where the
commands below say `python3`.

```bash
cd backend
python3 -m pqsatsec demo_up --run-id demo  # starts link + viz in background
# three terminals:
python3 -m pqsatsec gs  --run-id demo      # [1] Mission Control (CCSDS/PUS)
python3 -m pqsatsec sat --run-id demo      # [2] Satellite OBC (EGSE debug port)
python3 -m pqsatsec atk --run-id demo      # [3] Attacker RED (wire view only)
# stop the background processes:
python3 -m pqsatsec demo_down --run-id demo
```

Instructor one-shots from any terminal: `python3 -m pqsatsec link set loss 5`,
`link preset leo_degraded`, `link tap capture`, `link stats`.
Transfer plan from measured sizes: `python3 -m pqsatsec plan --rate 25 --loss 5`.

Proofs exercised live: matching transcript fingerprints on two screens after
`sec session start --suite P2`; PUS verification chain SENT→ACCEPTED→EXECUTED;
named rejections (`replay: ctr ≤ highest`, `AEAD tag mismatch`, `old_session`,
`suite_mismatch`, `signature verify failed`); the escrow-oracle's ONE code path
(C1 decrypts to real plaintext, P2/H1 fail with a real tag mismatch — no
per-suite branching); flood → autonomous §6 recovery (alert → isolate → zeroize
[best-effort] → SOS over 1.2 kbps backup → ACK → rekey → proof of recovery)
with `probe old-session` rejected afterwards; `trace <run_id>` replays the
recovery from `runs/<run_id>/events.jsonl`.

## Honesty

Every figure is labelled: measured · simulated · estimated · placeholder ·
modelled. The quantum adversary is a modelled escrow oracle (no real quantum
computation). Benchmark numbers are never fabricated — missing results show
their generation command. See the Limitations button in the footer.
