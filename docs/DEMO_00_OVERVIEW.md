# PQSAT-1 — the whole project in one shot

> Read this once and you can walk into the demo knowing exactly what you are
> looking at. Companion files: `DEMO_01_FLOW.md` (what happens step by step),
> `DEMO_02_UI_MAP.md` (every element on every screen), `DEMO_03_OPERATOR.md`
> (the demo script), `DEMO_04_RECOVERY.md` (the recovery stage).

## What this is

A **post-quantum satellite security demo on one laptop**. Three terminal
windows act as three separate machines — a ground station, a satellite, and an
attacker — exchanging **real UDP datagrams** through an emulated link. The
crypto is real (ML-KEM / ML-DSA / X25519 / Ed25519 + AES-GCM), the rejections
are real, the recovery is real. Only the radio link is emulated (UDP), and it
is labelled as such everywhere.

The story it tells:

1. The ground and the satellite establish a **post-quantum secure session** —
   both screens print the **same transcript fingerprint** (proof they agree).
2. An attacker watches the wire, injects frames, replays, forges, floods.
3. The satellite **rejects every attack by name** (`replay: ctr …`, `AEAD tag
   mismatch`, `suite_mismatch`, …) and its on-board FDIR detector counts the
   hits.
4. When the attack pressure crosses a threshold, the satellite runs
   **autonomous recovery live, on stage**: alert → isolate → zeroize → SOS over
   a 1.2 kbps backup link (really takes seconds) → ACK → rekey → proof →
   summary.
5. Afterwards, an old-session probe is rejected and `trace` replays the whole
   recovery from the JSONL event log.

## The players (need-to-know, §4)

| # | Process | Command | Knows | Never sees |
|---|---------|---------|-------|------------|
| 1 | Ground MCC | `py -m pqsatsec gs` | pass, telecommands + verification stages, telemetry, security session, link plan | satellite internals (detector score, key state) |
| 2 | Satellite OBC | `py -m pqsatsec sat` | flight-software event log, housekeeping, FDIR score, key state, self-test, **the full recovery stage** | ground internals |
| 3 | Attacker RED | `py -m pqsatsec atk` | only the wire: sizes, timing, lane, silence | plaintext, keys, real effects (it *infers*) |
| — | Link daemon | `py -m pqsatsec link` | emulates delay/loss/rate, backup 1.2 kbps | (headless) |
| — | Viz page | `py -m pqsatsec viz` | everything (spectator view at `:8080`) | (read-only, no buttons) |

**Key material is never printed by anyone** — only fingerprints and IDs.

## Architecture (what talks to what)

```
   TERMINAL 1              TERMINAL 2              TERMINAL 3
 ┌─────────────┐        ┌─────────────┐         ┌─────────────┐
 │ [1] MCC GS  │        │ [2] SAT OBC │         │ [3] RED ATK │
 │  console    │        │  console    │         │  console    │
 └──────┬──────┘        └──────┬──────┘         └──────┬──────┘
        │ UDP :7201/:7202      │ UDP :7101/:7102       │ injects on
        │                      │                       │ :7001/:7002
        ▼                      ▼                       ▼
 ┌────────────────────────────────────────────────────────────┐
 │              LINK DAEMON (EMULATED CHANNEL over UDP)        │
 │   primary lane 100 kbps · delay 4 ms · loss configurable    │
 │   backup lane 1.2 kbps token-bucket (SOS takes real seconds)│
 │   tap :7010 → attacker's wire view · control :7000          │
 └──────────────────────────┬─────────────────────────────────┘
                            ▼
                   EVENT HUB + VIZ PAGE
                 runs/<run>/events.jsonl
                 http://127.0.0.1:8080
```

Every frame is a real datagram: 24-byte header (type, flags, session id,
counter) + AES-GCM-sealed payload, chopped into 256-byte fragments with NACK
retransmission (the 5.6 KB handshake really crosses as ~24 datagrams).

## The one diagram that explains the demo

```
  ATTACK ──▶ NAMED REJECTS ──▶ DETECTOR SCORE ──▶ AUTONOMOUS RECOVERY
  (red)       (satellite        (0 → 15)           (8 phases, live stage)
               says exactly        │                    │
               why each frame      │  ≥ 5: SUSPECT      │
               was dropped)        │  ≥ 15: COMPROMISED ┘  triggers DURING
                                  └──── the attack, not after ────┘
```

## What is real vs emulated (the honesty labels)

| Thing | Status | Label used everywhere |
|-------|--------|----------------------|
| Post-quantum handshake, signatures, AES-GCM | **REAL** | — |
| Replay/AEAD/signature verification & named rejects | **REAL** | — |
| Transcript fingerprints on two screens | **REAL** (identical values) | — |
| Radio link | emulated over UDP | `EMULATED CHANNEL over UDP` |
| Quantum adversary / oracle | modelled escrow (classical keys only) | `QUANTUM ORACLE: MODELLED` |
| Zeroize | best-effort (volatile memory) | `zeroize: best-effort` |
| Detector weights & thresholds | placeholder tuning | `placeholder` |
| Timings | measured at run time | `measured on this host` |
| Energy | not modelled | `energy: n/a` |

## Where everything lives

| Path | What |
|------|------|
| `backend/src/pqsatsec/` | all the code — `satnode`, `gsnode`, `attacker`, `wirehs` (handshake), `linkd`, `framing`, `viz`, `consoles/` |
| `backend/runs/<run_id>/` | every live run: `events.jsonl` (everything), `link.jsonl`, `frames.jsonl` |
| `backend/tests/` | 30 tests incl. the §11 acceptance (recovery event order, oracle one-path, named rejects) |
| `docs/REAL_DEMO_SPEC_v2.md` | the authoritative spec |
| `docs/DEMO_0*.md` | these guides |

## The 60-second version to say out loud

> "Three windows are three machines — ground, satellite, attacker — talking
> real UDP. I start a post-quantum session and both screens print the same
> transcript fingerprint. Then the red window attacks: replay, tamper, forge,
> flood. The satellite names every rejection and its detector score climbs —
> you can watch the meter. At 15, the satellite recovers *by itself*, live:
> isolates, zeroes keys, crawls an SOS over a 1.2 kbps backup link, rekeys,
> and proves it with verified telemetry. The attacker only ever saw sizes and
> timing — and even its quantum-oracle model fails against the post-quantum
> suite with a real tag mismatch."
