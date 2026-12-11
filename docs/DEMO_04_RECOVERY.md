# Recovery — when it fires, what happens, what you see

The recovery stage is the demo's centrepiece. This file answers the two
questions that matter while presenting it: **when does it start** and **what
exactly happens on each screen**.

---

## 1. When does recovery start? (the trigger chain)

```
 ATTACK frames hit the satellite
        │
        ▼
 each frame is REJECTED BY NAME ──── and each rejection adds a weighted
 (replay / AEAD / suite_mismatch /    signal to the FDIR detector:
  signature / rate_limited / …)        10-second sliding window
        │                                replay_reject        ×1
        ▼                              aead_fail              ×2
 detector score = Σ weight×count       rate_limited           ×1
        │                              unexpected_handshake   ×3
        ├── score ≥  5 → SUSPECT (banner only, keep watching)  sig_verify_fail   ×3
        │                              cpu/battery anomaly    ×2
        └── score ≥ 15 → COMPROMISED
                          │
                          ▼
              AUTONOMOUS RECOVERY — starts IMMEDIATELY,
              i.e. DURING the attack (mid-flood), not after it
```

- **Trigger A (default): detector.** Example real trigger line:
  `cause: detector — score 16 ≥ 15 · signals: unexpected_handshake×5, replay_reject×1`.
- **Trigger B (manual):** MCC `tc send SAFE_MODE_ENTER` — the same 8-phase
  stage runs without an attack (handy for rehearsal).
- **Not a trigger:** a single replay (weight 1) or one tamper (weight 2) — by
  design, recovery is expensive so it needs a burst inside the 10 s window.
  If your demo audience asks "why didn't the first replay trigger recovery?"
  this is the answer.

Weights/thresholds are labelled **placeholder** everywhere (honesty rule) —
the mechanism is real, the tuning is scenario-chosen.

## 2. The eight phases (spec §6) — and where each one shows

| # | Phase | On-board action (OBC screen) | MCC screen | RED screen | Viz page |
|---|-------|------------------------------|------------|------------|----------|
| 1 | **ALERT** | banner with score breakdown table | — (inference) | nothing | stepper 1 green |
| 2 | **ISOLATE** | primary dropped, backup 1.2 kbps selected, TM suspended | after 8 s silence: `TM LOST` alarm (if it lasts that long) | cadence gap → `INFERRED: telemetry suspended` | stepper 2 |
| 3 | **ZEROIZE** | keys erased, banner `verified_zero ✔ [best-effort]` | `⊘ hidden (§4)` — need-to-know | nothing | stepper 3 |
| 4 | **SOS** | real 212 B SOS over the backup lane; retries + backoff; **takes real seconds** | — | amber ticker on backup lane → `INFERRED: recovery traffic` | stepper 4 pulsing |
| 5 | **ACK** | `identity ✔ replay ✔ (constant-time compare)` | `GROUND ALARM: SOS RECEIVED` + SOSACK sent | sees a small reply frame | stepper 5 |
| 6 | **REKEY** | satellite-initiated M1→M2→M3; banner; **matching transcript fp on both screens** | `session established … fp …` | HS frames → `INFERRED: rekey` | stepper 6 |
| 7 | **PROOF** | post-checks: new session ✔ counters reset ✔ first TM verified ✔ | `TM RESTORED` | TM cadence resumes | stepper 7 |
| 8 | **SUMMARY** | measured seconds + bytes per phase, `energy: n/a` | ground-measured interval | `loot` impact (inferred) | stepper 8 + "RECOVERY COMPLETE in X s" |

## 3. What each console's `recovery` command shows

- **OBC `recovery`** — the full stage: the trigger (score + signal table),
  8 rows with `✓ DONE / ▶ ACTIVE / · pending` and per-phase measured seconds,
  then the summary line. This is the ground truth of the recovery.
- **MCC `recovery`** — the ground-visible subset (need-to-know §4): ALERT row
  = first alarm it saw, SOS/ACK/REKEY/PROOF rows from its own observations,
  and row 3 explicitly `⊘ hidden (§4)`. For the full timeline it points to
  `trace <run_id>`.
- **RED `recovery`** — pure inference from the wire (low-rate backup frames,
  TM silence, HS burst). Never states ground truth.

## 4. The timings you can quote (all measured at run time)

| Item | Typical real value | Where shown |
|------|--------------------|-------------|
| flood → trigger | < 2 s at 300 pps | OBC trigger banner |
| SOS per attempt | 212 B at 1200 bps ≈ 1.4 s transmission alone + ACK wait | `RECOVERY 4/8` banner, `sos_sent` events |
| whole recovery | ~10–30 s (dominated by SOS + ACK timeout 4 s) | `RECOVERY COMPLETE … X s` |
| rekey handshake | ~0.2–1 s (24 datagrams) | phase 6 |
| energy | n/a | everywhere (honesty) |

If the ACK never comes (e.g. you kill MCC), recovery still completes honestly:
phase 5 shows `no ACK received`, the summary records `verified: false`, and it
continues to rekey.

## 5. Rehearsing just the recovery (no attack)

```
MCC>  sec session start --suite P2
MCC>  tc send SAFE_MODE_ENTER
OBC>  recovery        # run again after ~30 s to see all rows green
```

## 6. After recovery

- `probe old-session` (RED) → `old_session: id … ≠ current …` — the satellite
  still refuses pre-rekey frames, by name.
- MCC `sec status` — new session id + **new matching transcript fp**.
- MCC `trace <run_id>` — the whole §6 sequence replayed from
  `runs/<run_id>/events.jsonl` (this is also what the integration test
  asserts: alert < zeroize < sos_sent < sos_acked < rekey < summary).
