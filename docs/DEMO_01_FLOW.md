# The flow, one by one

Everything that happens in a full demo run, in order, with what each screen
shows and why. Times are typical measured values from a real run on one laptop.

---

## Phase A — boot (10 seconds)

1. `py -m pqsatsec demo_up --run-id demo` starts **link** (the emulated
   channel) and **viz** (event hub + recovery monitor at
   `http://127.0.0.1:8080`).
2. Three terminals: `gs`, `sat`, `atk` (same `--run-id`).
   - MCC banner shows the pass (PQSAT-1, AOS/LOS, elevation).
   - OBC banner: flatsat / EGSE debug port; boot events stream.
   - RED banner: "you see only the wire"; the ticker is silent until traffic.

## Phase B — secure session (`sec session start --suite P2`)

On the wire (all real bytes):

| Step | Message | Size (P2) | What it proves |
|------|---------|-----------|----------------|
| 1 | **M1** ground→sat: ML-KEM-768 public key + suite list + nonce + signed context | ~1 225 B | offers + which suite was *selected* (signed — a downgrade can't hide) |
| 2 | **M2** sat→ground: KEM ciphertext + signature over (M1‖cts) | ~4 397 B | satellite proved possession of its identity key |
| 3 | **M3** ground→sat: HMAC confirmation over the transcript | 16 B | both sides now hold the same session key |
| — | derived | — | HKDF over ⨁(ss‖ss), label `session/<purpose>` |

Sizes are **measured** (the code builds the real messages); M1+M2+M3 ≈ 5.6 KB
crosses as ~24 fragments of 256 B with real NACK retransmits.

What you see:

- MCC: `SECURE SESSION ESTABLISHING` banner → ticker shows `GS ──▸ SAT HS …`,
  `GS ◂── SAT HS …` → `session established … transcript fp 59a2818cd1a469fb`.
- OBC: mirror events, **the same transcript fp**.
- **The two fingerprints matching is the demo's first proof.**
- RED meanwhile captured the handshake bytes (`cap`), measured entropy
  (~8 bits/byte on sealed frames), and stored nothing useful: no plaintext.

## Phase C — normal traffic (the PUS loop)

- MCC `tc send NOOP` → telecommand frame (sealed, counter, session id).
- OBC executes and reports; MCC's table walks the ECSS PUS stages:
  `TC#1 NOOP → SENT → ACCEPTED → EXECUTED` with measured timestamps.
- OBC sends telemetry every 2 s (`TM alt=… batt=… cpu=… mode=…`); MCC's
  `tm show` updates. Both tickers animate the traffic.

## Phase D — attacks (each has a named outcome)

| RED command | Bytes on the wire | OBC response (named) |
|-------------|-------------------|----------------------|
| `replay <id>` | exact copy of a captured frame | `replay: ctr X ≤ highest Y` |
| `tamper <id> body --bit 12` | one flipped bit in sealed payload | `AEAD tag mismatch` |
| `forge --downgrade` | forged M1 selecting C1 while P2 expected | `suite_mismatch: selected C1 expected P2` |
| `forge --binding` | right suite, wrong session-binding MAC | `signature verify failed (handshake not bound…)` |
| `probe old-session` | pre-rekey frame after a new session | `old_session: id … ≠ current …` |
| `flood --pps 300 --seconds 8` | junk at high rate | `rate_limited: …` + the recovery trigger |

Every rejection feeds the FDIR detector (see below). The RED screen only shows
*what it sent and what crossed the wire* — it never sees the reject reasons.

## Phase E — the trigger chain (this is the part to watch)

```
each named rejection adds a weighted signal to a 10-second sliding window:

  replay_reject          weight 1        e.g. ×1 = 1
  aead_fail              weight 2
  rate_limited           weight 1
  unexpected_handshake   weight 3        e.g. ×5 = 15   ← forge/flood
  sig_verify_fail        weight 3
  cpu/battery anomaly    weight 2        (via `obc fault inject`)

score ≥  5  →  SUSPECT        (banner: "DETECTOR → SUSPECT")
score ≥ 15  →  COMPROMISED    (banner: "DETECTOR → COMPROMISED")
                              →  AUTONOMOUS RECOVERY TRIGGERED
```

**When does recovery start? The instant the score reaches 15 — during the
attack, not after it.** (After the attack ends the score would only decay as
signals age out of the window.) The trigger banner prints the exact cause:
`cause: detector — score 16 ≥ 15 · signals: unexpected_handshake×5, replay_reject×1`.

A single replay (weight 1) can never trigger recovery — that is deliberate:
recovery is expensive, so it needs a burst. You can also trigger it by hand
with `tc send SAFE_MODE_ENTER` (useful if you want the recovery stage without
running an attack).

## Phase F — autonomous recovery (the 8-phase stage)

Runs on the OBC screen as numbered banners `RECOVERY n/8 · NAME` (see
`DEMO_04_RECOVERY.md` for the full anatomy):

1. **ALERT** — the score breakdown table (which signals, what weights).
2. **ISOLATE** — primary lane dropped, backup selected (1.2 kbps), TM
   suspended. MCC starts its 8-second silence watchdog ("TM LOST").
3. **ZEROIZE** — session keys erased (labelled `best-effort`).
4. **SOS** — a real 212-byte SOS crawls over the 1.2 kbps backup lane
   (**really takes seconds**), with retries/backoff and a backup-key MAC.
5. **ACK** — MCC verifies identity + replay (constant-time compare) and
   answers; MCC shows `SOS RECEIVED`.
6. **REKEY** — satellite-initiated M1→M2→M3 ladder; **both screens again show
   the same transcript fp** (new one).
7. **PROOF** — first telemetry under the new session; MCC shows `TM RESTORED`.
8. **SUMMARY** — measured seconds + bytes per phase (`energy: n/a`).

## Phase G — proof and replay

- `probe old-session` afterwards → `old_session: …` (named, by the satellite).
- MCC `trace demo` replays the recovery timeline from `runs/demo/events.jsonl`.
- `recovery` on each console shows the phase table from its own point of view
  (OBC: full on-board stage; MCC: ground-visible subset per need-to-know;
  RED: inference-only).
- The viz page holds the whole story: trigger chain lit up, phase stepper
  green, traffic dots, score meter.

---

## Timing expectations (measured on a laptop)

| What | Typical |
|------|---------|
| handshake M1→M3 (P2) | ~0.2–1 s (24 datagrams, 4 ms one-way delay) |
| PUS round-trip (SENT→EXECUTED) | < 0.5 s |
| flood → score 15 → trigger | < 2 s (300 pps) |
| whole recovery | ~10–30 s — dominated by SOS at 1.2 kbps + ACK timeout |
| SOS transmission only | 212 B × 8 / 1200 ≈ 1.4 s per attempt |
