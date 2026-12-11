# PQ-SatSec — Demo Design & Storyboard

## The two demonstration surfaces (what to show people)

### Surface 1 — LINK THEATER (the "wow" visual)
A single stage: **satellite model left · ground station model right · modelled
adversary at the bottom**. Everything is animated from the *real* event stream:

| Show this | It proves |
|---|---|
| Packets flowing on 3 lanes (TM cyan ↓, TC blue ↑, backup amber) | live traffic over a constrained link |
| Suite chips C1 · P2 · H1 morphing on both nodes | crypto agility |
| Handshake packets visibly growing (C1 ≈ 210 B total → P2 ≈ 5.7 KB total, **real FIPS sizes**) | why PQ costs bandwidth |
| Q-Day vault: rows resolve to 🔒 SEALED / 🔓 DECRYPTED with plaintext popover | harvest-now-decrypt-later reality |
| 5 attack visuals (intercept peel-off, ghost replay, glitch tamper, red-outline inject, DoS flood) | threat coverage |
| FSM ring: green → yellow → orange → red → blue | security state at a glance |
| Alert banner → lane switch → six-chip strip (DETECT ▸ ZEROIZE ▸ SOS ▸ ACK ▸ REKEY ▸ NORMAL) → **RECOVERED in X s** stamp | autonomous recovery (light proof) |

### Surface 2 — OPS CONSOLE (the "serious system" CLI)
The radar-room terminal. Everything the theater implies, it proves practically:

- status bar: FSM ● / score gauge ▇▇▇░ / tx·rx·rej / channel / session / attack names
- command engine: `sim start`, `suite use P2`, `attack dos start --rate 24`,
  `qday`, `scenario run full_demo`, `safemode`, `report`, `trace`, `conformance`, `bench show …`
- **RECOVERY TRACE** (auto-switches on SUSPECT): score breakdown table with
  counts/weights/contributions, offending frames, channel isolate, per-key
  zeroize items, SOS attempts with backoff, ACK identity/replay checks,
  the **M1 → M2 → M3 ladder with per-op ms and transcript fingerprint**,
  post-recovery checks, and the summary box (durations, bytes, energy honesty)

## The 4-minute demo storyboard (matches `configs/scenarios/full_demo.yaml`)

1. **Normal ops** — telemetry live, packets flowing, both surfaces calm.
2. **Harvest** — eavesdropper records; vault counter climbs.
3. **Q-Day** — C1 resolves DECRYPTED (plaintext popover: "TM alt=… batt=…").
4. **Live PQ switch** — handshake packets jump to KB-scale, chips morph to P2.
5. **Q-Day again** — same attacker, same oracle: P2 stays SEALED.
6. **Attack storm** — replay → tamper → DoS; detector gauge climbs for real.
7. **Alert** — red banner "COMPROMISE DETECTED — score 23 ≥ 15".
8. **Auto-recovery** — theater shows lane switch + chip strip; Ops Console
   shows the full practical trace simultaneously.
9. **Recovered** — green stamp "RECOVERED in 9.7 s".
10. **Evidence page** — recovery timeline, real benchmark tables (measured),
    FIPS/RFC conformance grid (17 real passes), ProofChain "VERIFIED ✓".

## Novel features (not seen in this project area before)

1. **Live Link Twin (hardware-in-the-loop)** — your **phone becomes the
   satellite** and your **laptop the ground station**. Real sealed frames
   cross an *emulated* space link (delay/loss/bandwidth per preset) over a
   real WebSocket; the phone feeds **real device telemetry** (battery, GPS,
   orientation) with `provenance="measured"`. See LIVE_LINK.md.
2. **ProofChain (tamper-evident mission recorder)** — every event is
   hash-chained `Hₙ = SHA256(Hₙ₋₁ ‖ canonical_json(event))`; the Evidence
   page verifies the chain and stamps "PROOF CHAIN VERIFIED ✓". Any edit to
   the recorded log breaks it — audit-grade demo evidence.
3. **Real-crypto failure injection** — tamper/replay/inject demo attacks cause
   *genuine* AES-256-GCM / replay-window / signature verification failures
   (not scripted strings), then the detector scores those real outcomes.

## Honesty system (provenance everywhere)

`measured` (bench, device telemetry) · `simulated` (sim timing) ·
`estimated` (modelled op ms) · `placeholder` (detector thresholds) ·
`modelled` (quantum adversary = escrow oracle). Missing benchmark files never
get sample data — the Evidence page shows the generation command instead.
