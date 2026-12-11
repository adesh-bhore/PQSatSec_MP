# UI map — every visual element, what it is and how it works

One section per screen. Field-by-field. If you can name every box below, you
can present the demo without guessing.

---

## Screen 1 — `[1] MISSION CONTROL · GROUND SEGMENT` (MCC)

```
+==============================================================================+
|  [1] MISSION CONTROL  ·  GROUND SEGMENT  ·  PQSAT-1                          |   ← identity banner
|  pass: PQSAT-1 · AOS 15:42:10 · LOS 15:52:10 · max el 72.3°                 |   ← the satellite pass
|  link: primary S-band · backup UHF · EMULATED CHANNEL over UDP               |   ← honesty label
+==============================================================================+
16:04:22.113Z | MET 00:02:10 | GS ──▸ SAT  TC   48 B [primary] ctr 3          |   ← wire ticker (animation)
16:04:22.31Z | MET 00:02:10 | GS ◂── SAT  TM   96 B [primary] ctr 12          |   ← incoming frames
16:04:22.40Z | MET 00:02:10 | TC TC#1 NOOP → SENT                              |   ← event log lines
```

| Element | What it is | How it works |
|---------|-----------|--------------|
| Pass line | PQSAT-1, AOS/LOS times, max elevation | scenario constants (the "pass" we are inside) |
| **Wire ticker (animated)** | one line per frame with a **moving packet trail** that advances each frame: `GS ●━▸▸▸──────━▶ SAT  TC 48 B` | colour: green=our traffic, red=attacker, magenta=handshake, amber=SOS; big frames (HS/SOS/attacks) additionally draw the full `━━▶━━▶` packet-crossing art; under bursts: `⋯ +N more frames on the wire (busy)` (N is a real count) |
| **Live status strip** | heartbeat every 5 s: `[MCC] ⠙ MET … ┃ TM n pkts · x s ago ─ link [████████░░] nominal ─ cmds … ─ session …` | spinner animates; **link meter is real**: green = telemetry fresh, amber = shaky (>5 s), red = DISTURBED (>8 s silence — the ground-side attack visual) |
| `status` box | pass, command totals, telemetry count, alarm, session | live counters |
| `tc list` box | **PUS verification table** | each telecommand row: SENT → ACCEPTED → EXECUTED with measured seconds at each stage (ECSS PUS-style) |
| `tm show` | latest telemetry fields | parsed from the newest verified TM packet |
| `tm alarm` / ALARM banner | YELLOW < 25 % battery, RED < 15 %, **TM LOST** after 8 s silence, **SOS RECEIVED** | threshold alarms are sensor-model driven (labelled) |
| `sec status` | session id, suite, keys state, **handshake sizes** (M1/M2/M3 measured bytes), **transcript fp** | the fingerprint must equal the OBC's |
| `recovery` | ground-side §6 phase table | 8 rows from ground's point of view; row 3 (ZEROIZE) shows `⊘ hidden (§4)` — ground may not see on-board internals |
| `plan show` | link presets with delay/loss/rate | from `configs/profiles.yaml`; marked EMULATED CHANNEL |
| `trace <run>` | recovery timeline replay | reads `runs/<run>/events.jsonl` and prints the recovery events in order |

## Screen 2 — `[2] SATELLITE OBC · flatsat/EGSE debug port`

| Element | What it is | How it works |
|---------|-----------|--------------|
| EVS log lines | flight-software event log (`EV#n SUBSYS SEV msg`) | CCSDS-style packet event list; severities INFO/WARN/CRIT |
| **Wire ticker (animated)** | same moving-trail animation as MCC | `GS ●━──▸▸▸────━▶ OBC  TM 86 B`; attacker frames show `ATTACKER ●━…━▶` in red + crossing art |
| **Live status strip** | heartbeat every 5 s: `[OBC] ⠙ MET … ┃ wire TX/RX ─ rejects … ─ score [██░░░░░░░░] 3/15 ─ mode …` | **score bar fills in real time** as rejections land (green <5, amber ≥5, red ≥15) |
| **REJECT lines** | `frame rejected — <named reason>  (detector score N)` | the named reasons: `replay: ctr X ≤ highest Y`, `AEAD tag mismatch`, `old_session: …`, `rate_limited: …`, `suite_mismatch: …`, `signature verify failed: …` |
| **`DETECTOR → SUSPECT/COMPROMISED` banner** | yellow/red big banner | fires when the score crosses 5 / 15; shows the score and the threshold |
| **`AUTONOMOUS RECOVERY TRIGGERED` banner** | the big red one | shows cause (`detector score 16 ≥ 15`), the exact signal table (`unexpected_handshake×5, replay_reject×1`), and "what happens now" |
| **`RECOVERY n/8 · NAME` banners** | one per recovery phase | grey = running, green = done; each shows the phase's real detail + measured seconds |
| **`RECOVERY COMPLETE` banner** | green | total seconds (measured), SOS attempts/bytes, rekey bytes, `energy: n/a` |
| `fdir status` | detector panel + **score bar** `[████░░░░] 15/15` | live score, thresholds (suspect 5 / compromised 15), sliding window 10 s, per-signal table with weights; footnote: weights/thresholds = placeholder |
| `recovery` | **the full 8-phase stage table** | trigger + per-phase DONE/ACTIVE/pending + measured seconds + summary line |
| `obc status` | mode (NOMINAL/SUSPECT/COMPROMISED/SAFE), counters, lane, reject counts | real state |
| `obc hk <eps\|obc\|sec>` | housekeeping | sensor model (labelled placeholder) |
| `obc selftest [--break id]` | built-in self test (sizes, KEM roundtrip, nonce uniqueness, zeroize) | real checks; `--break` deliberately fails one row (shows FAIL) |
| `obc fault inject <name>` | EGSE fault injection (`cpu_spike`, `battery_drain`) | makes detector anomalies appear (weight 2) |
| `sec status` | key state, nonces, key fingerprint | **fingerprint only — never key bytes** |

## Screen 3 — `[3] ATTACKER · RED CONSOLE`

| Element | What it is | How it works |
|---------|-----------|--------------|
| **`ATTACK LAUNCHED` banner** | big red banner per attack | shows exactly the parameters injected |
| Wire ticker | `RED ◂── WIRE  TM 86 B [primary] ctr 6` | every frame the attacker sees; red for its own injections |
| `sniff` | datagram + byte counts per lane | passive, real counts |
| `cap` | capture table | frame id, time, side (G/S/ATK), lane, type, size, counter, session id, entropy, hex preview |
| `entropy` | Shannon bits/byte per frame | real computation over captured bytes — sealed frames ≈ 8.0 |
| `observe` | **inference table** | every row is a guess (`INFERRED`): HS pattern, TM cadence, silence gaps |
| `recovery` | **inference-only recovery view** | "low-rate frames on BACKUP lane → INFERRED: recovery/SOS traffic" etc. — never ground truth |
| `replay/tamper/forge/flood/probe` | attack launchers | each prints an ATTACK box with what was injected |
| `oracle escrow` | escrow state of the modelled quantum oracle | `X25519: classical key held` / `ML-KEM-768: NOT escrowable` |
| `oracle decrypt <id>` | the oracle's attempt | outcome is one of: `DECRYPTED` (C1 only), `AES-GCM tag mismatch` (P2/H1/P3 — real failure), `cannot attempt: handshake not captured` |
| `loot` | the attacker's whole world | frame counts, bytes, "plaintext: none", attacks run, inferred impact |

## Viz page — `http://127.0.0.1:8080` (the recovery stage)

```
 TRIGGER CHAIN:  [1 ATTACK] → [2 NAMED REJECTS] → [3 DETECTOR SCORE] → [4 RECOVERY]
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ RECOVERY STAGE (§6) — the main show                                     │
 │   (1)ALERT ✓  (2)ISOLATE ✓  (3)ZEROIZE ✓  (4)SOS ▶ …  (8)SUMMARY        │
 └─────────────────────────────────────────────────────────────────────────┘
 ┌─ LINK (traffic animation) ─┐ ┌─ DETECTOR score meter ─┐ ┌─ ATTACK FEED ┐
 │  [GS] ●→ ●→ ●→ [SAT]       │ │  [████████░░] 16 / 15  │ │  ATTACK: …   │
 └────────────────────────────┘ └────────────────────────┘ └──────────────┘
 ┌─ GROUND MCC ─┐ ┌─ SATELLITE OBC ─┐ ┌─ ATTACKER RED ─┐
```

| Element | What it is | How it works |
|---------|-----------|--------------|
| **Trigger chain strip** | the demo's logic in four boxes | lights up left→right live: attacks counted, rejects counted with the last named reason, score meter 0→15, recovery state (armed / IN PROGRESS / complete · seconds) |
| **Recovery stepper** | **the hero** — 8 phase chips | grey pending, pulsing amber = running, green done with measured seconds; state line above explains: "Recovery starts the moment the score reaches 15 … **during** the attack, not after" and shows the trigger cause |
| Link animation | dots moving GS⇄SAT per real frame | green GS→SAT, cyan SAT→GS, red attacker injection, amber SOS/backup; bursts collapse so floods don't melt the page |
| Detector meter | score bar with threshold ticks (5, 15) | built from the `score` field every named rejection carries |
| Attack feed | last 30 attack/reject lines | red rows: `ATTACK: flood` / `REJECT: AEAD tag mismatch` |
| Three event columns | live streams of all three processes | same events as the terminals, coloured by severity |
| Honesty footer | fixed labels | EMULATED CHANNEL over UDP · QUANTUM ORACLE: MODELLED · zeroize: best-effort · detector placeholder · energy n/a |

The page has **no controls** by design — it is a spectator view.

> **If a browser ever asks for a username/password** when you open the viz URL:
> that dialog is **not** from our page (our server never authenticates) — it
> means some *other* program on your machine owns that port. The viz server
> detects this and automatically moves to a free port; use the exact URL it
> prints (`OPEN THIS EXACT URL: …`) and that is also saved in
> `runs/<run_id>/viz_url.txt`.
