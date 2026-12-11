# Operator guide — running the three terminals

Windows: use `py` where this guide says `python3`. Everything runs from the
`backend/` folder.

## 0. Start

```bash
cd pq-satsec/backend
python3 -m pqsatsec demo_up --run-id demo      # link + viz (background)
python3 -m pqsatsec gs  --run-id demo          # terminal 1 — MCC
python3 -m pqsatsec sat --run-id demo          # terminal 2 — OBC
python3 -m pqsatsec atk --run-id demo          # terminal 3 — RED
```

Open `http://127.0.0.1:8080` in a browser — that is your stage view.
Stop everything later with `python3 -m pqsatsec demo_down --run-id demo`.

> All three terminals must use the **same `--run-id`** — that is how their
> events land in the same `runs/<run_id>/events.jsonl` for the viz + `trace`.

## Command cheat sheet

| MCC (`MCC>`) | OBC (`OBC>`) | RED (`RED>`) |
|---|---|---|
| `sec session start --suite P2` | `obc status` / `obc hk eps` | `sniff` / `cap` / `entropy` |
| `sec status` | `fdir status` | `observe` |
| `tc send NOOP` (or SAFE_MODE_ENTER / REKEY) | `recovery` ← **stage view** | `recovery` (inferred) |
| `tc list` | `sec status` | `replay <id>` |
| `tm show` / `tm alarm` | `evs` | `tamper <id> body --bit 12` |
| `recovery` (ground view) | `obc selftest` | `forge --downgrade` |
| `sec suite switch <ID>` | `obc fault inject cpu_spike` | `flood --pps 300 --seconds 8` |
| `trace demo` | | `probe old-session` |
| `plan show` | | `oracle escrow` / `oracle decrypt <id>` / `loot` |

---

## Demo run 1 — the happy path (2 minutes) — "proofs"

**Say:** *"Ground and satellite negotiate a post-quantum session over real
UDP — and prove agreement with identical transcript fingerprints."*

| # | Where | Type | What you should see |
|---|-------|------|---------------------|
| 1 | RED | `sniff` | counters at zero-ish; "passive observation only" |
| 2 | MCC | `sec session start --suite P2` | magenta banner; ticker shows `HS` frames flying both ways (~24 datagrams) |
| 3 | MCC | `sec status` | `transcript fp <16 hex chars>`, M1 1225 B · M2 4397 B · M3 16 B (measured) |
| 4 | OBC | `sec status` | **the same fp** — point at both screens |
| 5 | MCC | `tc send NOOP` | `TC#1 NOOP → SENT → ACCEPTED → EXECUTED` in `tc list` |
| 6 | RED | `cap` then `entropy` | frame table; sealed frames show entropy ≈ 8.0 bits/byte |
| 7 | RED | `oracle decrypt 4` | **outcome: AES-GCM tag mismatch** — the modelled quantum oracle fails on P2 |

> Teaching point: the attacker saw sizes and timing but no plaintext; even its
> oracle (labelled MODELLED) hits a *real* tag mismatch because ML-KEM keys are
> not escrowable.

## Demo run 2 — named rejections (2 minutes) — "the attacks lose"

**Say:** *"Every attack crosses the real wire and the satellite names why it
dropped each frame."* Type in RED, watch OBC.

| RED | OBC shows (named) |
|-----|-------------------|
| `cap` → pick a frame id of a TC/TM, e.g. `7` | |
| `replay 7` | `frame rejected — replay: ctr X ≤ highest Y` |
| `tamper 7 body --bit 12` | `frame rejected — AEAD tag mismatch` |
| `forge --downgrade` | `handshake rejected — suite_mismatch: selected C1 expected P2` |
| `forge --binding` | `handshake rejected — signature verify failed (handshake not bound…)` |

After a recovery has happened (run 3) also:

| `probe old-session` | `frame rejected — old_session: id … ≠ current …` |

**Say:** *"The red console never sees these reasons — look at its screen: only
what it sent. The truth is on the satellite."*

## Demo run 3 — flood → RECOVERY (4 minutes) — the main show

**Say:** *"Now the attack pressure crosses the threshold and the satellite
recovers by itself — watch the OBC screen and the stage page."*

| # | Where | Type | Watch |
|---|-------|------|-------|
| 1 | RED | `flood --pps 300 --seconds 8` | ticker turns red-and-busy |
| 2 | OBC | *(do nothing — this is the point)* | reject lines with `rate_limited`/`old_session`, each with a rising `detector score` |
| 3 | OBC | | yellow banner `DETECTOR → SUSPECT (score ≥ 5)` |
| 4 | OBC | | red banner `DETECTOR → COMPROMISED` then **`AUTONOMOUS RECOVERY TRIGGERED`** with the cause + signal table |
| 5 | OBC | | banners `RECOVERY 1/8 · ALERT` … `8/8 · SUMMARY`, one after another; **4/8 SOS takes real seconds** (amber ticker on the backup lane) |
| 6 | MCC | | `GROUND ALARM: SOS RECEIVED` banner (and maybe `TM LOST` first) |
| 7 | MCC | `recovery` | ground-view table filling in (row 3 shows `⊘ hidden (§4)`) |
| 8 | OBC | `recovery` | the full 8-phase table with measured seconds |
| 9 | browser | | trigger chain all lit, stepper green, "RECOVERY COMPLETE in X s (measured)" |
| 10 | RED | `recovery` + `loot` | inference only: "low-rate backup traffic → INFERRED recovery"; "plaintext: none" |

> **The timing answer, out loud:** *"Recovery does not wait for the attack to
> end. The moment the detector score hits 15 — mid-flood — the satellite
> triggers it. You can see the trigger banner land while frames are still
> arriving."*

## Demo run 4 — proof afterwards (1 minute)

| Where | Type | See |
|-------|------|-----|
| MCC | `sec status` | new session id, **new matching fp** |
| RED | `probe old-session` | OBC: `old_session: …` — named rejection |
| MCC | `trace demo` | the whole recovery replayed from the JSONL |

## Demo run 5 — extras if asked

- **Suite agility:** MCC `sec suite switch C1` → OBC SUITE_SWITCH + rekey;
  `sec status` on both shows the new fp. Then `sec suite switch P2` back.
- **Real byte counts:** `plan show` (MCC) and `python3 -m pqsatsec plan --rate 25 --loss 5`
  — sizes are built from real messages; times recompute per link conditions.
- **Self test:** OBC `obc selftest`, then `obc selftest --break sizes.ML-KEM-768`
  → that row prints FAIL (deliberate break, proves the test is real).
- **Detector demo without flood:** OBC `obc fault inject cpu_spike` a few times
  → score climbs via anomalies (weight 2 each).
- **Manual recovery trigger:** MCC `tc send SAFE_MODE_ENTER` → the 8-phase
  stage runs without any attack (useful for rehearsing the stage).

---

## Operating tips

- The tickers on MCC/OBC are your friend during a demo: traffic is visible as
  it happens (`──▸` / `◂──` arrows). Under floods they summarise honestly
  (`+N more frames`).
- If a demo run goes sideways, just `quit` the consoles, `demo_down`, and
  `demo_up` with a fresh `--run-id` (e.g. `--run-id demo2`).
- `frame_id`s in RED (`replay 7`) refer to RED's own capture numbering — check
  `cap` first.
- The viz page needs the run id to match: restart `viz` with
  `python3 -m pqsatsec viz --run-id <same>`.
