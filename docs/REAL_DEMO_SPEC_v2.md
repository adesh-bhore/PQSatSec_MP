# PQ-SatSec — Real Link Demo v2 (three terminals, one laptop)

> For the coding agent. Read with `PROJECT_CONTEXT.md`. Replaces `REAL_DEMO_SPEC.md` (phone and multi-device parts removed).
> Priorities, in order: **(1) real crypto with proofs, (2) autonomous recovery, (3) three realistic operator interfaces, (4) a simple read-only visual for appeal.**

---

## 0. The demo in one paragraph

Three terminal windows on one laptop: **Ground station** (mission-control console), **Satellite** (on-board computer engineering console) and **Attacker** (red-team console). They are separate Python processes exchanging real UDP datagrams through a headless link-emulator daemon. Each console shows only what that actor would really see. A browser page shows a simple animated picture of the same events, read-only. The reviewer watches real post-quantum handshakes, real rejections, a real harvest-now-decrypt-later attempt, and a full autonomous recovery from three viewpoints at once.

Nothing printed may be hard-coded. If a step did not happen, it is not printed (rules 2 and 8).

---

## 1. Rule override (explicit)

`PROJECT_CONTEXT.md` rule 11 ("no real network ports") is **overridden for demo mode only**.
- `Transport` interface: `InProcessLink` (default, deterministic, used by tests/benchmarks/conformance) and `UdpLink` (live demo).
- Live mode runs in real time and is **not deterministic**; it must write JSONL logs so runs can be inspected and replayed.
- Label everything `EMULATED CHANNEL over UDP` (loopback with emulated delay, loss and rate). Never call it an RF link.

---

## 2. Processes

| Process | Command | Interactive? | Role |
|---|---|---|---|
| Ground station | `python -m pqsatsec gs` | **Terminal 1** | Mission control console: pass state, telemetry, telecommands, security session control, planning |
| Satellite | `python -m pqsatsec sat` | **Terminal 2** | On-board computer engineering console: flight-software-style logs, housekeeping, FDIR, key state, self-test |
| Attacker | `python -m pqsatsec atk` | **Terminal 3** | Red-team console: sniffing, replay, tamper, forge, flood, quantum-oracle attack |
| Link emulator | `python -m pqsatsec link --preset <name>` | headless (log file) | UDP proxy between sat and gs: delay, loss, rate, 1.2 kbps backup lane, wire taps for the attacker |
| Visualiser | `python -m pqsatsec viz` | headless | Serves the read-only browser picture from the event stream |

`scripts/demo_up` starts `link` and `viz` in the background; the three consoles are started by hand (so the reviewer sees each one launch). `pqsatsec link set loss 0.05` (a one-shot instructor command) changes channel conditions at run time.

```
 [SATELLITE]  ◄── UDP primary :7001 / backup :7002 ──►  [LINK]  ◄──►  [GROUND]
   OBC console                                          delay·loss·rate   MCC console
                                                        wire taps ▲
                                                                  │
                                                           [ATTACKER] console
 all four write events ──► event hub (localhost) ──► viz (browser, read-only)
```

---

## 3. Data plane and framing

- Primary lane UDP :7001, **backup lane UDP :7002 token-bucket limited to 1.2 kbps** inside `link`, so SOS really takes seconds.
- Use the project's existing MTU framing (default 256 B) with fragmentation, reassembly and NACK. A ~4.5 KB PQ handshake message becomes ~18 datagrams; losses trigger real NACK retransmits. Each console shows this from its own side.
- `link` applies delay/loss/rate identically in both directions and records raw datagrams for the attacker's tap.

---

## 4. Who sees what (need-to-know realism)

| Actor | Sees | Never sees |
|---|---|---|
| Ground | its own session state, received/verified telemetry, command verification reports, anomaly alarms, SOS | satellite internals (detector score, key buffers) except what telemetry reports |
| Satellite | on-board events, housekeeping, FDIR, key *state* and fingerprints, rejected frames | ground internals |
| Attacker | the wire: raw datagrams, sizes, timing, lane usage, silence | plaintext, keys, or any rejection reason; it can only **infer** effects (e.g. "downlink silent 6 s, backup-lane activity seen") |

Key material is never printed by anyone; only fingerprints (truncated hashes of public/transcript data or key IDs).

---

## 5. Console interfaces (styled after real mission systems)

> **Realism note.** Proprietary systems cannot be copied. Follow open, widely used conventions so a space engineer recognises the idioms: **CCSDS** packet and link concepts, **ECSS PUS** request-verification stages, **OpenC3 COSMOS / Yamcs / F´ GDS** command-and-telemetry idioms (mnemonic commands, telemetry packets, limits YELLOW/RED), and **flight-software event logs** (timestamp, subsystem, severity, event id, message). The agent should skim those projects' docs for naming and layout, then keep ours consistent. Times shown as UTC and MET (mission elapsed time).

### 5.1 Ground station — `MCC` (Terminal 1)

Prompt: `MCC[GS-1] MET 00:12:41  AOS ● LOCK  P2 s=c41e >`
Header bar: pass state (AOS/LOS), link lock, active suite, session id, TM rate, command queue depth, alarm count.

| Command | Meaning |
|---|---|
| `pass status` / `pass next` | AOS/LOS timing from the pass model (config) |
| `link status` | lock, rate, lane in use, frames TX/RX/rejected |
| `tlm list` / `tlm show <PKT>` / `tlm watch <PKT>` | telemetry packets (`HK_EPS`, `HK_OBC`, `HK_SEC`, `EVT`) with limit colouring |
| `cmd list` | available telecommands |
| `cmd send <SUBSYS> <CMD> [k=v…]` | e.g. `cmd send SEC SUITE_SWITCH suite=P2`, `cmd send SEC REKEY`, `cmd send SYS SAFE_MODE_ENTER`, `cmd send SYS NOOP`; shows **verification stages**: `SENT → ACCEPTED → EXECUTED` (PUS-style) or `REJECTED:<reason>` |
| `cmdq` | command queue |
| `alarms` / `alarms ack <id>` | limit and anomaly alarms (e.g. `TM LOST`, `SOS RECEIVED`) |
| `sec status` | session id, suite, counters, rekey margin, transcript fingerprint |
| `sec session start --suite C1\|P2\|H1` | start/restart the secure session (handshake ladder printed) |
| `sec log` | security-relevant events from the ground side |
| `recovery status` | ground view of any recovery in progress |
| `plan --rate <bps> --pass <s> [--loss p]` | handshake feasibility per suite (§8) |
| `bench quick` | spawns benchmark as a **separate process** |
| `conformance` | runs the standards conformance runner (§7.7), prints PASS/FAIL rows |
| `report` / `trace [run]` | last recovery report / replay of its trace from the log |
| `log tail`, `help [cmd]`, `quit` | basics |

### 5.2 Satellite — `OBC` engineering console (Terminal 2)

Title: `OBC ENGINEERING CONSOLE (flatsat/EGSE debug port)`. The scrolling area is a **flight-software event log**; the prompt accepts a small set of engineering commands. (Real operators cannot type to a satellite in orbit; this is the lab/EGSE view, and it must say so.)

Event line format: `2026-12-08T14:03:45.120Z  MET 00:12:41  SEC  INFO  EV#118  <message>` with severities `DEBUG/INFO/WARN/ERROR/CRIT`.

| Command | Meaning |
|---|---|
| `obc status` | mode (NOMINAL/SUSPECT/SAFE/REKEY…), uptime, tasks, CPU/RAM (if measured) |
| `hk show eps\|obc\|sec` | housekeeping values (battery etc. from the sensor model) |
| `evs tail [n]` / `evs filter <subsys>` | event log control |
| `sec status` | session id, suite, counters, nonce state, key **state** (ACTIVE/ZEROIZED) and fingerprints |
| `fdir status` / `fdir log` | fault detection, isolation and recovery: detector window, signal table, score vs thresholds, FSM state |
| `link status` | lane in use, frames TX/RX, rejected by reason |
| `selftest` | built-in test: KAT per algorithm, size checks, nonce-uniqueness, zeroize check (best-effort) |
| `fault inject cpu_spike\|battery_drain` | EGSE fault injection (optional; feeds the detector's `cpu_anomaly` / `battery_drain_anomaly`) |
| `time`, `help [cmd]` | basics |

The satellite console has **no** attack, suite-switch or recovery-trigger commands: those happen by telecommand from ground or by the detector. Exception: `fdir force-safe` for lab use, clearly marked `LAB ONLY`.

### 5.3 Attacker — `RED` console (Terminal 3)

Banner: `RED-TEAM CONSOLE — authorised lab exercise — EMULATED CHANNEL`. Style: network-tooling idiom (sniffer/packet-crafter), not mission control.

| Command | Meaning |
|---|---|
| `sniff start\|stop` | passive tap on the wire; counts frames/bytes per lane and direction |
| `cap list` / `cap show <id>` / `cap hex <id>` / `cap stats` | captured datagrams, real hex, size, **entropy** (≈8 bits/byte for ciphertext) |
| `observe` | what is inferable from the wire: lane activity, silence periods, handshake bursts, backup-lane use |
| `replay <id\|last N> [--delay ms]` | re-send captured frames |
| `tamper <id\|live> --region header\|body --bit N` | flip bits in a captured or live frame |
| `forge handshake [--downgrade C1]` | forged/downgrade handshake attempt |
| `flood --pps N --duration s` | DoS flood against the satellite |
| `oracle escrow load` | model a quantum-capable adversary: load the **classical** private key into the attacker (banner `QUANTUM ORACLE: MODELLED (escrow)`) |
| `oracle decrypt --session <id>` | real harvest-now-decrypt-later attempt (§7.5) |
| `probe old-session` | replay a frame recorded **before** a recovery (proof old keys are dead, §6) |
| `loot` | summary of what the attacker has learned (plaintext recovered: yes/no, per suite) |
| `help [cmd]`, `quit` | basics |

The attacker prints what it **sent** and what it **observed**, never why something failed inside the satellite.

---

## 6. Recovery — three views of one event (the centrepiece)

Trigger: the real detector (score from real rejected frames in a 10 s window, thresholds are config placeholders) or `cmd send SYS SAFE_MODE_ENTER`. Every line below is emitted by the code that did the thing.

| Step | Satellite (OBC) shows | Ground (MCC) shows | Attacker (RED) shows |
|---|---|---|---|
| 1 Alert | `FDIR CRIT EV# score 17 ≥ 15`, signal table (count × weight = contribution), last 5 offending frames | nothing yet (it cannot know) | `observe`: its flood is running |
| 2 Isolate | primary lane dropped, backup selected, TM suspended | `TM LOST` alarm after timeout; link on primary silent | `observe`: downlink silent, backup-lane burst starts |
| 3 Zeroize | each key buffer cleared; `verified_zero` (best-effort) | — | — |
| 4 SOS | frame size, fragments over backup MTU, auth method used, counter, attempt, backoff countdown (takes real seconds at 1.2 kbps) | `SOS RECEIVED` alarm; verification: identity ✔ replay ✔ | sees backup-lane datagrams (sizes only); cannot read them |
| 5 ACK | ACK received, verified | ACK sent, RTT measured | sees ACK-size datagram |
| 6 Rekey | handshake ladder with per-op ms, new session id, counters reset | same ladder, same **transcript fingerprint** (matching on both screens is a real proof of agreement) | sees a handshake-sized burst |
| 7 Proof of recovery | first TM frame verified under new session; FSM NORMAL; no rejects since rekey | `TM RESTORED`, `sec status` shows new session | `probe old-session` → sent; **satellite log shows rejection**; attacker only observes no response |
| 8 Summary | per-phase seconds, bytes (SOS, rekey) | `report` prints the same, measured; energy `n/a` | `loot`: nothing decrypted after recovery |

Downgrade protection for `SEC SUITE_SWITCH`: offered suite list and chosen suite are inside the **signed** handshake data and verified from wire bytes; `forge handshake --downgrade C1` must fail with a named reason on the satellite.

---

## 7. Proofs (all kept) and which console owns them

| # | Proof | Owner | What appears | Real code |
|---|---|---|---|---|
| 7.1 | PQ handshake | GS starts, **both show** | M1/M2/M3: real bytes, fragment count, retransmits, per-op ms (`kem_keygen`, `encaps`, `decaps`, `sig_sign`, `sig_verify`, `hkdf`), transcript fingerprint — **identical on both screens** | handshake code + `perf_counter_ns` |
| 7.2 | Encrypted data | SAT (tx) / GS (rx) | counter, nonce (4 B dir ‖ 8 B ctr), ciphertext length, AEAD ✔ | frame codec |
| 7.3 | Eavesdropping | ATK | `cap hex`, `cap stats` entropy | link tap |
| 7.4 | Attack rejection | SAT shows reason; ATK shows what it sent | named failing check: `replay: ctr 41 ≤ highest 57`, `AEAD tag mismatch`, `signature verify failed`, `rate_limited` | rejection paths |
| 7.5 | **HNDL** | ATK | **one code path for all suites**: oracle escrows the classical private key; attacker parses captured M1/M2, runs the real KDF with whatever secrets it holds, tries AES-GCM on captured frames. C1 prints real plaintext; P2 fails the tag; H1 fails (ML-KEM secret missing). If the handshake was not captured: `cannot attempt: handshake not captured`. | `attacker/hndl.py` |
| 7.6 | Recovery | SAT + GS + ATK | §6 | FSM + recovery |
| 7.7 | Conformance | GS `conformance`, SAT `selftest` | KAT `passed/total` per algorithm; sizes vs FIPS 203/204; nonce uniqueness over N real frames **across a rekey**; tamper matrix (each header/body region); replay window; zeroize check; PASS/FAIL per row; deliberate break must FAIL | conformance runner |
| 7.8 | Planning | GS `plan` | §8 | measured sizes |

---

## 8. `plan` and `bench`

`plan --rate 9600 --pass 300 --loss 0.02`: per suite, measured handshake bytes (from this build), airtime = bytes×8 / rate, expected cost with loss (fragments + retransmit overhead), fraction of the pass used, verdict GO / TIGHT / NO-GO. Output must change when inputs change.
`bench quick`: separate process, 20–50 iterations, keygen/encaps/decaps/sign/verify times and sizes per suite, labelled `measured on <cpu/os>`.

---

## 9. Read-only visual (appeal only)

`pqsatsec viz` serves a browser page (reuse `pqsatsec-demo.html` styling) that subscribes to the event hub: satellite image, ground-station image, attacker icon, animated packets, FSM state colour, recovery progress strip, simple timeline. **No control buttons** (everything is typed in the terminals). Labels: `EMULATED CHANNEL`, `QUANTUM ORACLE: MODELLED`. Event-to-visual mapping: packets from `frame_*` events, rejections bounce, flood glow from `frame_batch`, lane switch on backup, etc. Out of scope here: any panel beyond the stage + FSM timeline.

---

## 10. Honesty labels (always visible)

`EMULATED CHANNEL over UDP` · `QUANTUM ORACLE: MODELLED` · `zeroize: best-effort` · detector weights/thresholds `placeholder` · timings `measured on <device>` · energy `n/a`. No printed number may be a literal in its code path.

---

## 11. Acceptance

- [ ] Three consoles start in separate terminals; each shows only its allowed view (§4); no key material appears anywhere.
- [ ] `sec session start --suite P2` completes; transcript fingerprint is identical on GS and SAT; byte sizes equal the datagram sizes captured by the attacker's tap.
- [ ] Each attack produces a named rejection on SAT; the attacker console shows only sent/observed.
- [ ] `oracle decrypt`: C1 → real plaintext; P2 and H1 → real tag failure; no per-suite special-casing in the attack code.
- [ ] After `flood`, full autonomous recovery completes; the three views match §6; `probe old-session` is rejected by the satellite.
- [ ] `conformance`/`selftest` run real checks; a deliberately broken constant makes a row FAIL.
- [ ] `plan` output changes with `--rate` and `--loss` and uses sizes measured by this build.
- [ ] Live runs write JSONL; `trace <run>` reprints the recovery from the log.
- [ ] Integration test runs link + sat + gs + scripted attacker on localhost, asserts event order through a full recovery.

---

## 12. Build order (stop and report after each)

1. **R1** `Transport`/`UdpLink` + `link` daemon (delay, loss, rate, backup token bucket, taps) + loopback test.
2. **R2** Handshake and data frames over UDP with fragmentation/NACK.
3. **R3** Satellite node + `OBC` console (events, hk, sec, fdir, selftest).
4. **R4** Ground node + `MCC` console (pass, tlm, cmd with verification stages, sec, alarms).
5. **R5** `RED` console: sniff, cap, observe, replay, tamper, forge, flood + real rejection paths + detector wiring.
6. **R6** Recovery (§6) across all three consoles, including old-session probe.
7. **R7** Oracle HNDL (7.5), `conformance`, `plan`, `bench`.
8. **R8** Event hub + read-only `viz`.
