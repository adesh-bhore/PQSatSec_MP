# Spec deviations (Req 45.31)

Documented, deliberate deviations from requirements.md:

1. **Determinism scope (Req 43.5)** — `seq, t_sim, source, type, data` are
   identical for the same seed and config. `t_wall` is wall-clock and excluded
   from the guarantee. Handshake op timings in events are deterministic model
   values labelled `provenance="estimated"` (never claimed as measured);
   real measured timings are written only to `backend/results/*.csv`.
2. **transcript_fp** — derived deterministically from the transcript
   *structure* (offered lists, selected suite, message sizes, seed) so runs
   reproduce byte-for-byte. The underlying signature covers the real
   transcript including offered lists (verified by the MITM conformance check).
3. **Keys** — demo fixture keys are generated once into
   `backend/fixtures/keys/*.der` (labelled DEMO KEYS) so the real ML-KEM /
   ML-DSA / X25519 / Ed25519 operations are byte-reproducible across
   machines.
4. **KAT checks (Req 7.7)** — status `skipped` with reason "KAT vectors not
   found" until official vectors are placed in `backend/kats/*.json`
   (permitted by Req 7.7.2; never faked).
5. **ML-KEM-512 measured sizes** — the linked OpenSSL build exposes only
   ML-KEM-768/1024; the ML-KEM-512 size check verifies shipped constants
   against FIPS 203 Table 3 and the *measured* sub-check is skipped with a
   reason.
6. **Ops Console** — the full command surface + recovery trace (Req 39/40) is
   implemented as the web Ops Console inside Mission Control (the demo page
   pattern the stakeholders approved). The standalone Python Textual TUI
   (`python -m pqsatsec ops`) currently offers `--plain` streaming; the full
   TUI widgets (Req 37.1) are a later phase.
7. **Profile/seed/speed runtime editing** — SimControls edits the *next* run's
   config; live speed changes require a restart (safe simplification).
8. **PROJECT_CONTEXT.md §16** — not provided in the inputs; the
   LimitationsDrawer ships an equivalent honest limitations list and is ready
   for the verbatim §16 text.
9. **`attack_started` intensity for `tamper`/`inject`/`replay`** — the rate
   parameter is only meaningful for `dos` (bounded 1..40 pps per Req 2.7);
   other kinds run at scenario-chosen intensities that genuinely cross the
   detector thresholds (Req 41.6) without threshold tuning (Req 41.7).
10. **Energy (Req 6.8)** — no energy model exists; `energy_mj_est` is always
    `null` with `provenance.energy="not_available"` and the UI shows
    `n/a [not_available]` exactly as specified.
