/** Limitations drawer (Req 34.17/42.8) — honest labels, verbatim text. */
export function Limitations() {
  return (
    <div aria-label="Limitations" style={{ fontSize: 12, lineHeight: 1.6 }}>
      <h2>Limitations & Honesty Labels</h2>
      <ul style={{ paddingLeft: 18 }}>
        <li><b>SIMULATED LINK</b> — RF link behaviour is simulated (or emulated over a real socket in Live-Link Twin mode). It is not a radio.</li>
        <li><b>MODELLED (escrow oracle)</b> — the quantum adversary is modelled via an escrow oracle; no real quantum computation is performed. Q-Day "DECRYPTED" results model a future CRQC against classical key exchange only.</li>
        <li><b>animation time scaled</b> — packet travel on stage is animation time, scaled per link preset for legibility.</li>
        <li><b>energy [est] / n/a</b> — no energy model exists; recovery energy is reported as not_available unless an estimate is explicitly provided and labelled.</li>
        <li><b>placeholder thresholds</b> — detector weights/thresholds are operator-configurable placeholders (uiThresholds.ts), never tuned to make a demo pass.</li>
        <li><b>demo fixture keys</b> — cryptographic keys are cached demo fixtures so runs reproduce byte-for-byte (same seed → same event sequence). Not for production.</li>
        <li><b>real crypto</b> — AES-256-GCM, X25519, Ed25519, ML-KEM (FIPS 203), ML-DSA (FIPS 204) operations are real; tamper/replay/inject rejections are genuine verification failures. Op timings in events are deterministic model values labelled "estimated"; measured timings live in the bench results.</li>
        <li><b>KATs</b> — known-answer tests are skipped until official vectors are placed in backend/kats/ (honest skip, never faked).</li>
      </ul>
      <div className="dimtext">
        Replace this text with PROJECT_CONTEXT.md §16 verbatim when integrating the project context document.
      </div>
    </div>
  );
}
