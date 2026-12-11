/** Recovery panel (Req 26): manual controls, compact stepper, no deep detail. */
import { useState } from "react";
import { api } from "../../lib/api";
import { useSel } from "../../lib/store";
import { ProvenanceChip } from "../ProvenanceChip";

const STRIP: Array<[string, string]> = [
  ["detect", "DETECT"],
  ["zeroize", "ZEROIZE"],
  ["sos", "SOS"],
  ["ack", "ACK"],
  ["rekey", "REKEY"],
  ["normal", "NORMAL"],
];

export function RecoveryPanel() {
  const recovery = useSel((s) => s.recovery);
  const runActive = useSel((s) => s.run.state === "running");
  const keysFlash = useSel((s) => s.keysFlash);
  const [showEvidence, setShowEvidence] = useState(false);
  const toast = keysFlash && Date.now() - keysFlash < 3000;

  return (
    <section className="panel" aria-label="Recovery">
      <h2>
        Recovery
        {toast && <span className="badge alarm blink" style={{ marginLeft: 8 }}>keys zeroized</span>}
      </h2>
      <div className="row">
        <span>Auto-recovery</span>
        <b style={{ color: "var(--ok)" }}>ARMED</b>
      </div>
      <div className="btns">
        <button disabled={!runActive} onClick={() => void api.command("ENTER_SAFE_MODE")}>Enter Safe Mode</button>
        <button disabled={!runActive} onClick={() => void api.command("REQUEST_REKEY")}>Request Re-key</button>
      </div>
      <div className="btns" style={{ marginTop: 8 }} aria-label="Recovery stepper">
        {STRIP.map(([k, label]) => {
          const st = recovery.steps[k === "detect" ? "alert" : k];
          const color = st?.ok === true ? "var(--ok)" : st?.ok === false ? "var(--alarm)" : st ? "var(--blue)" : "var(--mute)";
          return (
            <span key={k} className="badge" style={{ color, borderColor: color }}>
              {label} {st?.ok === null ? "…" : st?.ok ? "✔" : st ? "✘" : ""}
            </span>
          );
        })}
      </div>
      <div className="row"><span>SOS attempts</span><b>{recovery.sosAttempts}</b></div>
      {recovery.summary && (
        <div className="row">
          <span>Total recovery <ProvenanceChip p="simulated" /></span>
          <b>
            {recovery.summary.durations_s.total} s{" "}
            <button style={{ marginLeft: 6 }} onClick={() => setShowEvidence(!showEvidence)}>View Evidence</button>
          </b>
        </div>
      )}
      {showEvidence && recovery.summary && (
        <pre className="json">{JSON.stringify(recovery.summary, null, 2)}</pre>
      )}
      <div className="dimtext" style={{ marginTop: 6 }}>details in Ops Console</div>
    </section>
  );
}
