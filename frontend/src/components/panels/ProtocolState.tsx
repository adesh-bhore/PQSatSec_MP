/** Protocol State panel (Req 20): 5-state indicator, session, suite, counters,
 *  rekey margin bar, zeroize flash. */
import { useSel } from "../../lib/store";
import { FSM_COLORS } from "../../lib/uiThresholds";
import { ProvenanceChip } from "../ProvenanceChip";

const STATES = ["NORMAL", "SUSPECT", "COMPROMISED", "SAFE_MODE", "REKEY"] as const;

export function ProtocolState() {
  const fsm = useSel((s) => s.fsm);
  const session = useSel((s) => s.session);
  const suite = useSel((s) => s.suite);
  const tSim = useSel((s) => s.run.tSim);
  const keysFlash = useSel((s) => s.keysFlash);
  const flash = keysFlash && Date.now() - keysFlash < 3000;

  return (
    <section className="panel" aria-label="Protocol state">
      <h2>
        Protocol State
        {flash && (
          <span className="badge alarm blink" style={{ marginLeft: 8 }}>⚠ KEYS ZEROIZED</span>
        )}
      </h2>
      <div className="fsm" role="status" aria-label={`FSM state ${fsm.state}`}>
        {STATES.map((f) => (
          <span key={f} className={f === fsm.state ? "on" : ""} style={f === fsm.state ? { background: FSM_COLORS[f] } : undefined}>
            {f}
          </span>
        ))}
      </div>
      <div className="row" style={{ marginTop: 8 }}>
        <span>Time in state</span>
        <b>{(tSim - fsm.enteredT).toFixed(1)} s</b>
      </div>
      <div className="row"><span>Session</span><b>{session.id}</b></div>
      <div className="row"><span>Suite</span><b>{suite.current}{suite.switching ? " · SWITCHING…" : ""}</b></div>
      <div className="row"><span>Keys</span><b>{session.keys}</b></div>
      <div className="row"><span>TX / RX counters</span><b>{session.tx} / {session.rx}</b></div>
      <div className="row">
        <span>Rekey margin <ProvenanceChip p="placeholder" /></span>
        <b>{session.rekeyMargin.toFixed(1)} %</b>
      </div>
      <div style={{ height: 6, background: "#16203a", borderRadius: 4, marginTop: 6, overflow: "hidden" }}>
        <div style={{ width: `${Math.min(100, session.rekeyMargin)}%`, height: "100%", background: "var(--acc)" }} />
      </div>
      {suite.rejected && (
        <div className="row"><span className="stale">last switch</span><b style={{ color: "var(--alarm)" }}>REJECTED: {suite.rejected}</b></div>
      )}
    </section>
  );
}
