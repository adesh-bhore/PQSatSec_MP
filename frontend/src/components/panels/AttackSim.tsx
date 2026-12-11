/** Attack Simulation panel (Req 25): button state derives from events, not clicks. */
import { useState } from "react";
import { api } from "../../lib/api";
import { useSel } from "../../lib/store";

const KINDS: Array<[string, string]> = [
  ["passive", "Intercept"],
  ["replay", "Replay"],
  ["tamper", "Tamper"],
  ["inject", "Inject"],
  ["dos", "DoS flood"],
];

export function AttackSim() {
  const attacks = useSel((s) => s.attacks);
  const runActive = useSel((s) => s.run.state === "running");
  const [rate, setRate] = useState(20);

  return (
    <section className="panel" aria-label="Attack simulation">
      <h2>Attack Simulation</h2>
      <div className="btns">
        {KINDS.map(([kind, label]) => {
          const a = attacks[kind];
          return (
            <button
              key={kind}
              className={`red ${a?.active ? "on" : ""}`}
              disabled={!runActive}
              onClick={() => void api.attack(kind, a?.active ? "stop" : "start", kind === "dos" && !a?.active ? { rate_pps: rate } : undefined)}
            >
              {a?.active ? "■" : "▶"} {label}
            </button>
          );
        })}
      </div>
      <div className="row" style={{ marginTop: 8 }}>
        <span>DoS intensity {rate} pps <span className="stale">(1–40)</span></span>
        <input type="range" min={1} max={40} value={rate} onChange={(e) => setRate(Number(e.target.value))} style={{ width: 110 }} />
      </div>
      {KINDS.map(([kind]) => {
        const a = attacks[kind];
        if (!a?.active) return null;
        return (
          <div className="row" key={kind}>
            <span className="badge alarm blink">{kind.toUpperCase()} ACTIVE</span>
            <b>
              {a.startedT != null ? `${a.events} events` : ""}
              {kind === "dos" && a.rate ? ` · ${a.rate} pps` : ""}
            </b>
          </div>
        );
      })}
    </section>
  );
}
