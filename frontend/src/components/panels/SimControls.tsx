/** Simulation Controls panel (Req 24). */
import { useState } from "react";
import { api } from "../../lib/api";
import { useSel } from "../../lib/store";

export function SimControls({ sel, setSel }: { sel: { suite: string; profile: string; link: string; seed: number; speed: number }; setSel: (s: { suite: string; profile: string; link: string; seed: number; speed: number }) => void }) {
  const run = useSel((s) => s.run);
  const [err, setErr] = useState<string | null>(null);

  const start = async () => {
    setErr(null);
    try {
      await api.simStart(sel);
    } catch (e) {
      setErr(String(e));
    }
  };

  return (
    <section className="panel" aria-label="Simulation controls">
      <h2>Simulation Controls</h2>
      <div className="btns">
        <button className="green on" disabled={run.state === "running"} onClick={() => void start()}>▶ Start</button>
        <button className="red" disabled={run.state !== "running"} onClick={() => void api.simStop()}>■ Stop</button>
        <button onClick={() => window.location.reload()}>Reset view</button>
      </div>
      <div className="row" style={{ marginTop: 8 }}>
        <span>Seed</span>
        <input
          aria-label="seed"
          type="number"
          value={sel.seed}
          disabled={run.state === "running"}
          onChange={(e) => setSel({ ...sel, seed: Number(e.target.value) || 0 })}
          style={{ width: 90 }}
        />
      </div>
      <div className="row">
        <span>Speed {sel.speed.toFixed(2)}×</span>
        <input
          aria-label="speed"
          type="range"
          min={0.25}
          max={8}
          step={0.25}
          value={sel.speed}
          onChange={(e) => setSel({ ...sel, speed: Number(e.target.value) })}
          style={{ width: 120 }}
        />
      </div>
      <div className="row"><span>Run</span><b>{run.runId ?? "—"}</b></div>
      {err && <div className="badge alarm" style={{ marginTop: 6 }}>{err}</div>}
    </section>
  );
}
