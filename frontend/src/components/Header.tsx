/** Header (Req 34.1-34.10): logo, source switcher, conn badge, run/seed/suite,
 *  UTC clock, MET, command palette button. */
import { useEffect, useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useSel } from "../lib/store";

export function Header({ onPalette }: { onPalette: () => void }) {
  const run = useSel((s) => s.run);
  const suite = useSel((s) => s.suite);
  const conn = useSel((s) => s.conn);
  const [utc, setUtc] = useState("");
  const [met, setMet] = useState("T+00:00:00");
  const [healthy, setHealthy] = useState(true);
  const nav = useNavigate();

  useEffect(() => {
    const id = window.setInterval(() => {
      setUtc(new Date().toISOString().slice(11, 19) + " UTC");
      if (run.startedAt) {
        const s = Math.floor((Date.now() - run.startedAt) / 1000);
        setMet(
          `T+${String(Math.floor(s / 3600)).padStart(2, "0")}:${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`
        );
      }
    }, 1000);
    const poll = window.setInterval(() => {
      api.health().then(() => setHealthy(true)).catch(() => setHealthy(false));
    }, 5000);
    return () => {
      window.clearInterval(id);
      window.clearInterval(poll);
    };
  }, [run.startedAt]);

  const connOk = healthy && (conn.status === "live" || conn.status === "mock");

  return (
    <header className="header">
      <h1>
        <span style={{ color: "var(--acc)" }}>PQ-SATSEC</span>{" "}
        <span style={{ fontWeight: 500 }}>Mission Control</span>
      </h1>
      <span className="badge warn">SIMULATED LINK</span>
      <nav className="nav" aria-label="Pages">
        <NavLink to="/" end>CONTROL</NavLink>
        <NavLink to="/hndl">HNDL / Q-DAY</NavLink>
        <NavLink to="/evidence/latest">EVIDENCE</NavLink>
        <NavLink to="/satellite">SATELLITE AGENT</NavLink>
      </nav>
      <span className="sp" />
      <span className={`badge ${connOk ? "ok" : "alarm"}`} title={`source ${conn.source}`}>
        ● {conn.status.toUpperCase()} · {conn.source}
        {conn.gaps > 0 ? ` · gaps ${conn.gaps}` : ""}
      </span>
      {run.runId && <span className="badge info mono">{run.runId}</span>}
      {run.state === "running" && <span className="badge mono">seed {run.seed}</span>}
      {run.state === "running" && <span className="badge violet mono">{suite.current}</span>}
      <span className="mono" style={{ fontSize: 11, color: "var(--mute)" }}>{utc}</span>
      <span className="mono" style={{ fontSize: 11, color: "var(--acc)" }}>{met}</span>
      <button onClick={onPalette} title="Command palette">⌘K</button>
    </header>
  );
}
