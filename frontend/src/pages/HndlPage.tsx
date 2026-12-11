/** HNDL / Q-Day page (Req 32): three suites, three-step strip, animated
 *  outcomes, hybrid component breakdown, honest footnote. */
import { useMemo, useState } from "react";
import { api, type SuiteDef } from "../lib/api";
import { useSel } from "../lib/store";
import { ProvenanceChip } from "../components/ProvenanceChip";
import { useEffect } from "react";

export function HndlPage() {
  const vault = useSel((s) => s.vault);
  const [suites, setSuites] = useState<SuiteDef[]>([]);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void api.suites().then((r) => setSuites(r.suites.filter((s) => ["C1", "P2", "H1"].includes(s.id))));
  }, []);

  const columns = useMemo(() => ["C1", "P2", "H1"], []);

  return (
    <main style={{ padding: "16px 14px", maxWidth: 1200, margin: "0 auto" }}>
      <h2 style={{ fontSize: 16, color: "var(--ink)", letterSpacing: "0.04em" }}>
        Harvest-Now-Decrypt-Later — Q-Day (modelled) <ProvenanceChip p="modelled" />
      </h2>

      {/* three-step strip */}
      <div style={{ display: "flex", gap: 8, alignItems: "center", margin: "14px 0", flexWrap: "wrap" }}>
        {["1 HARVEST (passive tap)", "2 TIME PASSES", "3 QUANTUM ORACLE (MODELLED)"].map((s, i) => (
          <span key={s} className="badge violet" style={{ fontSize: 12, padding: "6px 12px" }}>
            {s} {i < 2 ? "→" : ""}
          </span>
        ))}
      </div>

      <div className="btns" style={{ marginBottom: 14 }}>
        <button className="on" disabled={busy} onClick={async () => { setBusy(true); try { await api.hndl(); } finally { setBusy(false); } }}>
          ☢ Run HNDL scenario
        </button>
        <span className="dimtext" style={{ alignSelf: "center" }}>
          needs an active run (Start a sim on the Control page first)
        </span>
      </div>

      {/* three suite columns */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
        {columns.map((sid) => {
          const sdef = suites.find((s) => s.id === sid);
          const r = vault.results[sid];
          const decrypted = r?.outcome === "decrypted";
          return (
            <section className="panel" key={sid}>
              <h2>{sid} · {sdef ? `${sdef.kem} + ${sdef.sig}` : "…"}</h2>
              <div className="row"><span>Frames captured</span><b>{r?.frames_captured ?? vault.frames ?? 0}</b></div>
              <div className="row">
                <span>Outcome</span>
                <b style={{ color: decrypted ? "var(--alarm)" : r ? "var(--ok)" : "var(--mute)" }}>
                  {r ? (decrypted ? "🔓 DECRYPTED" : "🔒 SEALED") : "— UNKNOWN"}
                </b>
              </div>
              {r && (
                <div className="row">
                  <span>Decrypted frames</span>
                  <b>{decrypted ? r.frames_captured : 0}</b>
                </div>
              )}
              {sdef && sdef.components && sdef.components.length > 0 && (
                <div style={{ marginTop: 8 }}>
                  <div className="dimtext">components</div>
                  {(r?.components ?? sdef.components.map((c) => ({ name: c.name, role: c.role, broken_by_oracle: false }))).map((c) => (
                    <div className="row" key={c.name}>
                      <span>{c.name} ({c.role})</span>
                      <b style={{ color: c.broken_by_oracle ? "var(--alarm)" : "var(--ok)" }}>
                        {c.broken_by_oracle ? "broken by oracle" : "intact"}
                      </b>
                    </div>
                  ))}
                </div>
              )}
              {decrypted && r?.samples?.length > 0 && (
                <pre className="json" style={{ borderColor: "#f87171" }}>
                  DECRYPTED BY MODELLED ORACLE{"\n"}
                  {r.samples.join("\n")}
                </pre>
              )}
            </section>
          );
        })}
      </div>

      <div className="panel" style={{ marginTop: 14 }}>
        <h2>Why hybrid matters</h2>
        <p style={{ margin: 0, fontSize: 13 }}>
          <b>Hybrid stays secure if either component holds</b> — H1 concatenates X25519 + ML-KEM-768: the
          modelled oracle breaks the classical half, the post-quantum half keeps the session sealed.
          The same attacker, the same oracle: C1 is readable, P2 and H1 are not.
        </p>
      </div>

      <div className="panel" style={{ marginTop: 12 }}>
        <h2>Summary</h2>
        <table className="kv">
          <thead>
            <tr><td>suite</td><td>KEM</td><td>captured</td><td>decrypted</td><td>outcome</td></tr>
          </thead>
          <tbody>
            {columns.map((sid) => {
              const r = vault.results[sid];
              const sdef = suites.find((s) => s.id === sid);
              return (
                <tr key={sid}>
                  <td>{sid}</td>
                  <td>{sdef?.kem ?? "—"}</td>
                  <td>{r?.frames_captured ?? 0} frames</td>
                  <td>{r?.outcome === "decrypted" ? r.frames_captured : 0}</td>
                  <td style={{ color: r?.outcome === "decrypted" ? "var(--alarm)" : r ? "var(--ok)" : "var(--mute)" }}>
                    {r?.outcome?.toUpperCase() ?? "UNKNOWN"}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <p className="dimtext" style={{ marginTop: 14 }}>
        Footnote: quantum adversary is modelled via an escrow oracle; no real quantum computation is
        performed. Sizes per FIPS 203/204 <ProvenanceChip p="measured" /> · outcomes <ProvenanceChip p="modelled" />.
      </p>
    </main>
  );
}
