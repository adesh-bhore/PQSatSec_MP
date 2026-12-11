/** Mission Configuration panel (Req 23): profile tabs (compute class + RAM,
 *  never LEO/MEO/GEO — INV-10), suite quick tabs + full list, link dropdown. */
import { useEffect, useState } from "react";
import { api, type LinkDef, type ProfileDef, type SuiteDef } from "../../lib/api";
import { useSel } from "../../lib/store";

export function MissionConfig({
  sel, setSel,
}: {
  sel: { suite: string; profile: string; link: string; seed: number; speed: number };
  setSel: (s: { suite: string; profile: string; link: string; seed: number; speed: number }) => void;
}) {
  const runActive = useSel((s) => s.run.state === "running");
  const fsm = useSel((s) => s.fsm.state);
  const switching = useSel((s) => s.suite.switching);
  const [suites, setSuites] = useState<SuiteDef[]>([]);
  const [profiles, setProfiles] = useState<ProfileDef[]>([]);
  const [links, setLinks] = useState<LinkDef[]>([]);
  const [more, setMore] = useState(false);

  useEffect(() => {
    void api.suites().then((r) => setSuites(r.suites));
    void api.profiles().then((r) => setProfiles(r.profiles));
    void api.links().then((r) => setLinks(r.links));
  }, []);

  return (
    <section className="panel" aria-label="Mission configuration">
      <h2>Mission Configuration</h2>
      <div className="btns" role="tablist" aria-label="Hardware profile">
        {profiles.map((p) => (
          <button
            key={p.id}
            role="tab"
            aria-selected={sel.profile === p.id}
            className={sel.profile === p.id ? "on" : ""}
            disabled={runActive}
            onClick={() => setSel({ ...sel, profile: p.id })}
            title={p.label}
          >
            {p.id} · {p.class} · {p.ram_kib} KiB
          </button>
        ))}
      </div>
      <div className="btns" role="tablist" aria-label="Cryptographic suite">
        {["C1", "P2", "H1"].map((s) => (
          <button
            key={s}
            role="tab"
            aria-selected={sel.suite === s}
            className={sel.suite === s ? "on" : ""}
            disabled={runActive && fsm !== "NORMAL"}
            onClick={() => setSel({ ...sel, suite: s })}
          >
            {s}
          </button>
        ))}
        <button onClick={() => setMore(!more)}>{more ? "less ▲" : "more ▼"}</button>
      </div>
      {more && (
        <div style={{ marginTop: 8, fontSize: 11 }}>
          {(["classical", "pq", "hybrid"] as const).map((klass) => (
            <div key={klass} style={{ marginBottom: 6 }}>
              <div className="dimtext" style={{ textTransform: "uppercase", letterSpacing: "0.08em" }}>{klass}</div>
              {suites.filter((s) => s.klass === klass).map((s) => (
                <button
                  key={s.id}
                  className={sel.suite === s.id ? "on" : ""}
                  disabled={runActive && fsm !== "NORMAL"}
                  onClick={() => setSel({ ...sel, suite: s.id })}
                  style={{ marginRight: 6, marginTop: 3 }}
                >
                  {s.id} · {s.label}
                </button>
              ))}
            </div>
          ))}
        </div>
      )}
      <label className="dimtext" htmlFor="linkSel">Link preset</label>
      <select
        id="linkSel"
        value={sel.link}
        disabled={runActive}
        onChange={(e) => setSel({ ...sel, link: e.target.value })}
      >
        {links.map((l) => (
          <option key={l.id} value={l.id}>{l.label} · MTU {l.mtu_b} B</option>
        ))}
      </select>
      {runActive && fsm === "NORMAL" && (
        <div className="dimtext" style={{ marginTop: 6 }}>
          run active: profile/link locked · suite changes go through live SWITCH_SUITE
          {switching && <span className="badge violet" style={{ marginLeft: 6 }}>handshake…</span>}
        </div>
      )}
    </section>
  );
}
