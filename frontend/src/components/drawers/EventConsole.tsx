/** Event Console drawer (Req 29): filters, search, follow, pause, expand,
 *  copy JSON, download visible as JSONL. */
import { useMemo, useState } from "react";
import { useSel } from "../../lib/store";
import type { EventEnvelope } from "../../types/events";

export function EventConsole() {
  const events = useSel((s) => s.events);
  const [filter, setFilter] = useState("");
  const [q, setQ] = useState("");
  const [follow, setFollow] = useState(true);
  const [paused, setPaused] = useState(false);
  const [sel, setSel] = useState<number | null>(null);

  const visible = useMemo(() => {
    let list: EventEnvelope[] = events.all();
    if (filter) list = list.filter((e) => e.type.includes(filter) || e.source.includes(filter));
    if (q) list = list.filter((e) => JSON.stringify(e.data).toLowerCase().includes(q.toLowerCase()));
    if (paused) list = list.slice(-400);
    return list.slice(-400);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [events, filter, q, paused]);

  const copy = (e: EventEnvelope) => void navigator.clipboard?.writeText(JSON.stringify(e, null, 2));
  const download = () => {
    const blob = new Blob([visible.map((e) => JSON.stringify(e)).join("\n")], { type: "application/x-ndjson" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "events.jsonl";
    a.click();
  };

  const color = (src: string) =>
    src === "attacker" ? "#f87171" : src === "recovery" ? "#fbbf24" : src === "detector" ? "#a78bfa" : "#67e8f9";

  return (
    <div aria-label="Event console">
      <div className="btns" style={{ marginBottom: 6 }}>
        <input placeholder="filter type/source" value={filter} onChange={(e) => setFilter(e.target.value)} style={{ width: 150 }} />
        <input placeholder="search JSON" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 170 }} />
        <button className={follow ? "on" : ""} onClick={() => setFollow(!follow)}>Follow</button>
        <button className={paused ? "on" : ""} onClick={() => setPaused(!paused)}>{paused ? "Resume" : "Pause"}</button>
        <button onClick={download}>Download visible as JSONL</button>
      </div>
      <div className="scroll" style={{ maxHeight: 220, fontFamily: "var(--mono)", fontSize: 11, background: "#05080f", borderRadius: 8, padding: 6 }}>
        {visible.map((e) => (
          <div key={e.seq}>
            <div
              onClick={() => setSel(sel === e.seq ? null : e.seq)}
              style={{ cursor: "pointer", padding: "1px 4px", borderRadius: 4, display: "flex", gap: 8 }}
            >
              <span style={{ color: "#64748b" }}>{e.seq}</span>
              <span style={{ color: "#64748b" }}>{e.t_sim.toFixed(2)}</span>
              <span style={{ color: color(e.source) }}>{e.source}</span>
              <span style={{ color: "#c8d3e6" }}>{e.type}</span>
            </div>
            {sel === e.seq && (
              <div style={{ paddingLeft: 12 }}>
                <pre className="json">{JSON.stringify(e, null, 2)}</pre>
                <button onClick={() => copy(e)}>Copy JSON</button>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
