/** Packet Inspector drawer (Req 30): header table, hex dump, verdict, frame list. */
import { useMemo, useState } from "react";
import { useSel } from "../../lib/store";

function hexdump(hex: string): string {
  const bytes = hex.match(/../g) ?? [];
  const lines: string[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const row = bytes.slice(i, i + 16);
    const ascii = row.map((b) => {
      const c = parseInt(b, 16);
      return c > 31 && c < 127 ? String.fromCharCode(c) : ".";
    });
    lines.push(
      `${i.toString(16).padStart(4, "0")}  ${row.join(" ").padEnd(47)}  ${ascii.join("")}`
    );
  }
  return lines.join("\n");
}

export function PacketInspector() {
  const frames = useSel((s) => s.frames);
  const [sel, setSel] = useState<number | null>(null);
  const list = useMemo(() => frames.last(200).slice().reverse(), [frames]);
  const f = useMemo(
    () => list.find((x) => x.frame_id === sel) ?? list[0],
    [list, sel]
  );

  return (
    <div className="panel" style={{ background: "transparent", border: 0, padding: 0 }} aria-label="Packet inspector">
      <div style={{ display: "grid", gridTemplateColumns: "minmax(230px, 1fr) 2fr", gap: 12 }}>
        <ul id="pl" style={{ listStyle: "none", margin: 0, padding: 0, maxHeight: 260, overflow: "auto", fontSize: 11, fontFamily: "var(--mono)" }}>
          {list.map((fr) => (
            <li
              key={fr.frame_id}
              onClick={() => setSel(fr.frame_id)}
              style={{
                padding: "3px 6px", borderRadius: 6, cursor: "pointer", display: "flex",
                justifyContent: "space-between", gap: 6,
                background: f?.frame_id === fr.frame_id ? "var(--chip)" : undefined,
              }}
            >
              <span>
                #{fr.frame_id} {fr.dir === "down" ? "↓" : "↑"} {fr.frame_type} {fr.size_b}B
                {fr.verdict.startsWith("REJECT") ? " ⚠" : ""}
              </span>
              <span style={{ color: fr.verdict === "VERIFIED" ? "var(--ok)" : fr.verdict === "DROPPED" ? "var(--mute)" : "var(--alarm)" }}>
                {fr.verdict === "VERIFIED" ? "✔" : fr.verdict === "DROPPED" ? "✗ drop" : "✘ " + fr.verdict.slice(9)}
              </span>
            </li>
          ))}
        </ul>
        <div>
          {f ? (
            <>
              <table className="kv">
                <tbody>
                  <tr><td>Frame</td><td>#{f.frame_id}</td></tr>
                  <tr><td>Direction</td><td>{f.dir === "down" ? "satellite → ground" : "ground → satellite"}</td></tr>
                  <tr><td>Type</td><td>{f.frame_type} · {f.size_b} B · {f.channel}</td></tr>
                  <tr><td>Suite / session</td><td>{f.suite} · {f.session_id}</td></tr>
                  <tr><td>Counter</td><td>{f.counter}</td></tr>
                  <tr><td>Origin</td><td>{f.origin === "attacker" ? "ATTACKER" : "legit"}</td></tr>
                  <tr><td>Verdict</td><td style={{ color: f.verdict.startsWith("REJECT") ? "var(--alarm)" : "var(--ok)" }}>{f.verdict}</td></tr>
                </tbody>
              </table>
              <pre className="json">{hexdump(f.preview_hex)}</pre>
              <div className="dimtext">
                first bytes · preview_hex from event{f.truncated ? " …truncated" : ""} · header layout illustrative (ver, type, flags, rsv, session, size)
              </div>
            </>
          ) : (
            <div className="muted">no frames yet — start a run</div>
          )}
        </div>
      </div>
    </div>
  );
}
