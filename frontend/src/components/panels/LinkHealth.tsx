/** Link Health panel (Req 21). */
import { useSel } from "../../lib/store";
import { ProvenanceChip } from "../ProvenanceChip";

export function LinkHealth() {
  const link = useSel((s) => s.link);
  const channel = useSel((s) => s.channel);
  const color = link.health >= 99 ? "var(--ok)" : link.health >= 95 ? "var(--warn)" : "var(--alarm)";

  return (
    <section className="panel" aria-label="Link health">
      <h2>Link Health</h2>
      <div className="row">
        <span>Delivered (sliding window)</span>
        <b style={{ color }}>{link.health.toFixed(1)} %</b>
      </div>
      <div className="row"><span>TX / RX</span><b>{link.tx} / {link.rx}</b></div>
      <div className="row"><span>Dropped</span><b>{link.dropped}</b></div>
      <div className="row"><span>Rejected</span><b style={{ color: link.rejected ? "var(--alarm)" : undefined }}>{link.rejected}</b></div>
      <div className="row"><span>Latency p50 / p95</span><b>{link.latP50.toFixed(1)} / {link.latP95.toFixed(1)} ms</b></div>
      <div className="row">
        <span>Active channel</span>
        <b style={{ color: channel === "backup" ? "var(--amber)" : "var(--acc)" }}>{channel.toUpperCase()}</b>
      </div>
      <div className="dimtext" style={{ marginTop: 6 }}>
        thresholds ≥99 / 95%<ProvenanceChip p="placeholder" />
      </div>
    </section>
  );
}
