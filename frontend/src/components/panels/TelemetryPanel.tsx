/** Telemetry panel (Req 22): sparklines, stale handling, honest "—". */
import { useRef } from "react";
import { useSel } from "../../lib/store";
import { ProvenanceChip } from "../ProvenanceChip";

function Spark({ values, color }: { values: number[]; color: string }) {
  if (values.length < 2) return <svg width="72" height="18" aria-hidden />;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const pts = values
    .map((v, i) => `${(i / (values.length - 1)) * 72},${16 - ((v - min) / span) * 14}`)
    .join(" ");
  return (
    <svg width="72" height="18" aria-hidden>
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.5" />
    </svg>
  );
}

const FIELDS: Array<[string, string, string]> = [
  ["altitude_km", "Altitude", "km"],
  ["velocity_kms", "Velocity", "km/s"],
  ["lat_deg", "Latitude", "°"],
  ["lon_deg", "Longitude", "°"],
  ["temperature_c", "Temperature", "°C"],
  ["battery_pct", "Battery", "%"],
  ["cpu_pct", "CPU", "%"],
  ["mem_kib", "Memory", "KiB"],
];

export function TelemetryPanel() {
  const tel = useSel((s) => s.telemetry);
  const hist = useRef<Record<string, number[]>>({});

  return (
    <section className="panel" aria-label="Telemetry">
      <h2>
        Telemetry {tel.stale ? <span className="badge warn">STALE</span> : null}
        <ProvenanceChip p={tel.provenance === "measured" ? "measured" : "simulated"} />
      </h2>
      {FIELDS.map(([k, label, unit]) => {
        const v = (tel as unknown as Record<string, unknown>)[k];
        const num = typeof v === "number" ? v : null;
        if (num != null) {
          const h = (hist.current[k] = hist.current[k] ?? []);
          h.push(num);
          if (h.length > 60) h.shift();
        }
        return (
          <div className="row" key={k} style={tel.stale ? { opacity: 0.5 } : undefined}>
            <span>{label}</span>
            <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Spark values={hist.current[k] ?? []} color="#22d3ee" />
              <b>{num == null ? "—" : `${num.toFixed(num > 100 ? 0 : 1)} ${unit}`}</b>
            </span>
          </div>
        );
      })}
      <div className="dimtext" style={{ marginTop: 6 }}>
        source: {tel.label} · 60-sample sparklines · absent fields show "—"
      </div>
    </section>
  );
}
