/** ProvenanceChip — honesty labels everywhere (Req 42.1-42.5). */
export type Provenance = "measured" | "simulated" | "estimated" | "placeholder" | "modelled";

const STYLES: Record<Provenance, string> = {
  measured: "#14532d|#4ade80",
  simulated: "#1e3a8a|#60a5fa",
  estimated: "#78350f|#fbbf24",
  placeholder: "#334155|#94a3b8",
  modelled: "#4c1d95|#c4b5fd",
};

export function ProvenanceChip({ p }: { p: Provenance }) {
  const [bg, fg] = STYLES[p].split("|");
  return (
    <span className="pchip" title={`provenance: ${p}`} style={{ background: bg, color: fg, borderColor: fg }}>
      {p}
    </span>
  );
}
