/** Evidence page (Req 33) — Section A: this run's recovery · Section B:
 *  benchmarks (/api/results, honest empty states) · Section C: standards
 *  conformance (/api/conformance). Plus the ProofChain verification badge
 *  (novel tamper-evident recorder). Print → PDF friendly. */
import { useEffect, useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import { api } from "../lib/api";
import { useSel } from "../lib/store";
import { ProvenanceChip } from "../components/ProvenanceChip";
import type { RecoverySummary } from "../types/events";

interface Check {
  id: string;
  title: string;
  standard: string;
  expected: unknown;
  actual: unknown;
  status: "pass" | "fail" | "skipped" | "error";
  evidence: string;
  category: string;
}

const CATEGORIES = ["Sizes", "KAT", "AEAD", "KDF", "Protocol", "Hygiene", "Reproducibility"];

export function EvidencePage() {
  const { runId } = useParams();
  const liveSummary = useSel((s) => s.recovery.summary);
  const [summary, setSummary] = useState<RecoverySummary | null>(null);
  const [results, setResults] = useState<Array<{ name: string; rows: number; meta: Record<string, unknown> }>>([]);
  const [genCmd, setGenCmd] = useState("python -m pqsatsec bench");
  const [conf, setConf] = useState<{ generated_at: string; versions: Record<string, string>; summary: Record<string, number>; checks: Check[] } | null>(null);
  const [confErr, setConfErr] = useState<string | null>(null);
  const [chain, setChain] = useState<{ head: string; verified: boolean; verified_events: number } | null>(null);
  const [csv, setCsv] = useState<Record<string, { headers: string[]; rows: Array<Record<string, string>>; meta: Record<string, unknown> }>>({});

  useEffect(() => {
    if (liveSummary) setSummary(liveSummary);
    void api.results().then((r) => {
      setResults(r.results);
      setGenCmd(r.generate_command);
    }).catch(() => void 0);
    void api.conformance().then((c) => setConf(c as unknown as NonNullable<typeof conf>)).catch((e) => setConfErr(String(e)));
    if (runId && runId !== "latest") {
      void api.chain(runId).then(setChain).catch(() => void 0);
    } else {
      void api.runs().then(async (r) => {
        const first = r.runs[0]?.run_id;
        if (first) void api.chain(first).then(setChain).catch(() => void 0);
      }).catch(() => void 0);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runId]);

  useEffect(() => {
    for (const r of results) {
      if (!csv[r.name]) {
        void api.result(r.name).then((d) => setCsv((prev) => ({ ...prev, [r.name]: d }))).catch(() => void 0);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [results]);

  const t = summary?.t ?? {};
  const total = summary?.durations_s.total ?? 1;
  const segments = useMemo(
    () =>
      summary
        ? [
            ["Detect", summary.durations_s.detect, "#60a5fa"],
            ["Zeroize", summary.durations_s.zeroize, "#fb923c"],
            ["SOS", summary.durations_s.sos, "#fbbf24"],
            ["Rekey", summary.durations_s.rekey, "#a78bfa"],
          ]
        : [],
    [summary]
  );

  return (
    <main style={{ padding: "16px 14px", maxWidth: 1100, margin: "0 auto" }}>
      <div className="btns" style={{ marginBottom: 12 }}>
        <button onClick={() => window.print()}>🖨 Print → PDF</button>
        {chain && (
          <span className={`badge ${chain.verified ? "ok" : "alarm"}`} title="hash-chained mission record (ProofChain)">
            PROOF CHAIN {chain.verified ? "VERIFIED ✓" : "BROKEN ✗"} · {chain.verified_events} events · sha256
          </span>
        )}
      </div>

      {/* ---------------- Section A ---------------- */}
      <section className="panel" aria-label="Section A: recovery evidence">
        <h2>Section A — This run's recovery</h2>
        {!summary ? (
          <div className="muted">
            No completed recovery in this run. Trigger one: <code>scenario run dos_demo</code> in the Ops Console.
          </div>
        ) : (
          <>
            <div style={{ display: "flex", height: 26, borderRadius: 6, overflow: "hidden", margin: "10px 0", border: "1px solid var(--line)" }}>
              {segments.map(([label, dur, color]) => (
                <div
                  key={label as string}
                  style={{
                    width: `${((dur as number) / total) * 100}%`,
                    background: color as string,
                    color: "#041021",
                    fontSize: 11,
                    fontWeight: 700,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                  }}
                  title={`${label}: ${dur}s`}
                >
                  {label} {(dur as number).toFixed(1)}s
                </div>
              ))}
            </div>
            <div className="dimtext">
              markers: attack_start {t.attack_start ?? "—"} · suspect {t.suspect ?? "n/a"} · compromised {t.compromised ?? "—"} ·
              zeroized {t.zeroized ?? "—"} · sos_first {t.sos_first ?? "—"} · sos_ack {t.sos_ack ?? "—"} ·
              rekey_start {t.rekey_start ?? "—"} · normal {t.normal ?? "—"} (sim seconds)
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(160px, 1fr))", gap: 10, marginTop: 12 }}>
              <Tile label="Total recovery time" value={`${summary.durations_s.total} s`} prov="simulated" />
              <Tile label="SOS attempts" value={String(summary.sos_attempts)} />
              <Tile label="Bytes spent (SOS)" value={`↑${summary.bytes.sos_up} ↓${summary.bytes.sos_down} B`} />
              <Tile label="Bytes spent (rekey)" value={`↑${summary.bytes.rekey_up} ↓${summary.bytes.rekey_down} B`} />
              <Tile label="Frames rejected during" value={String(summary.frames_rejected_during)} />
              <Tile
                label="Estimated energy"
                value={summary.energy_mj_est == null ? "n/a" : `${summary.energy_mj_est} mJ`}
                prov={summary.energy_mj_est == null ? undefined : "estimated"}
                note={summary.energy_mj_est == null ? "[not_available]" : "[est]"}
              />
            </div>
            <div className="dimtext" style={{ marginTop: 8 }}>
              attack: {summary.attack_kind} · suite {summary.suite_before} → {summary.suite_after} · timing provenance{" "}
              <ProvenanceChip p="simulated" />
            </div>
          </>
        )}
      </section>

      {/* ---------------- Section B ---------------- */}
      <section className="panel" style={{ marginTop: 12 }} aria-label="Section B: benchmarks">
        <h2>Section B — Benchmarks (real measurements)</h2>
        {results.length === 0 ? (
          <div className="muted">
            No result files. Generate them with: <code>{genCmd}</code>
          </div>
        ) : (
          results.map((r) => {
            const data = csv[r.name];
            return (
              <div key={r.name} style={{ marginBottom: 16 }}>
                <h2 style={{ marginBottom: 4 }}>
                  {r.name}{" "}
                  <span className="dimtext">({r.rows} rows)</span>
                  <ProvenanceChip p={(r.meta as { provenance?: { timing?: string } })?.provenance?.timing === "measured" ? "measured" : "simulated"} />
                  <button
                    style={{ marginLeft: 8 }}
                    onClick={() => {
                      const blob = new Blob([JSON.stringify(data?.rows ?? [], null, 2)], { type: "application/json" });
                      const a = document.createElement("a");
                      a.href = URL.createObjectURL(blob);
                      a.download = r.name.replace(".csv", ".json");
                      a.click();
                    }}
                  >
                    Download CSV/JSON
                  </button>
                </h2>
                {!data ? (
                  <div className="muted">loading…</div>
                ) : (
                  <>
                    <div className="scroll" style={{ maxHeight: 240 }}>
                      <table className="kv">
                        <thead>
                          <tr>{data.headers.map((h) => <td key={h}><b>{h}</b></td>)}</tr>
                        </thead>
                        <tbody>
                          {data.rows.map((row, i) => (
                            <tr key={i}>
                              {data.headers.map((h) => <td key={h}>{row[h]}</td>)}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <div className="dimtext">
                      meta: {Object.entries(data.meta).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join(" · ")}
                    </div>
                  </>
                )}
              </div>
            );
          })
        )}
      </section>

      {/* ---------------- Section C ---------------- */}
      <section className="panel" style={{ marginTop: 12 }} aria-label="Section C: conformance">
        <h2>Section C — Standards conformance</h2>
        {!conf ? (
          <div className="muted">
            {confErr ? "Not generated. Run: " : "Loading…"}
            <code>python -m pqsatsec conformance</code>
          </div>
        ) : (
          <>
            <div className="row">
              <span>Generated</span>
              <b>{conf.generated_at}</b>
            </div>
            <div className="row">
              <span>Summary</span>
              <b>
                <span style={{ color: "var(--ok)" }}>{conf.summary.pass} pass</span> ·{" "}
                <span style={{ color: conf.summary.fail ? "var(--alarm)" : undefined }}>{conf.summary.fail} fail</span> ·{" "}
                {conf.summary.skipped} skipped · {conf.summary.error} error
              </b>
            </div>
            <div className="row">
              <span>Versions</span>
              <b className="mono" style={{ fontSize: 11 }}>{Object.entries(conf.versions).map(([k, v]) => `${k} ${v}`).join(" · ")}</b>
            </div>
            {CATEGORIES.map((cat) => {
              const checks = conf.checks
                .filter((c) => c.category === cat)
                .sort((a, b) => (a.status === "fail" ? -1 : b.status === "fail" ? 1 : 0));
              if (!checks.length) return null;
              return (
                <div key={cat} style={{ marginTop: 10 }}>
                  <h2 style={{ marginBottom: 4 }}>{cat}</h2>
                  {checks.map((c) => (
                    <div key={c.id} className="row" style={{ alignItems: "flex-start" }}>
                      <span style={{ width: 18, color: c.status === "pass" ? "var(--ok)" : c.status === "fail" ? "var(--alarm)" : "var(--mute)" }}>
                        {c.status === "pass" ? "✔" : c.status === "fail" ? "✘" : c.status === "error" ? "!" : "○"}
                      </span>
                      <span style={{ flex: 1 }}>
                        {c.title} <span className="badge violet" style={{ fontSize: 9 }}>{c.standard}</span>
                        <div className="dimtext">
                          expected: {JSON.stringify(c.expected)} · actual: {JSON.stringify(c.actual)}
                        </div>
                        <div className="dimtext">evidence: {c.evidence}</div>
                      </span>
                    </div>
                  ))}
                </div>
              );
            })}
          </>
        )}
      </section>

      <p className="dimtext" style={{ marginTop: 12 }}>
        All benchmark figures are real measurements on the host machine <ProvenanceChip p="measured" />. Recovery
        timing is simulated <ProvenanceChip p="simulated" />. Missing results are never substituted with sample
        data (empty state + generation command shown instead).
      </p>
    </main>
  );
}

function Tile({ label, value, prov, note }: { label: string; value: string; prov?: "simulated" | "estimated" | "measured"; note?: string }) {
  return (
    <div style={{ background: "var(--chip)", borderRadius: 8, padding: 10, border: "1px solid var(--line)" }}>
      <div className="dimtext">{label}</div>
      <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>
        {value} {note && <span className="dimtext">{note}</span>}
      </div>
      {prov && <ProvenanceChip p={prov} />}
    </div>
  );
}
