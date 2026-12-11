/** Link Theater — the visual stage (Req 13/15/16/17). Satellite left (~22%),
 *  ground right (~22%), attacker at (0.50, 0.90), lanes rendered by the
 *  Three.js layer. Recovery is "light proof" only: alert → state colours →
 *  lane switch → six-chip strip → recovered stamp. Deep detail lives in the
 *  Ops Console. */
import { useMemo, useState } from "react";
import { useSel } from "../../lib/store";
import { FSM_COLORS } from "../../lib/uiThresholds";
import { AttackerArt, GroundArt, SatelliteArt } from "./NodeArt";
import { StageCanvas, type Quality } from "./StageCanvas";

const STRIP = [
  ["detect", "DETECT"],
  ["zeroize", "ZEROIZE"],
  ["sos", "SOS"],
  ["ack", "ACK"],
  ["rekey", "REKEY"],
  ["normal", "NORMAL"],
] as const;

export function LinkTheater({ quality, reduceMotion }: { quality: Quality["level"]; reduceMotion: boolean }) {
  const fsm = useSel((s) => s.fsm.state);
  const suite = useSel((s) => s.suite.current);
  const keys = useSel((s) => s.session.keys);
  const sid = useSel((s) => s.session.id);
  const score = useSel((s) => s.detector.score);
  const compromised = useSel((s) => s.detector.compromised);
  const channel = useSel((s) => s.channel);
  const banner = useSel((s) => s.banner);
  const caption = useSel((s) => s.scenario.caption);
  const scenarioRunning = useSel((s) => s.scenario.running);
  const steps = useSel((s) => s.recovery.steps);
  const summary = useSel((s) => s.recovery.summary);
  const vault = useSel((s) => s.vault);
  const attacks = useSel((s) => s.attacks);
  const hil = useSel((s) => s.hil);
  const [pop, setPop] = useState<string | null>(null);

  const anyAttack = useMemo(() => Object.values(attacks).some((a) => a.active), [attacks]);
  const ring = FSM_COLORS[fsm] ?? "#22c55e";
  const pct = Math.min(100, (score / (compromised || 15)) * 100);

  const stripCls = (k: string) => {
    const st = steps[k === "detect" ? "alert" : k];
    if (!st) return "";
    return st.ok === null ? "a" : st.ok ? "d" : "x";
  };

  return (
    <section
      aria-label="Link theater: satellite and ground station"
      style={{
        position: "relative",
        margin: "10px 14px 0",
        height: "clamp(320px, 38vh, 460px)",
        borderRadius: 14,
        overflow: "hidden",
        border: "1px solid var(--line)",
        background: "radial-gradient(ellipse at 50% 120%, #13294b 0, #0a1226 45%, #04070f 100%)",
      }}
    >
      {/* star parallax backdrop */}
      <div
        aria-hidden
        style={{
          position: "absolute", inset: 0, zIndex: 0, pointerEvents: "none",
          backgroundImage:
            "radial-gradient(1px 1px at 20% 30%, #fff8 50%, transparent), radial-gradient(1px 1px at 70% 20%, #fff6 50%, transparent), radial-gradient(1.5px 1.5px at 88% 60%, #fff7 50%, transparent), radial-gradient(1px 1px at 10% 80%, #fff5 50%, transparent)",
        }}
      />

      <StageCanvas quality={quality} reduceMotion={reduceMotion} />

      <div style={{ position: "absolute", left: 10, top: 8, zIndex: 3, fontSize: 10, color: "#94a3b8", letterSpacing: "0.08em" }}>
        LINK THEATER · placeholder art · animation time scaled · SIMULATED LINK
        {hil.connected && <span style={{ color: "#4ade80" }}> · LIVE LINK TWIN: REAL DEVICE · EMULATED RF</span>}
      </div>

      {/* banner */}
      {banner && (
        <div
          className="mono"
          style={{
            position: "absolute", top: 8, left: "50%", transform: "translateX(-50%)",
            padding: "5px 14px", borderRadius: 8, fontWeight: 700, fontSize: 12,
            letterSpacing: "0.04em", zIndex: 5, whiteSpace: "nowrap",
            background: banner.kind === "green" ? "#14532d" : banner.kind === "blue" ? "#1e3a8a" : banner.kind === "amber" ? "#78350f" : "#7f1d1d",
            border: `1px solid ${banner.kind === "green" ? "#4ade80" : banner.kind === "blue" ? "#60a5fa" : banner.kind === "amber" ? "#fbbf24" : "#f87171"}`,
            color: "#fff",
          }}
        >
          {banner.text}
        </div>
      )}

      {/* satellite node */}
      <figure
        style={{
          position: "absolute", left: "3%", top: "46%", transform: "translateY(-58%)",
          width: "19%", minWidth: 120, margin: 0, textAlign: "center", zIndex: 2,
        }}
      >
        <div style={reduceMotion ? undefined : { animation: "fl 6s ease-in-out infinite" }}>
          <SatelliteArt ring={ring} />
        </div>
        <figcaption style={{ fontSize: 10, letterSpacing: "0.08em", color: "#9fb0cc", marginTop: 2 }}>
          SATELLITE{hil.connected ? ` · ${hil.agentId}` : ""}
        </figcaption>
        <div style={{ display: "flex", gap: 4, flexWrap: "wrap", justifyContent: "center", marginTop: 4 }}>
          <span style={chipCss}>{suite}</span>
          <span style={{ ...chipCss, color: ring, borderColor: ring }}>{fsm}</span>
          <span style={chipCss}>{keys === "ACTIVE" ? `KEYS ACTIVE · s=${sid.slice(0, 4)}` : `KEYS ${keys}`}</span>
        </div>
        <div style={{ height: 5, background: "#ffffff18", borderRadius: 3, margin: "4px auto 0", width: "80%", overflow: "hidden" }}>
          <i style={{ display: "block", height: "100%", width: `${pct}%`, background: pct >= 100 ? "#fb923c" : pct >= 33 ? "#facc15" : "#22c55e", transition: "width .3s" }} />
        </div>
      </figure>

      {/* ground node */}
      <figure
        style={{
          position: "absolute", right: "3%", top: "46%", transform: "translateY(-58%)",
          width: "19%", minWidth: 120, margin: 0, textAlign: "center", zIndex: 2,
        }}
      >
        <GroundArt />
        <figcaption style={{ fontSize: 10, letterSpacing: "0.08em", color: "#9fb0cc", marginTop: 2 }}>
          GROUND STATION
        </figcaption>
        <div style={{ display: "flex", gap: 4, flexWrap: "wrap", justifyContent: "center", marginTop: 4 }}>
          <span style={chipCss}>{suite}</span>
          <span style={chipCss}>{channel.toUpperCase()} CHANNEL</span>
        </div>
      </figure>

      {/* attacker */}
      <div style={{ position: "absolute", left: "50%", bottom: 8, transform: "translateX(-50%)", textAlign: "center", zIndex: 2, fontSize: 10, letterSpacing: "0.08em", color: "#fca5a5" }}>
        <AttackerArt active={anyAttack} />
        <div>
          MODELLED ADVERSARY{" "}
          <span style={{ color: "#f87171" }}>
            {Object.entries(attacks)
              .filter(([, v]) => v.active)
              .map(([k]) => k)
              .join(" + ") || "—"}
          </span>
        </div>
      </div>

      {/* vault */}
      <div
        style={{
          position: "absolute", left: "calc(50% + 90px)", bottom: 8, fontSize: 10,
          background: "#0008", border: "1px solid #ffffff22", borderRadius: 8,
          padding: "5px 8px", minWidth: 190, zIndex: 2, backdropFilter: "blur(3px)",
          borderColor: "#ef444466",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", gap: 10 }}>
          <b style={{ color: "#fca5a5", letterSpacing: "0.1em" }}>Q-DAY VAULT</b>
          <span>{vault.frames} frames</span>
        </div>
        {["C1", "P2", "H1"].map((k) => {
          const r = vault.results[k];
          const cls = r?.outcome === "decrypted" ? "#f87171" : r?.outcome === "sealed" ? "#4ade80" : "#94a3b8";
          return (
            <div key={k} style={{ display: "flex", justifyContent: "space-between", gap: 10, cursor: r?.outcome === "decrypted" ? "pointer" : "default" }}
              onClick={() => r?.outcome === "decrypted" && setPop(pop === k ? null : k)}>
              <span>{k}</span>
              <span style={{ color: cls }}>
                {r?.outcome === "decrypted" ? "🔓 DECRYPTED" : r?.outcome === "sealed" ? "🔒 SEALED" : "— UNKNOWN"}
              </span>
            </div>
          );
        })}
        <div style={{ color: "#94a3b8" }}>quantum adversary: MODELLED</div>
      </div>

      {pop && vault.results[pop]?.samples?.length > 0 && (
        <div
          style={{
            position: "absolute", left: "calc(50% - 20px)", bottom: 92, background: "#000c",
            border: "1px solid #f87171", color: "#fca5a5", fontSize: 10, padding: "6px 9px",
            borderRadius: 6, maxWidth: 300, zIndex: 4,
          }}
        >
          <b>DECRYPTED BY MODELLED ORACLE</b>
          <div className="mono" style={{ marginTop: 3 }}>{vault.results[pop].samples[0]}</div>
        </div>
      )}

      {/* caption */}
      {scenarioRunning && caption && (
        <div
          style={{
            position: "absolute", left: "50%", bottom: 52, transform: "translateX(-50%)",
            maxWidth: "70%", textAlign: "center", fontSize: 13, color: "#fff",
            textShadow: "0 1px 4px #000", zIndex: 3,
          }}
        >
          {caption}
        </div>
      )}

      {/* six-chip recovery strip */}
      <ol
        style={{
          position: "absolute", right: 10, bottom: 8, display: "flex", gap: 4,
          listStyle: "none", margin: 0, padding: 0, fontSize: 9, zIndex: 2,
        }}
      >
        {STRIP.map(([k, label]) => (
          <li
            key={k}
            style={{
              padding: "2px 6px", borderRadius: 5,
              background: stripCls(k) === "d" ? "#14532d" : stripCls(k) === "a" ? "#1e3a8a" : stripCls(k) === "x" ? "#7f1d1d" : "#ffffff12",
              color: stripCls(k) === "d" ? "#bbf7d0" : stripCls(k) === "a" ? "#fff" : stripCls(k) === "x" ? "#fecaca" : "#94a3b8",
              border: `1px solid ${stripCls(k) === "d" ? "#4ade80" : stripCls(k) === "a" ? "#60a5fa" : stripCls(k) === "x" ? "#f87171" : "#ffffff18"}`,
            }}
          >
            {label}
          </li>
        ))}
        <li style={{ padding: "2px 6px", color: "#64748b", alignSelf: "center" }}>details in Ops Console</li>
      </ol>

      {/* recovered stamp */}
      {summary && fsm === "NORMAL" && (
        <div
          className="mono"
          style={{
            position: "absolute", right: 12, top: 34, zIndex: 4,
            border: "1.5px dashed #4ade80", color: "#4ade80", borderRadius: 8,
            padding: "3px 10px", fontSize: 11, fontWeight: 700,
            transform: "rotate(-3deg)", background: "#14532d44",
          }}
        >
          RECOVERED in {summary.durations_s.total} s
        </div>
      )}

      {/* keyframe animations */}
      <style>{`@keyframes fl{50%{transform:translateY(-4px)}}
        @media (prefers-reduced-motion: reduce){figure div{animation:none}}`}</style>
    </section>
  );
}

const chipCss: React.CSSProperties = {
  background: "#ffffff14",
  border: "1px solid #ffffff22",
  borderRadius: 6,
  padding: "1px 6px",
  fontSize: 10,
  whiteSpace: "nowrap",
};
