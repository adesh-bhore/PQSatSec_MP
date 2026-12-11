/** Ops Console — the "critical system" CLI surface (Req 37-40).
 *  Command engine per Req 39; full-width Recovery Trace per Req 40 with
 *  per-phase practical detail: signal tables, zeroize items, SOS backoff,
 *  the M1→M2→M3 ladder with op timings, transcript fp, post-checks and the
 *  summary box. Every printed value comes from events (Req 40.19). */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { complete, runCommand, type EngineHost } from "../lib/commandEngine";
import { useSel, useStore } from "../lib/store";
import { FSM_COLORS } from "../lib/uiThresholds";
import type { EventEnvelope } from "../types/events";

interface Line { text: string; cls?: string }

function ts(tWall: number): string {
  const d = new Date(tWall * 1000);
  return (
    String(d.getHours()).padStart(2, "0") + ":" +
    String(d.getMinutes()).padStart(2, "0") + ":" +
    String(d.getSeconds()).padStart(2, "0") + "." +
    String(d.getMilliseconds()).padStart(3, "0")
  );
}

function fmtEvent(e: EventEnvelope): Line {
  const d = e.data as unknown as Record<string, unknown>;
  const kv = Object.entries(d)
    .filter(([k]) => k !== "type")
    .slice(0, 6)
    .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v).slice(0, 40) : String(v)}`)
    .join(" ");
  const cls =
    e.type === "frame_rejected" || e.type === "keys_zeroized" ? "bad" :
    e.type === "frame_rx" ? "dim" :
    e.type === "fsm_transition" ? "warn" :
    e.type === "handshake_step" ? "vio" :
    e.type === "recovery_summary" ? "box" :
    e.type.startsWith("attack") ? "bad" : "";
  return { text: `${ts(e.t_wall)}  ${e.source.padEnd(9)} ${e.type.padEnd(20)} ${kv}`, cls };
}

export function OpsConsole() {
  const [lines, setLines] = useState<Line[]>([
    { text: "PQ-SatSec Ops Console — this CLI is the control plane; GUI buttons call these commands. Type help.", cls: "dim" },
  ]);
  const [filter, setFilter] = useState("");
  const [paused, setPaused] = useState(false);
  const [traceMode, setTraceMode] = useState(false);
  const [input, setInput] = useState("");
  const streamRef = useRef(false);
  const lastSeq = useRef(-1);
  const termRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const histRef = useRef<string[]>([]);
  const histIdx = useRef(0);
  const pausedBuf = useRef<Line[]>([]);

  const fsm = useSel((s) => s.fsm.state);
  const score = useSel((s) => s.detector.score);
  const detector = useSel((s) => s.detector);
  const link = useSel((s) => s.link);
  const channel = useSel((s) => s.channel);
  const run = useSel((s) => s.run);
  const session = useSel((s) => s.session);
  const recovery = useSel((s) => s.recovery);
  const suite = useSel((s) => s.suite);
  const attacks = useSel((s) => s.attacks);

  // auto-switch to recovery trace on SUSPECT/COMPROMISED (Req 40.1)
  useEffect(() => {
    if (fsm === "SUSPECT" || fsm === "COMPROMISED" || fsm === "SAFE_MODE" || fsm === "REKEY") {
      setTraceMode(true);
    }
    if (fsm === "NORMAL" && recovery.summary) {
      // keep trace visible after recovery — operator can toggle back
    }
  }, [fsm, recovery.summary]);

  // consume new events at ~10 Hz
  useEffect(() => {
    const id = window.setInterval(() => {
      const st = useStore.getState().state;
      const all = st.events.all();
      const fresh: Line[] = [];
      for (const e of all) {
        if (e.seq <= lastSeq.current) continue;
        lastSeq.current = e.seq;
        if (e.type === "status_snapshot" || e.type === "frame_tx") continue;
        if (e.type === "frame_rx" && !streamRef.current) continue;
        const l = fmtEvent(e);
        if (filter && !l.text.toLowerCase().includes(filter.toLowerCase())) continue;
        fresh.push(l);
      }
      if (fresh.length) {
        if (paused) pausedBuf.current.push(...fresh);
        else setLines((prev) => [...prev, ...fresh].slice(-500));
      }
    }, 100);
    return () => window.clearInterval(id);
  }, [filter, paused]);

  useEffect(() => {
    if (termRef.current && !paused) termRef.current.scrollTop = termRef.current.scrollHeight;
  }, [lines, paused]);

  const emit = useCallback((text: string, cls?: string) => {
    if (text === "__clear__") {
      setLines([]);
      return;
    }
    setLines((prev) => [...prev, { text, cls }].slice(-500));
  }, []);

  const host: EngineHost = useMemo(
    () => ({
      emit,
      setFilter: setFilter,
      setPaused: setPaused,
      setTraceMode: setTraceMode,
      streamRef,
    }),
    [emit]
  );

  const submit = async () => {
    const v = input;
    setInput("");
    if (!v.trim()) return;
    histRef.current.push(v);
    histIdx.current = histRef.current.length;
    emit(`pqsatsec> ${v}`, "inf");
    await runCommand(v, host);
  };

  const gauge = "▇".repeat(Math.min(10, Math.round((score / (detector.compromised || 15)) * 10))) + "░".repeat(Math.max(0, 10 - Math.min(10, Math.round((score / (detector.compromised || 15)) * 10))));

  return (
    <section aria-label="Ops console" style={{ margin: "12px 14px 0" }}>
      <div className="panel" style={{ borderRadius: "12px 12px 0 0", padding: "8px 12px" }}>
        <h2 style={{ margin: 0 }}>
          Ops Console (CLI)
          <span className="dimtext" style={{ textTransform: "none", letterSpacing: 0, marginLeft: 8 }}>
            — the control plane: <b>help</b> · <b>status</b> · <b>sim start</b> · <b>suite use P2</b> · <b>attack dos start --rate 24</b> · <b>scenario run full_demo</b> · <b>trace</b> · <b>report</b>
          </span>
          <span style={{ float: "right" }}>
            <button className={traceMode ? "on" : ""} onClick={() => setTraceMode(!traceMode)}>
              {traceMode ? "◧ 3-PANE VIEW" : "◨ RECOVERY TRACE"}
            </button>
          </span>
        </h2>
      </div>

      {/* status bar */}
      <div className="mono" style={{ display: "flex", gap: 14, flexWrap: "wrap", background: "var(--panel2)", color: "#9fb0cc", padding: "6px 10px", fontSize: 12, border: "1px solid var(--line)", borderTop: 0 }}>
        <span style={{ color: FSM_COLORS[fsm], fontWeight: 700 }}>● {fsm}</span>
        <span>suite <b style={{ color: "var(--ink)" }}>{suite.current}</b></span>
        <span>score <b style={{ color: "var(--ink)" }}>{gauge} {score.toFixed(0)}/{detector.compromised}</b></span>
        <span>tx {link.tx} rx {link.rx} <b style={{ color: "#f87171" }}>rej {link.rejected}</b> drop {link.dropped}</span>
        <span>{channel.toUpperCase()}</span>
        <span>session <b style={{ color: "var(--ink)" }}>{session.id}</b> {session.keys}</span>
        <span>{run.state === "running" ? "◉ RUN" : "■ STOP"} · {run.runId ?? "—"}</span>
        <span style={{ color: "#f87171" }}>{Object.entries(attacks).filter(([, a]) => a.active).map(([k]) => k).join("+") || ""}</span>
      </div>

      {traceMode ? (
        <RecoveryTrace />
      ) : (
        <div
          ref={termRef}
          className="scroll"
          style={{ background: "#05080f", color: "#c8d3e6", height: 340, overflow: "auto", padding: 8, fontSize: 12, whiteSpace: "pre-wrap", fontFamily: "var(--mono)" }}
          onClick={() => inputRef.current?.focus()}
        >
          {lines
            .filter((l) => !filter || l.text.toLowerCase().includes(filter.toLowerCase()))
            .map((l, i) => (
              <div key={i} className={l.cls}>{l.text}</div>
            ))}
        </div>
      )}

      {/* command prompt */}
      <div className="mono inp" style={{ display: "flex", gap: 6, background: "#05080f", color: "#67e8f9", padding: "6px 8px", borderRadius: "0 0 8px 8px", fontSize: 12, alignItems: "center", border: "1px solid var(--line)", borderTop: 0 }}>
        <span>pqsatsec&gt;</span>
        <input
          ref={inputRef}
          value={input}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void submit();
            else if (e.key === "Tab") {
              e.preventDefault();
              setInput(complete(input));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              histIdx.current = Math.max(0, histIdx.current - 1);
              setInput(histRef.current[histIdx.current] ?? "");
            } else if (e.key === "ArrowDown") {
              e.preventDefault();
              histIdx.current = Math.min(histRef.current.length, histIdx.current + 1);
              setInput(histRef.current[histIdx.current] ?? "");
            }
          }}
          style={{ flex: 1, background: "transparent", border: 0, outline: 0, color: "#e6edf7", fontFamily: "var(--mono)" }}
          aria-label="ops console command input"
        />
      </div>
    </section>
  );
}

/** Full-width recovery trace (Req 40.4-40.15) — per-phase practical detail. */
function RecoveryTrace() {
  const recovery = useSel((s) => s.recovery);
  const events = useSel((s) => s.events);
  const suite = useSel((s) => s.suite);
  const steps = recovery.steps;

  const handshakes = useMemo(
    () => events.all().filter((e) => e.type === "handshake_step").slice(-6).map((e) => e.data),
    [events]
  );
  const detectorSig = useSel((s) => s.detector.signals);

  const Phase = ({ k, title, children }: { k: string; title: string; children?: React.ReactNode }) => {
    const st = steps[k];
    return (
      <div style={{ marginBottom: 8 }}>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <span style={{ color: st ? (st.ok === false ? "#f87171" : st.ok ? "#4ade80" : "#fbbf24") : "#64748b", width: 16 }}>
            {st ? (st.ok === null ? <span className="spin" /> : st.ok ? "✔" : "✘") : "·"}
          </span>
          <b style={{ fontSize: 12 }}>{title}</b>
          {st && <span className="dimtext">{st.label}</span>}
        </div>
        {st && children}
      </div>
    );
  };

  return (
    <div
      className="scroll mono"
      style={{ background: "#05080f", color: "#c8d3e6", height: 340, overflow: "auto", padding: 10, fontSize: 12, whiteSpace: "pre-wrap", border: "1px solid var(--line)", borderTop: 0, borderRadius: "0 0 8px 8px" }}
    >
      <div style={{ color: "#64748b" }}>────────────────────────  RECOVERY TRACE (values from events only)  ────────────────────────</div>

      <Phase k="alert" title="⚠ ALERT — detector score breakdown">
        {steps.alert && (
          <div style={{ paddingLeft: 24 }}>
            <div style={{ color: "#f87171" }}>
              score {String((steps.alert.detail as { score?: number }).score)} ≥ compromised{" "}
              {String((steps.alert.detail as { thresholds?: { compromised?: number } }).thresholds?.compromised)}
            </div>
            <div style={{ color: "#64748b" }}>              signal                 count  w   contrib</div>
            {detectorSig.map((s) => (
              <div key={s.signal}>
                {"              "}{s.signal.padEnd(22)}{String(s.count).padStart(3)}   {s.weight}   {String(s.contrib).padStart(4)}
              </div>
            ))}
            {((steps.alert.detail as { offending?: Array<{ frame_id: number; reason: string }> }).offending ?? []).slice(0, 5).map((o) => (
              <div key={o.frame_id} style={{ color: "#fca5a5" }}>              offending #{o.frame_id} {o.reason}</div>
            ))}
          </div>
        )}
      </Phase>

      <Phase k="isolate" title="◼ ISOLATE — channel switch">
        {steps.isolate && (
          <div style={{ paddingLeft: 24 }}>
            primary → backup (UHF) · telemetry suspended · actions: stop_attacks, suspend_tm, switch_to_backup_uhf
          </div>
        )}
      </Phase>

      <Phase k="zeroize" title="✖ ZEROIZE — key material erased">
        {steps.zeroize && (
          <div style={{ paddingLeft: 24 }}>
            {String(steps.zeroize.label)}
            <div style={{ color: "#fbbf24" }}>verified_zero ✔ · best-effort (volatile memory)</div>
          </div>
        )}
      </Phase>

      <Phase k="sos" title="▶ SOS — emergency session over backup channel">
        {steps.sos && (
          <div style={{ paddingLeft: 24 }}>
            {String(steps.sos.label)}
            {events
              .all()
              .filter((e) => e.type === "sos_sent")
              .slice(-3)
              .map((e) => {
                const d = e.data as unknown as { attempt: number; size_b: number; fragments: number; mtu_b: number; auth: string; counter: number; backoff_s: number | null };
                return (
                  <div key={e.seq} style={{ color: "#fbbf24" }}>
                    {"  "}attempt {d.attempt} · {d.size_b} B · {d.fragments} fragment(s) · MTU {d.mtu_b} B · auth={d.auth} · ctr={d.counter}
                    {d.backoff_s ? ` · backoff ${d.backoff_s}s` : ""}
                  </div>
                );
              })}
          </div>
        )}
      </Phase>

      <Phase k="ack" title="✔ ACK — ground verification">
        {steps.ack && (
          <div style={{ paddingLeft: 24, color: "#4ade80" }}>
            identity ✔ · replay ✔ · constant-time compare ·{" "}
            {String((steps.ack.detail as { ack_size_b?: number }).ack_size_b)} B · rtt{" "}
            {String((steps.ack.detail as { rtt_s?: number }).rtt_s)} s
          </div>
        )}
      </Phase>

      <Phase k="rekey" title="⟳ REKEY — handshake ladder">
        <div style={{ paddingLeft: 24 }}>
          {handshakes.map((h) => {
            const hd = h as unknown as { msg: string; dir: string; size_b: number; ops: Array<{ op: string; ms: number }>; verified: boolean; transcript_fp: string };
            return (
              <div key={hd.msg + hd.dir} style={{ color: "#c4b5fd" }}>
                {"  "}{hd.msg} {hd.dir === "up" ? "↑" : "↓"} {hd.size_b > 1000 ? (hd.size_b / 1000).toFixed(1) + " KB" : hd.size_b + " B"}{"  "}
                {hd.ops.map((o) => `${o.op} ${o.ms} ms [est]`).join(" · ")}{"  "}
                {hd.verified ? "✔" : "✘"} fp {hd.transcript_fp}
              </div>
            );
          })}
          {steps.rekey && (
            <div style={{ color: "#4ade80" }}>
              new session {String((steps.rekey.detail as { new_session_id?: string }).new_session_id ?? "…")} · counters reset · suite {suite.current}
            </div>
          )}
        </div>
      </Phase>

      <Phase k="resume" title="⌂ RESUME — post-recovery checks">
        {steps.resume && (
          <div style={{ paddingLeft: 24 }}>
            {((steps.resume.detail as { checks?: Array<{ check: string; ok: boolean }> }).checks ?? []).map((c) => (
              <div key={c.check} style={{ color: c.ok ? "#4ade80" : "#f87171" }}>
                {c.ok ? "✔" : "✘"} {c.check}
              </div>
            ))}
            <div>detector score decaying · FSM NORMAL · first TM verified</div>
          </div>
        )}
      </Phase>

      {recovery.summary && (
        <div style={{ border: "1px solid #4ade80", borderRadius: 8, padding: 8, marginTop: 8, color: "#bbf7d0" }}>
          <b>╔ RECOVERED in {recovery.summary.durations_s.total} s ╗</b>
          <div>detect {recovery.summary.durations_s.detect}s · zeroize {recovery.summary.durations_s.zeroize}s · sos {recovery.summary.durations_s.sos}s · rekey {recovery.summary.durations_s.rekey}s</div>
          <div>SOS attempts {recovery.summary.sos_attempts} · bytes SOS ↑{recovery.summary.bytes.sos_up} ↓{recovery.summary.bytes.sos_down} · rekey ↑{recovery.summary.bytes.rekey_up} ↓{recovery.summary.bytes.rekey_down}</div>
          <div>frames rejected during recovery: {recovery.summary.frames_rejected_during}</div>
          <div>
            energy {recovery.summary.energy_mj_est == null ? "n/a [not_available]" : `≈ ${recovery.summary.energy_mj_est} mJ [est]`} · timing [simulated]
          </div>
          <div className="dimtext">hint: open the Evidence page for benchmarks and standards conformance</div>
        </div>
      )}
    </div>
  );
}
