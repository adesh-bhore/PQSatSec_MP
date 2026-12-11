/** App shell: routing, source management (LIVE | REPLAY | MOCK), command
 *  palette (Req 34.9/34.10), global drawers. */
import { useCallback, useEffect, useState } from "react";
import { BrowserRouter, Route, Routes, useNavigate } from "react-router-dom";
import { Header } from "./components/Header";
import { Footer } from "./components/Footer";
import { Limitations } from "./components/drawers/Limitations";
import type { Quality } from "./components/stage/StageCanvas";
import { MissionControl } from "./pages/MissionControl";
import { HndlPage } from "./pages/HndlPage";
import { EvidencePage } from "./pages/EvidencePage";
import { SatelliteAgent } from "./pages/SatelliteAgent";
import { connectLive, useStore, wireSource } from "./lib/store";
import { LiveSource, MockSource, ReplaySource } from "./lib/eventSource";
import { api } from "./lib/api";

function Shell() {
  const [quality, setQuality] = useState<Quality["level"]>("medium");
  const [reduceMotion, setReduceMotion] = useState(
    typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
  const [limitations, setLimitations] = useState(false);
  const [palette, setPalette] = useState(false);
  const nav = useNavigate();
  const source = useStore((s) => s.source);

  // LIVE source on boot (Req 10.12)
  useEffect(() => {
    const src = connectLive();
    return () => src.disconnect();
  }, []);

  // global ⌘K / Ctrl+K (Req 34.9)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette(true);
      } else if (e.key === "Escape") setPalette(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const switchSource = useCallback(
    async (kind: "LIVE" | "REPLAY" | "MOCK") => {
      source?.disconnect();
      if (kind === "LIVE") {
        wireSource(new LiveSource());
      } else if (kind === "MOCK") {
        wireSource(new MockSource(42));
      } else {
        const rs = new ReplaySource();
        try {
          const runs = await api.runs();
          const id = runs.runs[0]?.run_id ?? "golden_demo";
          await rs.load(`/api/runs/${id}/events.jsonl`);
        } catch {
          await rs.load("/api/runs/golden_demo/events.jsonl");
        }
        wireSource(rs);
      }
      setPalette(false);
    },
    [source]
  );

  return (
    <>
      <Header onPalette={() => setPalette(true)} />
      {useStore.getState().state.conn.source === "MOCK" && (
        <div
          style={{
            position: "fixed", inset: 0, pointerEvents: "none", zIndex: 100,
            display: "flex", alignItems: "center", justifyContent: "center",
          }}
        >
          <span
            style={{
              fontSize: 90, fontWeight: 900, color: "rgba(250, 204, 21, 0.14)",
              transform: "rotate(-18deg)", letterSpacing: "0.1em",
            }}
          >
            MOCK DATA
          </span>
        </div>
      )}
      <Routes>
        <Route path="/" element={<MissionControl quality={quality} reduceMotion={reduceMotion} />} />
        <Route path="/hndl" element={<HndlPage />} />
        <Route path="/evidence/:runId" element={<EvidencePage />} />
        <Route path="/satellite" element={<SatelliteAgent />} />
      </Routes>
      <Footer
        quality={quality}
        setQuality={setQuality}
        reduceMotion={reduceMotion}
        setReduceMotion={setReduceMotion}
        onLimitations={() => setLimitations(true)}
      />

      {limitations && (
        <Modal title="Limitations" onClose={() => setLimitations(false)}>
          <Limitations />
        </Modal>
      )}

      {palette && (
        <Modal title="Command palette — ⌘K" onClose={() => setPalette(false)}>
          <div className="btns" style={{ flexDirection: "column", alignItems: "stretch" }}>
            <button onClick={() => void switchSource("LIVE")}>Switch source → LIVE</button>
            <button onClick={() => void switchSource("REPLAY")}>Switch source → REPLAY</button>
            <button onClick={() => void switchSource("MOCK")}>Switch source → MOCK</button>
            <button
              onClick={() => {
                void api.simStart({ suite: "P2", profile: "B", link: "link_100kbps_leo", seed: 42, speed: 1 });
                setPalette(false);
              }}
            >
              Start run (P2 · B · LEO-100k · seed 42)
            </button>
            <button
              onClick={() => {
                void api.simStop();
                setPalette(false);
              }}
            >
              Stop run
            </button>
            <button
              onClick={() => {
                void api.scenarioStart("full_demo");
                setPalette(false);
              }}
            >
              ▶ Auto Demo (full_demo)
            </button>
            <button
              onClick={() => {
                nav("/evidence/latest");
                setPalette(false);
              }}
            >
              Open Evidence
            </button>
            <button
              onClick={() => {
                nav("/hndl");
                setPalette(false);
              }}
            >
              Open HNDL / Q-Day
            </button>
            <button
              onClick={() => {
                setPalette(false);
                setLimitations(true);
              }}
            >
              Open Limitations
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}

function Modal({ title, children, onClose }: { title: string; children: React.ReactNode; onClose: () => void }) {
  return (
    <div
      style={{
        position: "fixed", inset: 0, background: "rgba(2,6,16,0.72)", zIndex: 90,
        display: "flex", alignItems: "flex-start", justifyContent: "center", paddingTop: "12vh",
      }}
      onClick={onClose}
    >
      <div
        className="panel"
        style={{ width: "min(560px, 92vw)", maxHeight: "70vh", overflow: "auto" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
          <h2 style={{ margin: 0 }}>{title}</h2>
          <button onClick={onClose}>✕</button>
        </div>
        {children}
      </div>
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <Shell />
    </BrowserRouter>
  );
}
