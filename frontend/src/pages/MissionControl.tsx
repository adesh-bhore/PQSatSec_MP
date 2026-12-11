/** Mission Control page — layout per Req 19.5: header, sticky stage,
 *  4-col panel grid, collapsible drawer, footer. */
import { useEffect, useState } from "react";
import { LinkTheater } from "../components/stage/LinkTheater";
import type { Quality } from "../components/stage/StageCanvas";
import { ProtocolState } from "../components/panels/ProtocolState";
import { LinkHealth } from "../components/panels/LinkHealth";
import { TelemetryPanel } from "../components/panels/TelemetryPanel";
import { MissionConfig } from "../components/panels/MissionConfig";
import { SimControls } from "../components/panels/SimControls";
import { AttackSim } from "../components/panels/AttackSim";
import { RecoveryPanel } from "../components/panels/RecoveryPanel";
import { DemoDirector } from "../components/panels/DemoDirector";
import { FsmTimeline } from "../components/drawers/FsmTimeline";
import { EventConsole } from "../components/drawers/EventConsole";
import { PacketInspector } from "../components/drawers/PacketInspector";
import { OpsConsole } from "../components/OpsConsole";

export function MissionControl({
  quality, reduceMotion,
}: {
  quality: Quality["level"];
  reduceMotion: boolean;
}) {
  const [sel, setSel] = useState({ suite: "C1", profile: "B", link: "link_100kbps_leo", seed: 42, speed: 1 });
  const [drawer, setDrawer] = useState<"tl" | "ev" | "pi">("tl");
  const [open, setOpen] = useState(true);

  return (
    <main>
      <div style={{ position: "sticky", top: 48, zIndex: 20 }}>
        <LinkTheater quality={quality} reduceMotion={reduceMotion} />
      </div>

      <div className="pgrid">
        <ProtocolState />
        <LinkHealth />
        <TelemetryPanel />
        <MissionConfig sel={sel} setSel={setSel} />
        <SimControls sel={sel} setSel={setSel} />
        <AttackSim />
        <RecoveryPanel />
        <DemoDirector />
      </div>

      {/* drawer ≈240px, collapsible (Req 19.5) */}
      <section style={{ margin: "0 14px 12px", background: "var(--panel)", border: "1px solid var(--line)", borderRadius: 12, padding: "10px 12px" }}>
        <div className="btns" style={{ marginBottom: 8 }}>
          <button className={drawer === "tl" ? "on" : ""} onClick={() => { setDrawer("tl"); setOpen(true); }}>FSM TIMELINE</button>
          <button className={drawer === "ev" ? "on" : ""} onClick={() => { setDrawer("ev"); setOpen(true); }}>EVENT CONSOLE</button>
          <button className={drawer === "pi" ? "on" : ""} onClick={() => { setDrawer("pi"); setOpen(true); }}>PACKET INSPECTOR</button>
          <span style={{ flex: 1 }} />
          <button onClick={() => setOpen(!open)}>{open ? "collapse ▼" : "expand ▲"}</button>
        </div>
        {open && (
          <div style={{ minHeight: 180 }}>
            {drawer === "tl" && <FsmTimeline />}
            {drawer === "ev" && <EventConsole />}
            {drawer === "pi" && <PacketInspector />}
          </div>
        )}
      </section>

      <OpsConsole />
    </main>
  );
}
