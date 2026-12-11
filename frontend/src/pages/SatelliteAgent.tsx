/** Satellite Agent — the phone runs this page and BECOMES the satellite node
 *  (Live Link Twin, novel feature). It connects over /ws/satellite-link and
 *  carries REAL sealed frames across an emulated space link (delay/loss/bw),
 *  while ingesting REAL device telemetry (battery, GPS, orientation) labelled
 *  provenance="measured". Big touch targets for stage demos. */
import { useEffect, useRef, useState } from "react";

interface LinkWelcome {
  type: string;
  agent_id: string;
  link: { id: string; label: string; rate_kbps: number; one_way_delay_ms: number; loss_pct: number };
  note: string;
}

export function SatelliteAgent() {
  const [status, setStatus] = useState<"connecting" | "online" | "offline">("connecting");
  const [welcome, setWelcome] = useState<LinkWelcome | null>(null);
  const [frames, setFrames] = useState<Array<{ frame_id: number; size_b: number; preview_hex: string }>>([]);
  const [rtt, setRtt] = useState<number | null>(null);
  const [battery, setBattery] = useState<number | null>(null);
  const [gps, setGps] = useState<{ lat: number; lon: number } | null>(null);
  const [orient, setOrient] = useState<{ alpha: number; beta: number; gamma: number } | null>(null);
  const [lastSos, setLastSos] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const agentId = useRef("sat-" + Math.random().toString(36).slice(2, 7));

  useEffect(() => {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/satellite-link`);
    wsRef.current = ws;

    ws.onopen = () => {
      setStatus("online");
      ws.send(JSON.stringify({
        type: "hello",
        agent_id: agentId.current,
        label: "phone",
        device: {
          ua: navigator.userAgent.slice(0, 120),
          screen: `${screen.width}x${screen.height}`,
          dpr: window.devicePixelRatio,
        },
      }));
    };
    ws.onmessage = (m) => {
      const msg = JSON.parse(m.data);
      if (msg.type === "welcome") setWelcome(msg);
      else if (msg.type === "frame") setFrames((prev) => [msg, ...prev].slice(0, 40));
      else if (msg.type === "ping") ws.send(JSON.stringify({ type: "pong", t: msg.t }));
      else if (msg.type === "pong") setRtt(Math.round((Date.now() / 1000 - msg.t) * 1000));
    };
    ws.onclose = () => setStatus("offline");

    // real telemetry (measured)
    const sendTelemetry = () => {
      if (ws.readyState !== WebSocket.OPEN) return;
      ws.send(JSON.stringify({
        type: "telemetry",
        data: {
          battery_pct: battery,
          lat_deg: gps?.lat ?? null,
          lon_deg: gps?.lon ?? null,
          temperature_c: null,
          altitude_km: null,
          velocity_kms: null,
          cpu_pct: null,
          mem_kib: null,
        },
      }));
    };
    const telTimer = window.setInterval(sendTelemetry, 2000);

    void (navigator as unknown as { getBattery?: () => Promise<{ level: number }> }).getBattery?.().then((b) => {
      setBattery(Math.round(b.level * 100));
    });
    const geoTimer = window.setInterval(() => {
      navigator.geolocation?.getCurrentPosition(
        (p) => setGps({ lat: p.coords.latitude, lon: p.coords.longitude }),
        () => void 0,
        { maximumAge: 10000 }
      );
    }, 5000);
    const onOrient = (e: DeviceOrientationEvent) =>
      setOrient({ alpha: e.alpha ?? 0, beta: e.beta ?? 0, gamma: e.gamma ?? 0 });
    window.addEventListener("deviceorientation", onOrient);

    return () => {
      window.clearInterval(telTimer);
      window.clearInterval(geoTimer);
      window.removeEventListener("deviceorientation", onOrient);
      ws.close();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const sos = () => {
    wsRef.current?.send(JSON.stringify({ type: "sos" }));
    setLastSos(new Date().toISOString().slice(11, 19));
  };

  return (
    <main style={{ padding: 16, maxWidth: 520, margin: "0 auto" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
        <span style={{ fontSize: 28 }}>🛰️</span>
        <div>
          <h1 style={{ fontSize: 18 }}>PQ-SatSec · Satellite Agent</h1>
          <div className="dimtext">this device is the SATELLITE NODE (Live Link Twin)</div>
        </div>
      </div>

      <section className="panel">
        <h2>Link status</h2>
        <div className="row">
          <span>Connection</span>
          <b style={{ color: status === "online" ? "var(--ok)" : status === "connecting" ? "var(--warn)" : "var(--alarm)" }}>
            {status.toUpperCase()} {status === "connecting" && <span className="spin" />}
          </b>
        </div>
        <div className="row"><span>Agent id</span><b>{agentId.current}</b></div>
        <div className="row"><span>Emulated link</span><b>{welcome?.link.label ?? "—"}</b></div>
        <div className="row"><span>Emulated delay / loss</span><b>{welcome ? `${welcome.link.one_way_delay_ms} ms · ${welcome.link.loss_pct}%` : "—"}</b></div>
        <div className="row"><span>Measured RTT (real path)</span><b>{rtt != null ? `${rtt} ms` : "—"}</b></div>
        <div className="dimtext" style={{ marginTop: 6 }}>{welcome?.note ?? "REAL device · REAL sealed frames · EMULATED RF"}</div>
      </section>

      <section className="panel" style={{ marginTop: 12 }}>
        <h2>Real telemetry (measured)</h2>
        <div className="row"><span>Battery</span><b>{battery != null ? `${battery} %` : "unavailable"}</b></div>
        <div className="row"><span>GPS</span><b>{gps ? `${gps.lat.toFixed(5)}, ${gps.lon.toFixed(5)}` : "unavailable"}</b></div>
        <div className="row"><span>Orientation</span><b>{orient ? `α${orient.alpha.toFixed(0)} β${orient.beta.toFixed(0)} γ${orient.gamma.toFixed(0)}` : "unavailable"}</b></div>
      </section>

      <section className="panel" style={{ marginTop: 12 }}>
        <h2>Downlink frames (real bytes over emulated RF)</h2>
        <div className="row"><span>Received</span><b>{frames.length}</b></div>
        <div className="scroll mono" style={{ maxHeight: 160, fontSize: 10, background: "#05080f", borderRadius: 8, padding: 6 }}>
          {frames.map((f) => (
            <div key={f.frame_id}>#{f.frame_id} · {f.size_b} B · {f.preview_hex.slice(0, 24)}…</div>
          ))}
          {!frames.length && <div className="dimtext">waiting for downlink…</div>}
        </div>
      </section>

      <button
        onClick={sos}
        style={{
          width: "100%", marginTop: 16, padding: "18px 0", fontSize: 18, fontWeight: 800,
          background: "#7f1d1d", borderColor: "#f87171", color: "#fff", borderRadius: 12,
        }}
      >
        🆘 SEND SOS — TRIGGER AUTO-RECOVERY
      </button>
      {lastSos && <div className="dimtext" style={{ marginTop: 6 }}>SOS sent at {lastSos} — watch the ground station screens.</div>}

      <p className="dimtext" style={{ marginTop: 14 }}>
        Demo setup: laptop runs the backend + Mission Control (ground station); this phone connects over the
        same network (or an HTTPS tunnel) and acts as the satellite. Frames shown here are the real sealed
        bytes the simulator transmits; RF delay/loss/bandwidth are emulated.
      </p>
    </main>
  );
}
