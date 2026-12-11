/** Footer (Req 34.11-34.16): FPS, quality, reduce motion, audio toggle,
 *  limitations, constant SIMULATED LINK label. */
import { useEffect, useState } from "react";
import type { Quality } from "./stage/StageCanvas";

export function Footer({
  quality, setQuality, reduceMotion, setReduceMotion, onLimitations,
}: {
  quality: Quality["level"];
  setQuality: (q: Quality["level"]) => void;
  reduceMotion: boolean;
  setReduceMotion: (v: boolean) => void;
  onLimitations: () => void;
}) {
  const [fps, setFps] = useState(60);
  const [audio, setAudio] = useState(false);

  useEffect(() => {
    let raf = 0;
    let frames = 0;
    let last = performance.now();
    const loop = () => {
      frames++;
      const now = performance.now();
      if (now - last >= 1000) {
        setFps(Math.round((frames * 1000) / (now - last)));
        frames = 0;
        last = now;
      }
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, []);

  return (
    <footer className="footer">
      <span className="badge">SIMULATED LINK</span>
      <span>stage fps <b style={{ color: "var(--ink)" }}>{fps}</b></span>
      <span>
        quality{" "}
        <select
          aria-label="quality"
          value={quality}
          onChange={(e) => setQuality(e.target.value as Quality["level"])}
          style={{ width: 90, marginTop: 0 }}
        >
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="ultra">Ultra</option>
        </select>
      </span>
      <button className={reduceMotion ? "on" : ""} onClick={() => setReduceMotion(!reduceMotion)}>
        Reduce Motion {reduceMotion ? "ON" : "off"}
      </button>
      <button className={audio ? "on" : ""} onClick={() => setAudio(!audio)} title="Audio alert on compromise (default off)">
        Audio alert {audio ? "ON" : "off"}
      </button>
      <button onClick={onLimitations}>Limitations</button>
      <span className="dimtext">
        every figure is labelled measured · simulated · estimated · placeholder · modelled
      </span>
    </footer>
  );
}
