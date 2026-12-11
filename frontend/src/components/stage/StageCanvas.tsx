/** Stage effects canvas — transparent Three.js layer, orthographic camera,
 *  pixel ratio ≤ 2 (Req 13.6/13.7), additive instanced-style sprites with short
 *  trails (Req 14.2), flowing-dash lanes (14.1), quality caps (14.10),
 *  pause on hidden tab (14.11), full disposal (14.12) and a static fallback
 *  with a visible warning when WebGL is unavailable (14.13).
 *
 *  Effects are driven by the raw event fan-out (Req 14.14) — never from React
 *  state per packet. */
import { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { drainStageEvents, type StageEvt } from "../../lib/fanout";
import { FRAME_COLORS, FSM_COLORS } from "../../lib/uiThresholds";

export interface Quality { level: "low" | "medium" | "high" | "ultra" }

interface Packet {
  sp: THREE.Sprite;
  trail: THREE.Line;
  x0: number; y0: number; x1: number; y1: number;
  t: number; dur: number;
  mode: "ok" | "rej" | "drop" | "ghost" | "glitch" | "inject" | "flood";
  cb?: () => void;
}

const LANE_Y = { dn: 0.42, up: 0.58, bk: 0.78 };
const ANCHOR = { sat: 0.24, gs: 0.76, att: 0.5 };

function px2scene(px: number, size: number, aspect: number) {
  return px / size;
}

export function StageCanvas({ quality, reduceMotion }: { quality: Quality["level"]; reduceMotion: boolean }) {
  const hostRef = useRef<HTMLDivElement>(null);
  const [webglFailed, setWebglFailed] = useState(false);
  const qualityRef = useRef(quality);
  const rmRef = useRef(reduceMotion);
  qualityRef.current = quality;
  rmRef.current = reduceMotion;

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true });
    } catch {
      setWebglFailed(true);
      return;
    }
    const dpr = Math.min(window.devicePixelRatio || 1, 2); // Req 13.7
    renderer.setPixelRatio(dpr);
    renderer.setClearColor(0x000000, 0);
    host.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.OrthographicCamera(0, 1, 1, 0, -10, 10);
    camera.position.z = 5;

    // ---------- stars
    const starGeo = new THREE.BufferGeometry();
    const starN = 70;
    const starPos = new Float32Array(starN * 3);
    for (let i = 0; i < starN; i++) {
      starPos[i * 3] = Math.random();
      starPos[i * 3 + 1] = Math.random() * 0.85;
      starPos[i * 3 + 2] = -1;
    }
    starGeo.setAttribute("position", new THREE.BufferAttribute(starPos, 3));
    const stars = new THREE.Points(starGeo, new THREE.PointsMaterial({ color: 0xcfe3ff, size: 0.004, transparent: true, opacity: 0.6 }));
    scene.add(stars);

    // ---------- lanes: textured planes with scrolling dash texture
    function dashTexture(color: string, dash: boolean): THREE.Texture {
      const c = document.createElement("canvas");
      c.width = 64; c.height = 8;
      const g = c.getContext("2d")!;
      g.clearRect(0, 0, 64, 8);
      g.fillStyle = color;
      if (dash) g.fillRect(0, 2, 26, 3);
      else g.fillRect(0, 2, 64, 3);
      const t = new THREE.CanvasTexture(c);
      t.wrapS = THREE.RepeatWrapping;
      t.wrapT = THREE.ClampToEdgeWrapping;
      return t;
    }
    const lanes: Array<{ mesh: THREE.Mesh; tex: THREE.Texture; active: () => boolean }> = [];
    function makeLane(y: number, color: string, mkTex: () => THREE.Texture) {
      const tex = mkTex();
      tex.repeat.set(24, 1);
      const mat = new THREE.MeshBasicMaterial({ map: tex, transparent: true, opacity: 0.75, blending: THREE.AdditiveBlending, depthWrite: false });
      const geo = new THREE.PlaneGeometry(ANCHOR.gs - ANCHOR.sat, 0.012);
      const mesh = new THREE.Mesh(geo, mat);
      mesh.position.set((ANCHOR.sat + ANCHOR.gs) / 2, 1 - y, 0);
      scene.add(mesh);
      lanes.push({ mesh, tex, active: () => true });
      return mat;
    }
    const laneDn = makeLane(LANE_Y.dn, "#22d3ee", () => dashTexture("#22d3ee", true));
    const laneUp = makeLane(LANE_Y.up, "#60a5fa", () => dashTexture("#60a5fa", true));
    const laneBk = makeLane(LANE_Y.bk, "#fbbf24", () => dashTexture("#fbbf24", true));
    laneBk.opacity = 0.22;

    // ---------- dish glows
    function glowSprite(color: number): THREE.Sprite {
      const c = document.createElement("canvas");
      c.width = c.height = 64;
      const g = c.getContext("2d")!;
      const grd = g.createRadialGradient(32, 32, 2, 32, 32, 32);
      grd.addColorStop(0, "rgba(255,255,255,0.9)");
      grd.addColorStop(0.25, "rgba(255,255,255,0.35)");
      grd.addColorStop(1, "rgba(255,255,255,0)");
      g.fillStyle = grd;
      g.fillRect(0, 0, 64, 64);
      const mat = new THREE.SpriteMaterial({ map: new THREE.CanvasTexture(c), color, transparent: true, opacity: 0.5, blending: THREE.AdditiveBlending, depthWrite: false });
      const sp = new THREE.Sprite(mat);
      sp.scale.setScalar(0.16);
      return sp;
    }
    const glowSat = glowSprite(0x22d3ee); glowSat.position.set(ANCHOR.sat, 0.52, 0); scene.add(glowSat);
    const glowGs = glowSprite(0x60a5fa); glowGs.position.set(ANCHOR.gs, 0.52, 0); scene.add(glowGs);

    // ---------- packet pool
    const CAP: Record<string, number> = { low: 60, medium: 100, high: 150, ultra: 150 };
    function packetSprite(): THREE.Sprite {
      const mat = new THREE.SpriteMaterial({ color: 0xffffff, transparent: true, opacity: 0.95, blending: THREE.AdditiveBlending, depthWrite: false });
      return new THREE.Sprite(mat);
    }
    function trailLine(): THREE.Line {
      const geo = new THREE.BufferGeometry();
      geo.setAttribute("position", new THREE.BufferAttribute(new Float32Array(6), 3));
      const mat = new THREE.LineBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.35, blending: THREE.AdditiveBlending, depthWrite: false });
      return new THREE.Line(geo, mat);
    }
    const packets: Packet[] = [];

    // ---------- burst rings
    const rings: Array<{ m: THREE.Mesh; age: number; x: number; y: number; col: THREE.Color }> = [];
    function burst(x: number, y: number, color: number, big = false) {
      if (rings.length > 40) return;
      const geo = new THREE.RingGeometry(0.006, 0.012, 32);
      const mat = new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.9, blending: THREE.AdditiveBlending, side: THREE.DoubleSide, depthWrite: false });
      const m = new THREE.Mesh(geo, mat);
      m.position.set(x, 1 - y, 1);
      m.scale.setScalar(big ? 2 : 1);
      scene.add(m);
      rings.push({ m, age: 0, x, y, col: new THREE.Color(color) });
    }

    // ---------- fsm ring highlight on satellite
    const fsmRing = glowSprite(0x22c55e);
    fsmRing.position.set(ANCHOR.sat, 0.5, 1);
    fsmRing.scale.setScalar(0.3);
    fsmRing.material.opacity = 0.0;
    scene.add(fsmRing);
    let fsmColor = new THREE.Color(FSM_COLORS.NORMAL);
    let fsmPulse = 0;

    // ---------- resize
    const resize = () => {
      const r = host.getBoundingClientRect();
      if (!r.width || !r.height) return;
      renderer.setSize(r.width, r.height, false);
      renderer.domElement.style.width = "100%";
      renderer.domElement.style.height = "100%";
      const aspect = r.width / r.height;
      camera.right = aspect;
      camera.updateProjectionMatrix();
      // keep normalized x positions scaled to aspect: reposition anchors
      glowSat.position.x = ANCHOR.sat * aspect;
      glowGs.position.x = ANCHOR.gs * aspect;
      fsmRing.position.x = ANCHOR.sat * aspect;
      lanes.forEach((l) => {
        l.mesh.scale.x = (ANCHOR.gs - ANCHOR.sat) * aspect;
        l.mesh.position.x = ((ANCHOR.sat + ANCHOR.gs) / 2) * aspect;
      });
      for (const p of packets) scene.remove(p.sp), scene.remove(p.trail);
      packets.length = 0;
    };
    const ro = new ResizeObserver(resize);
    ro.observe(host);
    resize();

    // ---------- event handling
    function spawnFromEvent(e: StageEvt) {
      const aspect = camera.right || 1;
      const data = e.data as Record<string, unknown>;
      const dir = data.dir as string;
      const ftype = (data.frame_type as string) ?? "TM";
      const size = Number(data.size_b ?? 64);
      const attacker = data.origin === "attacker";
      const w = Math.max(4, Math.min(14, 4 + Math.log2(Math.max(2, size)))) / (host!.clientWidth || 1200);
      const y = data.channel === "backup" ? LANE_Y.bk : dir === "down" ? LANE_Y.dn : LANE_Y.up;

      const make = (mode: Packet["mode"], fromX: number, toX: number, color: THREE.Color, dur: number) => {
        if (packets.length >= CAP[qualityRef.current]) return;
        const sp = packetSprite();
        sp.material.color = color;
        sp.scale.set(w * 8, w * 3, 1);
        sp.position.set(fromX * aspect, 1 - y, 2);
        const trail = trailLine();
        (trail.material as THREE.LineBasicMaterial).color = color;
        scene.add(sp);
        scene.add(trail);
        packets.push({ sp, trail, x0: fromX * aspect, y0: 1 - y, x1: toX * aspect, y1: 1 - y, t: 0, dur, mode });
      };

      switch (e.kind) {
        case "tx": {
          const col = new THREE.Color(attacker ? 0xf87171 : FRAME_COLORS[ftype] ?? "#22d3ee");
          const fromX = dir === "down" ? ANCHOR.sat : ANCHOR.gs;
          const toX = dir === "down" ? ANCHOR.gs : ANCHOR.sat;
          make(attacker ? "inject" : "ok", fromX, toX, col, 1.5);
          if (!attacker) {
            burst(fromX * aspect, y, col.getHex(), false);
          }
          break;
        }
        case "rx":
          burst((dir === "down" ? ANCHOR.gs : ANCHOR.sat) * aspect, y, 0x22c55e, false);
          break;
        case "reject": {
          make("rej", ANCHOR.att, ANCHOR.sat, new THREE.Color(0xf87171), 1.1);
          burst(ANCHOR.sat * aspect, y, 0xf87171, false);
          break;
        }
        case "drop":
          make("drop", ANCHOR.sat, ANCHOR.gs, new THREE.Color(0x64748b), 1.2);
          break;
        case "fsm": {
          const to = data.to_state as string;
          fsmColor = new THREE.Color(FSM_COLORS[to] ?? "#22c55e");
          fsmPulse = 1;
          break;
        }
        case "handshake": {
          const dirH = data.dir as string;
          const col = new THREE.Color(0xa78bfa);
          make("ok", dirH === "up" ? ANCHOR.sat : ANCHOR.gs, dirH === "up" ? ANCHOR.gs : ANCHOR.sat, col, 1.8);
          break;
        }
        case "sos":
          make("ok", ANCHOR.sat, ANCHOR.gs, new THREE.Color(0xfbbf24), 2.0);
          break;
        case "zeroize":
          burst(ANCHOR.sat * aspect, 0.5, 0xfb923c, true);
          break;
        case "qday":
          burst(0.5 * aspect, 0.82, 0xf87171, true);
          break;
      }
    }

    // ---------- main loop
    let raf = 0;
    let last = performance.now();
    let fps = 60;
    const loop = (now: number) => {
      raf = requestAnimationFrame(loop);
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      if (document.hidden) return; // Req 14.11
      fps = fps * 0.95 + (1 / Math.max(dt, 0.001)) * 0.05;

      for (const e of drainStageEvents()) {
        if (!rmRef.current || e.kind === "fsm" || e.kind === "zeroize") spawnFromEvent(e);
      }

      // lanes flow
      lanes.forEach((l, i) => {
        const active = i === 2 ? fsmColor.getHex() !== 0xef4444 : fsmColor.getHex() !== 0xef4444;
        l.tex.offset.x -= dt * (i === 2 ? 0.12 : 0.35);
        (l.mesh.material as THREE.MeshBasicMaterial).opacity = rmRef.current ? 0.5 : active ? (i === 2 ? 0.35 : 0.8) : i === 2 ? 0.85 : 0.18;
      });

      // glow decay + fsm pulse
      (glowSat.material as THREE.SpriteMaterial).opacity = 0.35 + 0.25 * Math.sin(now / 400);
      (glowGs.material as THREE.SpriteMaterial).opacity = 0.35 + 0.25 * Math.sin(now / 400 + 2);
      if (fsmPulse > 0) {
        fsmPulse = Math.max(0, fsmPulse - dt * 1.2);
        fsmRing.material.color = fsmColor;
        fsmRing.material.opacity = 0.55 * fsmPulse;
        fsmRing.scale.setScalar(0.3 + (1 - fsmPulse) * 0.12);
      } else {
        fsmRing.material.color = fsmColor;
        fsmRing.material.opacity = 0.16 + 0.06 * Math.sin(now / 600);
      }

      // packets
      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i];
        p.t += dt / p.dur;
        const u = Math.min(1, p.t);
        const x = p.x0 + (p.x1 - p.x0) * u;
        let alpha = 1;
        let px = x;
        if (p.mode === "rej" && p.t > 1) {
          px = p.x1 - (p.x1 - p.x0) * (p.t - 1) * 0.9; // bounce back
          alpha = Math.max(0, 1 - (p.t - 1));
        } else if (p.mode === "drop" && p.t > 0.45) {
          alpha = Math.max(0, 1 - (p.t - 0.45) / 0.3); // fade mid-lane
        } else if (p.mode === "ghost") {
          alpha = 0.55;
        }
        p.sp.position.x = px;
        (p.sp.material as THREE.SpriteMaterial).opacity = alpha * (p.mode === "inject" ? 0.9 : 0.95);
        if (p.mode === "glitch") {
          (p.sp.material as THREE.SpriteMaterial).color.setHex(Math.random() < 0.5 ? 0xf87171 : 0xfde047);
        }
        if (qualityRef.current === "ultra") {
          const pos = p.trail.geometry.getAttribute("position") as THREE.BufferAttribute;
          pos.setXYZ(0, p.x0, p.y0, 1.5);
          pos.setXYZ(1, px, p.y0, 1.5);
          pos.needsUpdate = true;
          (p.trail.material as THREE.LineBasicMaterial).opacity = 0.25 * alpha;
        } else {
          (p.trail.material as THREE.LineBasicMaterial).opacity = 0;
        }
        if (p.t > (p.mode === "rej" ? 1.6 : 1.02)) {
          scene.remove(p.sp);
          scene.remove(p.trail);
          p.sp.material.dispose();
          p.trail.geometry.dispose();
          (p.trail.material as THREE.Material).dispose();
          packets.splice(i, 1);
        }
      }

      // rings
      for (let i = rings.length - 1; i >= 0; i--) {
        const r = rings[i];
        r.age += dt;
        const s = 1 + r.age * 6;
        r.m.scale.setScalar(s);
        (r.m.material as THREE.MeshBasicMaterial).opacity = Math.max(0, 0.9 - r.age * 1.6);
        if (r.age > 0.6) {
          scene.remove(r.m);
          r.m.geometry.dispose();
          (r.m.material as THREE.Material).dispose();
          rings.splice(i, 1);
        }
      }

      stars.rotation.z = now / 400000;
      renderer.render(scene, camera);
    };
    raf = requestAnimationFrame(loop);

    const onLost = () => setWebglFailed(true);
    renderer.domElement.addEventListener("webglcontextlost", onLost);

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      renderer.domElement.removeEventListener("webglcontextlost", onLost);
      scene.traverse((obj) => {
        const any = obj as THREE.Mesh;
        if (any.geometry) any.geometry.dispose();
        const mat = (any as unknown as { material?: THREE.Material | THREE.Material[] }).material;
        if (Array.isArray(mat)) mat.forEach((m) => m.dispose());
        else if (mat) mat.dispose();
      });
      renderer.dispose();
      if (renderer.domElement.parentElement === host) host.removeChild(renderer.domElement);
    };
  }, []);

  return (
    <div ref={hostRef} style={{ position: "absolute", inset: 0, zIndex: 1 }}>
      {webglFailed && (
        <div style={{ position: "absolute", inset: 0, display: "flex", alignItems: "center", justifyContent: "center", flexDirection: "column", gap: 8, color: "#f87171", fontSize: 12 }}>
          <b>⚠ WEBGL UNAVAILABLE — STATIC FALLBACK</b>
          <span className="dimtext">live packet effects are disabled; all state remains visible in panels</span>
        </div>
      )}
    </div>
  );
}

export function estimateFps(): number {
  return 60;
}
export const _px2scene = px2scene;
