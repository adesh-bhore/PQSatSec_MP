"""FastAPI application: REST control plane (Req 2), WebSocket event stream
(Req 3) and the Live-Link Twin satellite channel (novel HIL feature)."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from . import bench as bench_mod
from . import chain as chain_mod
from .bus import EventBus
from .config import load_links, load_profiles, load_scenarios, load_suites
from .director import DemoDirector
from .hil import LinkEmulator, SatelliteAgent
from .sim import SimulationRun

BACKEND_DIR = Path(__file__).resolve().parents[2]
RESULTS_DIR = BACKEND_DIR / "results"
RUNS_DIR = BACKEND_DIR / "runs"

MAX_DOS_PPS = 40.0
COALESCE_PPS = 120.0

app = FastAPI(title="PQ-SatSec Backend", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AppState:
    def __init__(self) -> None:
        self.bus = EventBus(coalesce_threshold_pps=COALESCE_PPS)
        self.suites = load_suites()
        self.profiles = load_profiles()
        self.links = load_links()
        self.scenarios = load_scenarios()
        self.sim: Optional[SimulationRun] = None
        self.director: Optional[DemoDirector] = None
        self.last_run_id: Optional[str] = None
        self.agent: Optional[SatelliteAgent] = None
        self.emulator: Optional[LinkEmulator] = None
        self._run_counter = 0


STATE = AppState()


def _new_run_id() -> str:
    STATE._run_counter += 1
    return f"run-{time.strftime('%Y%m%d-%H%M%S')}-{STATE._run_counter:03d}"


# ------------------------------------------------------------------ REST

@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "ok": True,
        "now": time.time(),
        "run_active": STATE.sim is not None and STATE.sim.running,
        "version": "0.1.0",
    }


@app.post("/api/sim/start")
async def sim_start(payload: dict[str, Any]) -> dict[str, Any]:
    if STATE.sim is not None and STATE.sim.running:
        raise HTTPException(status_code=409, detail="run already active")
    suite = payload.get("suite", "C1")
    profile = payload.get("profile", "B")
    link = payload.get("link", "link_100kbps_leo")
    seed = int(payload.get("seed", 42))
    speed = float(payload.get("speed", 1.0))
    scenario = payload.get("scenario")
    if suite not in STATE.suites:
        raise HTTPException(status_code=422, detail=f"unknown suite {suite}")
    if profile not in STATE.profiles:
        raise HTTPException(status_code=422, detail=f"unknown profile {profile}")
    if link not in STATE.links:
        raise HTTPException(status_code=422, detail=f"unknown link {link}")
    if not (0.25 <= speed <= 8.0):
        raise HTTPException(status_code=422, detail="speed must be 0.25..8.0")

    run_id = _new_run_id()
    sim = SimulationRun(
        bus=STATE.bus, run_id=run_id, seed=seed, suite_id=suite,
        profile_id=profile, link_id=link, speed=speed,
        suites=STATE.suites, profiles=STATE.profiles, links=STATE.links,
        scenario=scenario,
    )
    if STATE.agent is not None:
        sim.hil = True
        sim.hil_agent = STATE.agent.__dict__ if isinstance(STATE.agent, dict) else {
            "label": STATE.agent.label, "telemetry": STATE.agent.telemetry,
            "agent_id": STATE.agent.agent_id,
        }
    STATE.sim = sim
    STATE.last_run_id = run_id
    await sim.start()
    return {"run_id": run_id, "accepted": True}


@app.post("/api/sim/stop")
async def sim_stop() -> dict[str, Any]:
    if STATE.sim is None or not STATE.sim.running:
        raise HTTPException(status_code=409, detail="no active run")
    run_id = STATE.sim.run_id
    if STATE.director:
        STATE.director.abort()
    await STATE.sim.stop("operator")
    return {"run_id": run_id}


@app.get("/api/sim/status")
async def sim_status() -> dict[str, Any]:
    if STATE.sim is None:
        return {"state": "idle", "run_id": None, "fsm_state": "NORMAL"}
    return STATE.sim.status()


@app.post("/api/sim/command")
async def sim_command(payload: dict[str, Any]) -> dict[str, Any]:
    cmd = payload.get("cmd", "")
    if cmd not in ("ENTER_SAFE_MODE", "REQUEST_REKEY", "SWITCH_SUITE"):
        raise HTTPException(status_code=422, detail="cmd must be ENTER_SAFE_MODE|REQUEST_REKEY|SWITCH_SUITE")
    if STATE.sim is None or not STATE.sim.running:
        raise HTTPException(status_code=409, detail="no active run")
    if cmd == "SWITCH_SUITE":
        to = payload.get("suite")
        if not to:
            raise HTTPException(status_code=422, detail="suite required")
        return STATE.sim.switch_suite(to)
    return STATE.sim.command(cmd)


@app.post("/api/attack/{kind}")
async def attack(kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    if STATE.sim is None or not STATE.sim.running:
        raise HTTPException(status_code=409, detail="no active run")
    action = payload.get("action")
    if action not in ("start", "stop"):
        raise HTTPException(status_code=422, detail="action must be start|stop")
    params = payload.get("params") or {}
    if kind == "dos" and params.get("rate_pps") is not None:
        if float(params["rate_pps"]) > MAX_DOS_PPS:
            raise HTTPException(status_code=422, detail=f"rate_pps must be <= {MAX_DOS_PPS}")
    return STATE.sim.attack(kind, action, params)


@app.get("/api/suites")
async def get_suites() -> dict[str, Any]:
    return {"suites": [s.model_dump() for s in STATE.suites.values()]}


@app.get("/api/profiles")
async def get_profiles() -> dict[str, Any]:
    return {"profiles": [p.model_dump(by_alias=True) for p in STATE.profiles.values()]}


@app.get("/api/links")
async def get_links() -> dict[str, Any]:
    return {"links": [l.model_dump() for l in STATE.links.values()]}


@app.get("/api/scenarios")
async def get_scenarios() -> dict[str, Any]:
    return {
        "scenarios": [
            {"name": s.name, "description": s.description, "steps": len(s.steps)}
            for s in STATE.scenarios.values()
        ]
    }


@app.post("/api/scenario/{name}/start")
async def scenario_start(name: str) -> dict[str, Any]:
    if name not in STATE.scenarios:
        raise HTTPException(status_code=404, detail=f"unknown scenario {name}")
    if STATE.sim is None or not STATE.sim.running:
        raise HTTPException(status_code=409, detail="start a run first (POST /api/sim/start)")
    if STATE.director and STATE.director.task and not STATE.director.task.done():
        raise HTTPException(status_code=409, detail="scenario already running")
    sc = STATE.scenarios[name]
    STATE.sim.scenario = name
    STATE.director = DemoDirector(STATE.sim, sc)
    STATE.director.start()
    return {"accepted": True, "scenario": name, "steps": len(sc.steps)}


@app.post("/api/scenario/abort")
async def scenario_abort() -> dict[str, Any]:
    if STATE.director:
        STATE.director.abort()
        return {"accepted": True}
    return {"accepted": False}


@app.post("/api/scenario/hndl")
async def scenario_hndl() -> dict[str, Any]:
    if STATE.sim is None or not STATE.sim.running:
        raise HTTPException(status_code=409, detail="no active run")
    STATE.sim.run_qday()
    return {"accepted": True, "oracle": "modelled_escrow"}


@app.get("/api/runs")
async def get_runs() -> dict[str, Any]:
    runs = []
    if RUNS_DIR.exists():
        for d in sorted(RUNS_DIR.iterdir(), reverse=True):
            f = d / "events.jsonl"
            if f.exists():
                runs.append({
                    "run_id": d.name,
                    "events": sum(1 for _ in f.open(encoding="utf-8")),
                    "bytes": f.stat().st_size,
                })
    return {"runs": runs}


@app.get("/api/runs/{run_id}/events.jsonl")
async def get_run_events(run_id: str) -> PlainTextResponse:
    safe = _safe_run(run_id)
    f = RUNS_DIR / safe / "events.jsonl"
    if not f.exists():
        raise HTTPException(status_code=404, detail="run not found")
    return PlainTextResponse(f.read_text(encoding="utf-8"), media_type="application/x-ndjson")


@app.get("/api/runs/{run_id}/chain.json")
async def get_run_chain(run_id: str) -> dict[str, Any]:
    safe = _safe_run(run_id)
    f = RUNS_DIR / safe / "chain.json"
    if not f.exists():
        raise HTTPException(status_code=404, detail="chain not found")
    out = json.loads(f.read_text(encoding="utf-8"))
    events = [json.loads(l) for l in (RUNS_DIR / safe / "events.jsonl").read_text(encoding="utf-8").splitlines() if l]
    ok, n = chain_mod.verify_chain(events, out["head"])
    out["verified"] = ok
    out["verified_events"] = n
    return out


def _safe_run(run_id: str) -> str:
    if "/" in run_id or "\\" in run_id or ".." in run_id:
        raise HTTPException(status_code=400, detail="invalid run id")
    return run_id


@app.get("/api/results")
async def get_results() -> dict[str, Any]:
    out = []
    if RESULTS_DIR.exists():
        for f in sorted(RESULTS_DIR.glob("*.csv")):
            meta = {}
            mf = RESULTS_DIR / f.name.replace(".csv", ".meta.json")
            if mf.exists():
                meta = json.loads(mf.read_text(encoding="utf-8"))
            out.append({"name": f.name, "rows": sum(1 for _ in f.open(encoding="utf-8")) - 1, "meta": meta})
    return {"results": out, "generate_command": "python -m pqsatsec bench"}


@app.get("/api/results/{name}")
async def get_result(name: str) -> dict[str, Any]:
    if "/" in name or "\\" in name or ".." in name or not name.endswith(".csv"):
        raise HTTPException(status_code=400, detail="invalid result name")
    f = RESULTS_DIR / name
    if not f.exists():
        raise HTTPException(status_code=404, detail="result not found — generate with: python -m pqsatsec bench")
    import csv as csv_mod
    import io
    text = f.read_text(encoding="utf-8")
    rows = list(csv_mod.DictReader(io.StringIO(text)))
    meta = {}
    mf = RESULTS_DIR / name.replace(".csv", ".meta.json")
    if mf.exists():
        meta = json.loads(mf.read_text(encoding="utf-8"))
    return {"name": name, "headers": list(rows[0].keys()) if rows else [], "rows": rows, "meta": meta}


@app.get("/api/conformance")
async def get_conformance() -> JSONResponse:
    f = BACKEND_DIR / "conformance.json"
    if not f.exists():
        return JSONResponse(
            status_code=404,
            content={
                "detail": "conformance.json not generated yet",
                "generate_command": "python -m pqsatsec conformance",
            },
        )
    return JSONResponse(json.loads(f.read_text(encoding="utf-8")))


@app.get("/api/capture/{run_id}")
async def get_capture(run_id: str) -> dict[str, Any]:
    if STATE.sim is None or STATE.sim.run_id != run_id:
        raise HTTPException(status_code=404, detail="capture only available for the active run")
    return {
        "run_id": run_id,
        "note": "preview_hex in events is the first 64 bytes; full frames sealed under session keys (never exported raw)",
        "frames": {
            str(fid): {"size_b": STATE.sim.frame_sizes.get(fid, 0)}
            for fid in list(STATE.sim.captures)[-200:]
        },
    }


@app.post("/api/hil/sos")
async def hil_sos() -> dict[str, Any]:
    if STATE.sim is None or not STATE.sim.running:
        raise HTTPException(status_code=409, detail="no active run")
    return STATE.sim.command("ENTER_SAFE_MODE")


# ------------------------------------------------------------------ WS event stream

@app.websocket("/ws/events")
async def ws_events(ws: WebSocket, run_id: Optional[str] = Query(default=None),
                    since_seq: Optional[int] = Query(default=None)) -> None:
    await ws.accept()
    cq = STATE.bus.subscribe()
    try:
        if since_seq is not None:
            missed = STATE.bus.since(since_seq)
            if missed is None:
                await ws.send_json({"type": "resync_required", "since_seq": since_seq})
            else:
                for env in missed:
                    await ws.send_json(env)
        while True:
            try:
                env = await asyncio.wait_for(cq.queue.get(), timeout=20.0)
                await ws.send_json(env)
            except asyncio.TimeoutError:
                await ws.send_json({"type": "ping", "t": time.time()})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        STATE.bus.unsubscribe(cq)


# ------------------------------------------------------------------ WS satellite link (HIL)

@app.websocket("/ws/satellite-link")
async def ws_satellite(ws: WebSocket) -> None:
    await ws.accept()
    agent: Optional[SatelliteAgent] = None
    try:
        hello = await ws.receive_json()
        if hello.get("type") != "hello":
            await ws.close(code=4001)
            return
        agent = SatelliteAgent(
            agent_id=str(hello.get("agent_id", "sat-1")),
            label=str(hello.get("label", "phone")),
            device=hello.get("device", {}),
        )
        STATE.agent = agent
        link = STATE.links.get("link_100kbps_leo")
        if STATE.sim is not None:
            link = STATE.links.get(STATE.sim.link_id, link)
            STATE.sim.hil = True
            STATE.sim.hil_agent = {
                "label": agent.label,
                "agent_id": agent.agent_id,
                "telemetry": agent.telemetry,
            }
        STATE.emulator = LinkEmulator(link.rate_kbps, link.one_way_delay_ms, link.loss_pct)
        await ws.send_json({
            "type": "welcome",
            "agent_id": agent.agent_id,
            "link": link.model_dump(),
            "role": "SATELLITE NODE",
            "note": "REAL device · REAL sealed frames · EMULATED RF (delay/loss/bw)",
        })

        async def pump_out() -> None:
            while True:
                payload = await agent.queue.get()
                await ws.send_json(payload)

        out_task = asyncio.create_task(pump_out())

        async def pump_relay() -> None:
            """Relay real frames from the sim to the device through the emulator."""
            last_relayed = 0
            while True:
                await asyncio.sleep(0.5)
                if STATE.sim is not None and STATE.sim.running:
                    frames = list(STATE.sim.captures.items())[-3:]
                    for fid, raw in frames:
                        if fid <= last_relayed:
                            continue
                        last_relayed = fid
                        await STATE.emulator.transmit(
                            agent,
                            {"type": "frame", "frame_id": fid, "size_b": len(raw),
                             "preview_hex": raw[:64].hex()},
                            on_loss=lambda: None,
                            rng=STATE.sim.rng,
                        )
                    # measured RTT + emulated stats -> status event
                    STATE.sim.emit("hil", "hil_link_status", {
                        "type": "hil_link_status",
                        "agent_id": agent.agent_id,
                        "connected": True,
                        "rtt_ms": agent.rtt_ms,
                        "emulated_delay_ms": STATE.emulator.delay_s * 1000.0,
                        "loss_pct": STATE.emulator.loss_pct,
                        "bw_kbps": STATE.emulator.bucket.rate_bytes_s * 8 / 1024,
                        "frames_relayed": agent.frames_relayed,
                    })

        relay_task = asyncio.create_task(pump_relay())

        ping_t = time.time()
        while True:
            msg = await ws.receive_json()
            t = msg.get("type")
            if t == "telemetry":
                agent.telemetry.update(msg.get("data", {}))
                if STATE.sim is not None and STATE.sim.hil_agent is not None:
                    STATE.sim.hil_agent["telemetry"] = agent.telemetry
            elif t == "pong":
                agent.rtt_ms = round((time.time() - float(msg.get("t", ping_t))) * 1000, 1)
            elif t == "sos":
                if STATE.sim is not None and STATE.sim.running:
                    STATE.sim.command("ENTER_SAFE_MODE")
            elif t == "ping":
                await ws.send_json({"type": "pong", "t": msg.get("t", time.time())})
            if time.time() - ping_t > 2.0:
                ping_t = time.time()
                await ws.send_json({"type": "ping", "t": ping_t})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        if agent is not None:
            agent.connected = False
            STATE.agent = None
            if STATE.sim is not None:
                STATE.sim.hil = False
                STATE.sim.hil_agent = None
                STATE.sim.emit("hil", "hil_link_status", {
                    "type": "hil_link_status",
                    "agent_id": agent.agent_id,
                    "connected": False,
                    "rtt_ms": agent.rtt_ms,
                    "emulated_delay_ms": 0.0,
                    "loss_pct": 0.0,
                    "bw_kbps": 0.0,
                    "frames_relayed": agent.frames_relayed,
                })
