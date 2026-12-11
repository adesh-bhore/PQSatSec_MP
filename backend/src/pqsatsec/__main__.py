"""PQ-SatSec CLI: python -m pqsatsec <command>

Commands:
  serve        run the FastAPI backend (REST + WS)
  schema       export the JSON Schema of all event types
  conformance  generate conformance.json (real checks + determinism hash)
  bench        run real micro-benchmarks into backend/results/
  demo-record  record a deterministic run to backend/runs/<id>/events.jsonl
  ops          ops console client (--plain: one line per event)
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(BACKEND_DIR / "src"))


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    uvicorn.run(
        "pqsatsec.api:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info",
    )


def cmd_schema(args: argparse.Namespace) -> None:
    from .events.models import export_schema

    text = export_schema()
    out = BACKEND_DIR / "schema" / "events.schema.json"
    if args.out:
        out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"wrote {out}")


def _determinism_hash(events: list[dict]) -> str:
    h = hashlib.sha256()
    for e in events:
        h.update(json.dumps(
            [e["seq"], e["t_sim"], e["source"], e["type"], e["data"]],
            sort_keys=True, separators=(",", ":"),
        ).encode())
    return h.hexdigest()


def _run_headless(seed: int = 42, seconds: float = 12.0) -> list[dict]:
    """Drive a short deterministic sim without the wall-clock loop."""
    from .bus import EventBus
    from .config import load_links, load_profiles, load_suites
    from .sim import SimulationRun

    bus = EventBus()
    sim = SimulationRun(
        bus=bus, run_id=f"det-{seed}", seed=seed, suite_id="P2",
        profile_id="B", link_id="link_100kbps_leo", speed=1.0,
        suites=load_suites(), profiles=load_profiles(), links=load_links(),
    )
    sim.running = True
    sim._schedule_traffic()
    steps = int(seconds / 0.05)
    for _ in range(steps):
        sim._step(0.05)
    sim.running = False
    return list(sim._events_recorded)


def cmd_conformance(args: argparse.Namespace) -> None:
    from .conformance import write_conformance

    def determinism() -> bool:
        a = _determinism_hash(_run_headless(42, 10.0))
        b = _determinism_hash(_run_headless(42, 10.0))
        return a == b

    out = write_conformance(determinism_fn=determinism)
    s = out["summary"]
    print(f"conformance.json written: pass={s['pass']} fail={s['fail']} "
          f"skipped={s['skipped']} error={s['error']}")
    for ch in out["checks"]:
        mark = {"pass": "✔", "fail": "✘", "skipped": "○", "error": "!"}[ch["status"]]
        print(f"  {mark} {ch['id']:<32} {ch['status']:<8} {ch['standard']}")


def cmd_bench(args: argparse.Namespace) -> None:
    from . import bench

    if args.exp and args.exp != "all":
        fn = bench.ALL.get(args.exp)
        if not fn:
            print(f"unknown experiment {args.exp}; choose from {list(bench.ALL)}")
            return
        print(f"wrote {fn(args.seed)}.csv")
    else:
        for name in bench.run_all(args.seed):
            print(f"wrote {name}.csv")


def cmd_demo_record(args: argparse.Namespace) -> None:
    events = _run_headless(args.seed, args.seconds)
    out_dir = BACKEND_DIR / "runs" / args.run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "events.jsonl").open("w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, sort_keys=True) + "\n")
    from . import chain as chain_mod

    ch = chain_mod.ProofChain()
    for e in events:
        ch.extend(e)
    (out_dir / "chain.json").write_text(json.dumps(ch.checkpoint(), indent=2), encoding="utf-8")
    print(f"recorded {len(events)} events -> {out_dir}/events.jsonl "
          f"(hash {_determinism_hash(events)[:16]})")


def cmd_ops(args: argparse.Namespace) -> None:
    if not args.plain:
        print("The full Textual TUI ships in a later phase; use --plain for now.")
        print("The web Ops Console (Mission Control page) has the complete command set.")
    url = args.server.rstrip("/") + f"/ws/events?since_seq={args.since}"

    async def run() -> None:
        import websockets

        async with websockets.connect(url) as ws:
            async for raw in ws:
                env = json.loads(raw)
                if env.get("type") in ("ping",):
                    continue
                d = env.get("data", {})
                kv = " ".join(f"{k}={v}" for k, v in list(d.items())[1:6])
                print(f"{env.get('t_sim', 0):9.3f} {env.get('source', '?'):<10} "
                      f"{env.get('type', '?'):<22} {kv}", flush=True)

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass


# ------------------------------------------------- v2 three-terminal demo (§5)
def _run_async(coro) -> None:
    import asyncio
    asyncio.run(coro)


def cmd_gs(args: argparse.Namespace) -> None:
    async def go():
        from .config import load_suites
        from .consoles.gs_console import GsConsole
        from .transport import build_udp_transport
        c = GsConsole(build_udp_transport("gs"), args.run_id, load_suites(), args.suite, args.seed)
        await c.run()
    _run_async(go())


def cmd_sat(args: argparse.Namespace) -> None:
    async def go():
        from .config import load_suites
        from .consoles.sat_console import SatConsole
        from .transport import build_udp_transport
        c = SatConsole(build_udp_transport("sat"), args.run_id, load_suites(), args.suite, args.seed)
        await c.run()
    _run_async(go())


def cmd_atk(args: argparse.Namespace) -> None:
    async def go():
        from .config import load_suites
        from .consoles.red_console import RedConsole
        c = RedConsole(args.run_id, load_suites(), args.seed, args.suite)
        await c.run()
    _run_async(go())


def cmd_link(args: argparse.Namespace) -> None:
    import socket
    from .eventhub import RUNS_DIR
    from .transport import LINK_CONTROL
    rest = list(args.rest or [])

    def one_shot(msg: dict) -> dict:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        try:
            s.sendto(json.dumps(msg).encode(), ("127.0.0.1", LINK_CONTROL))
            return json.loads(s.recv(65536))
        except Exception:
            return {"ok": False, "reason": "no reply from link daemon (is it running?)"}
        finally:
            s.close()

    if rest:
        cmd = rest[0]
        if cmd == "set" and len(rest) >= 3:
            resp = one_shot({"cmd": "set", "key": rest[1], "value": float(rest[2])})
        elif cmd == "preset" and len(rest) >= 2:
            resp = one_shot({"cmd": "preset", "name": rest[1]})
        elif cmd == "tap":
            on = rest[1] != "off" if len(rest) > 1 else True
            resp = one_shot({"cmd": "tap", "on": on,
                             "capture": bool(on and (len(rest) < 2 or rest[1] == "capture"))})
        elif cmd == "stats":
            resp = one_shot({"cmd": "stats"})
        else:
            resp = {"ok": False, "reason": "usage: link [set k v | preset name | tap capture|on|off | stats]"}
        print(json.dumps(resp, indent=2))
        return

    async def go():
        from .linkd import run_link
        await run_link(preset_name=args.preset, log_dir=RUNS_DIR / args.run_id)
    _run_async(go())


def cmd_viz(args: argparse.Namespace) -> None:
    from .viz import run_viz
    run_viz(run_id=args.run_id, port=args.port)


def _launcher() -> str:
    """Command that runs this interpreter: `py` on Windows, `python3` elsewhere."""
    return "py" if sys.platform == "win32" else "python3"


def cmd_demo_up(args: argparse.Namespace) -> None:
    import subprocess
    from .eventhub import RUNS_DIR
    d = RUNS_DIR / args.run_id
    d.mkdir(parents=True, exist_ok=True)
    procs = []
    spawn_kw = {"start_new_session": True} if sys.platform != "win32" else {}
    for name, argv in (("link", ["link", "--run-id", args.run_id]),
                       ("viz", ["viz", "--run-id", args.run_id])):
        log = open(d / f"{name}.log", "w")
        procs.append(subprocess.Popen([sys.executable, "-m", "pqsatsec", *argv],
                                      stdout=log, stderr=log, **spawn_kw))
    (d / "pids.txt").write_text(" ".join(str(p.pid) for p in procs))
    print("EMULATED CHANNEL over UDP · read-only viz · starting:")
    for (name, _), p in zip((("link", None), ("viz", None)), procs):
        print(f"  {name}: pid {p.pid} (log runs/{args.run_id}/{name}.log)")
    import time as _time
    url = ""
    for _ in range(20):
        _time.sleep(0.25)
        uf = d / "viz_url.txt"
        if uf.exists():
            url = uf.read_text().strip()
            break
    if not url:
        log = (d / "viz.log").read_text() if (d / "viz.log").exists() else ""
        for ln in log.splitlines():
            if "OPEN THIS EXACT URL" in ln:
                url = ln.split("URL:")[-1].split()[0]
    print()
    print(f"  VIZ PAGE — open this exact URL:  {url or 'http://127.0.0.1:8080'}")
    print("  (If any browser asks for a username/password, that is NOT our page —")
    print("   another program owns that port. Our server prints its real URL above")
    print("   and in runs/<run>/viz_url.txt.)")
    print()
    print("now open three terminals in backend/:")
    for role in ("gs ", "sat", "atk"):
        print(f"  {_launcher()} -m pqsatsec {role} --run-id {args.run_id}")
    print(f"stop with: {_launcher()} -m pqsatsec demo_down --run-id {args.run_id}")


def cmd_demo_down(args: argparse.Namespace) -> None:
    import os
    import signal
    from .eventhub import RUNS_DIR
    pf = RUNS_DIR / args.run_id / "pids.txt"
    if not pf.exists():
        print(f"no pid file at {pf} — start link/viz with: {_launcher()} -m pqsatsec demo_up")
        return
    for tok in pf.read_text().split():
        pid = int(tok)
        try:
            os.kill(pid, signal.SIGTERM)
            print(f"stopped pid {pid}")
        except (OSError, ValueError):
            print(f"pid {pid} was not running")
    pf.unlink(missing_ok=True)


def cmd_plan(args: argparse.Namespace) -> None:
    """Transfer plan from MEASURED handshake/frame sizes x link conditions
    (proof 7.6): plan must change with --rate/--loss."""
    from . import crypto, wirehs
    from .config import load_links, load_suites
    suites = load_suites()
    links = load_links()
    rate_bps = args.rate * 1000.0
    loss = args.loss / 100.0
    if args.preset:
        l = links.get(args.preset)
        if not l:
            print(f"unknown preset {args.preset}")
            return
        rate_bps = l.rate_kbps * 1000.0
        loss = l.loss_pct / 100.0
        print(f"link preset {args.preset}: {l.rate_kbps} kbps · loss {l.loss_pct}% · "
              f"one-way {l.one_way_delay_ms} ms  [EMULATED CHANNEL over UDP]")
    else:
        print(f"link conditions: {args.rate} kbps · loss {args.loss}%  [EMULATED CHANNEL over UDP]")
    exp_tx = 1.0 / max(1.0 - loss, 1e-6)  # expected transmissions per datagram
    mtu = 256 - 7
    rows = []
    for sid, sdef in suites.items():
        m1, st = wirehs.build_m1(sdef, sorted(suites), sid, "session_start")
        st_r = wirehs.accept_m1(sdef, m1, sid, "session_start", sorted(suites))
        m2, ss = wirehs.build_m2(st_r)
        m3 = wirehs.build_m3(wirehs.derive_session_key(ss, "session_start"), m1, m2)
        total = len(m1) + len(m2) + len(m3)
        dgs = sum(-(-len(x) // mtu) for x in (m1, m2, m3))
        t_s = (total + 24 * dgs) * 8 / rate_bps * exp_tx
        rows.append(f"{sid:3} {sdef.kem:24}+{sdef.sig:9}  M1 {len(m1):5} M2 {len(m2):5} M3 {len(m3):3} "
                    f"= {total:5} B · {dgs:3} datagrams · est {t_s:7.2f} s (with retransmits)")
    rows.append("")
    rows.append(f"SOS over backup lane at 1200 bps: 212 B -> {212*8/1200:.1f}s just for transmission —")
    rows.append("the recovery SOS really takes seconds (measured at run time, not this estimate).")
    rows.append("sizes: measured by building the real messages · time: computed from the model above")
    print(ui_box("TRANSFER PLAN (per suite)", rows))


def ui_box(title: str, rows: list[str]) -> str:
    w = max(len(title), max((len(r) for r in rows), default=0)) + 4
    out = ["+" + "-" * w + "+", "| " + title.ljust(w - 2) + " |", "+" + "-" * w + "+"]
    for r in rows:
        out.append("| " + r.ljust(w - 2) + " |")
    out.append("+" + "-" * w + "+")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="pqsatsec")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("serve")
    sp.add_argument("--host", default="0.0.0.0")
    sp.add_argument("--port", type=int, default=8000)
    sp.add_argument("--reload", action="store_true")
    sp.set_defaults(fn=cmd_serve)

    sp = sub.add_parser("schema")
    sp.add_argument("--out")
    sp.set_defaults(fn=cmd_schema)

    sp = sub.add_parser("conformance")
    sp.set_defaults(fn=cmd_conformance)

    sp = sub.add_parser("bench")
    sp.add_argument("--exp", default="all")
    sp.add_argument("--seed", type=int, default=42)
    sp.set_defaults(fn=cmd_bench)

    sp = sub.add_parser("demo-record")
    sp.add_argument("--seed", type=int, default=42)
    sp.add_argument("--seconds", type=float, default=20.0)
    sp.add_argument("--run-id", default="golden_demo")
    sp.set_defaults(fn=cmd_demo_record)

    sp = sub.add_parser("ops")
    sp.add_argument("--server", default="http://127.0.0.1:8000")
    sp.add_argument("--since", type=int, default=-1)
    sp.add_argument("--plain", action="store_true")
    sp.add_argument("--run")
    sp.add_argument("--replay", action="store_true")
    sp.add_argument("--speed", type=float, default=1.0)
    sp.add_argument("--bell", action="store_true")
    sp.set_defaults(fn=cmd_ops)

    # ---- v2: three-terminal real-UDP demo (REAL_DEMO_SPEC_v2 §5)
    for name, fn in (("gs", cmd_gs), ("sat", cmd_sat), ("atk", cmd_atk)):
        sp = sub.add_parser(name)
        sp.add_argument("--run-id", default="demo")
        sp.add_argument("--suite", default="P2")
        sp.add_argument("--seed", type=int, default=7)
        sp.set_defaults(fn=fn)

    sp = sub.add_parser("link")
    sp.add_argument("--run-id", default="demo")
    sp.add_argument("--preset", default=None)
    sp.add_argument("rest", nargs="*")
    sp.set_defaults(fn=cmd_link)

    sp = sub.add_parser("viz")
    sp.add_argument("--run-id", default="demo")
    sp.add_argument("--port", type=int, default=8080)
    sp.set_defaults(fn=cmd_viz)

    sp = sub.add_parser("demo_up")
    sp.add_argument("--run-id", default="demo")
    sp.set_defaults(fn=cmd_demo_up)

    sp = sub.add_parser("demo_down")
    sp.add_argument("--run-id", default="demo")
    sp.set_defaults(fn=cmd_demo_down)

    sp = sub.add_parser("plan")
    sp.add_argument("--rate", type=float, default=100.0, help="kbps")
    sp.add_argument("--loss", type=float, default=0.0, help="percent")
    sp.add_argument("--preset", default=None)
    sp.set_defaults(fn=cmd_plan)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
