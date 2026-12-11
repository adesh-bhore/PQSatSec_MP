"""Satellite OBC console — flatsat/EGSE debug port (REAL_DEMO_SPEC_v2 §5.2)."""
from __future__ import annotations

import time

from ..config import SuiteDef
from ..satnode import RECOVERY_PHASES, SatNode
from ..transport import Transport
from . import ui

BANNER = r"""
+==============================================================================+
|  [2] SATELLITE OBC  ·  flatsat / EGSE debug port  ·  PQSAT-1                 |
|  label: flight-software event log · housekeeping · FDIR · key state          |
|  EMULATED CHANNEL over UDP · detector weights/thresholds: placeholder        |
+==============================================================================+
"""

HELP = """commands:
  obc status | obc hk <eps|obc|sec> | obc selftest [--break <id>]
  obc fault inject <cpu_spike|battery_drain>
  fdir status                  live detector score + signal table
  recovery                     the 8-phase recovery stage (the main show)
  sec status                   key state — fingerprints only
  evs
  help | quit"""


class SatConsole:
    def __init__(self, transport: Transport, run_id: str, suites: dict[str, SuiteDef],
                 suite_id: str = "P2", seed: int = 7):
        self.node = SatNode(transport, run_id, suites, suite_id, seed)
        self.t0 = time.time()
        self.node.logger = self._on_event
        self.ticker = ui.Ticker(self.t0, "OBC", "GS")
        self.node.wire_hook = self.ticker.show
        self.node.recovery_hook = self._on_recovery
        self.status_bar = ui.StatusBar(self.t0, "OBC")

    # ------------------------------------------------------------ event render
    def _on_event(self, e: dict) -> None:
        sev = e.get("sev", "INFO")
        color = {"INFO": ui.DIM, "WARN": ui.YEL, "CRIT": ui.RED, "ERROR": ui.RED}.get(sev, "")
        bar = f"{ui.BRED} CRIT {ui.R}" if sev == "CRIT" else ""
        print(f"{bar}{ui.line(self.t0)} | {e.get('id','')} {e.get('subsys',''):4} "
              f"{color}{sev:4}{ui.R} {e.get('msg','')}")

    def _on_recovery(self, p: dict) -> None:
        kind = p.get("kind")
        if kind == "fsm":
            col = ui.YEL if p["to"] == "SUSPECT" else ui.BRED
            print(ui.banner(f"DETECTOR → {p['to']}", [
                f"score {p['score']:.0f} ≥ threshold {p['threshold']:.0f}",
                f"weights/thresholds provenance: placeholder",
            ], col))
        elif kind == "trigger":
            sigs = ", ".join(f"{s['signal']}×{s['count']}" for s in p.get("signals", []))
            print(ui.banner("AUTONOMOUS RECOVERY TRIGGERED", [
                f"cause: {p['trigger']} — detector score {p['score']:.0f} ≥ {p['threshold']:.0f}",
                f"attack signals in window: {sigs or '(none listed)'}",
                f"what happens now: alert → isolate → zeroize → SOS → ACK → rekey → proof",
            ], ui.BRED))
        elif kind == "phase":
            n, name = p["n"], p["name"]
            col = ui.BGRY if p.get("ok") is None else (ui.GRN if p.get("ok") else ui.RED)
            secs = f" · {p['seconds']} s" if p.get("seconds") else ""
            print(ui.banner(f"RECOVERY {n}/8 · {name}", [p.get("text", "") + secs], col))
        elif kind == "done":
            s = p.get("summary", {})
            d = s.get("durations_s", {})
            print(ui.banner("RECOVERY COMPLETE", [
                f"total {d.get('total')} s measured · SOS {s.get('sos_attempts')} attempts "
                f"({s.get('bytes', {}).get('sos')} B) · rekey {s.get('bytes', {}).get('rekey')} B",
                f"energy: n/a · timings: measured on this host",
            ], ui.GRN))

    # ------------------------------------------------------------ REPL
    async def run(self) -> None:
        await self.node.start()
        print(ui.CYN + BANNER + ui.R)
        print(ui.DIM + HELP + ui.R)
        import asyncio
        asyncio.create_task(self._heartbeat())
        await ui.repl("OBC> ", self.dispatch, self.t0)

    async def _heartbeat(self) -> None:
        import asyncio
        while True:
            await asyncio.sleep(5)
            s = self.node.status()
            thr = 15
            score = s["score"]
            fields = [
                ("wire  TX", f"{s['frames_tx']}", ),
                ("RX", f"{s['frames_rx']}"),
                ("rejects", f"{s['rejects']}" if s["rejects"] else "-"),
                ("score", self.status_bar.bar(int(score / thr * 10), color=(
                    ui.RED if score >= 15 else ui.YEL if score >= 5 else ui.GRN))
                 + f" {score}/{thr}"),
                ("mode", f"{s['mode']}" + (f" · {s['lane']}" if s['lane'] == "backup" else "")),
            ]
            print(self.status_bar.render(fields))

    async def dispatch(self, line: str) -> None:
        parts = line.split()
        c = parts[0]
        if c == "help":
            print(HELP)
        elif c == "obc":
            await self.cmd_obc(parts[1:])
        elif c == "fdir":
            self.cmd_fdir()
        elif c == "recovery":
            self.cmd_recovery()
        elif c == "sec":
            self.cmd_sec()
        elif c == "evs":
            self.cmd_evs(parts[1:])
        else:
            print(f"{ui.RED}unknown command — try: help{ui.R}")

    # ------------------------------------------------------------ views
    async def cmd_obc(self, parts: list[str]) -> None:
        if not parts or parts[0] == "status":
            s = self.node.status()
            print(ui.box("OBC STATUS (real values)", [
                f"mode        {s['mode']} · uptime {s['uptime']} · suite {s['suite']}",
                f"session     {s['session']} · keys {s['keys']}",
                f"counters    tx {s['tx']} · rx-highest {s['rx']}",
                f"lane        {s['lane']}" + (" · TM SUSPENDED" if s['tm_suspended'] else ""),
                f"frames      tx {s['frames_tx']} · rx {s['frames_rx']} · rejects {s['rejects'] or '{}'}",
                f"detector    score {s['score']} (placeholder weights/thresholds)",
            ]))
        elif parts[0] == "hk":
            which = parts[1] if len(parts) > 1 else "eps"
            d = self.node.hk(which)
            print(ui.box(f"HOUSEKEEPING · {which.upper()} (sensor model: placeholder)",
                         [f"{k:12} {v}" for k, v in d.items()], ui.CYN))
        elif parts[0] == "selftest":
            break_id = None
            if "--break" in parts:
                break_id = parts[parts.index("--break") + 1]
            rows = self.node.selftest(break_check=break_id)
            out = []
            for r in rows:
                mark = f"{ui.GRN}PASS{ui.R}" if r["pass"] else f"{ui.RED}FAIL{ui.R}"
                out.append(f"{r['id']:22} {mark}  expected {r['expected']} got {r['actual']}")
            fails = sum(1 for r in rows if not r["pass"])
            print(ui.box(f"BUILT-IN SELF TEST ({len(rows)-fails}/{len(rows)} PASS"
                         + (f" · deliberate break: {break_id}" if break_id else "") + ")",
                         out, ui.GRN if fails == 0 else ui.RED))
        elif parts[0] == "fault" and len(parts) > 2:
            self.node.fault_inject(parts[2], 20.0)
            print(f"{ui.YEL}EGSE fault injection armed: {parts[2]} (20s){ui.R}")
        else:
            print("usage: obc status | obc hk <eps|obc|sec> | obc selftest [--break id] | obc fault inject <name>")

    def cmd_fdir(self) -> None:
        s = self.node.fdir_status()
        score, thr = s["score"], s["thresholds"]["compromised"]
        bar_len = 20
        filled = min(bar_len, int(score / max(thr, 1) * bar_len))
        bar = "█" * filled + "░" * (bar_len - filled)
        rows = [f"mode {s['mode']} · window {s['window_s']}s",
                f"score  [{ui.RED if score >= thr else ui.YEL}{bar}{ui.R}]  {score} / {thr} (compromised)",
                f"thresholds: suspect ≥ {s['thresholds']['suspect']} · compromised ≥ {thr}",
                f"{ui.DIM}{s['note']}{ui.R}", ""]
        for sig in s["signals"]:
            rows.append(f"{sig['signal']:22} ×{sig['count']:<4} w={sig['weight']} → contrib {sig['contrib']}")
        if not s["signals"]:
            rows.append("(no signals in window)")
        rows.append("")
        rows.append(f"{ui.DIM}chain: every named rejection adds a signal → score crosses "
                    f"{s['thresholds']['suspect']} = SUSPECT → crosses {thr} = RECOVERY{ui.R}")
        print(ui.box("FDIR DETECTOR (on-board — ground cannot see this directly)", rows, ui.RED))

    def cmd_recovery(self) -> None:
        s = self.node.recovery_status()
        rows = []
        if s["trigger"]:
            t = s["trigger"]
            sigs = ", ".join(f"{x['signal']}×{x['count']}" for x in t.get("signals", []))
            rows.append(f"TRIGGERED BY: {t['trigger']} — score {t['score']} ≥ {t['threshold']}  [{sigs}]")
            rows.append("")
        for p in s["phases"]:
            mark = {"DONE": f"{ui.GRN}✓ DONE{ui.R}", "ACTIVE": f"{ui.YEL}▶ ACTIVE{ui.R}"}.get(
                p["status"], f"{ui.DIM}· pending{ui.R}")
            secs = f"{p['seconds']} s" if p["seconds"] is not None else ""
            rows.append(f"{p['n']}/8  {p['name']:8}  {mark:22} {secs:>7}  {ui.DIM}{p['text']}{ui.R}")
        if s["summary"]:
            d = s["summary"]["durations_s"]
            rows.append("")
            rows.append(f"summary: detect {d.get('detect')} · isolate {d.get('isolate')} · "
                        f"zeroize {d.get('zeroize')} · sos {d.get('sos')} · rekey {d.get('rekey')} "
                        f"· total {d.get('total')} s")
        rows.append(f"{ui.DIM}{s['note']}{ui.R}")
        state = s["state"]
        col = ui.RED if s["recovering"] else ui.GRN
        print(ui.box(f"RECOVERY STAGE (§6) — state {state}", rows, col))

    def cmd_sec(self) -> None:
        s = self.node.sec_status()
        print(ui.box("KEY STATE (fingerprints only — key material never printed)", [
            f"session id    {s['session_id']}",
            f"suite         {s['suite']} · expected {s['expected_suite']}",
            f"keys          {s['keys_state']}",
            f"nonce tx      {s['nonce_tx']} · rx-highest {s['nonce_rx_high']}",
            f"key fp        {s['key_fp'] or '(none)'}",
        ], ui.MAG))

    def cmd_evs(self, parts: list[str]) -> None:
        n = int(parts[0]) if parts and parts[0].isdigit() else 12
        for e in self.node.events[-n:]:
            print(f"{e['utc']} | MET {e['met']} | {e['id']:6} {e['subsys']:4} {e['sev']:4} {e['msg']}")
