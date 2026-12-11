"""Ground MCC console — flight ops (REAL_DEMO_SPEC_v2 §5.1)."""
from __future__ import annotations

import asyncio
import time

from ..config import SuiteDef, load_links
from ..gsnode import GsNode
from ..transport import Transport
from . import ui

BANNER = r"""
+==============================================================================+
|  [1] MISSION CONTROL  ·  GROUND SEGMENT  ·  PQSAT-1                          |
|  pass: {sat}  ·  AOS {aos}  ·  LOS {los}  ·  max el {el}      |
|  link: primary S-band · backup UHF · EMULATED CHANNEL over UDP               |
+==============================================================================+
"""

HELP = """commands:
  status | pass status | plan show
  tc list | tc send <cmd>            e.g. tc send NOOP / SAFE_MODE_ENTER / REKEY
  tm show | tm alarm
  recovery                           ground-side recovery stage (SOS/ACK/rekey)
  sec status
  sec session start [--suite ID]     start secure session (writes transcripts)
  sec suite switch <ID>              SUITE_SWITCH tc + rekey
  trace <run_id>                     replay recovery events from the event log
  help | quit"""


class GsConsole:
    def __init__(self, transport: Transport, run_id: str, suites: dict[str, SuiteDef],
                 suite_id: str = "P2", seed: int = 7):
        self.node = GsNode(transport, run_id, suites, suite_id, seed)
        self.run_id = run_id
        self.suites = suites
        self.t0 = time.time()
        self.node.logger = self._on_event
        self.ticker = ui.Ticker(self.t0, "GS", "SAT")
        self.node.wire_hook = self.ticker.show
        self.status_bar = ui.StatusBar(self.t0, "MCC")

    def _on_event(self, e: dict) -> None:
        kind = e.get("kind", "")
        tag = {"TM": ui.CYN, "TC": ui.GRN, "SEC": ui.MAG,
               "REJECT": ui.RED, "INFO": ui.DIM}.get(kind, "")
        if kind == "ALARM":
            col = ui.BRED if ("CRIT" in e.get("msg", "") or "RED" in e.get("msg", "")
                              or "SOS" in e.get("msg", "")) else ui.YEL
            print(ui.banner("GROUND ALARM", [e.get("msg", "")], col))
            return
        print(f"{ui.line(self.t0)} | {tag}{kind}{ui.R} {e.get('msg','')}")

    async def run(self) -> None:
        await self.node.start()
        p = self.node.pass_info
        print(ui.CYN + BANNER.format(sat=p["sat"], aos=p["aos"], los=p["los"], el=p["elev_max"]) + ui.R)
        print(ui.DIM + HELP + ui.R)
        import asyncio
        asyncio.create_task(self._heartbeat())
        await ui.repl("MCC> ", self.dispatch, self.t0)

    async def _heartbeat(self) -> None:
        import asyncio
        while True:
            await asyncio.sleep(5)
            s = self.node.status()
            # link quality from real observations: telemetry freshness + alarms
            age = s["last_tm_s"]
            if age is None:
                qual, col = 0, ui.DIM
            elif age < 5:
                qual, col = 10, ui.GRN
            elif age < 8:
                qual, col = 6, ui.YEL
            else:
                qual, col = 2, ui.RED
            fields = [
                ("TM", f"{s['tm_count']} pkts" + (f" · {age}s ago" if age is not None else "")),
                ("link", self.status_bar.bar(qual, color=col) + (" nominal" if qual == 10 else
                                                                 " DISTURBED" if qual <= 2 else " shaky")),
                ("cmds", f"{s['cmd_exec']}/{s['cmd_total']} exec"),
                ("session", s["keys"]),
            ]
            print(self.status_bar.render(fields, alarm=s["alarm"] if s["alarm"] and "LOST" in str(s["alarm"]) else ""))

    async def dispatch(self, line: str) -> None:
        parts = line.split()
        c = parts[0]
        if c == "help":
            print(HELP)
        elif c == "status":
            self.show_status()
        elif c == "pass" and len(parts) > 1:
            self.show_pass()
        elif c == "plan":
            self.show_plan()
        elif c == "tc":
            await self.cmd_tc(parts[1:])
        elif c == "tm":
            self.cmd_tm(parts[1:])
        elif c == "recovery":
            self.cmd_recovery()
        elif c == "sec":
            await self.cmd_sec(parts[1:])
        elif c == "trace":
            self.cmd_trace(parts[1:])
        else:
            print(f"{ui.RED}unknown command — try: help{ui.R}")

    # ---------------------------------------------------------------- views
    def show_status(self) -> None:
        s = self.node.status()
        print(ui.box("GROUND STATUS (real values)", [
            f"pass        {s['pass']['pass_state']} {s['pass']['sat']} · AOS {s['pass']['aos']} · LOS {s['pass']['los']}",
            f"commands    total {s['cmd_total']} · exec {s['cmd_exec']}",
            f"telemetry   {s['tm_count']} packets" + (f" · last {s['last_tm_s']}s ago" if s['last_tm_s'] is not None else ""),
            f"alarm       {s['alarm'] or 'none'}",
            f"session     {s['session']} · keys {s['keys']} · suite {s['suite']}",
            f"links       primary configured · backup configured 1.2 kbps",
        ]))

    def show_pass(self) -> None:
        p = self.node.pass_info
        print(ui.box("PASS", [f"{k:10} {v}" for k, v in p.items()]))

    def show_plan(self) -> None:
        links = load_links()
        rows = []
        for name, l in list(links.items())[:6]:
            rows.append(f"{name:24} one-way {l.one_way_delay_ms:5.1f} ms · loss {l.loss_pct:5.2f}% · "
                        f"rate {l.rate_kbps:6.1f} kbps  [EMULATED CHANNEL over UDP]")
        rows.append("")
        rows.append("SOS over backup lane: 1.2 kbps — the recovery SOS really takes seconds.")
        rows.append("Handshake/frame sizes printed by `sec status` are measured on this machine.")
        print(ui.box("LINK PLAN", rows))

    def cmd_tm(self, parts: list[str]) -> None:
        if parts and parts[0] == "alarm":
            print(f"alarm: {self.node.alarm or 'none'}")
            return
        t = self.node.telemetry_view()
        if not t:
            print(ui.DIM + "no telemetry fields yet (start a session to receive TM)" + ui.R)
            return
        print(ui.box("TELEMETRY (latest packet fields)", [f"{k:8} {v}" for k, v in t.items()], ui.CYN))

    def cmd_recovery(self) -> None:
        s = self.node.recovery_status()
        rows = []
        for p in s["phases"]:
            mark = {"DONE": f"{ui.GRN}✓ DONE{ui.R}", "hidden": f"{ui.DIM}⊘ hidden (§4){ui.R}"}.get(
                p["status"], f"{ui.DIM}· pending{ui.R}")
            secs = f"{p['seconds']} s" if p["seconds"] is not None else ""
            rows.append(f"{p['n']}/8  {p['name']:8}  {mark:22} {secs:>7}  {ui.DIM}{p['text']}{ui.R}")
        rows.append("")
        rows.append(f"alarm: {s['alarm'] or 'none'}")
        rows.append(f"{ui.DIM}{s['note']}{ui.R}")
        rows.append(f"{ui.DIM}full on-board timeline: trace {self.run_id}{ui.R}")
        col = ui.RED if s["tm_lost"] else ui.GRN
        print(ui.box("RECOVERY STAGE (§6) — ground view", rows, col))

    async def cmd_tc(self, parts: list[str]) -> None:
        if not parts or parts[0] == "list":
            rows = [f"{v['cmd_id']:6} {v['cmd']:22} {v['result']:10} "
                    f"sent {v['t_sent']:.2f} acc {v['t_accepted']:.2f} exec {v['t_executed']:.2f}"
                    for v in self.node.tc_table()]
            print(ui.box("TELECOMMAND VERIFICATION (PUS stages)", rows or ["none yet"], ui.GRN))
            return
        if parts[0] == "send":
            cmd = " ".join(parts[1:])
            if not cmd:
                print("usage: tc send <cmd>")
                return
            v = await self.node.tc_send(cmd)
            await asyncio.sleep(0.6)
            print(f"{ui.GRN}{v.cmd_id} {v.cmd} → {v.result}{ui.R}")

    async def cmd_sec(self, parts: list[str]) -> None:
        if not parts:
            print("usage: sec status | sec session start [--suite ID] | sec suite switch <ID>")
            return
        if parts[0] == "status":
            s = self.node.sec_status()
            hs = s.get("handshake_sizes", {})
            print(ui.box("SECURITY SESSION", [
                f"session id    {s['session_id']}",
                f"suite         {s['suite']} · offered {','.join(s['offered'])}",
                f"keys          {s['keys_state']}  (key material never printed)",
                f"handshake     M1 {hs.get('m1_b', 0)} B · M2 {hs.get('m2_b', 0)} B · M3 {hs.get('m3_b', 0)} B (message sizes)",
                f"transcript fp {s['transcript_fp'] or '(none yet)'}  <- must match the satellite's",
                f"EMULATED CHANNEL over UDP · timings measured on this host",
            ], ui.MAG))
        elif parts[0] == "session" and len(parts) > 1 and parts[1] == "start":
            suite = self.node.suite_id
            if "--suite" in parts:
                suite = parts[parts.index("--suite") + 1]
            info = await self.node.session_start(suite)
            print(ui.banner("SECURE SESSION ESTABLISHING", [
                f"sec session start --suite {info['suite']}",
                f"M1 {info['m1_b']} B sent · offered {','.join(info['offered'])}",
                f"watch: M1 → M2 → M3 ladder · matching transcript fp on both screens",
            ], ui.MAG))
        elif parts[0] == "suite" and len(parts) > 2:
            info = await self.node.suite_switch(parts[2])
            print(f"{ui.MAG}suite switch → {info['suite']} (M1 {info['m1_b']} B sent){ui.R}")
        else:
            print("usage: sec status | sec session start [--suite ID] | sec suite switch <ID>")

    def cmd_trace(self, parts: list[str]) -> None:
        if not parts:
            print("usage: trace <run_id> [session_id]")
            return
        events = self.node.trace(parts[0], parts[1] if len(parts) > 1 else "")
        if not events:
            print(ui.DIM + "no recovery events found" + ui.R)
            return
        rows = []
        for e in events[:30]:
            ts = e.get("t_wall", "")
            rows.append(f"{ts} {e.get('event_type','')}: {str(e.get('payload',''))[:56]}")
        print(ui.box(f"TRACE {parts[0]} (from runs/{parts[0]}/events.jsonl)", rows, ui.YEL))
