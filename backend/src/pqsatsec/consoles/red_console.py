"""Attacker RED console — watch the wire, run attacks (REAL_DEMO_SPEC_v2 §5.3)."""
from __future__ import annotations

import time

from ..attacker import Attacker
from ..config import SuiteDef
from . import ui

BANNER = r"""
+==============================================================================+
|  [3] ATTACKER  ·  RED CONSOLE  ·  you see only the wire                      |
|  sizes · timing · lane · silence — effects are INFERENCE only                |
|  EMULATED CHANNEL over UDP · QUANTUM ORACLE: MODELLED                       |
+==============================================================================+
"""

HELP = """commands:
  sniff | cap | observe | entropy
  recovery                     INFERRED recovery state (from wire patterns only)
  replay <frame_id>
  tamper <frame_id> header|body --bit <n>
  forge --downgrade | forge --binding
  flood --pps <n> --seconds <n>
  probe old-session
  oracle escrow | oracle decrypt <frame_id>
  loot | help | quit"""


class RedConsole:
    def __init__(self, run_id: str, suites: dict[str, SuiteDef], seed: int = 7,
                 expected_suite: str = "P2"):
        self.node = Attacker(run_id, suites, seed, expected_suite)
        self.t0 = time.time()
        self.node.logger = self._on_event
        self.ticker = ui.Ticker(self.t0, "RED", "WIRE")
        self.node.wire_hook = self.ticker.show
        self.status_bar = ui.StatusBar(self.t0, "RED")

    def _on_event(self, e: dict) -> None:
        kind = e.get("kind", "")
        if kind == "ATTACK":
            print(ui.banner("ATTACK LAUNCHED", [e.get("msg", "")], ui.RED))
            return
        print(f"{ui.line(self.t0)} | {ui.RED}{kind}{ui.R} {e.get('msg','')}")

    async def run(self) -> None:
        await self.node.start()
        print(ui.RED + BANNER + ui.R)
        print(ui.DIM + HELP + ui.R)
        import asyncio
        asyncio.create_task(self._heartbeat())
        await ui.repl("RED> ", self.dispatch, self.t0)

    async def _heartbeat(self) -> None:
        import asyncio
        while True:
            await asyncio.sleep(5)
            s = self.node.view_sniff()["stats"]
            last = self.node.attack_log[-1]["attack"] if self.node.attack_log else "-"
            fields = [
                ("wire seen", f"{s['datagrams']} dg / {s['bytes']} B"),
                ("captured", f"{len(self.node.caps)} frames"),
                ("attacks", f"{len(self.node.attack_log)} · last: {last}"),
            ]
            print(self.status_bar.render(fields))

    async def dispatch(self, line: str) -> None:
        parts = line.split()
        c = parts[0]
        try:
            if c == "help":
                print(HELP)
            elif c == "sniff":
                s = self.node.view_sniff()
                print(ui.box("SNIFF (passive — nothing sent)", [
                    f"datagrams {s['stats']['datagrams']} · bytes {s['stats']['bytes']}",
                    f"per lane  primary {s['stats']['per_lane']['primary']} · backup {s['stats']['per_lane']['backup']}",
                    ui.DIM + s["note"] + ui.R,
                ], ui.RED))
            elif c == "cap":
                rows = []
                for f in self.node.view_cap(16):
                    rows.append(f"#{f['frame_id']:<4} {f['t']:8.2f}s {f['side']:3} {f['lane']:8} "
                                f"{f['frame_type']:3} {f['size_b']:6}B ctr {f['counter']:<6} "
                                f"sess {f['session_id'][:8]} H {f['entropy_bpb']:.1f}  {f['preview_hex'][:32]}…")
                print(ui.box("CAPTURE (what crossed the wire)", rows or ["nothing yet — run a session"], ui.RED))
            elif c == "entropy":
                rows = [f"#{f['frame_id']:<4} {f['frame_type']:3} {f['size_b']:6}B  entropy {f['entropy_bpb']:.2f} bits/byte"
                        for f in self.node.view_entropy()]
                print(ui.box("SHANNON ENTROPY (real computation over captured bytes)",
                             rows or ["nothing captured"], ui.RED))
            elif c == "observe":
                rows = [f"#{r.get('frame_id','?'):<4} {r.get('t','')} {r.get('inference','')}"
                        for r in self.node.view_observe()]
                print(ui.box("OBSERVE — INFERENCE ONLY (never ground truth)", rows or ["nothing"], ui.YEL))
            elif c == "recovery":
                self.cmd_recovery()
            elif c == "replay":
                r = self.node.attack_replay(int(parts[1]))
                self._brief(r)
            elif c == "tamper":
                where = parts[2] if len(parts) > 2 else "body"
                bit = 0
                if "--bit" in parts:
                    bit = int(parts[parts.index("--bit") + 1])
                r = self.node.attack_tamper(int(parts[1]), where, bit)
                self._brief(r)
            elif c == "forge":
                mode = "downgrade" if "--downgrade" in line else "binding"
                r = self.node.attack_forge(mode)
                self._brief(r)
            elif c == "flood":
                pps = 200
                secs = 6.0
                if "--pps" in parts:
                    pps = int(parts[parts.index("--pps") + 1])
                if "--seconds" in parts:
                    secs = float(parts[parts.index("--seconds") + 1])
                r = self.node.attack_flood(pps, secs)
                self._brief(r)
            elif c == "probe":
                r = self.node.attack_probe(parts[1] if len(parts) > 1 else "old-session")
                self._brief(r)
            elif c == "oracle":
                if len(parts) > 1 and parts[1] == "escrow":
                    r = self.node.attack_oracle_escrow()
                    rows = [f"{comp['component']:12} {comp['escrow']}" for comp in r.get("components", [])]
                    print(ui.box("QUANTUM ORACLE: MODELLED — escrow state (primitives real)",
                                 [f"suite {r.get('suite')} · purpose {r.get('purpose')}", ""] + rows, ui.MAG))
                elif len(parts) > 2 and parts[1] == "decrypt":
                    r = self.node.attack_oracle_decrypt(int(parts[2]))
                    if "error" in r:
                        print(ui.RED + r["error"] + ui.R)
                        return
                    rows = [f"{comp['component']:12} {comp['status']}" for comp in r.get("components", [])]
                    rows += ["", f"outcome: {r.get('outcome')}", f"detail: {r.get('detail')}"]
                    if r.get("plaintext") is not None:
                        rows.append(f"plaintext: {r['plaintext']}")
                    rows.append(f"t {r.get('t_ms')} ms · QUANTUM ORACLE: MODELLED")
                    print(ui.box(f"ORACLE DECRYPT frame #{parts[2]}", rows, ui.MAG))
                else:
                    print("usage: oracle escrow | oracle decrypt <frame_id>")
            elif c == "loot":
                d = self.node.view_loot()
                print(ui.box("LOOT (attacker's whole world)", [
                    f"captured frames {d['captured_frames']} · bytes seen {d['bytes_seen']} · by type {d['by_type']}",
                    f"plaintext: {d['plaintext']}",
                    f"attacks run: {d['attacks_run']}",
                    f"impact (INFERRED): {d['impact']}",
                ], ui.RED))
            else:
                print(f"{ui.RED}unknown command — try: help{ui.R}")
        except (IndexError, ValueError):
            print(f"{ui.RED}bad arguments — try: help{ui.R}")

    def cmd_recovery(self) -> None:
        """What the attacker can INFER about recovery — never ground truth (§4)."""
        caps = self.node.caps
        now = time.time() - self.t0
        recent = [c for c in caps if now - c.get("t", 0) < 30]
        sos = [c for c in recent if c["frame_type"] == "SOS"]
        hs = [c for c in recent if c["frame_type"] == "HS"]
        tm = [c for c in recent if c["frame_type"] == "TM"]
        rows = []
        if sos:
            rows.append(f"low-rate frames on BACKUP lane: {len(sos)}  →  INFERRED: recovery/SOS traffic")
        tm_gaps = [c["t"] for c in tm]
        if len(tm_gaps) >= 2 and tm_gaps[-1] - tm_gaps[-2] > 4:
            rows.append(f"TM cadence gap {tm_gaps[-1]-tm_gaps[-2]:.1f}s  →  INFERRED: telemetry suspended")
        if hs and sos:
            rows.append(f"{len(hs)} HS frame(s) after the gap  →  INFERRED: rekey handshake")
        if not rows:
            rows.append("no recovery pattern visible on the wire right now")
        rows.append("")
        rows.append(f"{ui.DIM}attacker cannot see: detector score, zeroize, FDIR state (§4).")
        rows.append(f"everything above is INFERENCE from sizes/timing/lane only.{ui.R}")
        print(ui.box("RECOVERY — INFERRED FROM THE WIRE ONLY", rows, ui.YEL))

    def _brief(self, r: dict) -> None:
        print(ui.box("ATTACK", [f"{k:12} {v}" for k, v in r.items() if k != "components"], ui.RED))
