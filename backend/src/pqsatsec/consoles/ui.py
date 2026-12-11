"""Console UI kit — CCSDS/PUS/COSMOS/Yamcs/F´ idioms (REAL_DEMO_SPEC_v2 §5).
UTC + MET timestamps everywhere; no key material ever printed (fingerprints only).
"""
from __future__ import annotations

import asyncio
import sys
import time
from typing import Any, Awaitable, Callable, Optional

if sys.platform == "win32":  # make ANSI colors work in PowerShell/cmd
    try:
        import colorama
        try:
            colorama.just_fix_windows_console()
        except AttributeError:  # older colorama
            colorama.init()
    except Exception:
        pass

R = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"
RED = "\033[31m"
GRN = "\033[32m"
YEL = "\033[33m"
CYN = "\033[36m"
MAG = "\033[35m"
BRED = "\033[41m"
BGRY = "\033[100m"


def utc() -> str:
    return time.strftime("%H:%M:%S", time.gmtime()) + f".{int(time.time()*1000)%1000:03d}Z"


def line(t0: float) -> str:
    s = int(time.time() - t0)
    return f"{utc()} | MET {s//3600:02d}:{(s % 3600)//60:02d}:{s % 60:02d}"


def rule(ch: str = "=", width: int = 78) -> str:
    return ch * width


def box(title: str, rows: list[str], color: str = CYN) -> str:
    w = max([len(title) + 2] + [len(_plain(r)) + 2 for r in rows] + [30])
    out = [color + "+" + "-" * w + "+" + R]
    out.append(color + "| " + BOLD + title.ljust(w - 2) + R + color + " |" + R)
    out.append(color + "+" + "-" * w + "+" + R)
    for r in rows:
        pad = w - 2 - len(_plain(r))
        out.append(color + "| " + R + r + " " * max(pad, 0) + color + "|" + R)
    out.append(color + "+" + "-" * w + "+" + R)
    return "\n".join(out)


def _plain(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        if s[i] == "\033":
            j = s.find("m", i)
            i = (j + 1) if j != -1 else len(s)
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def kv(pairs: dict[str, Any], key_color: str = DIM) -> str:
    return "  ".join(f"{key_color}{k}{R}={v}" for k, v in pairs.items())


def banner(title: str, rows: list[str], color: str = BRED) -> str:
    """Big attention banner — used for attacks, detector state, recovery phases."""
    def clip(s: str, n: int) -> str:
        return s if len(_plain(s)) <= n else s[:n] + "…"
    title = clip(title, 66)
    rows = [clip(r, 66) for r in rows]
    w = max([len(_plain(title)) + 4] + [len(_plain(r)) + 4 for r in rows] + [52])
    bar = color + "█" * w + R
    out = [bar, color + "██ " + BOLD + title.ljust(w - 5) + R + color + " ██" + R]
    for r in rows:
        pad = w - 5 - len(_plain(r))
        out.append(color + "██ " + R + r + " " * max(pad, 0) + color + " ██" + R)
    out.append(bar)
    return "\n".join(out)


SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


class Ticker:
    """Message-flow animation: one arrow line per frame crossing the wire,
    with a moving packet trail that advances per frame (the animation), and
    honest burst summaries (+N frames)."""

    def __init__(self, t0: float, me: str, peer: str):
        self.t0 = t0
        self.me = me
        self.peer = peer
        self.last = 0.0
        self.pending = 0
        self.total = 0
        self.seq = 0

    def show(self, direction: str, rec: dict) -> None:
        self.total += 1
        self.seq += 1
        now = time.time()
        if now - self.last < 0.12:
            self.pending += 1
            return
        self.last = now
        if self.pending:
            print(f"{line(self.t0)} | {DIM}{'⋯' * 12} +{self.pending} more frames on the wire (busy){R}")
            self.pending = 0
        origin = rec.get("origin", "legit")
        ftype = rec.get("frame_type", "?")
        color = RED if origin == "attacker" else {"HS": MAG, "SOS": YEL}.get(ftype, GRN)
        lane = rec.get("lane", "primary")
        n = rec.get("size_b", 0)
        # moving packet trail — the trail position advances each frame
        p = self.seq % 3
        trail = ["▸▸▸──────", "──▸▸▸────", "──────▸▸▸"][p]
        if direction == "tx":
            src, dst = f"{BOLD}{self.me}{R}", f"{DIM}{self.peer}{R}"
        else:
            src = f"{RED}ATTACKER{R}" if origin == "attacker" else f"{BOLD}{self.peer}{R}"
            dst = f"{DIM}{self.me}{R}"
        head = f"{src} {color}●━{trail}━▶{R}"
        tail = f"{DIM}▸ {dst}{R}"
        print(f"{line(self.t0)} | {head}  {color}{ftype:3}{R} {n:5} B [{lane}] ctr {rec.get('counter', 0)}  {tail}")
        # big frames (handshake / SOS) get the full crossing animation
        if ftype in ("HS", "SOS") or origin == "attacker":
            self.art(direction, ftype, n, color)

    def art(self, direction: str, ftype: str, n: int, color: str) -> None:
        d = f"{self.me} ━━━▶━━━▶━━━ {self.peer}" if direction == "tx" else f"{self.peer} ━━━▶━━━▶━━━ {self.me}"
        print(f"{line(self.t0)} | {color}  ╔{'═'*58}╗{R}")
        print(f"{line(self.t0)} | {color}  ║ {d:56} ║{R}")
        print(f"{line(self.t0)} | {color}  ║ {ftype} · {n} B packet crossing the emulated link{' '*(31-len(str(n)))}║{R}")
        print(f"{line(self.t0)} | {color}  ╚{'═'*58}╝{R}")


class StatusBar:
    """Heartbeat strip — makes each console feel alive with real counters."""

    def __init__(self, t0: float, tag: str):
        self.t0 = t0
        self.tag = tag
        self.spin = 0

    def bar(self, filled: int, total: int = 10, color: str = GRN) -> str:
        f = max(0, min(total, filled))
        return f"{color}{'█'*f}{'░'*(total-f)}{R}"

    def render(self, fields: list[tuple[str, str]], alarm: str = "") -> str:
        self.spin += 1
        s = SPIN[self.spin % len(SPIN)]
        core = " ─ ".join(f"{k} {v}" for k, v in fields)
        al = f" {BRED} ⚠ {alarm} {R}" if alarm else ""
        return (f"{BGRY}[{self.tag}]{R} {CYN}{s}{R} MET "
                f"{int(time.time()-self.t0)//3600:02d}:{(int(time.time()-self.t0)%3600)//60:02d}:"
                f"{int(time.time()-self.t0)%60:02d} ┃ {core}{al}")


async def repl(prompt: str, dispatch: Callable[[str], Optional[Awaitable[None]]],
               t0: float) -> None:
    while True:
        try:
            raw = await asyncio.to_thread(input, prompt)
        except (EOFError, KeyboardInterrupt):
            print()
            return
        cmd = raw.strip()
        if not cmd:
            continue
        if cmd in ("quit", "exit", "q"):
            return
        try:
            res = dispatch(cmd)
            if asyncio.iscoroutine(res):
                await res
        except Exception as e:  # console stays alive
            print(f"{RED}! {type(e).__name__}: {e}{R}")
