"""Five-state security FSM (INV-7 colours in the UI):
NORMAL → SUSPECT → COMPROMISED → SAFE_MODE → REKEY → NORMAL."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

STATES = ("NORMAL", "SUSPECT", "COMPROMISED", "SAFE_MODE", "REKEY")

ALLOWED = {
    "NORMAL": {"SUSPECT", "COMPROMISED", "SAFE_MODE", "REKEY"},
    "SUSPECT": {"NORMAL", "COMPROMISED", "SAFE_MODE"},
    "COMPROMISED": {"SAFE_MODE", "REKEY", "NORMAL"},
    "SAFE_MODE": {"REKEY", "NORMAL", "COMPROMISED"},
    "REKEY": {"NORMAL", "SAFE_MODE"},
}


@dataclass
class Fsm:
    state: str = "NORMAL"
    entered_at: float = 0.0
    listeners: list[Callable[[str, str, str, float], None]] = field(default_factory=list)

    def can(self, to: str) -> bool:
        return to in ALLOWED.get(self.state, set())

    def transition(self, to: str, t_sim: float, reason: str, score: float = 0.0) -> bool:
        if to == self.state:
            return False
        if not self.can(to):
            return False
        prev = self.state
        self.state = to
        self.entered_at = t_sim
        for fn in self.listeners:
            fn(prev, to, reason, score)
        return True

    def time_in_state(self, t_sim: float) -> float:
        return t_sim - self.entered_at
