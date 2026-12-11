"""Anomaly detector: sliding-window weighted signal scoring.

Thresholds and weights are PLACEHOLDER operator-configurable values
(provenance "placeholder", shown as such in the UI). Attack intensities in
scenarios are chosen to cross these thresholds for real — the thresholds are
never tuned to make a demo pass (Req 41.6/41.7)."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field


DEFAULT_WEIGHTS = {
    "sig_verify_fail": 3.0,
    "aead_fail": 2.0,
    "replay_reject": 1.0,
    "unexpected_handshake": 3.0,
    "rate_limited": 1.0,
}

DEFAULT_SUSPECT = 5.0
DEFAULT_COMPROMISED = 15.0
WINDOW_S = 10.0


@dataclass
class Detector:
    weights: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    threshold_suspect: float = DEFAULT_SUSPECT
    threshold_compromised: float = DEFAULT_COMPROMISED
    window_s: float = WINDOW_S
    events: deque[tuple[float, str, int]] = field(default_factory=deque)  # (t_sim, signal, frame_id)

    def observe(self, t_sim: float, signal: str, frame_id: int) -> None:
        self.events.append((t_sim, signal, frame_id))
        self._trim(t_sim)

    def _trim(self, t_sim: float) -> None:
        while self.events and self.events[0][0] < t_sim - self.window_s:
            self.events.popleft()

    def score(self, t_sim: float) -> float:
        self._trim(t_sim)
        return sum(self.weights.get(s, 1.0) for _, s, _ in self.events)

    def breakdown(self, t_sim: float) -> list[dict]:
        self._trim(t_sim)
        counts: dict[str, int] = {}
        for _, s, _ in self.events:
            counts[s] = counts.get(s, 0) + 1
        out = []
        for s, c in sorted(counts.items(), key=lambda kv: -kv[1]):
            w = self.weights.get(s, 1.0)
            out.append({"signal": s, "count": c, "weight": w, "contrib": c * w})
        return out

    def offending(self, t_sim: float, size_lookup=None, limit: int = 5) -> list[dict]:
        self._trim(t_sim)
        out = []
        for _, s, fid in list(self.events)[-limit:]:
            size = size_lookup(fid) if size_lookup else 200
            out.append({"frame_id": fid, "reason": s, "size_b": size})
        return out

    def reset(self) -> None:
        self.events.clear()
