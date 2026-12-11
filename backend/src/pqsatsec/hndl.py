"""Harvest-Now-Decrypt-Later (HNDL) engine (Requirement 8).

A passive tap records real sealed frame bytes. ``qday`` applies a MODELLED
quantum adversary ("escrow oracle"): classical key exchange is treated as
broken by the oracle, PQ components are not. The oracle is modelled — no real
quantum computation is performed (labelled in the UI).

Never emits key bytes, shared secrets or private material (Req 8.11).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class HarvestedFrame:
    frame_id: int
    suite: str
    size_b: int
    sealed: bytes
    plaintext_hint: Optional[str]  # only for samples; never keys
    klass: str  # classical | pq | hybrid


@dataclass
class HarvestLog:
    frames: list[HarvestedFrame] = field(default_factory=list)

    def capture(self, f: HarvestedFrame) -> None:
        self.frames.append(f)

    @property
    def bytes_captured(self) -> int:
        return sum(f.size_b for f in self.frames)

    def clear(self) -> None:
        self.frames.clear()


ORACLE_LABEL = "modelled_escrow"


def qday_results(log: HarvestLog, suite_defs: dict) -> list[dict]:
    """One hndl_result payload per suite: C1 decrypted, P2/P3 sealed, H1 hybrid."""
    results = []
    for sid, sdef in suite_defs.items():
        components = []
        for comp in sdef.components:
            if comp.get("role") != "kem":
                components.append(
                    {"name": comp["name"], "role": comp.get("role", "sig"), "broken_by_oracle": False}
                )
            else:
                broken = comp["name"] in ("X25519",)
                components.append(
                    {"name": comp["name"], "role": "kem", "broken_by_oracle": broken}
                )
        if sdef.klass == "classical":
            outcome = "decrypted"
            samples = []
            for f in log.frames:
                if f.plaintext_hint and len(samples) < 3:
                    samples.append(f.plaintext_hint[:120])
            decrypted = len(log.frames)
        elif sdef.klass == "hybrid":
            # hybrid stays secure if either component holds (Req 32.9)
            outcome = "sealed"
            samples = []
            decrypted = 0
        else:
            outcome = "sealed"
            samples = []
            decrypted = 0
        results.append(
            {
                "type": "hndl_result",
                "suite": sid,
                "oracle": ORACLE_LABEL,
                "frames_captured": len(log.frames),
                "bytes_captured": log.bytes_captured,
                "frames_decrypted": decrypted,
                "components": components,
                "outcome": outcome,
                "plaintext_samples": samples,
            }
        )
    return results
