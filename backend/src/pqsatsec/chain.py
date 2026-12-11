"""ProofChain — tamper-evident mission recorder (novel feature).

Every emitted event is hash-chained:
    H_n = SHA256( H_{n-1} || canonical_json(event) )
so any post-hoc edit of the recorded event log breaks the chain. The export
(``.chain.json``) plus ``verify_chain`` give demo evidence that the mission
record is exactly what the system produced."""
from __future__ import annotations

import hashlib
import json
from typing import Any

GENESIS = "0" * 64


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class ProofChain:
    def __init__(self) -> None:
        self.head = GENESIS
        self.count = 0

    def extend(self, event: dict[str, Any]) -> str:
        payload = canonical_json(event)
        self.head = hashlib.sha256(bytes.fromhex(self.head) + payload).hexdigest()
        self.count += 1
        return self.head

    def checkpoint(self) -> dict[str, Any]:
        return {"count": self.count, "head": self.head, "algo": "sha256"}


def verify_chain(events: list[dict[str, Any]], head: str) -> tuple[bool, int]:
    """Recompute the chain over a recorded list; returns (ok, verified_count)."""
    h = GENESIS
    for ev in events:
        h = hashlib.sha256(bytes.fromhex(h) + canonical_json(ev)).hexdigest()
    return h == head, len(events)
