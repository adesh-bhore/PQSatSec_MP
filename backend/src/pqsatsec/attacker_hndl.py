"""Hardware-noise-data-loot oracle (REAL_DEMO_SPEC_v2 §7.5, proof 7.5).

`atk oracle escrow` / `atk oracle decrypt <frame_id>`: the attacker captured the
real handshake bytes and holds ESCROWED CLASSICAL KEYS. ONE code path runs for
every suite: for each KEM component of the captured M1/M2 the oracle asks its
escrow store for a key; a recovered component yields the REAL shared secret via
the real primitive; an unrecoverable component yields nothing. The candidate
session keys are built with the same ⨁(ss‖ss) + HKDF the honest sides use, and
each candidate is tried against the real AEAD — a wrong key fails with a REAL
tag mismatch. The code NEVER branches on suite id: C1 decrypts only because all
of its components are classical and escrowed; P2/H1 fail because ML-KEM keys are
not escrowable. Output is tagged MODELLED where it models an oracle.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from . import crypto, wire, wirehs
from .config import SuiteDef


@dataclass
class OracleResult:
    frame_id: int
    outcome: str
    detail: str
    plaintext: Optional[str] = None
    per_component: list[dict] = field(default_factory=list)
    provenance: dict = field(default_factory=lambda: {"oracle": "MODELLED",
                                                      "crypto": "real"})
    t_ms: float = 0.0


class EscrowOracle:
    """One escrow store, one derive path, one decrypt path — all suites."""

    def __init__(self, seed: int = 7):
        self.seed = seed
        self.escrow: dict[str, Any] = {}      # component -> private key (classical only)
        self.captured: dict[str, bytes] = {}  # "m1"/"m2"/"m3" -> wire bodies
        self.captured_suite: Optional[SuiteDef] = None
        self.purpose: str = ""
        self._load_escrow()

    def _load_escrow(self) -> None:
        """Escrow = classical keys a real adversary could obtain (weak/legacy
        key material). PQ private keys are NOT in escrow — that is the point."""
        self.escrow["X25519"] = crypto._load("x25519")   # classical ECDH key

    # ------------------------------------------------------------ capture
    def capture_handshake(self, frames: list[tuple[bytes, str]], suites: dict[str, SuiteDef]) -> dict:
        """frames: [(frame_raw, label_guess), ...] in wire order. Generic parse."""
        got: dict[str, bytes] = {}
        for raw, _guess in frames:
            try:
                hdr = wire.unpack_header(raw)
            except ValueError:
                continue
            body = raw[wire.HEADER_SIZE:]
            if hdr.frame_type != "HS":
                continue
            if "m1" not in got:
                try:
                    sdef, selected, purpose, ctx, _mac = wirehs.parse_m1(body, suites)
                except ValueError:
                    continue
                got["m1"] = body
                self.captured_suite = sdef
                self.purpose = purpose
                self.selected = selected
            elif "m2" not in got:
                got["m2"] = body
            elif "m3" not in got:
                got["m3"] = body
        self.captured.update(got)
        return {"captured": sorted(got), "suite": self.captured_suite.id if self.captured_suite else None,
                "purpose": self.purpose, "selected": getattr(self, "selected", "")}

    # ------------------------------------------------------------ one code path
    def component_secrets(self) -> list[dict]:
        """For every KEM component in the captured suite: recover via escrow or
        NOT. No suite-id branch anywhere — only 'does the escrow hold a key?'."""
        out = []
        if not self.captured_suite or "m1" not in self.captured or "m2" not in self.captured:
            return out
        parts = crypto.SuiteCrypto(self.captured_suite.id, self.captured_suite.kem,
                                   self.captured_suite.sig, self.captured_suite.klass)._kem_parts()
        offers = wirehs.split_offers(self.captured_suite, self.captured["m1"])
        cts, _sig = wirehs.split_m2(self.captured_suite, self.captured["m2"])
        for which, offer, ct in zip(parts, offers, cts):
            key = self.escrow.get(which)
            rec = {"component": which, "escrow_key": key is not None, "ss": None}
            if key is not None:
                t0 = time.perf_counter_ns()
                # real primitive: recompute the shared secret the responder made
                ss = key.exchange(X25519PublicKey.from_public_bytes(offer))
                rec["ss"] = ss
                rec["recover_ms"] = round((time.perf_counter_ns() - t0) / 1e6, 3)
            out.append(rec)
        return out

    def candidate_keys(self) -> list[dict]:
        comps = self.component_secrets()
        if not comps:
            return []
        material = []
        all_recovered = all(c["ss"] is not None for c in comps)
        for c in comps:
            s = c["ss"] or b""   # unrecoverable component contributes nothing
            material.append(s + s)
        ikm = b"".join(material)
        key = crypto.hkdf_label(ikm, "session/" + self.purpose)
        return [{"key": key, "components": comps, "complete": all_recovered}]

    # ------------------------------------------------------------ decrypt
    def decrypt_frame(self, frame_id: int, raw: bytes) -> OracleResult:
        t0 = time.perf_counter_ns()
        try:
            hdr = wire.unpack_header(raw)
        except ValueError:
            return OracleResult(frame_id, "cannot attempt: not a valid frame",
                                "frame header unparseable")
        if not self.captured:
            return OracleResult(frame_id, "cannot attempt: handshake not captured",
                                "capture the handshake first (run a session)")
        body = raw[wire.HEADER_SIZE:]
        cands = self.candidate_keys()
        if not cands:
            return OracleResult(frame_id, "cannot attempt: handshake not captured",
                                "no complete handshake captured")
        per = self.component_secrets()
        lines = []
        for c in per:
            if c["ss"] is not None:
                lines.append({"component": c["component"], "status": "recovered (escrow)",
                              "ms": c.get("recover_ms")})
            else:
                lines.append({"component": c["component"], "status": "NOT recoverable (no escrow key)"})
        for cand in cands:
            cipher = crypto.FrameCipher(cand["key"])
            pt = cipher.open("up" if hdr.frame_type == "TC" else "down",
                             hdr.counter, raw[:wire.HEADER_SIZE], body)
            if pt is not None:
                return OracleResult(
                    frame_id, "DECRYPTED",
                    f"real AEAD open succeeded under escrow-derived key "
                    f"({'complete' if cand['complete'] else 'partial'} secret)",
                    plaintext=(pt.decode(errors="replace") if all(
                        32 <= b < 127 or b in (10, 13) for b in pt) else pt.hex()),
                    per_component=lines, t_ms=(time.perf_counter_ns() - t0) / 1e6,
                )
        return OracleResult(
            frame_id, "AES-GCM tag mismatch",
            "real AEAD verification failed under every escrow-derived candidate key "
            "(PQ component(s) not in escrow — derived key is wrong)",
            per_component=lines, t_ms=(time.perf_counter_ns() - t0) / 1e6,
        )
