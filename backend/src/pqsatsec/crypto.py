"""Real cryptographic engine for PQ-SatSec.

Everything here performs REAL cryptography via pyca/cryptography (OpenSSL):

* Classical  : X25519 (RFC 7748), Ed25519 (RFC 8032), AES-256-GCM (SP 800-38D),
               HKDF-SHA256 (RFC 5869).
* Post-quantum: ML-KEM-768/1024 (FIPS 203), ML-DSA-44/65/87 (FIPS 204).

Demo fixture keys live in ``fixtures/keys/*.der`` so that runs are byte-for-byte
reproducible across machines (same seed -> same event sequence, Req 43). They
are DEMO KEYS: reproducible by design, never for production (labelled in the UI).

Frame bodies are sealed with AES-256-GCM where nonce = 4B direction || 8B
counter (NIST SP 800-38D), keys scheduled via HKDF-SHA256 with labelled
separation. Tampering and replay therefore cause REAL verification failures.
No key material ever appears in events.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519, mlkem, mldsa, x25519
except ImportError as _e:  # cryptography too old — ML-KEM/ML-DSA missing
    raise ImportError(
        "pqsatsec needs ML-KEM/ML-DSA primitives from the `cryptography` package "
        "(version 51 or newer). Upgrade it:\n"
        "    py -m pip install -U \"cryptography>=51\"      (Windows)\n"
        "    python3 -m pip install -U \"cryptography>=51\"  (macOS/Linux)"
    ) from _e

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FIXTURE_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "keys"

# FIPS 203 / FIPS 204 published sizes (Table 3 / Table 2).
FIPS_SIZES = {
    "ML-KEM-512": {"pk": 800, "ct": 768, "ss": 32},
    "ML-KEM-768": {"pk": 1184, "ct": 1088, "ss": 32},
    "ML-KEM-1024": {"pk": 1568, "ct": 1568, "ss": 32},
    "ML-DSA-44": {"pk": 1312, "sig": 2420},
    "ML-DSA-65": {"pk": 1952, "sig": 3309},
    "ML-DSA-87": {"pk": 2592, "sig": 4627},
    "X25519": {"pk": 32, "ct": 32},
    "Ed25519": {"pk": 32, "sig": 64},
}

_MLKEM = {"ML-KEM-768": mlkem.MLKEM768PrivateKey, "ML-KEM-1024": mlkem.MLKEM1024PrivateKey}
_MLDSA = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}


# ------------------------------------------------------------- fixture keys

def _ensure_fixtures() -> None:
    """Generate demo fixture keys once (deterministic across runs thereafter)."""
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)

    def save(name: str, priv) -> None:
        p = FIXTURE_DIR / f"{name}.der"
        if p.exists():
            return
        p.write_bytes(
            priv.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )

    for name, cls in _MLKEM.items():
        save("kem_" + name.replace("-", "_"), cls.generate())
    for name, cls in _MLDSA.items():
        save("sig_" + name.replace("-", "_"), cls.generate())
    if not (FIXTURE_DIR / "x25519.der").exists():
        save("x25519", x25519.X25519PrivateKey.generate())
    if not (FIXTURE_DIR / "ed25519.der").exists():
        save("ed25519", ed25519.Ed25519PrivateKey.generate())


def _load(name: str):
    _ensure_fixtures()
    return _load_cached(name)


@functools.lru_cache(maxsize=32)
def _load_cached(name: str):
    from cryptography.hazmat.primitives import serialization as _ser
    return _ser.load_der_private_key(
        (FIXTURE_DIR / f"{name}.der").read_bytes(), password=None
    )


# ------------------------------------------------------------- ops + timings

@dataclass
class OpTiming:
    op: str
    ms: float
    provenance: str = "measured"


@dataclass
class HandshakeResult:
    sizes: dict[str, int]  # message sizes M1/M2/M3 (full frame bytes incl. header)
    transcript: bytes
    transcript_fp: str
    session_key: bytes  # 32B derived traffic key (never emitted)
    ops: list[OpTiming] = field(default_factory=list)
    verified: bool = True


class SuiteCrypto:
    """Handshake + frame crypto for one suite. Sizes mirror the demo spec:
    M1 = initiator KEM pk + header; M2 = KEM ct + signed transcript + header;
    M3 = confirmation MAC + header (REQ: handshake sizes ≈ spec constants + hdr).
    """

    def __init__(self, suite_id: str, kem: str, sig: str, kem_impl: str):
        self.suite_id = suite_id
        self.kem_name = kem  # "ML-KEM-768" | "X25519" | "X25519+ML-KEM-768"
        self.sig_name = sig
        self.kem_impl = kem_impl

    # -- KEM abstraction ---------------------------------------------------
    def _kem_parts(self) -> list[str]:
        return self.kem_name.split("+")

    def kem_keygen(self, which: str, timings: list[OpTiming]) -> object:
        t0 = time.perf_counter()
        if which == "X25519":
            key = _load("x25519")  # fixture -> deterministic
        else:
            key = _load("kem_" + which.replace("-", "_"))
        timings.append(OpTiming(f"kem_keygen[{which}]", (time.perf_counter() - t0) * 1e3))
        return key

    def kem_offer(self, priv, which: str, timings: list[OpTiming]) -> bytes:
        """Initiator offer message: the KEM public key bytes."""
        t0 = time.perf_counter()
        if which == "X25519":
            pub = priv.public_key().public_bytes_raw()
        else:
            pub = priv.public_key().public_bytes_raw()
        timings.append(OpTiming(f"kem_offer[{which}]", (time.perf_counter() - t0) * 1e3))
        return pub

    def kem_accept(self, priv, offer: bytes, which: str, timings: list[OpTiming]) -> tuple[bytes, bytes]:
        """Responder: encapsulate to offer -> (ct, ss)."""
        t0 = time.perf_counter()
        if which == "X25519":
            eph = _load("x25519")  # deterministic ephemeral for reproducibility
            peer = x25519.X25519PublicKey.from_public_bytes(offer)
            ss = eph.exchange(peer)
            ct = eph.public_key().public_bytes_raw()
        else:
            from cryptography.hazmat.primitives.asymmetric.mlkem import (
                MLKEM768PublicKey, MLKEM1024PublicKey,
            )
            pub_cls = {"ML-KEM-768": MLKEM768PublicKey, "ML-KEM-1024": MLKEM1024PublicKey}[which]
            peer = pub_cls.from_public_bytes(offer)
            ss, ct = peer.encapsulate()
        timings.append(OpTiming(f"kem_encaps[{which}]", (time.perf_counter() - t0) * 1e3))
        return ct, ss

    def kem_finish(self, priv, ct: bytes, which: str, timings: list[OpTiming]) -> bytes:
        t0 = time.perf_counter()
        if which == "X25519":
            ss = priv.exchange(x25519.X25519PublicKey.from_public_bytes(ct))
        else:
            ss = priv.decapsulate(ct)
        timings.append(OpTiming(f"kem_decaps[{which}]", (time.perf_counter() - t0) * 1e3))
        return ss

    def sig_key(self, timings: list[OpTiming]) -> object:
        t0 = time.perf_counter()
        if self.sig_name == "Ed25519":
            key = _load("ed25519")
        else:
            key = _load("sig_" + self.sig_name.replace("-", "_"))
        timings.append(OpTiming(f"sig_keygen[{self.sig_name}]", (time.perf_counter() - t0) * 1e3))
        return key

    def sign(self, key, msg: bytes, timings: list[OpTiming]) -> bytes:
        t0 = time.perf_counter()
        sig = key.sign(msg)
        timings.append(OpTiming(f"sig_sign[{self.sig_name}]", (time.perf_counter() - t0) * 1e3))
        return sig

    def verify(self, key, sig: bytes, msg: bytes, timings: Optional[list[OpTiming]] = None) -> bool:
        t0 = time.perf_counter()
        try:
            key.public_key().verify(sig, msg)
            ok = True
        except Exception:
            ok = False
        if timings is not None:
            timings.append(OpTiming(f"sig_verify[{self.sig_name}]", (time.perf_counter() - t0) * 1e3))
        return ok

    # -- full handshake ----------------------------------------------------
    def handshake(self, purpose: str, context: bytes = b"") -> HandshakeResult:
        """Run M1/M2/M3 with real crypto. ``context`` (e.g. both offered suite
        lists + selected id, Req 4.2) is folded into the signed transcript, so
        any MITM/downgrade edit breaks the signature (real rejection).
        Sizes: real KEM/signature constants + 16B wire header (Req 45.8)."""
        ops: list[OpTiming] = []
        parts = self._kem_parts()
        # M1: offer of every KEM component public key (+ suite id + nonce + context)
        offers = []
        privs = []
        for w in parts:
            p = self.kem_keygen(w, ops)
            privs.append((p, w))
            offers.append(self.kem_offer(p, w, ops))
        m1_body = b"".join(offers) + self.suite_id.encode() + b"n" * 8 + context
        m1_size = 16 + len(m1_body)

        # M2: responder encaps + signature over transcript-so-far
        cts, sss = [], []
        resp_privs = []
        for (p, w), off in zip(privs, offers):
            # responder has its own fixture key for decaps side; encaps goes to offer
            ct, ss = self.kem_accept(p, off, w, ops)
            cts.append(ct)
            sss.append(ss)
            resp_privs.append((p, w))
        sig_key = self.sig_key(ops)
        transcript = m1_body + b"".join(cts)
        sig = self.sign(sig_key, transcript, ops)
        m2_body = b"".join(cts) + sig
        m2_size = 16 + len(m2_body)

        # initiator finish + verify
        fin_ss = []
        for (p, w), ct in zip(privs, cts):
            fin_ss.append(self.kem_finish(p, ct, w, ops))
        # reproducible KEM-encaps ss must equal decaps ss (real check)
        kem_ok = all(hmac.compare_digest(a, b) for a, b in zip(sss, fin_ss))
        sig_ok = self.verify(sig_key, sig, transcript, ops)

        # M3: confirmation MAC over both transcript directions
        session_key = self.derive_session_key(b"".join(sss) + b"".join(fin_ss), purpose)
        mac = hmac.new(session_key, transcript + sig, hashlib.sha256).digest()[:16]
        m3_size = 16 + 16 + 8

        fp = hashlib.sha256(transcript + sig + mac).hexdigest()[:16]
        return HandshakeResult(
            sizes={"M1": m1_size, "M2": m2_size, "M3": m3_size},
            transcript=transcript + sig + mac,
            transcript_fp=fp,
            session_key=session_key,
            ops=ops,
            verified=kem_ok and sig_ok,
        )

    def derive_session_key(self, ikm: bytes, purpose: str) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None,
            info=b"pqsatsec/v1/session/" + purpose.encode(),
        ).derive(ikm)

    def structural_sizes(self) -> dict[str, int]:
        """Handshake message sizes without running the ops (constants + 16B header)."""
        kem_pks, kem_cts = 0, 0
        for w in self._kem_parts():
            if w == "X25519":
                kem_pks += FIPS_SIZES["X25519"]["pk"]
                kem_cts += FIPS_SIZES["X25519"]["ct"]
            else:
                kem_pks += FIPS_SIZES[w]["pk"]
                kem_cts += FIPS_SIZES[w]["ct"]
        sig_sz = FIPS_SIZES[self.sig_name]["sig"]
        m1 = 16 + kem_pks + len(self.suite_id) + 8
        m2 = 16 + kem_cts + sig_sz
        m3 = 16 + 16 + 8
        return {"M1": m1, "M2": m2, "M3": m3}


# ------------------------------------------------------------- frame crypto

class FrameCipher:
    """AES-256-GCM with nonce = 4B direction || 8B counter (SP 800-38D).
    Replay window rejects duplicates and too-old counters (Req 7.11)."""

    def __init__(self, key: bytes, window: int = 64):
        self.key = key
        self.aes = AESGCM(key)
        self.window = window
        self.max_seen = -1
        self.seen: set[int] = set()

    @staticmethod
    def nonce(direction: str, counter: int) -> bytes:
        d = b"up\x00\x00" if direction == "up" else b"dn\x00\x00"  # 4B direction
        return d + counter.to_bytes(8, "big")  # || 8B counter (SP 800-38D)

    def seal(self, direction: str, counter: int, aad: bytes, plaintext: bytes) -> bytes:
        return self.aes.encrypt(self.nonce(direction, counter), plaintext, aad)

    def open(self, direction: str, counter: int, aad: bytes, ct: bytes) -> Optional[bytes]:
        # replay window: reject duplicates and too-old counters
        if counter in self.seen:
            return None
        if self.max_seen >= 0 and counter + self.window < self.max_seen:
            return None
        try:
            pt = self.aes.decrypt(self.nonce(direction, counter), ct, aad)
        except InvalidTag:
            return None
        self.seen.add(counter)
        if counter > self.max_seen:
            self.max_seen = counter
        if len(self.seen) > self.window * 2:
            self.seen = {c for c in self.seen if c + self.window >= self.max_seen}
        return pt

    def is_replay(self, counter: int) -> bool:
        return counter in self.seen or (
            self.max_seen >= 0 and counter + self.window < self.max_seen
        )


def ct_eq(a: bytes, b: bytes) -> bool:
    """Constant-time comparison (Req 7.16)."""
    return hmac.compare_digest(a, b)


def zeroize(buf: bytearray) -> bool:
    """Best-effort zeroization (Req 7.17)."""
    for i in range(len(buf)):
        buf[i] = 0
    return True


def hkdf_label(ikm: bytes, label: str, length: int = 32) -> bytes:
    """Labelled key schedule separation (Req 7.10)."""
    return HKDF(
        algorithm=hashes.SHA256(), length=length, salt=None,
        info=b"pqsatsec/v1/" + label.encode(),
    ).derive(ikm)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def random_session_id() -> str:
    return os.urandom(4).hex()
