"""Wire handshake messages (REAL_DEMO_SPEC_v2 §7.1): real M1/M2/M3 bytes that
cross the UDP link as fragments. Both sides derive the same session key and
the same transcript fingerprint (sha256 over the real wire bytes) — matching
fingerprints on two screens is the proof of agreement.

M1 body = KEM offers || suite_id ASCII || nonce(8) || ctx_len(2) || context
          [ || bind_mac(16) when a session already exists ]
          context = "offered1,offered2->selected|purpose"
M2 body = KEM ciphertexts || signature over (M1 body || cts)
M3 body = HMAC(session_key, M1 || M2)[:16]

Session key ikm = ⨁ per component (ss_i ‖ ss_i); HKDF-SHA256 label
"pqsatsec/v1/session/<purpose>". No key material ever leaves the process.
Parsing M1/M2 is ONE code path over the configured suite list (no per-suite
special-casing) — the same parser the attacker's oracle uses.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass, field

from . import crypto
from .config import SuiteDef


def _parts(sdef: SuiteDef) -> list[str]:
    return crypto.SuiteCrypto(sdef.id, sdef.kem, sdef.sig, sdef.klass)._kem_parts()


def _part_sizes(sdef: SuiteDef) -> tuple[list[int], list[int]]:
    pks = [crypto.FIPS_SIZES[w]["pk"] for w in _parts(sdef)]
    cts = [crypto.FIPS_SIZES[w]["ct"] for w in _parts(sdef)]
    return pks, cts


def offered_context(offered: list[str], selected: str, purpose: str) -> bytes:
    return (",".join(offered) + "->" + selected + "|" + purpose).encode()


def m1_layout(sdef: SuiteDef) -> int:
    """Length of the offers region of an M1 body for this suite."""
    pks, _ = _part_sizes(sdef)
    return sum(pks)


def parse_m1(body: bytes, suites: dict[str, SuiteDef]) -> tuple[SuiteDef, str, str, str, bytes]:
    """Generic M1 parse — returns (sdef, selected, purpose, context, bind_mac).
    One code path over all configured suites (used by responder AND attacker)."""
    for sdef in suites.values():
        pks, _ = _part_sizes(sdef)
        pos = sum(pks)
        if body[pos:pos + len(sdef.id)] != sdef.id.encode():
            continue
        pos += len(sdef.id) + 8
        if pos + 2 > len(body):
            continue
        (ctx_len,) = struct.unpack(">H", body[pos:pos + 2])
        pos += 2
        ctx = body[pos:pos + ctx_len]
        mac = body[pos + ctx_len:]
        head, _, purpose = ctx.partition(b"|")
        selected = head.split(b"->")[-1].decode(errors="replace")
        return (sdef, selected, purpose.decode(errors="replace"),
                head.decode(errors="replace"), mac)
    raise ValueError("M1 parse failed: no configured suite layout matches")


def split_offers(sdef: SuiteDef, body: bytes) -> list[bytes]:
    pks, _ = _part_sizes(sdef)
    out, pos = [], 0
    for n in pks:
        out.append(body[pos:pos + n])
        pos += n
    return out


def split_m2(sdef: SuiteDef, m2: bytes) -> tuple[list[bytes], bytes]:
    _, cts_sz = _part_sizes(sdef)
    cts, pos = [], 0
    for n in cts_sz:
        cts.append(m2[pos:pos + n])
        pos += n
    return cts, m2[pos:]  # (cts, sig)


# ------------------------------------------------------------- initiator (GS)

@dataclass
class InitiatorState:
    sdef: SuiteDef
    purpose: str
    offered: list[str]
    selected: str
    privs: list = field(default_factory=list)
    ops: list = field(default_factory=list)
    m1_body: bytes = b""


def build_m1(sdef: SuiteDef, offered: list[str], selected: str, purpose: str,
             session_key: bytes | None = None) -> tuple[bytes, InitiatorState]:
    sc = crypto.SuiteCrypto(sdef.id, sdef.kem, sdef.sig, sdef.klass)
    st = InitiatorState(sdef, purpose, offered, selected)
    offers = []
    for w in _parts(sdef):
        p = sc.kem_keygen(w, st.ops)
        st.privs.append((p, w))
        offers.append(sc.kem_offer(p, w, st.ops))
    ctx = offered_context(offered, selected, purpose)
    body = (b"".join(offers) + sdef.id.encode() + os.urandom(8)
            + struct.pack(">H", len(ctx)) + ctx)
    if session_key is not None:
        body += hmac.new(session_key, body, hashlib.sha256).digest()[:16]
    st.m1_body = body
    return body, st


def verify_m2_finish(st: InitiatorState, m2: bytes) -> tuple[bool, bytes]:
    """Real decaps + signature verify over (M1 || cts). Returns (ok, ss_material)."""
    sc = crypto.SuiteCrypto(st.sdef.id, st.sdef.kem, st.sdef.sig, st.sdef.klass)
    cts, sig = split_m2(st.sdef, m2)
    signed = st.m1_body + b"".join(cts)
    sig_key = sc.sig_key(st.ops)
    ok = sc.verify(sig_key, sig, signed, st.ops)
    fin = []
    for (p, w), ct in zip(st.privs, cts):
        fin.append(sc.kem_finish(p, ct, w, st.ops))
    return ok, b"".join(s + s for s in fin)


# ------------------------------------------------------------- responder (SAT)

@dataclass
class ResponderState:
    sdef: SuiteDef
    purpose: str
    selected: str
    offered: list[str]
    m1_body: bytes
    m2_body: bytes = b""
    ops: list = field(default_factory=list)


def accept_m1(sdef: SuiteDef, m1_body: bytes, selected: str, purpose: str,
              offered: list[str]) -> ResponderState:
    return ResponderState(sdef, purpose, selected, offered, m1_body)


def build_m2(st: ResponderState) -> tuple[bytes, bytes]:
    """Real encaps toward the M1 offers + signature over (M1 || cts).
    Returns (m2_body, ss_material)."""
    sc = crypto.SuiteCrypto(st.sdef.id, st.sdef.kem, st.sdef.sig, st.sdef.klass)
    offers = split_offers(st.sdef, st.m1_body)
    cts, sss = [], []
    for w, offer in zip(_parts(st.sdef), offers):
        ct, ss = sc.kem_accept(None, offer, w, st.ops)
        cts.append(ct)
        sss.append(ss)
    sig_key = sc.sig_key(st.ops)
    signed = st.m1_body + b"".join(cts)
    sig = sc.sign(sig_key, signed, st.ops)
    st.m2_body = b"".join(cts) + sig
    return st.m2_body, b"".join(s + s for s in sss)


# ------------------------------------------------------------- shared

def derive_session_key(ss_material: bytes, purpose: str) -> bytes:
    return crypto.hkdf_label(ss_material, "session/" + purpose)


def build_m3(session_key: bytes, m1: bytes, m2: bytes) -> bytes:
    return hmac.new(session_key, m1 + m2, hashlib.sha256).digest()[:16]


def verify_m3(session_key: bytes, m1: bytes, m2: bytes, m3: bytes) -> bool:
    return hmac.compare_digest(build_m3(session_key, m1, m2), m3)


def transcript_fp(*chunks: bytes) -> str:
    """Real transcript fingerprint — identical on both screens (proof 7.1)."""
    return hashlib.sha256(b"".join(chunks)).hexdigest()[:16]


def session_id_from(key: bytes, fp: str) -> str:
    """Both sides derive the SAME session id from key+transcript — matching
    session ids on two screens is part of the proof."""
    return hashlib.sha256(key + fp.encode()).hexdigest()[:16]


def offers_expected_m1_size(sdef: SuiteDef) -> int:
    pks, _ = _part_sizes(sdef)
    return sum(pks) + len(sdef.id) + 8 + 2
