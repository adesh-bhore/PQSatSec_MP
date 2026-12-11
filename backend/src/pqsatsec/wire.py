"""Binary frame wire format (Requirement 46.8-46.10, extended for the real UDP
data plane per REAL_DEMO_SPEC_v2 §3/7.2).

Header layout (24 bytes, big-endian):
    0      1      2      3      4..11        12..19     20..23
    ver    type   flags  rsv    session(8B)  counter(8B) size (u32)

`type` uses the frame type codes (16=TM, 17=TC, 32=HS, 48=SOS, 64=HEARTBEAT).
The full header is the AEAD associated data; the nonce is 4B direction ||
8B counter (NIST SP 800-38D). Parsing then serializing then parsing yields
identical bytes (round-trip).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

HEADER_SIZE = 24

TYPE_CODES = {"TM": 16, "TC": 17, "HS": 32, "SOS": 48, "HEARTBEAT": 64}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}

FLAG_ATTACKER = 0x01
FLAG_BACKUP = 0x02
FLAG_TRUNC = 0x04
FLAG_DIR_UP = 0x08  # ground -> satellite; absent = satellite -> ground


@dataclass(frozen=True)
class FrameHeader:
    ver: int
    frame_type: str
    flags: int
    rsv: int
    session_id: str  # 8 bytes rendered as 16 hex chars
    size_b: int
    counter: int = 0

    def pack(self) -> bytes:
        if self.frame_type not in TYPE_CODES:
            raise ValueError(f"unknown frame type {self.frame_type!r}")
        sess = bytes.fromhex(self.session_id)
        if len(sess) != 8:
            raise ValueError("session_id must be 8 bytes (16 hex chars)")
        return struct.pack(
            ">BBBB8sQI",
            self.ver & 0xFF,
            TYPE_CODES[self.frame_type],
            self.flags & 0xFF,
            self.rsv & 0xFF,
            sess,
            self.counter & 0xFFFFFFFFFFFFFFFF,
            self.size_b & 0xFFFFFFFF,
        )


def pack_header(h: FrameHeader) -> bytes:
    return h.pack()


def unpack_header(raw: bytes) -> FrameHeader:
    if len(raw) < HEADER_SIZE:
        raise ValueError("frame too short for header")
    ver, code, flags, rsv, sess, counter, size = struct.unpack(">BBBB8sQI", raw[:HEADER_SIZE])
    ftype = CODE_TYPES.get(code)
    if ftype is None:
        raise ValueError(f"unknown frame type code {code}")
    return FrameHeader(
        ver=ver,
        frame_type=ftype,
        flags=flags,
        rsv=rsv,
        session_id=sess.hex(),
        size_b=size,
        counter=counter,
    )


def round_trip_ok(raw: bytes) -> bool:
    """parse -> serialize -> parse must yield identical bytes (Req 46.10)."""
    h = unpack_header(raw)
    return pack_header(h) == raw[:HEADER_SIZE]
