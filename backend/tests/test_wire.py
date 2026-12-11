"""Wire-format round-trip property (Req 46.8-46.10)."""
from pqsatsec.wire import FrameHeader, pack_header, round_trip_ok, unpack_header


def test_header_roundtrip():
    for ftype in ("TM", "TC", "HS", "SOS", "HEARTBEAT"):
        h = FrameHeader(ver=1, frame_type=ftype, flags=3, rsv=7,
                        session_id="aabbccddeeff0011", size_b=1234, counter=987654321)
        raw = pack_header(h)
        assert len(raw) == 24  # v2 header: counter added on the wire (8 B)
        assert round_trip_ok(raw)
        h2 = unpack_header(raw)
        assert pack_header(h2) == raw
        assert h2.frame_type == ftype
        assert h2.size_b == 1234
        assert h2.session_id == "aabbccddeeff0011"
        assert h2.counter == 987654321


def test_unknown_code_rejected():
    import pytest
    raw = bytearray(pack_header(FrameHeader(1, "TM", 0, 0, "aabbccdd00112233", 16)))
    raw[1] = 200
    with pytest.raises(ValueError):
        unpack_header(bytes(raw))
