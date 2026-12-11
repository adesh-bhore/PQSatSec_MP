"""Real micro-benchmarks (Requirement 33.8 + honesty 42.6).

Every number written here is MEASURED on the executing machine (pyca/
cryptography, OpenSSL backend). No sample or fabricated data is ever produced:
if a benchmark cannot run it is omitted and the Evidence page shows the
generation command instead (Req 33.10/33.11).

Figures:
  exp1_handshake_ops.csv   per-suite crypto op latency (keygen/encaps/sign/...)
  exp2_aead_throughput.csv AES-256-GCM seal/open throughput by frame size
  exp3_handshake_sizes.csv real handshake message sizes (FIPS constants + header)
"""
from __future__ import annotations

import csv
import platform
import statistics
import sys
import time
from pathlib import Path

from . import crypto, wire

RESULTS_DIR = Path(__file__).resolve().parents[2] / "results"
N_OPS = 40
N_AEAD = 400


def _versions() -> dict[str, str]:
    import cryptography
    return {
        "python": sys.version.split()[0],
        "cryptography": cryptography.__version__,
        "liboqs": "not-installed",
    }


def _meta(figure: str, seed: int) -> dict:
    return {
        "figure": figure,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "versions": _versions(),
        "seed": seed,
        "cpu": platform.processor() or platform.machine(),
        "platform": platform.platform(),
        "provenance": {"timing": "measured", "sizes": "spec-constants", "energy": "not_available"},
    }


def _write_csv(name: str, rows: list[dict], meta: dict) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    path = RESULTS_DIR / name
    if rows:
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
    (RESULTS_DIR / (name.replace(".csv", ".meta.json"))).write_text(
        __import__("json").dumps(meta, indent=2), encoding="utf-8"
    )


def bench_handshake_ops(seed: int = 42) -> str:
    rows = []
    for sid in ("C1", "P2", "H1", "P3"):
        from .config import load_suites
        sdef = load_suites()[sid]
        sc = crypto.SuiteCrypto(sid, sdef.kem, sdef.sig, sdef.klass)
        samples: dict[str, list[float]] = {}
        for _ in range(N_OPS):
            hs = sc.handshake("bench")
            for op in hs.ops:
                samples.setdefault(op.op, []).append(op.ms)
        for op, vals in sorted(samples.items()):
            rows.append({
                "suite": sid,
                "op": op,
                "n": len(vals),
                "mean_ms": round(statistics.fmean(vals), 4),
                "std_ms": round(statistics.pstdev(vals), 4),
                "min_ms": round(min(vals), 4),
                "max_ms": round(max(vals), 4),
                "provenance": "measured",
            })
    _write_csv("exp1_handshake_ops.csv", rows, _meta("exp1_handshake_ops", seed))
    return "exp1_handshake_ops"


def bench_aead_throughput(seed: int = 42) -> str:
    key = crypto.hkdf_label(seed.to_bytes(8, "big"), "bench-aead")
    hdr = wire.pack_header(wire.FrameHeader(1, "TM", 0, 0, "aabbccdd00112233", 1500))
    rows = []
    for size in (64, 256, 1024, 1400):
        fc = crypto.FrameCipher(key)  # fresh replay window per size round
        payload = b"x" * size
        t0 = time.perf_counter()
        cts = [fc.seal("up", i, hdr, payload) for i in range(N_AEAD)]
        t1 = time.perf_counter()
        for i, ct in enumerate(cts):
            assert fc.open("up", i, hdr, ct) == payload
        t2 = time.perf_counter()
        seal_mbps = (size * N_AEAD * 8) / (t1 - t0) / 1e6
        open_mbps = (size * N_AEAD * 8) / (t2 - t1) / 1e6
        rows.append({
            "payload_b": size,
            "n": N_AEAD,
            "seal_mbps": round(seal_mbps, 3),
            "open_mbps": round(open_mbps, 3),
            "provenance": "measured",
        })
    _write_csv("exp2_aead_throughput.csv", rows, _meta("exp2_aead_throughput", seed))
    return "exp2_aead_throughput"


def bench_handshake_sizes(seed: int = 42) -> str:
    from .config import load_suites
    rows = []
    for sid, sdef in load_suites().items():
        sc = crypto.SuiteCrypto(sid, sdef.kem, sdef.sig, sdef.klass)
        sizes = sc.structural_sizes()
        rows.append({
            "suite": sid,
            "kem": sdef.kem,
            "sig": sdef.sig,
            "M1_b": sizes["M1"],
            "M2_b": sizes["M2"],
            "M3_b": sizes["M3"],
            "total_b": sizes["M1"] + sizes["M2"] + sizes["M3"],
            "provenance": "spec-constants+16B-header",
        })
    _write_csv("exp3_handshake_sizes.csv", rows, _meta("exp3_handshake_sizes", seed))
    return "exp3_handshake_sizes"


ALL = {
    "exp1_handshake_ops": bench_handshake_ops,
    "exp2_aead_throughput": bench_aead_throughput,
    "exp3_handshake_sizes": bench_handshake_sizes,
}


def run_all(seed: int = 42) -> list[str]:
    return [fn(seed) for fn in ALL.values()]
