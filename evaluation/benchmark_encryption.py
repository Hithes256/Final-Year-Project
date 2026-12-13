"""Benchmark STANDARD (AES-256-GCM) vs PQC (AES-256-GCM + ML-KEM-768/HKDF + ML-DSA-65 signed manifest):
time and storage overhead, using the REAL seal_document / open_document code paths.

    python -m evaluation.benchmark_encryption --sizes-mb 0.1,0.5,1,5,20 --reps 30 --reps-large 10 --out evaluation/results/encryption

Method: random plaintext of each size; 3 warm-up iterations discarded; per iteration seal -> open -> delete;
time.perf_counter around each call; per-step timings (AES, KEM wrap, signature, disk write incl. fsync) come
from the code itself. In-memory keys (keystore KDF is benchmarked separately). Results depend on YOUR hardware:
re-run on the machine you will report numbers for. Disk writes (fsync) are included in seal time and are the
dominant, noisiest component for STANDARD documents.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from evaluation.common import environment_info
from modules import pqc_protection as pqc
from modules import secure_storage as ss
from modules.key_manager import Keystore


def summarize(xs: list) -> dict:
    s = sorted(xs)
    return {"n": len(s), "mean": statistics.fmean(s), "std": statistics.stdev(s) if len(s) > 1 else 0.0,
            "median": statistics.median(s), "p95": s[min(len(s) - 1, int(0.95 * len(s)))], "min": s[0], "max": s[-1]}


def make_keystore() -> Keystore:
    return Keystore(kem_sk=mlkem.MLKEM768PrivateKey.generate(), sig_sk=mldsa.MLDSA65PrivateKey.generate(),
                    storage_key=AESGCM.generate_key(256), metadata_key=AESGCM.generate_key(256))


def bench_document(size_bytes: int, protection: str, reps: int, ks: Keystore, tmp: str, warmup: int = 3) -> list:
    payload = os.urandom(size_bytes)
    level = "HIGH" if protection == "PQC" else "LOW"
    out = []
    for i in range(warmup + reps):
        t0 = time.perf_counter()
        r = ss.seal_document(payload, ks, protection, level, 70, storage_dir=tmp)
        seal_ms = (time.perf_counter() - t0) * 1000
        t1 = time.perf_counter()
        pt, rep = ss.open_document(r["doc_id"], ks, expected_protection=protection, storage_dir=tmp)
        open_ms = (time.perf_counter() - t1) * 1000
        if i == 0:
            assert pt == payload, "round-trip failed — benchmark invalid"
        shutil.rmtree(r["folder"], ignore_errors=True)
        if i < warmup:
            continue
        t = r["timings_ms"]
        crypto_ms = t["aes_encrypt_ms"] + t.get("kem_wrap_ms", 0.0) + t.get("sign_ms", 0.0)
        out.append({"size_bytes": size_bytes, "protection": protection, "seal_total_ms": seal_ms, "open_total_ms": open_ms,
                    "crypto_only_ms": crypto_ms, "aes_encrypt_ms": t["aes_encrypt_ms"], "kem_wrap_ms": t.get("kem_wrap_ms", 0.0),
                    "sign_ms": t.get("sign_ms", 0.0), "write_ms": t["write_ms"],
                    "plaintext_bytes": r["sizes"]["plaintext"], "ciphertext_bytes": r["sizes"]["ciphertext"],
                    "manifest_bytes": r["sizes"]["manifest"], "stored_total_bytes": r["sizes"]["stored_total"],
                    "overhead_bytes": r["sizes"]["overhead"]})
    return out


def micro(reps: int = 200) -> dict:
    def t(fn):
        xs = []
        for _ in range(reps):
            s = time.perf_counter()
            fn()
            xs.append((time.perf_counter() - s) * 1000)
        return summarize(xs)
    ksk = mlkem.MLKEM768PrivateKey.generate()
    kpk = ksk.public_key()
    _, kct = kpk.encapsulate()
    dsk = mldsa.MLDSA65PrivateKey.generate()
    dpk = dsk.public_key()
    msg = os.urandom(1200)                                   # about the size of a canonical manifest
    sig = dsk.sign(msg, pqc.MANIFEST_CONTEXT)
    key = os.urandom(32)
    ss_, salt = os.urandom(32), os.urandom(32)
    return {
        "ML-KEM-768 keygen": t(mlkem.MLKEM768PrivateKey.generate), "ML-KEM-768 encapsulate": t(kpk.encapsulate),
        "ML-KEM-768 decapsulate": t(lambda: ksk.decapsulate(kct)),
        "ML-DSA-65 keygen": t(mldsa.MLDSA65PrivateKey.generate),
        "ML-DSA-65 sign (1.2 KB manifest)": t(lambda: dsk.sign(msg, pqc.MANIFEST_CONTEXT)),
        "ML-DSA-65 verify": t(lambda: dpk.verify(sig, msg, pqc.MANIFEST_CONTEXT)),
        "HKDF-SHA256 derive": t(lambda: pqc.derive_wrap_key(ss_, salt, kct, b"ctx")),
        "AES-256-GCM encrypt 1 KB key-wrap": t(lambda: AESGCM(key).encrypt(os.urandom(12), key, None)),
    }


def keystore_kdf(reps: int = 5) -> dict:
    import config
    from modules import key_manager as km
    d = tempfile.mkdtemp()
    old = config.KEYS_DIR
    config.KEYS_DIR = d
    try:
        c, u = [], []
        for _ in range(reps):
            shutil.rmtree(d, ignore_errors=True)
            s = time.perf_counter()
            km.create_keystore("benchmark passphrase 123")
            c.append((time.perf_counter() - s) * 1000)
            s = time.perf_counter()
            km.unlock_keystore("benchmark passphrase 123")
            u.append((time.perf_counter() - s) * 1000)
        return {"create_keystore (Argon2id + keygen)": summarize(c), "unlock_keystore (Argon2id)": summarize(u)}
    finally:
        config.KEYS_DIR = old
        shutil.rmtree(d, ignore_errors=True)


def render_markdown(R: dict) -> str:
    env = R["environment"]
    L = ["# STANDARD vs PQC encryption benchmark", "",
         f"Hardware: {env.get('cpu')} · {env.get('cpu_count')} CPU · Python {env.get('python')} · cryptography {env.get('cryptography')}",
         "", "Real `seal_document` / `open_document` code paths; disk writes with fsync included; warm-up discarded; times in ms "
         "(mean ± std over n runs).", "", "## Time per document", "",
         "| size | protection | seal total | of which crypto | of which disk write | open (verify+decrypt) | n |", "|---|---|---|---|---|---|---|"]
    for row in R["summary"]:
        L.append(f"| {row['size_mb']} MB | {row['protection']} | {row['seal_total_ms']['mean']:.2f} ± {row['seal_total_ms']['std']:.2f} | "
                 f"{row['crypto_only_ms']['mean']:.2f} | {row['write_ms']['mean']:.2f} | "
                 f"{row['open_total_ms']['mean']:.2f} ± {row['open_total_ms']['std']:.2f} | {row['seal_total_ms']['n']} |")
    L += ["", "## PQC overhead relative to STANDARD", "",
          "| size | extra seal time (ms) | seal ratio | extra open time (ms) | extra crypto-only (ms) | extra stored bytes | extra stored % of plaintext |",
          "|---|---|---|---|---|---|---|"]
    for c in R["comparison"]:
        L.append(f"| {c['size_mb']} MB | {c['extra_seal_ms']:+.2f} | {c['seal_ratio']:.2f}× | {c['extra_open_ms']:+.2f} | "
                 f"{c['extra_crypto_ms']:+.2f} | {c['extra_stored_bytes']:,} | {c['extra_stored_pct']:.3f}% |")
    L += ["", "## Storage", "", "| size | protection | ciphertext B | manifest B | total overhead B | overhead % |", "|---|---|---|---|---|---|"]
    for row in R["summary"]:
        L.append(f"| {row['size_mb']} MB | {row['protection']} | {row['ciphertext_bytes']:,} | {row['manifest_bytes']:,} | "
                 f"{row['overhead_bytes']:,} | {100 * row['overhead_bytes'] / row['plaintext_bytes']:.3f}% |")
    L += ["", "## Primitive micro-benchmarks (ms per operation)", "", "| operation | mean | std | p95 |", "|---|---|---|---|"]
    for k, v in {**R["micro"], **R["keystore"]}.items():
        L.append(f"| {k} | {v['mean']:.3f} | {v['std']:.3f} | {v['p95']:.3f} |")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes-mb", default="0.1,0.5,1,5,20")
    ap.add_argument("--reps", type=int, default=30)
    ap.add_argument("--reps-large", type=int, default=10, help="repetitions for sizes >= 5 MB")
    ap.add_argument("--micro-reps", type=int, default=200)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)

    ks, tmp = make_keystore(), tempfile.mkdtemp(prefix="bench_")
    raw, summary, comparison = [], [], []
    try:
        for mb in [float(x) for x in a.sizes_mb.split(",")]:
            size = int(mb * 1024 * 1024)
            reps = a.reps_large if mb >= 5 else a.reps
            per = {}
            for prot in ("STANDARD", "PQC"):
                print(f"benchmarking {mb} MB {prot} ({reps} reps)…", flush=True)
                rows = bench_document(size, prot, reps, ks, tmp)
                raw += rows
                s = {k: summarize([r[k] for r in rows]) for k in ("seal_total_ms", "open_total_ms", "crypto_only_ms", "aes_encrypt_ms",
                                                                  "kem_wrap_ms", "sign_ms", "write_ms")}
                s.update({"size_mb": mb, "protection": prot, **{k: rows[0][k] for k in ("plaintext_bytes", "ciphertext_bytes",
                                                                                         "manifest_bytes", "overhead_bytes")}})
                summary.append(s)
                per[prot] = s
            S, P = per["STANDARD"], per["PQC"]
            comparison.append({"size_mb": mb, "extra_seal_ms": P["seal_total_ms"]["mean"] - S["seal_total_ms"]["mean"],
                               "seal_ratio": P["seal_total_ms"]["mean"] / S["seal_total_ms"]["mean"],
                               "extra_open_ms": P["open_total_ms"]["mean"] - S["open_total_ms"]["mean"],
                               "extra_crypto_ms": P["crypto_only_ms"]["mean"] - S["crypto_only_ms"]["mean"],
                               "extra_stored_bytes": P["overhead_bytes"] - S["overhead_bytes"],
                               "extra_stored_pct": 100 * (P["overhead_bytes"] - S["overhead_bytes"]) / S["plaintext_bytes"]})
        print("micro-benchmarks…", flush=True)
        R = {"environment": environment_info(), "params": vars(a), "summary": summary, "comparison": comparison,
             "micro": micro(a.micro_reps), "keystore": keystore_kdf()}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "encryption_benchmark_raw.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(raw[0].keys()))
        w.writeheader()
        w.writerows(raw)
    json.dump(R, open(os.path.join(a.out, "encryption_benchmark.json"), "w"), indent=2)
    md = render_markdown(R)
    open(os.path.join(a.out, "encryption_benchmark.md"), "w").write(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
