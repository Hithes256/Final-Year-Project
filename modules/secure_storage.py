"""Sealed document storage: encrypt, write a signed canonical manifest, and open with
verify-BEFORE-decrypt.

Layout:  <STORAGE_DIR>/<doc_id>/document.enc   (AES-256-GCM ciphertext)
                              /manifest.json  ({"manifest": {...}, "signature": b64|null})

PQC (HIGH/CRITICAL):  fresh AES-256 key per document -> AES-GCM(document, AAD=header)
                      -> key wrapped with ML-KEM-768 + HKDF-SHA256
                      -> the WHOLE canonical manifest signed with ML-DSA-65.
STANDARD (LOW/MEDIUM): AES-256-GCM under the persisted storage key; the header is bound as AAD, so
                      editing doc_id / level / protection / timestamp breaks decryption.

Opening a PQC document: (1) verify the ML-DSA signature over the manifest, (2) check the ciphertext
hash/length against the signed manifest, (3) recover the AES key via ML-KEM + HKDF, (4) AES-GCM
decrypt. Any failure raises SecurityError — nothing is decrypted from a tampered package.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag

import config
from modules.encryption import decrypt_bytes, encrypt_bytes, generate_aes_key
from modules.pqc_protection import (canonical_json, sign_manifest, unwrap_aes_key, unwrap_aes_key_v1,
                                    verify_document, verify_manifest, wrap_aes_key)

MANIFEST_VERSION = 2
DOC_AAD_LABEL = "judgment-doc/v2"


class SecurityError(Exception):
    """Integrity/authenticity failure: the stored package must not be trusted or decrypted."""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


def _doc_dir(doc_id: str, storage_dir: str = None) -> str:
    uuid.UUID(doc_id)                                     # rejects path traversal / junk ids
    return os.path.join(storage_dir or config.STORAGE_DIR, doc_id)


def _aad(core: dict) -> bytes:
    """Authenticated header for the document ciphertext."""
    return canonical_json({"label": DOC_AAD_LABEL, "doc_id": core["doc_id"],
                           "protection_level": core["protection_level"],
                           "sensitivity_level": core["sensitivity_level"], "created_at": core["created_at"]})


def _kem_context(doc_id: str, kem_key_id: str) -> bytes:
    return canonical_json({"doc_id": doc_id, "kem_key_id": kem_key_id, "v": MANIFEST_VERSION})


def _atomic_write(path: str, data: bytes):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def seal_document(pdf_bytes: bytes, ks, protection_level: str, sensitivity_level: str,
                  sensitivity_score: int, doc_id: str = None, storage_dir: str = None) -> dict:
    """Encrypt + sign + write. Returns identifiers, sizes and per-step timings (ms)."""
    if protection_level not in ("PQC", "STANDARD"):
        raise ValueError("protection_level must be 'PQC' or 'STANDARD'")
    doc_id = doc_id or str(uuid.uuid4())
    folder = _doc_dir(doc_id, storage_dir)
    t = {}
    now = datetime.now(timezone.utc).isoformat()
    core = {"doc_id": doc_id, "protection_level": protection_level,
            "sensitivity_level": sensitivity_level, "created_at": now}

    s = time.perf_counter()
    doc_key = generate_aes_key() if protection_level == "PQC" else ks.storage_key
    enc = encrypt_bytes(pdf_bytes, doc_key, _aad(core))
    t["aes_encrypt_ms"] = (time.perf_counter() - s) * 1000

    payload = {
        "manifest_version": MANIFEST_VERSION, **core, "sensitivity_score": int(sensitivity_score),
        "cipher": {"alg": "AES-256-GCM", "nonce": _b64(enc["nonce"]), "aad_label": DOC_AAD_LABEL,
                   "ciphertext_sha256": hashlib.sha256(enc["ciphertext"]).hexdigest(),
                   "ciphertext_len": len(enc["ciphertext"]), "plaintext_len": len(pdf_bytes)},
    }
    signature = None
    if protection_level == "PQC":
        s = time.perf_counter()
        w = wrap_aes_key(doc_key, ks.kem_pk, _kem_context(doc_id, ks.kem_key_id))
        t["kem_wrap_ms"] = (time.perf_counter() - s) * 1000
        payload["kem"] = {"alg": "ML-KEM-768", "key_id": ks.kem_key_id, "ciphertext": _b64(w["kem_ciphertext"]),
                          "hkdf": {"hash": "SHA-256", "salt": _b64(w["hkdf_salt"])},
                          "wrap": {"alg": "AES-256-GCM", "nonce": _b64(w["wrap_nonce"]),
                                   "wrapped_key": _b64(w["wrapped_key"])}}
        payload["signature"] = {"alg": "ML-DSA-65", "key_id": ks.sig_key_id}
        s = time.perf_counter()
        signature = sign_manifest(payload, ks.sig_sk)
        t["sign_ms"] = (time.perf_counter() - s) * 1000

    manifest_bytes = json.dumps({"manifest": payload, "signature": _b64(signature) if signature else None},
                                indent=2).encode()
    s = time.perf_counter()
    os.makedirs(folder, exist_ok=False)
    try:
        _atomic_write(os.path.join(folder, "document.enc"), enc["ciphertext"])
        _atomic_write(os.path.join(folder, "manifest.json"), manifest_bytes)
    except BaseException:
        import shutil
        shutil.rmtree(folder, ignore_errors=True)
        raise
    t["write_ms"] = (time.perf_counter() - s) * 1000

    return {
        "doc_id": doc_id, "folder": folder, "created_at": now,
        "ciphertext_sha256": payload["cipher"]["ciphertext_sha256"],
        "manifest_sha256": hashlib.sha256(canonical_json(payload)).hexdigest(),
        "sizes": {"plaintext": len(pdf_bytes), "ciphertext": len(enc["ciphertext"]),
                  "manifest": len(manifest_bytes),
                  "stored_total": len(enc["ciphertext"]) + len(manifest_bytes),
                  "overhead": len(enc["ciphertext"]) + len(manifest_bytes) - len(pdf_bytes)},
        "timings_ms": {k: round(v, 3) for k, v in t.items()},
        "kem_key_id": ks.kem_key_id if protection_level == "PQC" else None,
        "sig_key_id": ks.sig_key_id if protection_level == "PQC" else None,
    }


def load_manifest_file(doc_id: str, storage_dir: str = None) -> dict:
    with open(os.path.join(_doc_dir(doc_id, storage_dir), "manifest.json"), "rb") as f:
        return json.load(f)


def load_ciphertext(doc_id: str, storage_dir: str = None) -> bytes:
    with open(os.path.join(_doc_dir(doc_id, storage_dir), "document.enc"), "rb") as f:
        return f.read()


def open_document(doc_id: str, ks, expected_protection: str = None, storage_dir: str = None) -> tuple:
    """Verify-then-decrypt. Returns (plaintext, report). report['steps'] lists each check.
    Raises SecurityError on any integrity/authenticity failure, FileNotFoundError if missing."""
    steps = []

    def ok(name, detail=""):
        steps.append({"step": name, "ok": True, "detail": detail})

    def fail(name, detail):
        steps.append({"step": name, "ok": False, "detail": detail})
        raise SecurityError(f"{name}: {detail}")

    t0 = time.perf_counter()
    doc = load_manifest_file(doc_id, storage_dir)
    ciphertext = load_ciphertext(doc_id, storage_dir)

    if "manifest" not in doc:                               # ---- legacy v1 package ----
        return _open_legacy(doc_id, doc, ciphertext, ks, expected_protection, steps, t0)

    payload, sig_b64 = doc["manifest"], doc.get("signature")
    try:
        if payload["manifest_version"] != MANIFEST_VERSION:
            fail("Manifest version", f"unsupported version {payload['manifest_version']}")
        protection = payload["protection_level"]
        if payload["doc_id"] != doc_id:
            fail("Document identity", "manifest doc_id does not match the storage folder (swapped manifest?)")
        if expected_protection and protection != expected_protection:
            fail("Protection level", f"manifest says {protection} but the registry says {expected_protection}")

        if protection == "PQC":
            if not sig_b64:
                fail("ML-DSA-65 signature", "PQC manifest has no signature")
            if payload["signature"]["key_id"] != ks.sig_key_id:
                fail("Signing key", "manifest was signed by a different key than this keystore's")
            if not verify_manifest(payload, _unb64(sig_b64), ks.sig_pk):
                fail("ML-DSA-65 signature", "INVALID — the manifest was modified or forged")
            ok("ML-DSA-65 signature", "valid over the complete canonical manifest")
        else:
            ok("Manifest integrity", "STANDARD protection: header bound as AES-GCM associated data")

        c = payload["cipher"]
        if len(ciphertext) != c["ciphertext_len"] or hashlib.sha256(ciphertext).hexdigest() != c["ciphertext_sha256"]:
            fail("Ciphertext integrity", "length/SHA-256 does not match the manifest (ciphertext altered)")
        ok("Ciphertext integrity", "length and SHA-256 match the manifest")

        if protection == "PQC":
            k = payload["kem"]
            if k["key_id"] != ks.kem_key_id:
                fail("ML-KEM key", "wrapped under a different KEM key than this keystore's")
            doc_key = unwrap_aes_key(ks.kem_sk, _unb64(k["ciphertext"]), _unb64(k["hkdf"]["salt"]),
                                     _unb64(k["wrap"]["nonce"]), _unb64(k["wrap"]["wrapped_key"]),
                                     _kem_context(doc_id, k["key_id"]))
            ok("ML-KEM-768 key recovery", "AES key recovered (decapsulation + HKDF-SHA256 + AES-GCM unwrap)")
        else:
            doc_key = ks.storage_key
            ok("Key recovery", "standard storage key from the keystore")

        core = {k_: payload[k_] for k_ in ("doc_id", "protection_level", "sensitivity_level", "created_at")}
        plaintext = decrypt_bytes(_unb64(c["nonce"]), ciphertext, doc_key, _aad(core))
        ok("AES-256-GCM decryption", f"authentication tag valid; {len(plaintext)} bytes recovered")
    except SecurityError:
        raise
    except InvalidTag as e:
        fail("AES-256-GCM decryption", "authentication tag INVALID — data, key or header was altered")
        raise SecurityError("AES-GCM authentication failed") from e      # pragma: no cover
    except (KeyError, ValueError, TypeError) as e:
        fail("Manifest structure", f"malformed manifest: {type(e).__name__}: {e}")
    return plaintext, {"steps": steps, "protection_level": protection,
                       "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3), "format": "v2"}


def _open_legacy(doc_id, doc, ciphertext, ks, expected_protection, steps, t0):
    try:
        protection = doc.get("protection_level", "PQC")
        if expected_protection and protection != expected_protection:
            raise SecurityError(f"legacy manifest says {protection}, registry says {expected_protection}")
        if protection == "PQC":
            if not verify_document(ciphertext, _unb64(doc["signature"]), ks.sig_pk):
                raise SecurityError("legacy ML-DSA signature INVALID")
            steps.append({"step": "ML-DSA-65 signature (legacy v1: ciphertext only)", "ok": True, "detail": "valid"})
            key = unwrap_aes_key_v1(ks.kem_sk, _unb64(doc["kem_ciphertext"]), _unb64(doc["wrap_nonce"]),
                                    _unb64(doc["wrapped_key"]))
            steps.append({"step": "ML-KEM key recovery (legacy v1 derivation)", "ok": True, "detail": ""})
        else:
            key = ks.storage_key
        plaintext = decrypt_bytes(_unb64(doc["aes_nonce"]), ciphertext, key)
        steps.append({"step": "AES-256-GCM decryption", "ok": True, "detail": f"{len(plaintext)} bytes"})
    except SecurityError:
        raise
    except (InvalidTag, KeyError, ValueError) as e:
        raise SecurityError(f"legacy package failed verification: {type(e).__name__}") from e
    return plaintext, {"steps": steps, "protection_level": protection, "format": "v1-legacy",
                       "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3)}
