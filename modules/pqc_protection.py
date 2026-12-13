"""Post-quantum protection layer.

  * ML-KEM-768 (FIPS 203, "Kyber"): the per-document AES key is wrapped under a key derived from the
    ML-KEM shared secret. Derivation is HKDF-SHA256 with a random salt and an `info` string binding
    the protocol label, the KEM ciphertext hash and the document context — so a wrap key is unique
    to one (document, KEM ciphertext) pair and cannot be replayed elsewhere.
  * ML-DSA-65 (FIPS 204, "Dilithium"): signs the COMPLETE canonical security manifest (not just the
    ciphertext) under a domain-separation context string, so every field that matters is covered.
Requires cryptography >= 48 (native ML-KEM / ML-DSA).
"""
from __future__ import annotations

import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WRAP_LABEL = b"judgment-aes-key-wrap/v2"
MANIFEST_CONTEXT = b"JUDGMENT-MANIFEST/v2"     # ML-DSA context (domain separation, <= 255 bytes)


# ---------------- canonical serialisation ----------------
def canonical_json(obj) -> bytes:
    """Deterministic bytes for signing: sorted keys, no whitespace, ASCII-only, no NaN."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


# ---------------- ML-KEM-768: key wrapping ----------------
def generate_kem_keypair():
    sk = mlkem.MLKEM768PrivateKey.generate()
    return sk, sk.public_key()


def derive_wrap_key(shared_secret: bytes, salt: bytes, kem_ciphertext: bytes, context: bytes) -> bytes:
    info = WRAP_LABEL + b"\x00" + hashlib.sha256(kem_ciphertext).digest() + b"\x00" + context
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared_secret)


def wrap_aes_key(aes_key: bytes, kem_public_key, context: bytes = b"") -> dict:
    shared_secret, kem_ciphertext = kem_public_key.encapsulate()
    salt = os.urandom(32)
    wrap_key = derive_wrap_key(shared_secret, salt, kem_ciphertext, context)
    nonce = os.urandom(12)
    wrapped = AESGCM(wrap_key).encrypt(nonce, aes_key, WRAP_LABEL + b"\x00" + context)
    return {"kem_ciphertext": kem_ciphertext, "hkdf_salt": salt, "wrap_nonce": nonce, "wrapped_key": wrapped}


def unwrap_aes_key(kem_private_key, kem_ciphertext: bytes, hkdf_salt: bytes, wrap_nonce: bytes,
                   wrapped_key: bytes, context: bytes = b"") -> bytes:
    shared_secret = kem_private_key.decapsulate(kem_ciphertext)
    wrap_key = derive_wrap_key(shared_secret, hkdf_salt, kem_ciphertext, context)
    return AESGCM(wrap_key).decrypt(wrap_nonce, wrapped_key, WRAP_LABEL + b"\x00" + context)


# ---------------- ML-DSA-65: signatures ----------------
def generate_signing_keypair():
    sk = mldsa.MLDSA65PrivateKey.generate()
    return sk, sk.public_key()


def sign_manifest(payload: dict, signing_private_key) -> bytes:
    return signing_private_key.sign(canonical_json(payload), MANIFEST_CONTEXT)


def verify_manifest(payload: dict, signature: bytes, signing_public_key) -> bool:
    try:
        signing_public_key.verify(signature, canonical_json(payload), MANIFEST_CONTEXT)
        return True
    except Exception:
        return False


def sign_document(data: bytes, signing_private_key) -> bytes:          # generic helper (and v1 format)
    return signing_private_key.sign(data)


def verify_document(data: bytes, signature: bytes, signing_public_key) -> bool:
    try:
        signing_public_key.verify(signature, data)
        return True
    except Exception:
        return False


# ---------------- legacy v1 (read-only support for documents stored by the previous version) ----------------
def unwrap_aes_key_v1(kem_private_key, kem_ciphertext: bytes, wrap_nonce: bytes, wrapped_key: bytes) -> bytes:
    """v1 derived the wrap key as SHA-256(shared_secret) with no salt/context. Kept ONLY so
    existing documents remain readable; new documents never use it."""
    shared_secret = kem_private_key.decapsulate(kem_ciphertext)
    return AESGCM(hashlib.sha256(shared_secret).digest()).decrypt(wrap_nonce, wrapped_key, None)
