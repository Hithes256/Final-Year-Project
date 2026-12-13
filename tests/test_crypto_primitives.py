import hashlib
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from modules.encryption import decrypt_bytes, encrypt_bytes, generate_aes_key
from modules.pqc_protection import (canonical_json, derive_wrap_key, generate_kem_keypair, generate_signing_keypair,
                                    sign_manifest, unwrap_aes_key, unwrap_aes_key_v1, verify_manifest, wrap_aes_key)

# ------------------------------------------------------------------ AES-256-GCM
def test_aes_key_is_256_bit_and_unique():
    assert len(generate_aes_key()) == 32 and generate_aes_key() != generate_aes_key()


def test_round_trip_and_fresh_nonce_each_time():
    k = generate_aes_key()
    a, b = encrypt_bytes(b"secret judgment", k), encrypt_bytes(b"secret judgment", k)
    assert a["nonce"] != b["nonce"] and a["ciphertext"] != b["ciphertext"]
    assert decrypt_bytes(a["nonce"], a["ciphertext"], k) == b"secret judgment"


def test_wrong_key_and_tampering_fail():
    k = generate_aes_key()
    e = encrypt_bytes(b"data", k)
    with pytest.raises(InvalidTag):
        decrypt_bytes(e["nonce"], e["ciphertext"], generate_aes_key())
    with pytest.raises(InvalidTag):
        decrypt_bytes(e["nonce"], bytes([e["ciphertext"][0] ^ 1]) + e["ciphertext"][1:], k)
    with pytest.raises(InvalidTag):
        decrypt_bytes(os.urandom(12), e["ciphertext"], k)


def test_aad_is_authenticated():
    k = generate_aes_key()
    e = encrypt_bytes(b"data", k, aad=b"doc-1")
    assert decrypt_bytes(e["nonce"], e["ciphertext"], k, aad=b"doc-1") == b"data"
    with pytest.raises(InvalidTag):
        decrypt_bytes(e["nonce"], e["ciphertext"], k, aad=b"doc-2")
    with pytest.raises(InvalidTag):
        decrypt_bytes(e["nonce"], e["ciphertext"], k, aad=None)


# ------------------------------------------------------------------ ML-KEM + HKDF
def test_kem_wrap_round_trip_with_context():
    sk, pk = generate_kem_keypair()
    key = generate_aes_key()
    w = wrap_aes_key(key, pk, b"ctx-A")
    assert unwrap_aes_key(sk, w["kem_ciphertext"], w["hkdf_salt"], w["wrap_nonce"], w["wrapped_key"], b"ctx-A") == key


def test_wrap_is_bound_to_context():
    sk, pk = generate_kem_keypair()
    w = wrap_aes_key(generate_aes_key(), pk, b"doc-1")
    with pytest.raises(InvalidTag):
        unwrap_aes_key(sk, w["kem_ciphertext"], w["hkdf_salt"], w["wrap_nonce"], w["wrapped_key"], b"doc-2")


def test_wrap_is_randomised_and_salt_is_256_bit():
    sk, pk = generate_kem_keypair()
    key = generate_aes_key()
    a, b = wrap_aes_key(key, pk, b"c"), wrap_aes_key(key, pk, b"c")
    assert a["kem_ciphertext"] != b["kem_ciphertext"] and a["hkdf_salt"] != b["hkdf_salt"]
    assert len(a["hkdf_salt"]) == 32 and len(a["wrapped_key"]) == 32 + 16


@pytest.mark.parametrize("field", ["kem_ciphertext", "hkdf_salt", "wrap_nonce", "wrapped_key"])
def test_any_modified_wrap_field_fails(field):
    sk, pk = generate_kem_keypair()
    key = generate_aes_key()
    w = wrap_aes_key(key, pk, b"c")
    w[field] = bytes([w[field][0] ^ 0xFF]) + w[field][1:]
    try:
        out = unwrap_aes_key(sk, w["kem_ciphertext"], w["hkdf_salt"], w["wrap_nonce"], w["wrapped_key"], b"c")
        assert out != key
    except InvalidTag:
        pass


def test_wrong_kem_private_key_cannot_unwrap():
    sk1, pk1 = generate_kem_keypair()
    sk2, _ = generate_kem_keypair()
    key = generate_aes_key()
    w = wrap_aes_key(key, pk1, b"c")
    with pytest.raises(InvalidTag):
        unwrap_aes_key(sk2, w["kem_ciphertext"], w["hkdf_salt"], w["wrap_nonce"], w["wrapped_key"], b"c")


def test_hkdf_derivation_properties():
    ss, salt, kct = os.urandom(32), os.urandom(32), os.urandom(1088)
    k = derive_wrap_key(ss, salt, kct, b"c")
    assert len(k) == 32 and k == derive_wrap_key(ss, salt, kct, b"c")                       # deterministic
    assert k != derive_wrap_key(ss, os.urandom(32), kct, b"c")                              # salt matters
    assert k != derive_wrap_key(ss, salt, os.urandom(1088), b"c")                           # KEM ct bound
    assert k != derive_wrap_key(ss, salt, kct, b"other")                                    # context bound
    assert k != hashlib.sha256(ss).digest()                                                 # NOT the old derivation


def test_legacy_v1_derivation_still_readable():
    sk, pk = generate_kem_keypair()
    ss, kct = pk.encapsulate()
    key, nonce = generate_aes_key(), os.urandom(12)
    wrapped = AESGCM(hashlib.sha256(ss).digest()).encrypt(nonce, key, None)               # exactly what v1 did
    assert unwrap_aes_key_v1(sk, kct, nonce, wrapped) == key


# ------------------------------------------------------------------ ML-DSA manifest signatures
PAYLOAD = {"doc_id": "d1", "protection_level": "PQC", "cipher": {"nonce": "AAA", "len": 5}, "n": 3}


def test_canonical_json_is_order_independent_and_compact():
    a = canonical_json({"b": 1, "a": {"y": 2, "x": 1}})
    b = canonical_json({"a": {"x": 1, "y": 2}, "b": 1})
    assert a == b == b'{"a":{"x":1,"y":2},"b":1}'
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})


def test_manifest_signature_round_trip():
    sk, pk = generate_signing_keypair()
    sig = sign_manifest(PAYLOAD, sk)
    assert verify_manifest(PAYLOAD, sig, pk) is True
    assert verify_manifest(dict(reversed(list(PAYLOAD.items()))), sig, pk) is True         # key order irrelevant


@pytest.mark.parametrize("mutate", [
    lambda p: p.update(doc_id="d2"), lambda p: p.update(protection_level="STANDARD"),
    lambda p: p["cipher"].update(len=6), lambda p: p.update(extra="field"), lambda p: p.pop("n"),
])
def test_any_manifest_change_invalidates_signature(mutate):
    sk, pk = generate_signing_keypair()
    sig = sign_manifest(PAYLOAD, sk)
    import copy
    p = copy.deepcopy(PAYLOAD)
    mutate(p)
    assert verify_manifest(p, sig, pk) is False


def test_wrong_key_flipped_signature_and_domain_separation():
    sk, pk = generate_signing_keypair()
    _, other_pk = generate_signing_keypair()
    sig = sign_manifest(PAYLOAD, sk)
    assert verify_manifest(PAYLOAD, sig, other_pk) is False
    assert verify_manifest(PAYLOAD, bytes([sig[0] ^ 1]) + sig[1:], pk) is False
    assert verify_manifest(PAYLOAD, sig[:-1], pk) is False
    context_free = sk.sign(canonical_json(PAYLOAD))                                        # no domain-separation context
    assert verify_manifest(PAYLOAD, context_free, pk) is False
