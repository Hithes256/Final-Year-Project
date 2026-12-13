import base64
import hashlib
import json
import os
import uuid

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import config
from modules import secure_storage as ss
from modules.encryption import encrypt_bytes
from modules.pqc_protection import sign_document

PDF = os.urandom(20_000) + b"%PDF-fake"


def seal(ks, prot="PQC", level="HIGH", **kw):
    return ss.seal_document(PDF, ks, prot, level, 70, **kw)


def manifest_path(r):
    return os.path.join(r["folder"], "manifest.json")


def edit_manifest(r, fn):
    with open(manifest_path(r)) as f:
        doc = json.load(f)
    fn(doc)
    with open(manifest_path(r), "w") as f:
        json.dump(doc, f)


@pytest.mark.parametrize("prot", ["PQC", "STANDARD"])
def test_round_trip(sandbox, ks, prot):
    r = seal(ks, prot, "HIGH" if prot == "PQC" else "LOW")
    pt, rep = ss.open_document(r["doc_id"], ks, expected_protection=prot)
    assert pt == PDF and all(s["ok"] for s in rep["steps"]) and rep["format"] == "v2"


def test_pqc_verifies_signature_before_decrypting(sandbox, ks):
    steps = [s["step"] for s in ss.open_document(seal(ks)["doc_id"], ks)[1]["steps"]]
    assert steps.index("ML-DSA-65 signature") < steps.index("AES-256-GCM decryption")
    assert steps.index("ML-DSA-65 signature") < steps.index("ML-KEM-768 key recovery")


def test_pqc_manifest_is_fully_signed_and_has_expected_fields(sandbox, ks):
    r = seal(ks)
    doc = json.load(open(manifest_path(r)))
    p = doc["manifest"]
    assert doc["signature"] and p["manifest_version"] == 2
    for k in ("doc_id", "protection_level", "sensitivity_level", "sensitivity_score", "created_at", "cipher", "kem", "signature"):
        assert k in p
    assert p["kem"]["alg"] == "ML-KEM-768" and p["kem"]["hkdf"]["hash"] == "SHA-256"
    assert p["cipher"]["ciphertext_sha256"] == r["ciphertext_sha256"]


def test_standard_has_no_pqc_material(sandbox, ks):
    p = json.load(open(manifest_path(seal(ks, "STANDARD", "LOW"))))
    assert p["signature"] is None and "kem" not in p["manifest"]


# ---------------------------------------------------------------- tamper detection (PQC)
@pytest.mark.parametrize("name,fn", [
    ("sensitivity_level", lambda d: d["manifest"].__setitem__("sensitivity_level", "LOW")),
    ("sensitivity_score", lambda d: d["manifest"].__setitem__("sensitivity_score", 1)),
    ("created_at", lambda d: d["manifest"].__setitem__("created_at", "2000-01-01T00:00:00+00:00")),
    ("aes_nonce", lambda d: d["manifest"]["cipher"].__setitem__("nonce", base64.b64encode(os.urandom(12)).decode())),
    ("ciphertext_len", lambda d: d["manifest"]["cipher"].__setitem__("ciphertext_len", 5)),
    ("ciphertext_hash", lambda d: d["manifest"]["cipher"].__setitem__("ciphertext_sha256", "0" * 64)),
    ("wrapped_key", lambda d: d["manifest"]["kem"]["wrap"].__setitem__("wrapped_key", base64.b64encode(os.urandom(48)).decode())),
    ("kem_ciphertext", lambda d: d["manifest"]["kem"].__setitem__("ciphertext", base64.b64encode(os.urandom(1088)).decode())),
    ("hkdf_salt", lambda d: d["manifest"]["kem"]["hkdf"].__setitem__("salt", base64.b64encode(os.urandom(32)).decode())),
    ("extra_field", lambda d: d["manifest"].__setitem__("injected", True)),
    ("downgrade_to_standard", lambda d: d["manifest"].__setitem__("protection_level", "STANDARD")),
    ("signature_removed", lambda d: d.__setitem__("signature", None)),
    ("signature_flipped", lambda d: d.__setitem__("signature", base64.b64encode(
        bytes([base64.b64decode(d["signature"])[0] ^ 1]) + base64.b64decode(d["signature"])[1:]).decode())),
    ("version", lambda d: d["manifest"].__setitem__("manifest_version", 99)),
])
def test_pqc_manifest_tampering_is_detected(sandbox, ks, name, fn):
    r = seal(ks)
    edit_manifest(r, fn)
    with pytest.raises(ss.SecurityError):
        ss.open_document(r["doc_id"], ks)


def test_ciphertext_bitflip_detected(sandbox, ks):
    r = seal(ks)
    path = os.path.join(r["folder"], "document.enc")
    data = bytearray(open(path, "rb").read())
    data[100] ^= 0x01
    open(path, "wb").write(bytes(data))
    with pytest.raises(ss.SecurityError, match="Ciphertext integrity"):
        ss.open_document(r["doc_id"], ks)


def test_truncated_and_appended_ciphertext_detected(sandbox, ks):
    for mutate in (lambda b: b[:-10], lambda b: b + b"\x00"):
        r = seal(ks)
        path = os.path.join(r["folder"], "document.enc")
        open(path, "wb").write(mutate(open(path, "rb").read()))
        with pytest.raises(ss.SecurityError):
            ss.open_document(r["doc_id"], ks)


def test_swapping_manifests_between_documents_detected(sandbox, ks):
    a, b = seal(ks), seal(ks)
    open(manifest_path(a), "w").write(open(manifest_path(b)).read())          # a gets b's (validly signed) manifest
    with pytest.raises(ss.SecurityError):
        ss.open_document(a["doc_id"], ks)


def test_swapping_ciphertexts_between_documents_detected(sandbox, ks):
    a, b = seal(ks), seal(ks)
    open(os.path.join(a["folder"], "document.enc"), "wb").write(open(os.path.join(b["folder"], "document.enc"), "rb").read())
    with pytest.raises(ss.SecurityError):
        ss.open_document(a["doc_id"], ks)


def test_signature_by_a_different_key_is_rejected(sandbox, ks, other_ks):
    r = seal(other_ks)                                   # sealed & signed by someone else's keystore
    with pytest.raises(ss.SecurityError, match="different key"):
        ss.open_document(r["doc_id"], ks)


def test_registry_protection_mismatch_detected(sandbox, ks):
    r = seal(ks)
    with pytest.raises(ss.SecurityError, match="registry"):
        ss.open_document(r["doc_id"], ks, expected_protection="STANDARD")


# ---------------------------------------------------------------- tamper detection (STANDARD, AAD-bound)
@pytest.mark.parametrize("name,fn", [
    ("sensitivity_level", lambda d: d["manifest"].__setitem__("sensitivity_level", "HIGH")),
    ("created_at", lambda d: d["manifest"].__setitem__("created_at", "1999-01-01")),
    ("nonce", lambda d: d["manifest"]["cipher"].__setitem__("nonce", base64.b64encode(os.urandom(12)).decode())),
    ("upgrade_to_pqc", lambda d: d["manifest"].__setitem__("protection_level", "PQC")),
])
def test_standard_manifest_tampering_is_detected_via_aad(sandbox, ks, name, fn):
    r = seal(ks, "STANDARD", "LOW")
    edit_manifest(r, fn)
    with pytest.raises(ss.SecurityError):
        ss.open_document(r["doc_id"], ks)


def test_standard_ciphertext_cannot_be_moved_to_another_doc_id(sandbox, ks):
    a, b = seal(ks, "STANDARD", "LOW"), seal(ks, "STANDARD", "LOW")
    shutil_copy = lambda s, d: open(d, "wb").write(open(s, "rb").read())
    shutil_copy(os.path.join(b["folder"], "document.enc"), os.path.join(a["folder"], "document.enc"))
    shutil_copy(manifest_path(b), manifest_path(a))
    with pytest.raises(ss.SecurityError):                # manifest doc_id != folder doc_id
        ss.open_document(a["doc_id"], ks)


def test_wrong_keystore_cannot_open(sandbox, ks, other_ks):
    r = seal(ks, "STANDARD", "LOW")
    with pytest.raises(ss.SecurityError):
        ss.open_document(r["doc_id"], other_ks)


# ---------------------------------------------------------------- safety & hygiene
@pytest.mark.parametrize("bad", ["../../etc/passwd", "abc", "", "00000000-0000-0000-0000-00000000000g"])
def test_path_traversal_ids_rejected(sandbox, ks, bad):
    with pytest.raises(ValueError):
        ss.open_document(bad, ks)


def test_missing_package_raises_filenotfound(sandbox, ks):
    with pytest.raises(FileNotFoundError):
        ss.open_document(str(uuid.uuid4()), ks)


def test_sealing_never_overwrites_existing_doc(sandbox, ks):
    r = seal(ks)
    with pytest.raises(FileExistsError):
        seal(ks, doc_id=r["doc_id"])


def test_no_temp_files_left_behind(sandbox, ks):
    r = seal(ks)
    assert sorted(os.listdir(r["folder"])) == ["document.enc", "manifest.json"]


def test_invalid_protection_level_rejected(sandbox, ks):
    with pytest.raises(ValueError):
        ss.seal_document(PDF, ks, "NONE", "LOW", 1)


def test_plaintext_not_present_in_stored_files(sandbox, ks):
    marker = b"UNIQUE-PLAINTEXT-MARKER-" * 20
    r = ss.seal_document(marker, ks, "PQC", "HIGH", 70)
    assert marker[:40] not in open(os.path.join(r["folder"], "document.enc"), "rb").read()


def test_overhead_numbers_and_timings_reported(sandbox, ks):
    pqc, std = seal(ks), seal(ks, "STANDARD", "LOW")
    assert pqc["sizes"]["overhead"] > std["sizes"]["overhead"] > 16               # GCM tag + manifest at least
    assert {"aes_encrypt_ms", "kem_wrap_ms", "sign_ms", "write_ms"} <= set(pqc["timings_ms"])
    assert {"aes_encrypt_ms", "write_ms"} == set(std["timings_ms"])


# ---------------------------------------------------------------- legacy v1 packages stay readable
def _write_v1(ks, protection, folder_root):
    doc_id = str(uuid.uuid4())
    folder = os.path.join(folder_root, doc_id)
    os.makedirs(folder)
    if protection == "PQC":
        key = os.urandom(32)
        enc = encrypt_bytes(PDF, key)
        ss_, kct = ks.kem_pk.encapsulate()
        wn = os.urandom(12)
        wrapped = AESGCM(hashlib.sha256(ss_).digest()).encrypt(wn, key, None)
        manifest = {"doc_id": doc_id, "protection_level": "PQC", "aes_nonce": base64.b64encode(enc["nonce"]).decode(),
                    "kem_ciphertext": base64.b64encode(kct).decode(), "wrap_nonce": base64.b64encode(wn).decode(),
                    "wrapped_key": base64.b64encode(wrapped).decode(),
                    "signature": base64.b64encode(sign_document(enc["ciphertext"], ks.sig_sk)).decode()}
    else:
        enc = encrypt_bytes(PDF, ks.storage_key)
        manifest = {"doc_id": doc_id, "protection_level": "STANDARD", "aes_nonce": base64.b64encode(enc["nonce"]).decode()}
    open(os.path.join(folder, "document.enc"), "wb").write(enc["ciphertext"])
    json.dump(manifest, open(os.path.join(folder, "manifest.json"), "w"))
    return doc_id


@pytest.mark.parametrize("prot", ["PQC", "STANDARD"])
def test_legacy_v1_packages_still_open(sandbox, ks, prot):
    doc_id = _write_v1(ks, prot, config.STORAGE_DIR)
    pt, rep = ss.open_document(doc_id, ks, expected_protection=prot)
    assert pt == PDF and rep["format"] == "v1-legacy"


def test_legacy_v1_tampering_still_detected(sandbox, ks):
    doc_id = _write_v1(ks, "PQC", config.STORAGE_DIR)
    path = os.path.join(config.STORAGE_DIR, doc_id, "document.enc")
    data = bytearray(open(path, "rb").read())
    data[5] ^= 1
    open(path, "wb").write(bytes(data))
    with pytest.raises(ss.SecurityError):
        ss.open_document(doc_id, ks)
