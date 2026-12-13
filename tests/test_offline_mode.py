"""Proof that the entire pipeline operates 100% offline with zero LLM dependencies and zero network access."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SCRIPT = r'''
import json, os, socket, sys

for m in ("ollama", "pydantic"):
    sys.modules[m] = None

def no_network(*a, **k):
    raise RuntimeError("NETWORK ACCESS ATTEMPTED")
socket.socket.connect = no_network
socket.socket.connect_ex = no_network
socket.create_connection = no_network
socket.getaddrinfo = no_network

sys.path.insert(0, os.environ["PROJECT_ROOT"]); sys.path.insert(0, os.path.join(os.environ["PROJECT_ROOT"], "tests"))
import config
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from modules.key_manager import Keystore
from database import database as db
from modules import pipeline as pl
from helpers import CRIMINAL_HEADER, HIGH_SENSITIVITY_BODY, LOW_SENSITIVITY_BODY, make_pdf

db.init_db()
ks = Keystore(kem_sk=mlkem.MLKEM768PrivateKey.generate(), sig_sk=mldsa.MLDSA65PrivateKey.generate(),
              storage_key=AESGCM.generate_key(256), metadata_key=AESGCM.generate_key(256))
docs = {
    "low": make_pdf(CRIMINAL_HEADER + LOW_SENSITIVITY_BODY),
    "high": make_pdf(CRIMINAL_HEADER + HIGH_SENSITIVITY_BODY),
    "uncertain": make_pdf("IN THE HIGH COURT OF PATNA. Judgment. Petitioner versus Respondent. Adjourned. Dated: 01-01-2021"),
}
out = {}
for mode in ("rules", "regex"):
    config.DEFAULT_ANALYSIS_MODE = mode
    for name, pdf in docs.items():
        res = pl.process_pdf(pdf, ks, mode=mode, allow_duplicate=True)
        a, s = res["analysis"], res["stored"]
        if s["status"] == "PENDING_REVIEW":
            assert s["in_sql_registry"] is False
            assert db.get_document(s["doc_id"]) is None
            pt, rep = pl.decrypt_document(s["doc_id"], ks, purpose="review")
            try:
                pl.certificate_for(s["doc_id"], ks)
                cert_ok = False  # must be blocked before approval
            except PermissionError:
                pl.review_document(s["doc_id"], ks, "APPROVE", "Offline Reviewer", "Verified")
                assert db.get_document(s["doc_id"]) is not None
                cert_ok = len(pl.certificate_for(s["doc_id"], ks)) > 1000
        else:
            pt, rep = pl.decrypt_document(s["doc_id"], ks, purpose="review")
            cert_ok = len(pl.certificate_for(s["doc_id"], ks)) > 1000
        out[f"{mode}/{name}"] = {
            "ok": a["ok"],
            "mode": a["analysis_mode"],
            "level": a["sensitivity"]["sensitivity_level"],
            "status": s["status"],
            "roundtrip": pt == pdf,
            "cert": cert_ok,
        }
out["_llm_module_loaded"] = sys.modules.get("modules.llm_document_analyzer") is not None
print("RESULT:" + json.dumps(out))
'''


def run_offline(tmp_path, extra_env=None):
    env = {
        **os.environ,
        "PROJECT_ROOT": ROOT,
        "JUDGMENT_KEYS_DIR": str(tmp_path / "k"),
        "JUDGMENT_STORAGE_DIR": str(tmp_path / "s"),
        "JUDGMENT_PENDING_DIR": str(tmp_path / "p"),
        "JUDGMENT_REJECTED_DIR": str(tmp_path / "r"),
        "JUDGMENT_DB_DIR": str(tmp_path / "d"),
        **(extra_env or {}),
    }
    return subprocess.run(
        [sys.executable, "-c", SCRIPT],
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
        timeout=240,
    )


@pytest.fixture(scope="module")
def offline_result(tmp_path_factory):
    p = run_offline(tmp_path_factory.mktemp("offline"))
    assert p.returncode == 0, p.stderr[-2000:]
    return json.loads(next(l for l in p.stdout.splitlines() if l.startswith("RESULT:"))[7:])


def test_full_pipeline_works_offline_with_zero_llm_or_network(offline_result):
    res = dict(offline_result)
    assert res.pop("_llm_module_loaded") is False
    assert len(res) == 6 and all(r["ok"] and r["roundtrip"] and r["cert"] for r in res.values())
    assert {r["mode"] for k, r in res.items() if k.startswith("rules/")} == {"rules"}
    assert {r["mode"] for k, r in res.items() if k.startswith("regex/")} == {"regex"}
    assert res["rules/high"]["level"] in ("HIGH", "CRITICAL")
    assert res["rules/uncertain"]["status"] == "PENDING_REVIEW"


def test_offline_execution_is_deterministic_across_runs(tmp_path_factory):
    a = json.loads(
        next(l for l in run_offline(tmp_path_factory.mktemp("off_a")).stdout.splitlines() if l.startswith("RESULT:"))[7:]
    )
    b = json.loads(
        next(l for l in run_offline(tmp_path_factory.mktemp("off_b")).stdout.splitlines() if l.startswith("RESULT:"))[7:]
    )
    assert a == b
