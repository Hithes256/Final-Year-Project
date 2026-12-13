"""Detection profiles (regex / rules), Ambiguity Guard, and comparison metrics."""
import csv
import json
import os

import pytest

import config
from database import database as db
from evaluation import compare_approaches as ca
from helpers import CRIMINAL_HEADER, LOW_SENSITIVITY_BODY, make_pdf
from modules import detection_modes as dm
from modules import pipeline as pl
from modules.sensitivity_engine import compute_sensitivity

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LABELS = os.path.join(ROOT, "evaluation", "data", "labeled", "labels.csv")
PDFS = os.path.join(ROOT, "evaluation", "data", "labeled", "pdfs")


def score(text, mode):
    return compute_sensitivity(text, mode=mode)


# ------------------------------------------------------------------ mode resolution
def test_default_is_offline_rules_and_rejects_llm():
    assert dm.resolve_mode(None) == "rules"
    assert dm.resolve_mode("rules") == "rules"
    assert dm.resolve_mode("regex") == "regex"
    with pytest.raises(ValueError):
        dm.resolve_mode("llm")


def test_configured_default_mode_honoured(monkeypatch):
    monkeypatch.setattr(config, "DEFAULT_ANALYSIS_MODE", "regex")
    assert dm.resolve_mode(None) == "regex"
    monkeypatch.setattr(config, "DEFAULT_ANALYSIS_MODE", "nonsense")
    assert dm.resolve_mode(None) == "rules"


def test_unknown_mode_rejected():
    with pytest.raises(ValueError):
        dm.resolve_mode("magic")


# ------------------------------------------------------------------ regex-only profile
def test_regex_only_rule_set_is_pure_syntax():
    ids = {r.id for r in dm.regex_only_rules()}
    assert {
        "pan_number",
        "phone_number",
        "email_address",
        "ifsc_code",
        "aadhaar_number",
        "exhibit_code",
        "witness_code",
        "statute_sexual_offence",
        "statute_homicide",
    } <= ids
    assert not ids & {"victim", "prosecutrix", "postmortem", "medical_report", "minor_person", "homicide", "sexual_offence"}


@pytest.mark.parametrize(
    "text,category",
    [
        ("Convicted under Section 376 IPC.", "sensitive_offence"),
        ("Charged under Section 302 IPC.", "sensitive_offence"),
        ("Section 326A was invoked.", "sensitive_offence"),
        ("Section 228A protects the name.", "confidential"),
        ("Exhibit Ex. P-3 was marked.", "evidence"),
        ("PW-4 deposed.", "evidence"),
        ("Aadhaar 1234 5678 9012 was shown.", "personal"),
        ("PAN ABCDE1234F", "personal"),
        ("Call 9876543210.", "personal"),
        ("IFSC SBIN0001234", "financial"),
        ("S/o Ram Lal, R/o Patna", "personal"),
    ],
)
def test_regex_only_detects_rigid_syntax(text, category):
    assert score(text, "regex")["breakdown"][category]["category_score"] > 0


def test_regex_only_is_blind_to_vocabulary_while_rules_sees_it():
    text = "The victim, a minor girl, was examined; the post mortem report recorded the murder and rape."
    r, k = score(text, "regex"), score(text, "rules")
    for cat in ("victim", "medical", "confidential", "sensitive_offence"):
        assert r["breakdown"][cat]["category_score"] == 0 and k["breakdown"][cat]["category_score"] > 0


def test_regex_mode_flows_through_the_real_pipeline(sandbox):
    pdf = make_pdf(CRIMINAL_HEADER + "The victim was examined. The post mortem report was exhibited. Section 302 IPC.")
    regex, rules = pl.analyze_pdf(pdf, mode="regex"), pl.analyze_pdf(pdf, mode="rules")
    assert regex["analysis_mode"] == "regex" and rules["analysis_mode"] == "rules"
    assert regex["sensitivity"]["breakdown"]["victim"]["category_score"] == 0
    assert rules["sensitivity"]["breakdown"]["victim"]["category_score"] > 0
    assert regex["display"]["case_type"] == rules["display"]["case_type"]


# ------------------------------------------------------------------ ambiguity guard
@pytest.mark.parametrize(
    "text,cue",
    [
        ("The accused had sexual intercourse with the girl without her consent.", "non_consensual_act"),
        ("A 14-year-old boy was molested by a neighbour.", "non_consensual_act"),
        ("The child, aged ten years, was taken to the forest.", "minor_age"),
        ("The girl, aged about nine years, was alone at home.", "minor_age"),
        ("He strangled his wife during the quarrel.", "lethal_violence"),
        ("The man was shot dead outside the shop.", "lethal_violence"),
        ("The doctor examined her and recorded bleeding injuries.", "clinical_findings"),
        ("The medical officer opined that fractures were present.", "clinical_findings"),
    ],
)
def test_ambiguity_cues_fire_on_unseen_paraphrase(text, cue):
    assert cue in {c["cue"] for c in dm.ambiguity_cues(text)}


@pytest.mark.parametrize(
    "text",
    [
        "No doctor was examined on behalf of the prosecution.",
        "The student, aged 21 years, filed the writ petition.",
        "The boy aged 25 years is the plaintiff's nephew.",
        "The court addressed the bail plea and granted bail.",
        "The tenant failed to pay rent and the suit is decreed.",
        "The accused was arrested and the first witness was examined.",
        "The doctor found the premises unsafe for habitation.",
        "The doctor recorded the statement of the complainant.",
        "PW-4, a doctor, appeared and was examined by the prosecution.",
        "The physician noted the date of the agreement.",
    ],
)
def test_ambiguity_cues_stay_quiet_on_benign_text(text):
    assert dm.ambiguity_cues(text) == []


def _validation():
    return {"review_required": False, "reasons": [], "conflicts": [], "notes": [], "status_recommendation": "ACTIVE"}


def test_guard_holds_unconfirmed_paraphrase_and_leaves_confirmed_content_alone():
    # Unconfirmed lethal violence without death/conviction confirmation in formal rule -> cue escalates
    para = "He strangled his wife during a heated quarrel."
    v = dm.apply_ambiguity_guard(_validation(), para, score(para, "rules"))
    assert v["review_required"] and v["status_recommendation"] == "PENDING_REVIEW" and v["ambiguity_cues"]

    confirmed = "The accused raped a minor girl aged twelve years; her identity is protected."
    assert dm.apply_ambiguity_guard(_validation(), confirmed, score(confirmed, "rules"))["review_required"] is False


def test_guard_reasons_contain_no_document_text():
    para = "Rambabu strangled Sita Devi in a quarrel."
    v = dm.apply_ambiguity_guard(_validation(), para, score(para, "rules"))
    blob = " ".join(v["reasons"])
    assert "Rambabu" not in blob and "Sita" not in blob and "page(s) [1]" in blob


def test_guard_suppresses_precedent_and_negation_false_positives_and_escalates_unconfirmed(sandbox, monkeypatch):
    pdf = make_pdf(CRIMINAL_HEADER + "The accused applies for bail. He strangled his wife during the quarrel. Dated: 01-01-2021 DISMISSED.")
    monkeypatch.setattr(config, "AMBIGUITY_GUARD", True)
    on = pl.analyze_pdf(pdf, mode="rules")
    monkeypatch.setattr(config, "AMBIGUITY_GUARD", False)
    off = pl.analyze_pdf(pdf, mode="rules")
    assert on["validation"]["review_required"] is True and off["validation"]["review_required"] is False
    assert on["status"] == "PENDING_REVIEW" and on["protection_level"] == "PQC"

    # Precedent trap: guard suppresses false positive
    trap = "Reliance was placed on an earlier decision in a murder trial. That case concerned different facts and is cited only for the general principle."
    monkeypatch.setattr(config, "AMBIGUITY_GUARD", True)
    with_guard = compute_sensitivity(trap)
    monkeypatch.setattr(config, "AMBIGUITY_GUARD", False)
    without_guard = compute_sensitivity(trap)
    assert with_guard["breakdown"]["sensitive_offence"]["category_score"] == 0
    assert without_guard["breakdown"]["sensitive_offence"]["category_score"] > 0


def test_guard_can_be_switched_off_by_config(monkeypatch):
    monkeypatch.setattr(config, "AMBIGUITY_GUARD", False)
    para = "He strangled his wife during a heated quarrel."
    v = _validation()
    assert dm.apply_ambiguity_guard(v, para, score(para, "rules")) is v


def test_analysis_mode_is_recorded_in_the_encrypted_blob_not_the_schema(sandbox, ks):
    r = pl.process_pdf(make_pdf(CRIMINAL_HEADER + LOW_SENSITIVITY_BODY), ks)
    assert pl.get_record(r["stored"]["doc_id"], ks)["sensitive"]["analysis_mode"] == "rules"
    with db.connect() as c:
        assert "analysis_mode" not in {x["name"] for x in c.execute("PRAGMA table_info(documents)")}


# ------------------------------------------------------------------ comparison tool
@pytest.mark.parametrize("b,c,p", [(0, 0, 1.0), (5, 0, 0.0625), (3, 3, 1.0), (10, 2, 158 / 4096), (0, 7, 2 / 128)])
def test_mcnemar_exact_known_values(b, c, p):
    assert ca.mcnemar_exact(b, c) == pytest.approx(p)


def test_comparison_compares_offline_approaches(tmp_path):
    rows = [r for r in csv.DictReader(open(LABELS)) if r["doc_id"] in ("L01", "L05", "M01", "H01", "C01", "N01", "X01")]
    labels = tmp_path / "labels.csv"
    with open(labels, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    out = tmp_path / "out"
    ca.main(
        [
            "--labels",
            str(labels),
            "--pdf-dir",
            PDFS,
            "--out",
            str(out),
            "--approaches",
            "regex,rules,rules_noguard",
            "--repeats",
            "2",
            "--bootstrap",
            "20",
        ]
    )
    rep = json.load(open(out / "comparison.json"))
    assert set(rep["approaches"]) == {"regex", "rules", "rules_noguard"}
    assert rep["approaches"]["rules"]["consistency"] == 1.0 and "regex vs rules" in rep["paired"]
    assert rep["approaches"]["regex"]["fpr_fnr"]["_pooled"]["fnr"] >= rep["approaches"]["rules"]["fpr_fnr"]["_pooled"]["fnr"]
