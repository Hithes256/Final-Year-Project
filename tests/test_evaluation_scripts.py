import csv
import json
import os
import shutil

import pytest

import config
from evaluation import (agreement, benchmark_encryption, build_labeled_dataset, calibrate_thresholds,
                        evaluate_classification, evaluate_metadata, prepare_labeling_sheet)
from evaluation.common import CATEGORIES, LEVELS, load_labels, run_predictions
from evaluation.metrics import cohen_kappa, normalize_date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "evaluation", "data", "labeled")
LABELS = os.path.join(DATA, "labels.csv")
PDFS = os.path.join(DATA, "pdfs")
SUBSET = ["L01", "M01", "H01", "C01", "N01", "X01"]


@pytest.fixture(scope="module")
def subset(tmp_path_factory):
    d = tmp_path_factory.mktemp("subset")
    rows = [r for r in load_labels(LABELS) if r["doc_id"] in SUBSET]
    with open(d / "labels.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return str(d / "labels.csv"), rows


# ------------------------------------------------------------------ the shipped dataset itself
def test_dataset_is_complete_and_values_are_valid():
    rows = load_labels(LABELS)
    assert len(rows) == 38 and len({r["doc_id"] for r in rows}) == 38
    for r in rows:
        assert os.path.getsize(os.path.join(PDFS, r["file"])) > 500
        assert r["label_level"] in LEVELS and r["label_case_type"] in ("CRIMINAL", "NON_CRIMINAL", "UNCERTAIN")
        assert r["label_is_legal"] in ("0", "1") and all(r[f"label_{c}"] in ("0", "1") for c in CATEGORIES)
        if r["ref_date"]:
            assert normalize_date(r["ref_date"]) == r["ref_date"]            # ISO


def test_labels_obey_the_written_rubric():
    """Self-consistency of the hand labels with LABELING_GUIDE.md (catches annotation slips)."""
    for r in load_labels(LABELS):
        cats = {c for c in CATEGORIES if r[f"label_{c}"] == "1"}
        lvl = LEVELS.index(r["label_level"])
        if r["label_level"] == "LOW":
            assert not cats, (r["doc_id"], cats)                              # LOW => nothing sensitive
        if "sensitive_offence" in cats:
            assert lvl >= LEVELS.index("HIGH"), r["doc_id"]                   # serious offence => HIGH+
        if {"victim", "medical"} <= cats:
            assert lvl >= LEVELS.index("HIGH"), r["doc_id"]
        if r["label_is_legal"] == "0":
            assert r["label_case_type"] == "UNCERTAIN" and not cats


def test_dataset_covers_every_level_and_category_with_hard_cases():
    rows = load_labels(LABELS)
    assert {r["label_level"] for r in rows} == set(LEVELS)
    assert all(sum(r[f"label_{c}"] == "1" for r in rows) >= 3 for c in CATEGORIES)
    assert {"easy", "hard", "adversarial"} <= {r["difficulty"] for r in rows}
    assert any(r["scanned"] == "1" for r in rows) and any(int(r["n_pages"]) > 1 for r in rows)


def test_dataset_build_is_deterministic(tmp_path):
    build_labeled_dataset.build(str(tmp_path))
    assert open(tmp_path / "labels.csv").read() == open(LABELS).read()
    assert len(os.listdir(tmp_path / "pdfs")) == 38


# ------------------------------------------------------------------ classification evaluator
def test_evaluator_on_real_pipeline_output_is_internally_consistent(subset):
    path, rows = subset
    preds = run_predictions(rows, PDFS, "rules")
    R = evaluate_classification.evaluate(rows, preds, n_boot=50)
    n = len(rows)
    assert sum(map(sum, R["case_type"]["confusion_matrix"])) == n
    assert sum(map(sum, R["level"]["confusion_matrix"])) == n - len(R["unanalysed_held"])
    s = R["safety"]
    need_pqc = {r["doc_id"] for r in rows if r["label_level"] in ("HIGH", "CRITICAL")}
    assert set(s["silent_under_protected"]) <= need_pqc
    assert 0 <= s["hold_rate"] <= 1 and 0 <= s["error_capture_rate"] <= 1
    assert set(R["categories"]["per_label"]) == set(CATEGORIES)
    md = evaluate_classification.render_markdown("t", R, {"cpu": "x"})
    assert "Silently under-protected" in md and "| true \\ pred |" in md


def test_classification_cli_writes_all_artifacts(subset, tmp_path):
    path, _ = subset
    out = str(tmp_path / "out")
    assert evaluate_classification.main(["--labels", path, "--pdf-dir", PDFS, "--out", out, "--modes", "rules", "--bootstrap", "20"]) == 0
    for f in ("predictions_rules.jsonl", "classification_metrics_rules.json", "per_document_rules.csv", "classification_report_rules.md"):
        assert os.path.getsize(os.path.join(out, f)) > 50
    pred = json.loads(open(os.path.join(out, "predictions_rules.jsonl")).readline())
    assert "text" not in pred                                                 # predictions never carry document text


def test_unsupported_mode_is_rejected(subset, tmp_path):
    path, _ = subset
    with pytest.raises(SystemExit):
        evaluate_classification.main(["--labels", path, "--pdf-dir", PDFS, "--out", str(tmp_path), "--modes", "llm"])


def test_metadata_cli(subset, tmp_path):
    path, _ = subset
    out = str(tmp_path / "m")
    evaluate_metadata.main(["--labels", path, "--pdf-dir", PDFS, "--out", out, "--mode", "rules"])
    m = json.load(open(os.path.join(out, "metadata_metrics_rules.json")))
    assert set(m["per_field"]) >= {"court", "case_number", "date", "judge"} and 0 <= m["micro_exact_match"] <= 1
    assert m["per_field"]["date"]["n_with_reference"] >= 4


# ------------------------------------------------------------------ calibration
def test_spearman_known_values():
    assert calibrate_thresholds.spearman([1, 2, 3, 4], [1, 2, 3, 4]) == pytest.approx(1.0)
    assert calibrate_thresholds.spearman([1, 2, 3, 4], [4, 3, 2, 1]) == pytest.approx(-1.0)
    assert calibrate_thresholds.spearman([1, 1, 1], [1, 2, 3]) == 0.0


def test_level_from_thresholds_boundaries():
    t = (10, 20, 30)
    assert [calibrate_thresholds.level_from_thresholds(s, t) for s in (0, 10, 11, 20, 21, 30, 31)] == \
        ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL"]


def test_fit_recovers_separable_thresholds_and_loss_is_asymmetric():
    scores = [1, 2, 12, 14, 22, 25, 40, 45]
    truth = ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"]
    t = calibrate_thresholds.fit_thresholds(scores, truth)
    assert calibrate_thresholds.evaluate_thresholds(scores, truth, t)["accuracy"] == 1.0
    under = calibrate_thresholds.loss([5], ["HIGH"], (10, 20, 30))            # predicted LOW, true HIGH (2 levels under)
    over = calibrate_thresholds.loss([25], ["LOW"], (10, 20, 30))             # predicted HIGH, true LOW (2 levels over)
    assert under == 3 * over


def test_cross_validation_is_held_out_and_deterministic():
    scores = [1, 2, 3, 12, 14, 15, 22, 25, 27, 40, 45, 48]
    truth = ["LOW"] * 3 + ["MEDIUM"] * 3 + ["HIGH"] * 3 + ["CRITICAL"] * 3
    a, b = calibrate_thresholds.cross_validate(scores, truth, k=3, seed=1), calibrate_thresholds.cross_validate(scores, truth, k=3, seed=1)
    assert a == b and len(a["fold_thresholds"]) == 3 and a["accuracy"] >= 0.75


def test_calibration_cli_never_modifies_config(tmp_path, subset):
    path, rows = subset
    preds = run_predictions(rows, PDFS, "rules")
    pj = tmp_path / "p.jsonl"
    pj.write_text("\n".join(json.dumps(p, default=str) for p in preds))
    before = open(os.path.join(ROOT, "config.py")).read()
    calibrate_thresholds.main(["--labels", path, "--predictions", str(pj), "--out", str(tmp_path), "--folds", "2"])
    assert open(os.path.join(ROOT, "config.py")).read() == before
    assert os.path.exists(tmp_path / "threshold_calibration.md")


# ------------------------------------------------------------------ benchmark
def test_benchmark_measures_real_paths_and_pqc_costs_more(tmp_path):
    ks = benchmark_encryption.make_keystore()
    tmp = str(tmp_path / "b")
    os.makedirs(tmp)
    std = benchmark_encryption.bench_document(200_000, "STANDARD", 3, ks, tmp, warmup=1)
    pqc = benchmark_encryption.bench_document(200_000, "PQC", 3, ks, tmp, warmup=1)
    assert len(std) == len(pqc) == 3 and os.listdir(tmp) == []                  # cleaned up after itself
    assert pqc[0]["overhead_bytes"] > std[0]["overhead_bytes"] > 0
    assert pqc[0]["sign_ms"] > 0 and std[0]["sign_ms"] == 0 and std[0]["kem_wrap_ms"] == 0
    assert all(r["seal_total_ms"] >= r["crypto_only_ms"] for r in std + pqc)


def test_benchmark_cli_outputs(tmp_path):
    out = str(tmp_path / "enc")
    benchmark_encryption.main(["--sizes-mb", "0.05", "--reps", "2", "--reps-large", "2", "--micro-reps", "3", "--out", out])
    R = json.load(open(os.path.join(out, "encryption_benchmark.json")))
    assert R["comparison"][0]["extra_stored_bytes"] > 5000 and "ML-DSA-65 verify" in R["micro"]
    assert "PQC overhead" in open(os.path.join(out, "encryption_benchmark.md")).read()


def test_summarize_statistics():
    s = benchmark_encryption.summarize([1, 2, 3, 4, 5])
    assert (s["mean"], s["median"], s["min"], s["max"], s["n"]) == (3, 3, 1, 5, 5) and s["std"] == pytest.approx(1.5811, abs=1e-3)


# ------------------------------------------------------------------ real-data labelling workflow
def fake_df(n=40):
    import pandas as pd
    return pd.DataFrame({"Case_Title": ["CRL.A. 5/2020 of X vs State", "Civil Suit 3/2019 of A vs B"] * (n // 2),
                         "DOCKET_NUMBER": [f"N{i}" for i in range(n)], "court_name": ["Patna High Court"] * n,
                         "decision_date": ["24-02-2020"] * n, "party_petitioner": ["P"] * n,
                         "source_pdf_s3_url": [f"http://example/{i}.pdf" for i in range(n)]})


def test_column_alias_resolution_and_overrides():
    cols = prepare_labeling_sheet.resolve_columns(list(fake_df().columns))
    assert cols["court"] == "court_name" and cols["case_number"] == "DOCKET_NUMBER" and cols["judge"] is None
    assert prepare_labeling_sheet.resolve_columns(list(fake_df().columns), {"judge": "party_petitioner"})["judge"] == "party_petitioner"
    with pytest.raises(ValueError):
        prepare_labeling_sheet.resolve_columns(list(fake_df().columns), {"judge": "nope"})


def test_labeling_sheet_prefills_references_and_leaves_labels_blank(tmp_path):
    from helpers import make_pdf
    res = prepare_labeling_sheet.build_sheet(fake_df(), str(tmp_path), n=10, seed=1,
                                             downloader=lambda u: make_pdf("IN THE HIGH COURT. Petitioner versus Respondent."))
    rows = load_labels(res["sheet"])
    assert len(rows) == 10 and res["criminal_hinted_selected"] == 7
    r = rows[0]
    assert r["ref_court"] == "Patna High Court" and r["ref_date"] == "2020-02-24" and r["ref_petitioner"] == "P"
    assert all(r[c] == "" for c in ["label_level", "label_case_type", "label_victim"]) and r["status"] == "to_label"
    assert os.path.exists(tmp_path / "pdfs" / r["file"]) and r["n_pages"] == "1"
    assert os.path.exists(tmp_path / "LABELING_GUIDE.md")


def test_labeling_sheet_is_seeded_and_records_download_failures(tmp_path):
    from helpers import make_pdf
    def flaky(url):
        if url.endswith(("3.pdf", "5.pdf")):
            raise ConnectionError("404")
        return make_pdf("x " * 50)
    a = prepare_labeling_sheet.build_sheet(fake_df(), str(tmp_path / "a"), n=12, seed=7, downloader=flaky)
    b = prepare_labeling_sheet.build_sheet(fake_df(), str(tmp_path / "b"), n=12, seed=7, downloader=flaky)
    assert [r["doc_id"] for r in load_labels(a["sheet"])] == [r["doc_id"] for r in load_labels(b["sheet"])]
    assert a["download_failures"] == b["download_failures"]
    assert a["download_failures"] == 0 or os.path.exists(tmp_path / "a" / "download_failures.csv")


def test_labeling_sheet_without_download(tmp_path):
    res = prepare_labeling_sheet.build_sheet(fake_df(), str(tmp_path), n=5, download=False)
    assert load_labels(res["sheet"])[0]["status"] == "pdf_missing"


def test_unlabelled_rows_are_skipped_by_the_evaluator():
    rows = [{"doc_id": "a", "file": "a.pdf", "label_case_type": "", "label_level": ""}]
    preds = [{"doc_id": "a", "ok": True, "case_type": "CRIMINAL", "doc_type": "Order", "level": "LOW", "categories": {c: False for c in CATEGORIES},
              "review_required": False, "computed_protection": "STANDARD", "effective_protection": "STANDARD",
              "timings_ms": {"total_ms": 1.0}, "elapsed_s": 0.1}]
    R = evaluate_classification.evaluate(rows, preds, n_boot=5)
    assert "case_type" not in R and "level" not in R


# ------------------------------------------------------------------ agreement
def test_cohen_kappa_known_values():
    assert cohen_kappa(list("aabb"), list("aabb")) == 1.0
    assert cohen_kappa(list("aabb"), list("bbaa")) == pytest.approx(-1.0)
    assert cohen_kappa(list("aaab"), list("aaab")) == 1.0
    assert cohen_kappa(list("aabb"), list("abab")) == pytest.approx(0.0)


def test_agreement_between_two_sheets():
    A = [{"doc_id": str(i), "label_level": l, "label_victim": v} for i, (l, v) in enumerate([("LOW", "0"), ("HIGH", "1"), ("HIGH", "1"), ("LOW", "0")])]
    B = [{**r} for r in A]
    B[1]["label_level"] = "LOW"
    res = agreement.agreement(A, B)
    assert res["label_level"]["percent_agreement"] == 0.75 and res["label_victim"]["kappa"] == 1.0
