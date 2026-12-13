import math

import pytest

from evaluation import metrics as m


def test_confusion_matrix_orientation_rows_are_truth():
    cm = m.confusion_matrix(["a", "a", "b", "b", "b"], ["a", "b", "b", "b", "a"], ["a", "b"])
    assert cm == [[1, 1], [1, 2]]


def test_classification_report_hand_computed():
    # truth:  A A A B B C ; pred: A A B B C C
    r = m.classification_report(list("AAABBC"), list("AABBCC"), ["A", "B", "C"])
    assert r["confusion_matrix"] == [[2, 1, 0], [0, 1, 1], [0, 0, 1]]
    assert r["accuracy"] == pytest.approx(4 / 6)
    A, B, C = (r["per_class"][k] for k in "ABC")
    assert (A["precision"], A["recall"]) == (1.0, pytest.approx(2 / 3))
    assert (B["precision"], B["recall"]) == (pytest.approx(0.5), pytest.approx(0.5))
    assert (C["precision"], C["recall"]) == (pytest.approx(0.5), 1.0)
    assert A["f1"] == pytest.approx(0.8) and B["f1"] == pytest.approx(0.5) and C["f1"] == pytest.approx(2 / 3)
    assert r["macro_avg"]["f1"] == pytest.approx((0.8 + 0.5 + 2 / 3) / 3)
    assert r["weighted_avg"]["recall"] == pytest.approx((3 * 2 / 3 + 2 * 0.5 + 1 * 1) / 6)


def test_absent_class_does_not_distort_macro_average():
    r = m.classification_report(["A", "A"], ["A", "A"], ["A", "B"])
    assert r["macro_avg"]["f1"] == 1.0 and r["per_class"]["B"]["support"] == 0


def test_zero_division_is_safe():
    r = m.classification_report(["A", "A"], ["B", "B"], ["A", "B"])
    assert r["per_class"]["A"]["recall"] == 0.0 and r["per_class"]["B"]["precision"] == 0.0 and r["per_class"]["A"]["f1"] == 0.0


def test_binary_report():
    b = m.binary_report([True, True, True, False, False, False], [True, True, False, True, False, False])
    assert (b["tp"], b["fp"], b["fn"], b["tn"]) == (2, 1, 1, 2)
    assert b["precision"] == pytest.approx(2 / 3) and b["recall"] == pytest.approx(2 / 3) and b["f1"] == pytest.approx(2 / 3)
    assert b["accuracy"] == pytest.approx(4 / 6) and b["support"] == 3


def test_multilabel_micro_vs_macro():
    t = {"x": [True, True, False, False], "y": [True, False, False, False], "z": [False] * 4}
    p = {"x": [True, True, False, False], "y": [False, False, False, False], "z": [False] * 4}
    r = m.multilabel_report(t, p)
    assert r["per_label"]["x"]["f1"] == 1.0 and r["per_label"]["y"]["recall"] == 0.0
    assert r["micro_avg"]["recall"] == pytest.approx(2 / 3) and r["micro_avg"]["precision"] == 1.0
    assert r["macro_avg"]["f1"] == pytest.approx(0.5)             # z has no support and is excluded


def test_ordinal_report_and_direction_of_error():
    order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    r = m.ordinal_report(["HIGH", "HIGH", "LOW", "CRITICAL"], ["HIGH", "LOW", "MEDIUM", "CRITICAL"], order)
    assert r["exact"] == 0.5 and r["within_one"] == 0.75 and r["mae_levels"] == pytest.approx((0 + 2 + 1 + 0) / 4)
    assert r["under_estimated"] == 0.25 and r["over_estimated"] == 0.25


def test_bootstrap_ci_is_deterministic_and_brackets_the_estimate():
    yt = [i % 2 == 0 for i in range(60)]
    yp = [(i % 2 == 0) if i % 6 else not (i % 2 == 0) for i in range(60)]
    acc = lambda a, b: sum(x == y for x, y in zip(a, b)) / len(a)
    lo, hi = m.bootstrap_ci(yt, yp, acc, n_boot=400, seed=1)
    assert (lo, hi) == m.bootstrap_ci(yt, yp, acc, n_boot=400, seed=1)
    assert lo <= acc(yt, yp) <= hi and hi - lo > 0


def test_confusion_markdown_shape():
    md = m.confusion_markdown([[1, 0], [2, 3]], ["a", "b"])
    assert md.splitlines()[0].startswith("| true") and "| **b** | 2 | 3 |" in md


@pytest.mark.parametrize("raw,iso", [
    ("24-02-2020", "2020-02-24"), ("24/02/2020", "2020-02-24"), ("24.02.2020", "2020-02-24"),
    ("2020-02-24", "2020-02-24"), ("24th February, 2020", "2020-02-24"), ("February 24, 2020", "2020-02-24"),
    ("24-02-20", "2020-02-24"), ("2020-02-24T00:00:00", "2020-02-24"), ("2020-02-24 00:00:00", "2020-02-24"),
])
def test_date_normalisation(raw, iso):
    assert m.normalize_date(raw) == iso


@pytest.mark.parametrize("bad", [None, "", "nan", "not a date", "31-02-2020"])
def test_unparseable_dates_are_none(bad):
    assert m.normalize_date(bad) is None


def test_name_normalisation_and_token_f1():
    assert m.normalize_text("HON'BLE MR. JUSTICE S. KUMAR") == "s kumar"
    assert m.token_f1("Justice S. Kumar", "HON'BLE MR. JUSTICE S. KUMAR") == 1.0
    assert m.token_f1("High Court of Judicature at Patna", "Patna High Court") == 1.0
    assert 0 < m.token_f1("Rambabu Prasad", "Rambabu Singh") < 1
    assert m.token_f1("", "x") == 0.0 and m.token_f1("abc", "xyz") == 0.0


def test_compare_field_variants():
    assert m.compare_field("date", "2020-02-24", "24-02-2020")["exact"] is True
    assert m.compare_field("date", "2020-02-24", "25-02-2020")["exact"] is False
    assert m.compare_field("cnr_number", "BRHC010033212020", "brhc01-003321-2020")["exact"] is True
    assert m.compare_field("case_number", "CR. MISC. No.4828 of 2020", "Cr.Misc./4828/2020")["f1"] > 0
    c = m.compare_field("petitioner", "Rambabu Prasad", None)
    assert c["ref_present"] and not c["pred_present"] and not c["exact"]
    assert m.compare_field("petitioner", None, "x")["ref_present"] is False


def test_metadata_report_only_scores_documents_with_a_reference():
    refs = [{"court": "Patna High Court", "date": "2020-02-24"}, {"court": None, "date": "2021-01-01"},
            {"court": "Delhi High Court", "date": "2019-05-05"}]
    preds = [{"court": "High Court of Judicature at Patna", "date": "24-02-2020"}, {"court": "x", "date": None},
             {"court": None, "date": "05-05-2019"}]
    r = m.metadata_report(refs, preds, ["court", "date"])
    assert r["court"]["n_with_reference"] == 2 and r["court"]["extracted_rate"] == 0.5 and r["court"]["exact_match"] == 0.5
    assert r["date"]["n_with_reference"] == 3 and r["date"]["exact_match"] == pytest.approx(2 / 3)
