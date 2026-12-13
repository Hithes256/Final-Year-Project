"""Evaluation metrics: precision / recall / F1 / confusion matrices / ordinal agreement /
bootstrap confidence intervals / metadata-field comparison. Pure Python, no sklearn."""
from __future__ import annotations

import random
import re
from datetime import datetime


def safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0


# ---------------------------------------------------------------- classification
def confusion_matrix(y_true: list, y_pred: list, labels: list) -> list:
    """Rows = true label, columns = predicted label (same order as `labels`)."""
    idx = {l: i for i, l in enumerate(labels)}
    m = [[0] * len(labels) for _ in labels]
    for t, p in zip(y_true, y_pred):
        m[idx[t]][idx[p]] += 1
    return m


def prf_from_counts(tp: int, fp: int, fn: int) -> dict:
    p, r = safe_div(tp, tp + fp), safe_div(tp, tp + fn)
    return {"precision": p, "recall": r, "f1": safe_div(2 * p * r, p + r)}


def classification_report(y_true: list, y_pred: list, labels: list) -> dict:
    """Multiclass report: per-class P/R/F1/support, macro & weighted averages, accuracy, confusion matrix."""
    cm = confusion_matrix(y_true, y_pred, labels)
    per, n = {}, len(y_true)
    for i, l in enumerate(labels):
        tp = cm[i][i]
        fp = sum(cm[j][i] for j in range(len(labels))) - tp
        fn = sum(cm[i]) - tp
        per[l] = {**prf_from_counts(tp, fp, fn), "support": sum(cm[i]), "tp": tp, "fp": fp, "fn": fn}
    present = [l for l in labels if per[l]["support"] > 0]
    macro = {k: safe_div(sum(per[l][k] for l in present), len(present)) for k in ("precision", "recall", "f1")}
    weighted = {k: safe_div(sum(per[l][k] * per[l]["support"] for l in labels), n) for k in ("precision", "recall", "f1")}
    return {"labels": labels, "n": n, "accuracy": safe_div(sum(cm[i][i] for i in range(len(labels))), n),
            "per_class": per, "macro_avg": macro, "weighted_avg": weighted, "confusion_matrix": cm}


def binary_report(y_true: list, y_pred: list) -> dict:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred) if not t and p)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t and not p)
    tn = sum(1 for t, p in zip(y_true, y_pred) if not t and not p)
    return {
        **prf_from_counts(tp, fp, fn),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "fpr": safe_div(fp, fp + tn),
        "fnr": safe_div(fn, fn + tp),
        "support": tp + fn,
        "accuracy": safe_div(tp + tn, len(y_true)),
    }


def multilabel_report(true_by_label: dict, pred_by_label: dict) -> dict:
    """Per-label binary reports + micro (pooled counts) + macro + subset & label accuracy."""
    labels = list(true_by_label)
    per = {l: binary_report(true_by_label[l], pred_by_label[l]) for l in labels}
    tp, fp, fn, tn = (sum(per[l][k] for l in per) for k in ("tp", "fp", "fn", "tn"))
    with_support = [l for l in per if per[l]["support"] > 0]
    n_docs = len(true_by_label[labels[0]]) if labels else 0
    exact_docs = sum(
        all(bool(true_by_label[l][i]) == bool(pred_by_label[l][i]) for l in labels)
        for i in range(n_docs)
    )
    micro = prf_from_counts(tp, fp, fn)
    micro["fpr"] = safe_div(fp, fp + tn)
    micro["fnr"] = safe_div(fn, fn + tp)
    return {
        "per_label": per,
        "micro_avg": micro,
        "macro_avg": {
            k: safe_div(sum(per[l][k] for l in with_support), len(with_support))
            for k in ("precision", "recall", "f1")
        },
        "subset_accuracy": safe_div(exact_docs, n_docs),
        "label_accuracy": safe_div(tp + tn, tp + fp + fn + tn),
    }


def ordinal_report(y_true: list, y_pred: list, order: list) -> dict:
    """For ordered labels (LOW<MEDIUM<HIGH<CRITICAL): exact, within-one-level, mean absolute error (levels),
    and the rate of UNDER-estimation (predicted lower than truth — the dangerous direction)."""
    rank = {l: i for i, l in enumerate(order)}
    diffs = [rank[p] - rank[t] for t, p in zip(y_true, y_pred)]
    n = len(diffs)
    return {"exact": safe_div(sum(d == 0 for d in diffs), n), "within_one": safe_div(sum(abs(d) <= 1 for d in diffs), n),
            "mae_levels": safe_div(sum(abs(d) for d in diffs), n),
            "under_estimated": safe_div(sum(d < 0 for d in diffs), n),
            "over_estimated": safe_div(sum(d > 0 for d in diffs), n)}


def bootstrap_ci(y_true: list, y_pred: list, metric, n_boot: int = 1000, seed: int = 0, alpha: float = 0.05) -> tuple:
    """Percentile bootstrap CI (resampling documents) for metric(y_true, y_pred) -> float."""
    rng = random.Random(seed)
    n = len(y_true)
    if n == 0:
        return (0.0, 0.0)
    vals = []
    for _ in range(n_boot):
        ix = [rng.randrange(n) for _ in range(n)]
        vals.append(metric([y_true[i] for i in ix], [y_pred[i] for i in ix]))
    vals.sort()
    return vals[int(alpha / 2 * n_boot)], vals[min(n_boot - 1, int((1 - alpha / 2) * n_boot))]


def confusion_markdown(cm: list, labels: list) -> str:
    head = "| true \\ pred | " + " | ".join(labels) + " |"
    sep = "|---|" + "---|" * len(labels)
    rows = [f"| **{l}** | " + " | ".join(str(v) for v in cm[i]) + " |" for i, l in enumerate(labels)]
    return "\n".join([head, sep] + rows)


# ---------------------------------------------------------------- metadata comparison
_HONORIFICS = r"\b(?:hon'?ble|honourable|mr|mrs|ms|dr|shri|smt|sri|justice|j|the)\b"
_STOP = {"of", "at", "in", "and", "judicature", "versus", "vs"}
_DATE_FORMATS = ["%d-%m-%Y", "%d/%m/%Y", "%d.%m.%Y", "%Y-%m-%d", "%d-%m-%y", "%d/%m/%y", "%d.%m.%y",
                 "%d %B %Y", "%d %b %Y", "%B %d %Y", "%b %d %Y"]


def normalize_date(s) -> str | None:
    if s is None or str(s).strip() in ("", "nan", "None", "NaT"):
        return None
    t = re.sub(r"(\d)(?:st|nd|rd|th)\b", r"\1", str(s).strip(), flags=re.I).replace(",", " ")
    t = re.sub(r"\s+", " ", t)[:30]
    t = re.sub(r"[T ]\d{2}:\d{2}.*$", "", t)                      # drop a time part
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(t, fmt).date().isoformat()
        except ValueError:
            continue
    return None


def normalize_text(s) -> str:
    if s is None or str(s).strip().lower() in ("", "nan", "none"):
        return ""
    t = re.sub(_HONORIFICS, " ", str(s).lower())
    t = re.sub(r"[^a-z0-9 ]+", " ", t)
    return " ".join(w for w in t.split() if w not in _STOP)


def token_f1(a: str, b: str) -> float:
    ta, tb = set(normalize_text(a).split()), set(normalize_text(b).split())
    if not ta or not tb:
        return 0.0
    common = len(ta & tb)
    return safe_div(2 * safe_div(common, len(tb)) * safe_div(common, len(ta)),
                    safe_div(common, len(tb)) + safe_div(common, len(ta)))


def compare_field(field: str, ref, pred) -> dict:
    """Returns {'ref_present','pred_present','exact','f1'}; 'exact' uses a field-appropriate normalisation."""
    if field == "date":
        r, p = normalize_date(ref), normalize_date(pred)
        return {"ref_present": r is not None, "pred_present": p is not None, "exact": r is not None and r == p,
                "f1": 1.0 if (r is not None and r == p) else 0.0}
    if field == "cnr_number":
        r = re.sub(r"[^a-z0-9]", "", str(ref or "").lower()) if str(ref).lower() not in ("nan", "none") else ""
        p = re.sub(r"[^a-z0-9]", "", str(pred or "").lower())
        return {"ref_present": bool(r), "pred_present": bool(p), "exact": bool(r) and r == p,
                "f1": 1.0 if (r and r == p) else 0.0}
    if field == "case_number":                       # same numeric parts (e.g. 4828 + 2020), any formatting
        nums = lambda x: re.findall(r"\d+", "" if str(x).lower() in ("nan", "none") else str(x or ""))
        r, p = nums(ref), nums(pred)
        return {"ref_present": bool(r), "pred_present": bool(p), "exact": bool(r) and r == p,
                "f1": token_f1(ref, pred) if r and p else 0.0}
    r, p = set(normalize_text(ref).split()), set(normalize_text(pred).split())      # order-insensitive
    return {"ref_present": bool(r), "pred_present": bool(p), "exact": bool(r) and r == p,
            "f1": token_f1(ref, pred) if r and p else 0.0}


def metadata_report(refs: list, preds: list, fields: list) -> dict:
    """Per-field: coverage (reference available), prediction rate, exact-match rate and mean token-F1,
    all computed over documents where a reference value exists."""
    out = {}
    for f in fields:
        cmp = [compare_field(f, r.get(f), p.get(f)) for r, p in zip(refs, preds)]
        with_ref = [c for c in cmp if c["ref_present"]]
        out[f] = {"n_with_reference": len(with_ref), "n_total": len(cmp),
                  "extracted_rate": safe_div(sum(c["pred_present"] for c in with_ref), len(with_ref)),
                  "exact_match": safe_div(sum(c["exact"] for c in with_ref), len(with_ref)),
                  "mean_token_f1": safe_div(sum(c["f1"] for c in with_ref), len(with_ref))}
    return out


# ---------------------------------------------------------------- inter-annotator agreement
def cohen_kappa(a: list, b: list) -> float:
    """Unweighted Cohen's kappa between two annotators over the same items."""
    n = len(a)
    if n == 0:
        return 0.0
    po = sum(x == y for x, y in zip(a, b)) / n
    labels = set(a) | set(b)
    pe = sum((a.count(l) / n) * (b.count(l) / n) for l in labels)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)
