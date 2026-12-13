"""Threshold-free ranking quality + cross-validated calibration of the LOW/MEDIUM/HIGH/CRITICAL cut-offs.

Why: the 0-100 score ranks documents sensibly, but fixed cut-offs (30/60/80) may sit far from where real
documents land. This script (a) measures ranking quality independent of any cut-off (Spearman rho) and
(b) FITS cut-offs on training folds and scores them on held-out folds, so the reported numbers are not
simply memorised labels. It never edits config.py — you decide whether to adopt the cut-offs.

    python -m evaluation.calibrate_thresholds --labels <labels.csv> --predictions <predictions_rules.jsonl> --out <dir>

Loss is safety-weighted: under-estimating the level costs UNDER_COST x the number of levels missed,
over-estimating costs 1 x (extra protection is cheap; missed protection is not).
"""
from __future__ import annotations

import argparse
import itertools
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluation import metrics as M
from evaluation.common import LEVELS, cell, load_jsonl

UNDER_COST = 3.0
RANK = {l: i for i, l in enumerate(LEVELS)}


def level_from_thresholds(score: float, t: tuple) -> str:
    return LEVELS[sum(score > x for x in t)]


def spearman(x: list, y: list) -> float:
    def ranks(v):
        order = sorted(range(len(v)), key=lambda i: v[i])
        r = [0.0] * len(v)
        i = 0
        while i < len(order):
            j = i
            while j + 1 < len(order) and v[order[j + 1]] == v[order[i]]:
                j += 1
            for k in range(i, j + 1):
                r[order[k]] = (i + j) / 2 + 1
            i = j + 1
        return r
    rx, ry = ranks(x), ranks(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5
    return num / den if den else 0.0


def loss(scores, truth, t):
    total = 0.0
    for s, y in zip(scores, truth):
        d = RANK[level_from_thresholds(s, t)] - RANK[y]
        total += UNDER_COST * -d if d < 0 else d
    return total


def fit_thresholds(scores: list, truth: list, max_t: int = 80) -> tuple:
    """Exhaustive integer search t1<t2<t3 minimising the safety-weighted loss (ties -> higher macro-F1)."""
    cand = sorted({int(s) for s in scores} | {int(s) - 1 for s in scores if s >= 1})
    cand = [c for c in cand if 0 <= c <= max_t] or [0]
    best, best_key = None, None
    for t in itertools.combinations(cand, 3):
        pred = [level_from_thresholds(s, t) for s in scores]
        key = (loss(scores, truth, t), -M.classification_report(truth, pred, LEVELS)["macro_avg"]["f1"])
        if best_key is None or key < best_key:
            best, best_key = t, key
    return best if best else (30, 60, 80)


def evaluate_thresholds(scores, truth, t) -> dict:
    pred = [level_from_thresholds(s, t) for s in scores]
    o = M.ordinal_report(truth, pred, LEVELS)
    need = [y in ("HIGH", "CRITICAL") for y in truth]
    under_prot = sum(n and p in ("LOW", "MEDIUM") for n, p in zip(need, pred))
    rep = M.classification_report(truth, pred, LEVELS)
    return {"thresholds": list(t), "accuracy": rep["accuracy"], "macro_f1": rep["macro_avg"]["f1"], **o,
            "pqc_required_but_not_routed_rate": M.safe_div(under_prot, sum(need)), "confusion_matrix": rep["confusion_matrix"]}


def cross_validate(scores, truth, k=5, seed=0) -> dict:
    rng = random.Random(seed)
    by = {}
    for i, y in enumerate(truth):
        by.setdefault(y, []).append(i)
    folds = [[] for _ in range(k)]
    for idxs in by.values():                                  # stratified assignment
        rng.shuffle(idxs)
        for j, i in enumerate(idxs):
            folds[j % k].append(i)
    oof_pred = [None] * len(truth)
    fold_thr = []
    for f in range(k):
        test = set(folds[f])
        tr = [i for i in range(len(truth)) if i not in test]
        t = fit_thresholds([scores[i] for i in tr], [truth[i] for i in tr])
        fold_thr.append(list(t))
        for i in test:
            oof_pred[i] = level_from_thresholds(scores[i], t)
    o = M.ordinal_report(truth, oof_pred, LEVELS)
    need = [y in ("HIGH", "CRITICAL") for y in truth]
    rep = M.classification_report(truth, oof_pred, LEVELS)
    return {"fold_thresholds": fold_thr, "accuracy": rep["accuracy"], "macro_f1": rep["macro_avg"]["f1"], **o,
            "pqc_required_but_not_routed_rate": M.safe_div(sum(n and p in ("LOW", "MEDIUM") for n, p in zip(need, oof_pred)), sum(need)),
            "confusion_matrix": rep["confusion_matrix"]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--predictions", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--folds", type=int, default=5)
    a = ap.parse_args(argv)
    import config
    preds = {p["doc_id"]: p for p in load_jsonl(a.predictions)}
    from evaluation.common import load_labels
    pairs = [(preds[r["doc_id"]]["score"], cell(r, "label_level")) for r in load_labels(a.labels)
             if cell(r, "label_level") and preds[r["doc_id"]].get("ok")]
    scores, truth = [p[0] for p in pairs], [p[1] for p in pairs]
    default_t = (config.SCORE_LOW_MAX, config.SCORE_MEDIUM_MAX, config.SCORE_HIGH_MAX)
    R = {"n": len(scores), "spearman_rho_score_vs_label": spearman(scores, [RANK[y] for y in truth]),
         "default_thresholds": evaluate_thresholds(scores, truth, default_t),
         "cross_validated_fitted": cross_validate(scores, truth, a.folds),
         "fitted_on_all_data": None}
    t_all = fit_thresholds(scores, truth)
    R["fitted_on_all_data"] = evaluate_thresholds(scores, truth, t_all)
    R["score_summary_by_true_level"] = {l: sorted(s for s, y in zip(scores, truth) if y == l) for l in LEVELS}
    os.makedirs(a.out, exist_ok=True)
    json.dump(R, open(os.path.join(a.out, "threshold_calibration.json"), "w"), indent=2)

    d, c, f = R["default_thresholds"], R["cross_validated_fitted"], R["fitted_on_all_data"]
    md = [f"# Threshold calibration (n={R['n']})", "",
          f"Threshold-free ranking quality: **Spearman rho(score, true level) = {R['spearman_rho_score_vs_label']:.3f}** "
          f"(1.0 = scores order documents exactly like the labels).", "",
          "| thresholds | accuracy | macro-F1 | within-one | under-estimated | PQC-required-but-not-routed |", "|---|---|---|---|---|---|",
          f"| default {tuple(d['thresholds'])} (all docs) | {d['accuracy']:.3f} | {d['macro_f1']:.3f} | {d['within_one']:.3f} | {d['under_estimated']:.3f} | {d['pqc_required_but_not_routed_rate']:.3f} |",
          f"| **{a.folds}-fold cross-validated** (fit on train folds, scored on held-out) | {c['accuracy']:.3f} | {c['macro_f1']:.3f} | {c['within_one']:.3f} | {c['under_estimated']:.3f} | {c['pqc_required_but_not_routed_rate']:.3f} |",
          f"| fitted on ALL data {tuple(f['thresholds'])} (optimistic: not held-out) | {f['accuracy']:.3f} | {f['macro_f1']:.3f} | {f['within_one']:.3f} | {f['under_estimated']:.3f} | {f['pqc_required_but_not_routed_rate']:.3f} |",
          "", f"Cut-offs chosen on each training fold: {c['fold_thresholds']}", "",
          "Score ranges per true level: " + "; ".join(f"{l}: {min(v):.0f}–{max(v):.0f}" for l, v in R['score_summary_by_true_level'].items() if v), "",
          "> Caveat: the shipped benchmark is small, hand-authored and made of SHORT documents; the fitted cut-offs depend "
          "on document length (more pages → more distinct rules fire → higher scores). Use this script on a labelled sample of "
          "REAL judgments before adopting any cut-offs; config.py is not modified by this tool."]
    open(os.path.join(a.out, "threshold_calibration.md"), "w").write("\n".join(md))
    print("\n".join(md))


if __name__ == "__main__":
    main()
