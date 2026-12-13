"""Inter-annotator agreement between two labelled sheets (same doc_ids): percent agreement and Cohen's kappa
per task. Report this in a paper: it bounds how well ANY system can score on subjective labels.

    python -m evaluation.agreement --a labels_annotatorA.csv --b labels_annotatorB.csv --out agreement.md
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluation.common import CATEGORIES, cell, load_labels
from evaluation.metrics import cohen_kappa

TASKS = ["label_is_legal", "label_case_type", "label_doc_type", "label_level"] + [f"label_{c}" for c in CATEGORIES]


def agreement(rows_a: list, rows_b: list) -> dict:
    b = {r["doc_id"]: r for r in rows_b}
    out = {}
    for t in TASKS:
        pairs = [(cell(r, t), cell(b[r["doc_id"]], t)) for r in rows_a if r["doc_id"] in b]
        pairs = [(x, y) for x, y in pairs if x is not None and y is not None]
        if not pairs:
            continue
        xa, xb = [p[0] for p in pairs], [p[1] for p in pairs]
        out[t] = {"n": len(pairs), "percent_agreement": sum(x == y for x, y in pairs) / len(pairs), "kappa": cohen_kappa(xa, xb)}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--a", required=True)
    ap.add_argument("--b", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    res = agreement(load_labels(a.a), load_labels(a.b))
    md = ["| task | n | % agreement | Cohen's kappa |", "|---|---|---|---|"] + \
         [f"| {t} | {v['n']} | {100 * v['percent_agreement']:.1f} | {v['kappa']:.3f} |" for t, v in res.items()]
    text = "\n".join(md)
    print(text)
    if a.out:
        open(a.out, "w").write(text)


if __name__ == "__main__":
    main()
